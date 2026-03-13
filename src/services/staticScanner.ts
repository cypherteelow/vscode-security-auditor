import * as fs from 'fs';
import * as path from 'path';
import * as vscode from 'vscode';
import semver from 'semver';
import { CommunityReputation, ExtensionInfo, SecurityFinding, Severity, FindingCategory, FindingType } from '../types';
import { ALL_PATTERNS, DetectionPattern, SUSPICIOUS_DEPENDENCIES } from '../utils/patterns';
import { isTrustedExtension, KNOWN_CVE_DEPENDENCIES } from '../utils/trustProfiles';
import { nodeFetch } from '../utils/http';
import { cleanupExpiredSuppressions, getSuppressedFindingIds, parseSuppressionConfig } from '../utils/suppressions';
import { logInfo, logError } from '../utils/logger';

export interface ScannerTelemetrySnapshot {
  sessionStartedAt: Date;
  sessionEndedAt?: Date;
  scannedExtensions: number;
  scanErrors: number;
  cacheHits: number;
  cacheMisses: number;
  suppressedFindings: number;
  dependencyExtensions: number;
  aiMonitoringEnabled: boolean;
  aiPatternMatches: number;
  liveCveEnabled: boolean;
  liveCveQueries: number;
  liveCveRequestCount: number;
  liveCveFindings: number;
  nvdCrossCheckEnabled: boolean;
  nvdRequestCount: number;
  nvdConfirmedFindings: number;
  onlineReputationEnabled: boolean;
  marketplaceLookupCount: number;
  githubReputationEnabled: boolean;
  githubLookupCount: number;
}

interface CachedScanEntry {
  cacheKey: string;
  cachedAt: number;
  findings: SecurityFinding[];
}

/**
 * Service for performing static analysis on extension code
 */
export class StaticScannerService {
  private scanCache: Map<string, CachedScanEntry> = new Map();
  private nvdCveValidationCache: Map<string, boolean> = new Map();
  private activeTelemetry: ScannerTelemetrySnapshot = this.createTelemetrySnapshot();
  private lastTelemetry: ScannerTelemetrySnapshot = this.createTelemetrySnapshot();

  constructor(private readonly selfExtensionId?: string) {}

  public startTelemetrySession(): void {
    this.activeTelemetry = this.createTelemetrySnapshot();
  }

  public completeTelemetrySession(): ScannerTelemetrySnapshot {
    this.activeTelemetry.sessionEndedAt = new Date();
    this.lastTelemetry = this.cloneTelemetry(this.activeTelemetry);
    return this.cloneTelemetry(this.lastTelemetry);
  }

  public getLastTelemetry(): ScannerTelemetrySnapshot {
    return this.cloneTelemetry(this.lastTelemetry);
  }

  private createTelemetrySnapshot(): ScannerTelemetrySnapshot {
    const config = vscode.workspace.getConfiguration('securityAuditor');
    return {
      sessionStartedAt: new Date(),
      scannedExtensions: 0,
      scanErrors: 0,
      cacheHits: 0,
      cacheMisses: 0,
      suppressedFindings: 0,
      dependencyExtensions: 0,
      aiMonitoringEnabled: config.get<boolean>('enableAIMonitoring', true),
      aiPatternMatches: 0,
      liveCveEnabled: config.get<boolean>('enableLiveCveChecks', true),
      liveCveQueries: 0,
      liveCveRequestCount: 0,
      liveCveFindings: 0,
      nvdCrossCheckEnabled: config.get<boolean>('enableNvdCrossCheck', true),
      nvdRequestCount: 0,
      nvdConfirmedFindings: 0,
      onlineReputationEnabled: config.get<boolean>('enableOnlineReputation', true),
      marketplaceLookupCount: 0,
      githubReputationEnabled: config.get<boolean>('enableGitHubReputation', true),
      githubLookupCount: 0
    };
  }

  private cloneTelemetry(snapshot: ScannerTelemetrySnapshot): ScannerTelemetrySnapshot {
    return {
      ...snapshot,
      sessionStartedAt: new Date(snapshot.sessionStartedAt),
      sessionEndedAt: snapshot.sessionEndedAt ? new Date(snapshot.sessionEndedAt) : undefined
    };
  }

  /**
   * Perform comprehensive static analysis on an extension
   */
  public async scanExtension(extensionInfo: ExtensionInfo): Promise<SecurityFinding[]> {
    logInfo(`Starting static scan of extension: ${extensionInfo.id}`);
    this.activeTelemetry.scannedExtensions += 1;

    if (this.isSelfExtension(extensionInfo)) {
      // Do not self-flag scanner implementation internals as malicious behavior.
      // This avoids false positives from detector rule strings in this codebase.
      this.scanCache.set(extensionInfo.id, {
        cacheKey: this.buildScanCacheKey(extensionInfo),
        cachedAt: Date.now(),
        findings: []
      });
      return [];
    }

    const cacheKey = this.buildScanCacheKey(extensionInfo);
    const cachedEntry = this.scanCache.get(extensionInfo.id);

    if (cachedEntry && cachedEntry.cacheKey === cacheKey && this.isCacheEntryFresh(cachedEntry)) {
      this.activeTelemetry.cacheHits += 1;
      const suppression = await this.applySuppressionRules(extensionInfo.id, cachedEntry.findings);
      this.activeTelemetry.suppressedFindings += suppression.suppressedCount;
      return suppression.findings;
    }

    this.activeTelemetry.cacheMisses += 1;
    
    const findings: SecurityFinding[] = [];
    const trustedExtension = isTrustedExtension(extensionInfo);

    try {
      // 1. Scan package.json for suspicious configurations
      const packageFindings = this.scanPackageJSON(extensionInfo, trustedExtension);
      findings.push(...packageFindings);

      // 2. Scan source code files
      const codeFindings = await this.scanSourceCode(extensionInfo);
      findings.push(...codeFindings);

      // 3. Check dependencies
      const dependencyFindings = await this.scanDependencies(extensionInfo);
      findings.push(...dependencyFindings);

      // 4. Analyze permissions and capabilities
      const permissionFindings = this.analyzePermissions(extensionInfo, trustedExtension);
      findings.push(...permissionFindings);

      // 5. Community reputation (online signal)
      if (this.isOnlineReputationEnabled()) {
        const reputationFindings = await this.scanOnlineReputation(extensionInfo);
        findings.push(...reputationFindings);
      }

      // Cache results for incremental scans.
      this.scanCache.set(extensionInfo.id, {
        cacheKey,
        cachedAt: Date.now(),
        findings: [...findings]
      });
      
      logInfo(`Scan complete. Found ${findings.length} findings for ${extensionInfo.id}`);
    } catch (error) {
      logError(`Error scanning extension ${extensionInfo.id}`, error);
      this.activeTelemetry.scanErrors += 1;
      findings.push({
        id: 'SCAN_ERROR',
        severity: Severity.MEDIUM,
        category: FindingCategory.MALICIOUS_PATTERN,
        title: 'Scan Error',
        description: `Failed to complete scan: ${error}`,
        evidence: String(error),
        recommendation: 'Manual review recommended',
        confidence: 0.5
      });
    }

    const suppression = await this.applySuppressionRules(extensionInfo.id, findings);
    this.activeTelemetry.suppressedFindings += suppression.suppressedCount;
    return suppression.findings;
  }

  /**
   * Scan package.json for suspicious configurations
   */
  private scanPackageJSON(extensionInfo: ExtensionInfo, trustedExtension: boolean): SecurityFinding[] {
    const findings: SecurityFinding[] = [];
    const packageJSON = extensionInfo.packageJSON;

    // Check for overly broad activation events
    if (packageJSON.activationEvents) {
      if (packageJSON.activationEvents.includes('*')) {
        findings.push({
          id: 'PKG_001',
          severity: trustedExtension ? Severity.LOW : Severity.MEDIUM,
          category: FindingCategory.PERMISSIONS,
          findingType: FindingType.OVER_PRIVILEGED,
          title: 'Extension Always Active',
          description: 'Extension activates on startup (*), which grants it continuous access to the workspace',
          evidence: 'activationEvents: ["*"]',
          recommendation: trustedExtension
            ? 'Expected for some platform extensions; verify this is required for core functionality.'
            : 'Review if this level of access is necessary',
          confidence: trustedExtension ? 0.65 : 0.8
        });
      }
    }

    // Check for suspicious scripts
    if (packageJSON.scripts) {
      const suspiciousScripts = ['postinstall', 'preinstall', 'install'];
      for (const script of suspiciousScripts) {
        if (packageJSON.scripts[script]) {
          findings.push({
            id: 'PKG_002',
            severity: Severity.HIGH,
            category: FindingCategory.CODE_EXECUTION,
            findingType: FindingType.BEHAVIORAL,
            title: 'Suspicious Install Script',
            description: `Package contains ${script} script that executes during installation`,
            evidence: `${script}: ${packageJSON.scripts[script]}`,
            recommendation: 'Review install scripts for malicious behavior',
            confidence: 0.7
          });
        }
      }
    }

    // Check for missing publisher or suspicious publisher name
    if (!packageJSON.publisher || packageJSON.publisher.length < 3) {
      findings.push({
        id: 'PKG_003',
        severity: Severity.LOW,
        category: FindingCategory.MALICIOUS_PATTERN,
        findingType: FindingType.BEHAVIORAL,
        title: 'Suspicious or Missing Publisher',
        description: 'Extension has suspicious or missing publisher information',
        evidence: `Publisher: ${packageJSON.publisher || 'none'}`,
        recommendation: 'Verify extension authenticity',
        confidence: 0.6
      });
    }

    return findings;
  }

  /**
   * Scan source code files for suspicious patterns
   */
  private async scanSourceCode(extensionInfo: ExtensionInfo): Promise<SecurityFinding[]> {
    const findings: SecurityFinding[] = [];
    const extensionPath = extensionInfo.installPath;

    try {
      // Find JavaScript and TypeScript files
      const codeFiles = await this.findCodeFiles(extensionPath);
      
      for (const file of codeFiles) {
        const fileFindings = await this.scanFile(file, extensionPath);
        findings.push(...fileFindings);
      }
    } catch (error) {
      logError(`Error scanning source code for ${extensionInfo.id}`, error);
    }

    return findings;
  }

  /**
   * Scan a single file for suspicious patterns
   */
  private async scanFile(filePath: string, extensionPath: string): Promise<SecurityFinding[]> {
    const findings: SecurityFinding[] = [];

    try {
      const content = fs.readFileSync(filePath, 'utf-8');
      const relativePath = path.relative(extensionPath, filePath);

      // Apply all detection patterns
      for (const pattern of ALL_PATTERNS) {
        const isAIPattern = pattern.category === 'ai-integration';
        if (isAIPattern && !this.isAIMonitoringEnabled()) {
          continue;
        }

        const matches = content.match(pattern.pattern);
        if (matches) {
          if (isAIPattern) {
            this.activeTelemetry.aiPatternMatches += matches.length;
          }

          // Find line number of first match
          const lines = content.split('\n');
          let lineNumber = 0;
          let snippet = '';

          for (let i = 0; i < lines.length; i++) {
            if (pattern.pattern.test(lines[i])) {
              lineNumber = i + 1;
              snippet = lines[i].trim();
              break;
            }
          }

          findings.push({
            id: pattern.id,
            severity: this.mapSeverity(pattern.severity),
            category: pattern.category as FindingCategory,
            findingType: this.getFindingTypeFromCategory(pattern.category as FindingCategory),
            title: pattern.name,
            description: pattern.description,
            evidence: `Found ${matches.length} occurrence(s) in ${relativePath}`,
            recommendation: this.getRecommendation(pattern.category),
            confidence: pattern.confidence,
            location: {
              file: relativePath,
              line: lineNumber,
              snippet: snippet
            }
          });
        }
      }

      // Check for extremely long lines (potential obfuscation)
      const lines = content.split('\n');
      const longLines = lines.filter(line => line.length > 1000);
      if (longLines.length > 0) {
        findings.push({
          id: 'CODE_001',
          severity: Severity.MEDIUM,
          category: FindingCategory.OBFUSCATION,
          findingType: FindingType.BEHAVIORAL,
          title: 'Extremely Long Code Lines',
          description: 'Code contains extremely long lines which may indicate obfuscation',
          evidence: `Found ${longLines.length} lines over 1000 characters in ${relativePath}`,
          recommendation: 'Review for minified or obfuscated code',
          confidence: 0.6
        });
      }

      // Check for suspicious variable names
      const suspiciousVarPattern = /\b[a-zA-Z]{1,2}\d{3,}\b|\b_0x[a-f0-9]+\b/g;
      if (suspiciousVarPattern.test(content)) {
        findings.push({
          id: 'CODE_002',
          severity: Severity.MEDIUM,
          category: FindingCategory.OBFUSCATION,
          findingType: FindingType.BEHAVIORAL,
          title: 'Suspicious Variable Names',
          description: 'Code uses suspicious variable naming patterns common in obfuscated code',
          evidence: `Suspicious variable names found in ${relativePath}`,
          recommendation: 'Review code for obfuscation',
          confidence: 0.7
        });
      }

    } catch (error) {
      // Skip files we can't read
      console.debug(`Could not read file ${filePath}:`, error);
    }

    return findings;
  }

  /**
   * Find all code files in extension directory
   */
  private async findCodeFiles(extensionPath: string): Promise<string[]> {
    const codeFiles: string[] = [];
    const extensionsToScan = ['.js', '.ts', '.mjs', '.cjs'];

    const walk = (dir: string, depth: number = 0) => {
      if (depth > 5) return; // Limit recursion depth

      try {
        if (!fs.existsSync(dir)) {
          return;
        }

        const entries = fs.readdirSync(dir, { withFileTypes: true });

        for (const entry of entries) {
          const fullPath = path.join(dir, entry.name);

          // Skip node_modules and other directories
          if (entry.isDirectory()) {
            if (!['node_modules', '.git', 'test', 'tests', 'out', 'dist'].includes(entry.name)) {
              walk(fullPath, depth + 1);
            }
          } else if (entry.isFile()) {
            const ext = path.extname(entry.name);
            if (extensionsToScan.includes(ext)) {
              codeFiles.push(fullPath);
            }
          }
        }
      } catch (error) {
        console.debug(`Error walking directory ${dir}:`, error);
      }
    };

    walk(extensionPath);
    return codeFiles;
  }

  /**
   * Scan dependencies for known vulnerabilities
   */
  private async scanDependencies(extensionInfo: ExtensionInfo): Promise<SecurityFinding[]> {
    const findings: SecurityFinding[] = [];
    const packageJSON = extensionInfo.packageJSON;

    const allDeps = {
      ...packageJSON.dependencies,
      ...packageJSON.devDependencies
    };

    const dependencyEntries = Object.entries(allDeps);

    if (dependencyEntries.length > 0) {
      this.activeTelemetry.dependencyExtensions += 1;

      // Check for suspicious dependencies
      for (const suspiciousDep of SUSPICIOUS_DEPENDENCIES) {
        if (allDeps[suspiciousDep]) {
          findings.push({
            id: 'DEP_001',
            severity: Severity.MEDIUM,
            category: FindingCategory.UNSAFE_DEPENDENCY,
            findingType: FindingType.VULNERABILITY,
            title: 'Suspicious Dependency',
            description: `Extension uses potentially dangerous dependency: ${suspiciousDep}`,
            evidence: `${suspiciousDep}: ${allDeps[suspiciousDep]}`,
            recommendation: 'Review dependency usage and necessity',
            confidence: 0.7
          });
        }
      }

      for (const rule of KNOWN_CVE_DEPENDENCIES) {
        const declaredVersion = allDeps[rule.packageName];
        if (typeof declaredVersion !== 'string') {
          continue;
        }

        const normalizedVersion = this.normalizeDependencyVersion(declaredVersion);
        if (!normalizedVersion || !semver.valid(normalizedVersion)) {
          continue;
        }

        if (semver.satisfies(normalizedVersion, rule.vulnerableRange)) {
          findings.push({
            id: `CVE_${rule.cveId}`,
            severity: this.mapSeverity(rule.severity),
            category: FindingCategory.UNSAFE_DEPENDENCY,
            findingType: FindingType.CVE,
            title: `Known CVE in ${rule.packageName}`,
            description: rule.description,
            evidence: `${rule.packageName}: ${declaredVersion} matches vulnerable range ${rule.vulnerableRange}`,
            recommendation: rule.fixedVersion
              ? `Upgrade ${rule.packageName} to ${rule.fixedVersion} or later.`
              : 'Upgrade to a non-vulnerable version.',
            cveId: rule.cveId,
            confidence: 0.95
          });
        }
      }

      if (this.isLiveCveCheckEnabled()) {
        const liveCveFindings = await this.scanLiveCvesFromOSV(allDeps);
        const nvdCorroboratedFindings = await this.crossCheckLiveCvesWithNvd(liveCveFindings);
        findings.push(...nvdCorroboratedFindings);
      }

      // Check for outdated or unpinned versions
      for (const [dep, version] of dependencyEntries) {
        if (typeof version === 'string' && (version.startsWith('^') || version.startsWith('~'))) {
          // This is normal but worth noting
        }
      }
    }

    return findings;
  }

  private async scanLiveCvesFromOSV(allDeps: Record<string, unknown>): Promise<SecurityFinding[]> {
    const queries: Array<{ package: { name: string; ecosystem: string }; version: string }> = [];

    for (const [depName, declaredVersion] of Object.entries(allDeps)) {
      if (typeof declaredVersion !== 'string') {
        continue;
      }

      const normalizedVersion = this.normalizeDependencyVersion(declaredVersion);
      if (!normalizedVersion || !semver.valid(normalizedVersion)) {
        continue;
      }

      queries.push({
        package: { name: depName, ecosystem: 'npm' },
        version: normalizedVersion
      });

      if (queries.length >= 40) {
        break;
      }
    }

    if (queries.length === 0) {
      return [];
    }

    this.activeTelemetry.liveCveQueries += queries.length;
    this.activeTelemetry.liveCveRequestCount += 1;

    try {
      const response = await nodeFetch('https://api.osv.dev/v1/querybatch', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ queries })
      });

      if (!response.ok) {
        return [];
      }

      const payload = await response.json();
      const results = Array.isArray(payload?.results) ? payload.results : [];
      const findings: SecurityFinding[] = [];

      for (let i = 0; i < results.length; i++) {
        const result = results[i];
        const query = queries[i];
        const vulns = Array.isArray(result?.vulns) ? result.vulns : [];

        for (const vuln of vulns) {
          const aliases = Array.isArray(vuln?.aliases) ? vuln.aliases : [];
          const cveId = aliases.find((alias: string) => alias.startsWith('CVE-')) || vuln?.id || 'OSV-UNKNOWN';

          findings.push({
            id: `LIVE_${cveId}_${query.package.name}`,
            severity: this.mapSeverityFromOsv(vuln?.database_specific?.severity),
            category: FindingCategory.UNSAFE_DEPENDENCY,
            findingType: FindingType.CVE,
            title: `Live CVE advisory in ${query.package.name}`,
            description: vuln?.summary || vuln?.details || 'Live advisory returned by OSV.',
            evidence: `${query.package.name}@${query.version} flagged by OSV (${cveId})`,
            recommendation: 'Upgrade this dependency to a patched version and review advisory details.',
            cveId,
            confidence: 0.98
          });
        }
      }

      this.activeTelemetry.liveCveFindings += findings.length;

      return findings;
    } catch {
      return [];
    }
  }

  private async crossCheckLiveCvesWithNvd(findings: SecurityFinding[]): Promise<SecurityFinding[]> {
    if (!this.isNvdCrossCheckEnabled()) {
      return findings;
    }

    const cveIds = Array.from(new Set(
      findings
        .map(finding => finding.cveId)
        .filter((cveId): cveId is string => typeof cveId === 'string' && cveId.startsWith('CVE-'))
    )).slice(0, 12);

    if (cveIds.length === 0) {
      return findings;
    }

    const confirmedByNvd = new Set<string>();

    for (const cveId of cveIds) {
      const isConfirmed = await this.lookupNvdCve(cveId);
      if (isConfirmed) {
        confirmedByNvd.add(cveId);
      }
    }

    if (confirmedByNvd.size === 0) {
      return findings;
    }

    return findings.map(finding => {
      const cveId = finding.cveId;
      if (!cveId || !confirmedByNvd.has(cveId)) {
        return finding;
      }

      this.activeTelemetry.nvdConfirmedFindings += 1;

      return {
        ...finding,
        evidence: `${finding.evidence}; source: NVD; corroborated with OSV`,
        confidence: Math.min(1, Number((finding.confidence + 0.01).toFixed(2)))
      };
    });
  }

  private async lookupNvdCve(cveId: string): Promise<boolean | undefined> {
    if (this.nvdCveValidationCache.has(cveId)) {
      return this.nvdCveValidationCache.get(cveId);
    }

    this.activeTelemetry.nvdRequestCount += 1;

    try {
      const response = await nodeFetch(
        `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cveId)}`,
        {
          method: 'GET',
          headers: {
            Accept: 'application/json',
            'User-Agent': 'vscode-security-auditor'
          }
        }
      );

      if (!response.ok) {
        return undefined;
      }

      const payload = await response.json();
      const matched = Array.isArray(payload?.vulnerabilities) && payload.vulnerabilities.length > 0;
      this.nvdCveValidationCache.set(cveId, matched);
      return matched;
    } catch {
      return undefined;
    }
  }

  private async scanOnlineReputation(extensionInfo: ExtensionInfo): Promise<SecurityFinding[]> {
    this.activeTelemetry.marketplaceLookupCount += 1;

    const signals: CommunityReputation[] = [];
    const marketplaceSignal = await this.fetchMarketplaceReputation(extensionInfo);
    signals.push(marketplaceSignal);

    if (this.isGitHubReputationEnabled()) {
      this.activeTelemetry.githubLookupCount += 1;
      const githubSignal = await this.fetchGitHubReputation(extensionInfo);
      if (githubSignal) {
        signals.push(githubSignal);
      }
    }

    extensionInfo.communitySignals = signals;
    extensionInfo.communityReputation = marketplaceSignal;

    const findings: SecurityFinding[] = [];

    if (!marketplaceSignal.marketplaceFound) {
      if (extensionInfo.isBuiltin) {
        return findings;
      }

      findings.push({
        id: 'REP_001',
        severity: Severity.LOW,
        category: FindingCategory.REPUTATION,
        findingType: FindingType.REPUTATION,
        title: 'Marketplace listing not found',
        description: 'Extension could not be matched to a VS Code Marketplace listing.',
        evidence: `No marketplace entry for ${extensionInfo.id}`,
        recommendation: 'Verify extension provenance and publisher authenticity manually.',
        confidence: 0.75
      });
    } else {
      const installs = marketplaceSignal.installs || 0;
      const rating = marketplaceSignal.averageRating || 0;
      const ratingCount = marketplaceSignal.ratingCount || 0;

      if (installs < 1000 && ratingCount < 5) {
        findings.push({
          id: 'REP_002',
          severity: Severity.LOW,
          category: FindingCategory.REPUTATION,
          findingType: FindingType.REPUTATION,
          title: 'Limited community trust signal',
          description: 'Extension has low install volume and limited public rating history.',
          evidence: `installs=${installs}, rating=${rating.toFixed(2)}, ratings=${ratingCount}`,
          recommendation: 'Use extra caution and review code/signals before broad usage.',
          confidence: 0.7
        });
      }

      if (marketplaceSignal.updateAvailable) {
        findings.push({
          id: 'REP_006',
          severity: Severity.LOW,
          category: FindingCategory.REPUTATION,
          findingType: FindingType.REPUTATION,
          title: 'Extension update available',
          description: 'Installed extension version appears older than the latest Marketplace version.',
          evidence: `installed=${marketplaceSignal.installedVersion}, latest=${marketplaceSignal.latestVersion}`,
          recommendation: 'Review and update to the latest stable version after change validation.',
          confidence: 0.8
        });
      }
    }

    const githubSignal = signals.find(signal => signal.source === 'github');
    const marketSignal = signals.find(signal => signal.source === 'vscode-marketplace');

    if (githubSignal) {
      if (githubSignal.repositoryFound === false) {
        // Only report GitHub as an issue if it looks like a parsing/lookup problem, not just missing URL
        if (githubSignal.repositoryUrl && githubSignal.summary && githubSignal.summary.includes('lookup')) {
          findings.push({
            id: 'REP_003',
            severity: Severity.INFO,
            category: FindingCategory.REPUTATION,
            findingType: FindingType.REPUTATION,
            title: 'GitHub repository lookup unavailable',
            description: 'GitHub repository could not be fetched or validated. This may be due to API limits, network issues, invalid URL format, or a deleted/private repository.',
            evidence: 'URL: ' + (githubSignal.repositoryUrl || '(not found)') + ' | Status: ' + githubSignal.summary,
            recommendation: 'Check if GitHub link in package.json is correct. Format should be: https://github.com/owner/repo' + (marketSignal?.marketplaceFound ? '. Marketplace data is available as alternative trust signal.' : '.'),
            confidence: 0.45
          });
        }
      } else {
        // GitHub repo successfully validated
        const stars = githubSignal.stars || 0;
        const openIssues = githubSignal.openIssues || 0;

        if (githubSignal.archived) {
          findings.push({
            id: 'REP_004',
            severity: Severity.LOW,
            category: FindingCategory.REPUTATION,
            findingType: FindingType.REPUTATION,
            title: 'Repository archived',
            description: 'The linked GitHub repository is archived and may no longer receive security fixes or updates.',
            evidence: 'GitHub: ' + githubSignal.repositoryUrl + ' (archived) | Stars: ' + stars.toLocaleString() + ' | Open issues: ' + openIssues,
            recommendation: 'Review maintenance status and prefer actively maintained alternatives.',
            confidence: 0.85
          });
        }

        if (!githubSignal.archived && stars < 10 && openIssues > 50) {
          findings.push({
            id: 'REP_005',
            severity: Severity.LOW,
            category: FindingCategory.REPUTATION,
            findingType: FindingType.REPUTATION,
            title: 'Weak GitHub repository trust signal',
            description: 'Repository shows low adoption (few stars) combined with high maintenance burden (many open issues).',
            evidence: 'GitHub: ' + githubSignal.repositoryUrl + ' | Stars: ' + stars.toLocaleString() + ' | Open issues: ' + openIssues,
            recommendation: 'Treat as cautionary context; combine with marketplace signals and code-level findings.',
            confidence: 0.72
          });
        }

        // Positive GitHub signal for well-maintained repos
        if (!githubSignal.archived && stars >= 100 && openIssues < 50) {
          findings.push({
            id: 'REP_010',
            severity: Severity.INFO,
            category: FindingCategory.REPUTATION,
            findingType: FindingType.REPUTATION,
            title: 'Strong GitHub repository trust signal',
            description: 'Repository shows good adoption and active maintenance.',
            evidence: 'GitHub: ' + githubSignal.repositoryUrl + ' | Stars: ' + stars.toLocaleString() + ' | Open issues: ' + openIssues,
            recommendation: 'Positive indicator of active, community-supported development.',
            confidence: 0.8
          });
        }
      }
    }

    return findings;
  }

  private async fetchGitHubReputation(extensionInfo: ExtensionInfo): Promise<CommunityReputation | undefined> {
    const repoUrl = this.extractGitHubRepoUrl(extensionInfo.packageJSON);
    if (!repoUrl) {
      return {
        source: 'github',
        repositoryFound: false,
        sentiment: 'unknown',
        summary: 'No GitHub repository URL found in extension metadata.'
      };
    }

    const parsed = this.parseGitHubOwnerRepo(repoUrl);
    if (!parsed) {
      return {
        source: 'github',
        repositoryFound: false,
        repositoryUrl: repoUrl,
        sentiment: 'unknown',
        summary: 'Repository URL format is not recognized as a valid GitHub repository.'
      };
    }

    const { owner, repo } = parsed;

    try {
      const response = await nodeFetch(`https://api.github.com/repos/${owner}/${repo}`, {
        method: 'GET',
        headers: {
          Accept: 'application/vnd.github+json',
          'User-Agent': 'vscode-security-auditor'
        }
      });

      if (!response.ok) {
        let errorDetail = '';
        if (response.status === 404) {
          errorDetail = 'Repository not found (404). Verify the URL is correct or repository may be private/deleted.';
        } else if (response.status === 403) {
          errorDetail = 'GitHub API rate limit exceeded (403). Please try again later.';
        } else if (response.status === 422) {
          errorDetail = 'Invalid repository path (422). Parsed as: ' + owner + '/' + repo;
        } else {
          errorDetail = 'HTTP Error ' + response.status;
        }

        return {
          source: 'github',
          repositoryFound: false,
          repositoryUrl: repoUrl,
          sentiment: 'unknown',
          summary: 'GitHub lookup failed: ' + errorDetail
        };
      }

      const payload = await response.json();
      const stars = Number(payload?.stargazers_count || 0);
      const openIssues = Number(payload?.open_issues_count || 0);
      const archived = Boolean(payload?.archived);

      let sentiment: CommunityReputation['sentiment'] = 'mixed';
      if (!archived && stars >= 200 && openIssues < 200) {
        sentiment = 'positive';
      } else if (archived || (stars < 10 && openIssues > 50)) {
        sentiment = 'caution';
      }

      return {
        source: 'github',
        repositoryFound: true,
        repositoryUrl: payload?.html_url || repoUrl,
        stars,
        openIssues,
        archived,
        sentiment,
        summary: 'GitHub: Stars=' + stars.toLocaleString() + ', Open issues=' + openIssues + ', Archived=' + (archived ? 'yes' : 'no')
      };
    } catch (error: any) {
      const errorMsg = error?.message || 'unknown error';
      return {
        source: 'github',
        repositoryFound: false,
        repositoryUrl: repoUrl,
        sentiment: 'unknown',
        summary: 'GitHub lookup unavailable: ' + errorMsg
      };
    }
  }

  private extractGitHubRepoUrl(packageJSON: any): string | undefined {
    const repository = packageJSON?.repository;
    if (typeof repository === 'string') {
      return repository;
    }

    if (repository && typeof repository.url === 'string') {
      return repository.url;
    }

    // Check for repository.repository field (some npm packages use this)
    if (repository && typeof repository.repo === 'string') {
      return repository.repo;
    }

    // Check bugs.url for GitHub issues link
    const bugs = packageJSON?.bugs;
    if (typeof bugs === 'string' && bugs.toLowerCase().includes('github.com')) {
      return bugs;
    }
    if (bugs && typeof bugs.url === 'string' && bugs.url.toLowerCase().includes('github.com')) {
      return bugs.url;
    }

    const homepage = packageJSON?.homepage;
    if (typeof homepage === 'string' && homepage.toLowerCase().includes('github.com')) {
      return homepage;
    }

    return undefined;
  }

  private parseGitHubOwnerRepo(repoUrl: string): { owner: string; repo: string } | undefined {
    let normalized = repoUrl
      .replace(/^git\+https?:\/\//, 'https://')
      .replace(/^git\+ssh:\/\//, '')
      .replace(/\.git$/, '');

    // Handle git@ SSH format: git@github.com:owner/repo.git
    if (normalized.startsWith('git@github.com:')) {
      normalized = normalized.replace(/^git@github\.com:/, 'https://github.com/');
    }

    // Handle git@ SSH format: git@github.com/owner/repo
    if (normalized.startsWith('git@github.com/')) {
      normalized = normalized.replace(/^git@github\.com\//, 'https://github.com/');
    }

    // Extract owner/repo from URL
    const match = normalized.match(/github\.com[:/]([^/]+)\/([^/#?]+)/i);
    if (!match || !match[1] || !match[2]) {
      return undefined;
    }

    const owner = match[1]?.toLowerCase() ?? undefined;
    const repo = match[2]?.toLowerCase() ?? undefined;

    if (!owner || !repo) {
      return undefined;
    }

    return { owner, repo };
  }

  private async fetchMarketplaceReputation(extensionInfo: ExtensionInfo): Promise<CommunityReputation> {
    if (extensionInfo.isBuiltin) {
      return {
        source: 'vscode-marketplace',
        marketplaceFound: false,
        installedVersion: extensionInfo.version,
        sentiment: 'positive',
        summary: 'Built-in VS Code extension; Marketplace listing may be unavailable for this component.'
      };
    }

    try {
      const candidates = new Set<string>();
      candidates.add(extensionInfo.id);

      if (extensionInfo.publisher && extensionInfo.packageJSON?.name) {
        candidates.add(`${extensionInfo.publisher}.${extensionInfo.packageJSON.name}`);
      }

      let firstResult: any;
      for (const candidate of candidates) {
        firstResult = await this.queryMarketplaceExtension(candidate);
        if (firstResult) {
          break;
        }
      }

      if (!firstResult) {
        return {
          source: 'vscode-marketplace',
          marketplaceFound: false,
          installedVersion: extensionInfo.version,
          sentiment: 'unknown',
          summary: `No marketplace data found for ${extensionInfo.id}.`
        };
      }

      const stats = Array.isArray(firstResult.statistics) ? firstResult.statistics : [];
      const installs = Number(stats.find((s: any) => s.statisticName === 'install')?.value || 0);
      const averageRating = Number(stats.find((s: any) => s.statisticName === 'averagerating')?.value || 0);
      const ratingCount = Number(stats.find((s: any) => s.statisticName === 'ratingcount')?.value || 0);
      const latestVersion = firstResult?.versions?.[0]?.version;
      const updateAvailable = this.isVersionBehind(extensionInfo.version, latestVersion);

      let sentiment: CommunityReputation['sentiment'] = 'mixed';
      if (installs >= 100000 && averageRating >= 4.0 && ratingCount >= 100) {
        sentiment = 'positive';
      } else if (installs < 1000 && ratingCount < 5) {
        sentiment = 'caution';
      }

      return {
        source: 'vscode-marketplace',
        marketplaceFound: true,
        installs,
        averageRating,
        ratingCount,
        latestVersion,
        installedVersion: extensionInfo.version,
        updateAvailable,
        sentiment,
        summary: `Marketplace installs: ${installs.toLocaleString()}, rating: ${averageRating.toFixed(2)} (${ratingCount} ratings), installed: ${extensionInfo.version}, latest: ${latestVersion || 'unknown'}.`
      };
    } catch (error: any) {
      return {
        source: 'vscode-marketplace',
        marketplaceFound: false,
        installedVersion: extensionInfo.version,
        sentiment: 'unknown',
        summary: `Marketplace lookup unavailable (${error?.message || 'network/API error'}).`
      };
    }
  }

  private async queryMarketplaceExtension(extensionId: string): Promise<any | undefined> {
    const response = await nodeFetch(
      'https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery?api-version=7.1-preview.1',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json;api-version=7.1-preview.1;excludeUrls=true',
          'User-Agent': 'vscode-security-auditor',
          'X-Market-Client-Id': 'BEYLIM VSC Scanner',
          'Accept-Encoding': 'identity'
        },
        body: JSON.stringify({
          filters: [
            {
              criteria: [
                {
                  filterType: 7,
                  value: extensionId
                }
              ],
              pageNumber: 1,
              pageSize: 1,
              sortBy: 0,
              sortOrder: 0
            }
          ],
          assetTypes: [],
          flags: 103
        })
      }
    );

    if (!response.ok) {
      return undefined;
    }

    const payload = await response.json();
    return payload?.results?.[0]?.extensions?.[0];
  }

  /**
   * Analyze extension permissions and capabilities
   */
  private analyzePermissions(extensionInfo: ExtensionInfo, trustedExtension: boolean): SecurityFinding[] {
    const findings: SecurityFinding[] = [];
    const packageJSON = extensionInfo.packageJSON;

    // Check for broad workspace access
    if (packageJSON.contributes?.configuration) {
      const configs = packageJSON.contributes.configuration;
      if (Array.isArray(configs)) {
        // Multiple configuration sections
      } else if (configs && typeof configs === 'object' && 'properties' in configs) {
        // Check for overly permissive settings
      }
    }

    // Check for debugger capabilities
    if (packageJSON.contributes?.debuggers) {
      findings.push({
        id: 'PERM_001',
        severity: trustedExtension ? Severity.LOW : Severity.MEDIUM,
        category: FindingCategory.PERMISSIONS,
        findingType: FindingType.OVER_PRIVILEGED,
        title: trustedExtension ? 'Debugger Capability (Trusted Publisher)' : 'Debugger Capability',
        description: trustedExtension
          ? 'Extension has debugger capabilities; this is often expected for trusted debugging tools.'
          : 'Extension has debugger capabilities which grant significant system access',
        evidence: 'Debugger contribution point present',
        recommendation: trustedExtension
          ? 'Validate this aligns with expected extension functionality.'
          : 'Review if debugger access is necessary',
        confidence: trustedExtension ? 0.6 : 0.7
      });
    }

    // Check for terminal integration
    if (packageJSON.contributes?.terminal) {
      findings.push({
        id: 'PERM_002',
        severity: trustedExtension ? Severity.LOW : Severity.HIGH,
        category: FindingCategory.PERMISSIONS,
        findingType: FindingType.OVER_PRIVILEGED,
        title: trustedExtension ? 'Terminal Access (Trusted Publisher)' : 'Terminal Access',
        description: trustedExtension
          ? 'Terminal capability detected; this can be normal for trusted developer tooling.'
          : 'Extension can interact with terminal, allowing command execution',
        evidence: 'Terminal contribution point present',
        recommendation: trustedExtension
          ? 'Confirm terminal usage is documented and expected.'
          : 'Verify terminal access usage',
        confidence: trustedExtension ? 0.65 : 0.8
      });
    }

    return findings;
  }

  /**
   * Map severity string to enum
   */
  private mapSeverity(severity: string): Severity {
    switch (severity.toLowerCase()) {
      case 'critical': return Severity.CRITICAL;
      case 'high': return Severity.HIGH;
      case 'moderate':
      case 'medium': return Severity.MEDIUM;
      case 'low': return Severity.LOW;
      default: return Severity.INFO;
    }
  }

  /**
   * Get recommendation based on category
   */
  private getRecommendation(category: string): string {
    const recommendations: { [key: string]: string } = {
      'obfuscation': 'Review code for legitimate reasons for obfuscation. Consider disabling if suspicious.',
      'network-activity': 'Verify network connections are legitimate and necessary for extension functionality.',
      'file-access': 'Ensure file access is limited to necessary workspace files only.',
      'code-execution': 'Review command execution for security risks and validate input sanitization.',
      'credential-access': 'Verify credential access is necessary and data is handled securely.',
      'ai-integration': 'Review what data is sent to AI services and ensure user consent.',
      'malicious-pattern': 'This pattern is highly suspicious. Consider blocking this extension.',
      'telemetry': 'Review telemetry data collection and ensure compliance with privacy policies.',
      'reputation': 'Treat community signal as context only; combine with code and capability findings.'
    };

    return recommendations[category] || 'Review this finding and assess risk.';
  }

  private getFindingTypeFromCategory(category: FindingCategory): FindingType {
    if (category === FindingCategory.PERMISSIONS) {
      return FindingType.OVER_PRIVILEGED;
    }

    if (category === FindingCategory.UNSAFE_DEPENDENCY) {
      return FindingType.VULNERABILITY;
    }

    if (category === FindingCategory.REPUTATION) {
      return FindingType.REPUTATION;
    }

    return FindingType.BEHAVIORAL;
  }

  private normalizeDependencyVersion(version: string): string | null {
    const cleaned = version.trim().replace(/^[~^><=\s]+/, '');
    const coerced = semver.coerce(cleaned);
    return coerced ? coerced.version : null;
  }

  private mapSeverityFromOsv(rawSeverity: string | undefined): Severity {
    if (!rawSeverity) {
      return Severity.HIGH;
    }

    return this.mapSeverity(rawSeverity);
  }

  private isVersionBehind(installed: string, latest: string | undefined): boolean | undefined {
    if (!latest) {
      return undefined;
    }

    if (installed === latest) {
      return false;
    }

    const installedCoerced = semver.coerce(installed);
    const latestCoerced = semver.coerce(latest);

    if (installedCoerced && latestCoerced) {
      return semver.lt(installedCoerced, latestCoerced);
    }

    return undefined;
  }

  private isLiveCveCheckEnabled(): boolean {
    return this.activeTelemetry.liveCveEnabled;
  }

  private isNvdCrossCheckEnabled(): boolean {
    return this.activeTelemetry.nvdCrossCheckEnabled;
  }

  private isOnlineReputationEnabled(): boolean {
    return this.activeTelemetry.onlineReputationEnabled;
  }

  private isGitHubReputationEnabled(): boolean {
    return this.activeTelemetry.githubReputationEnabled;
  }

  private isAIMonitoringEnabled(): boolean {
    return this.activeTelemetry.aiMonitoringEnabled;
  }

  private buildScanCacheKey(extensionInfo: ExtensionInfo): string {
    const installTimestamp = this.getInstallModifiedTimestamp(extensionInfo.installPath);

    return [
      extensionInfo.version,
      String(installTimestamp),
      this.activeTelemetry.aiMonitoringEnabled ? 'ai1' : 'ai0',
      this.activeTelemetry.liveCveEnabled ? 'cve1' : 'cve0',
      this.activeTelemetry.nvdCrossCheckEnabled ? 'nvd1' : 'nvd0',
      this.activeTelemetry.onlineReputationEnabled ? 'rep1' : 'rep0',
      this.activeTelemetry.githubReputationEnabled ? 'gh1' : 'gh0'
    ].join('|');
  }

  private getInstallModifiedTimestamp(installPath: string): number {
    try {
      return Math.floor(fs.statSync(installPath).mtimeMs);
    } catch {
      return 0;
    }
  }

  private isCacheEntryFresh(entry: CachedScanEntry): boolean {
    const maxAgeMinutes = vscode.workspace.getConfiguration('securityAuditor').get<number>('scanCacheMaxAgeMinutes', 120);
    if (maxAgeMinutes <= 0) {
      return false;
    }

    const maxAgeMs = maxAgeMinutes * 60 * 1000;
    return (Date.now() - entry.cachedAt) < maxAgeMs;
  }

  private async applySuppressionRules(
    extensionId: string,
    findings: SecurityFinding[]
  ): Promise<{ findings: SecurityFinding[]; suppressedCount: number }> {
    const config = vscode.workspace.getConfiguration('securityAuditor');
    const rawConfig = config.get<unknown>('suppressedFindings') || {};
    const parsedConfig = parseSuppressionConfig(rawConfig);
    const cleanup = cleanupExpiredSuppressions(parsedConfig);

    if (cleanup.changed) {
      await config.update('suppressedFindings', cleanup.config, vscode.ConfigurationTarget.Global);
    }

    const suppressedIds = getSuppressedFindingIds(cleanup.config, extensionId);
    if (suppressedIds.size === 0) {
      return {
        findings,
        suppressedCount: 0
      };
    }

    const filteredFindings = findings.filter(finding => !suppressedIds.has(finding.id));

    return {
      findings: filteredFindings,
      suppressedCount: findings.length - filteredFindings.length
    };
  }

  private isSelfExtension(extensionInfo: ExtensionInfo): boolean {
    if (!this.selfExtensionId) {
      return false;
    }

    return (extensionInfo.id || '').toLowerCase() === this.selfExtensionId.toLowerCase();
  }

  /**
   * Clear scan cache
   */
  public clearCache(): void {
    this.scanCache.clear();
  }
}

