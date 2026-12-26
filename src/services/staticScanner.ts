import * as fs from 'fs';
import * as path from 'path';
import * as vscode from 'vscode';
import semver from 'semver';
import {
  CodeLocation,
  CommunityReputation,
  ExtensionInfo,
  FindingCategory,
  FindingType,
  SecurityFinding,
  Severity
} from '../types';
import { KNOWN_INSTALLER_HOSTS, ALL_RULES, CAPABILITY_DEPENDENCIES, DetectionRule, hasLongLines, looksLikeBundlerOutput } from '../utils/patterns';
import {
  KNOWN_CVE_DEPENDENCIES,
  computeTrustTier,
  detectImpersonation,
  getTrustedPublisherMatch
} from '../utils/trustProfiles';
import { cleanupExpiredSuppressions, getSuppressedFindingIds, parseSuppressionConfig } from '../utils/suppressions';
import { logInfo, logError, logWarn } from '../utils/logger';
import { IntelServices, IntelCounters, createIntelCounters } from './intel';
import { OsvClient, OsvVulnerability } from './intel/osvClient';
import { GitHubClient } from './intel/githubClient';
import { ExtensionDiscoveryService } from './extensionDiscovery';
import { ScanSettings, readScanSettings } from './scanSettings';

export interface ScannerTelemetrySnapshot {
  sessionStartedAt: Date;
  sessionEndedAt?: Date;
  scannedExtensions: number;
  scanErrors: number;
  cacheHits: number;
  cacheMisses: number;
  suppressedFindings: number;
  filesScanned: number;
  filesSkipped: number;
  bytesScanned: number;
  dependencyExtensions: number;
  dependenciesChecked: number;
  aiMonitoringEnabled: boolean;
  aiPatternMatches: number;
  liveCveEnabled: boolean;
  liveCveQueries: number;
  liveCveRequestCount: number;
  liveCveFindings: number;
  kevFindings: number;
  maliciousPackageFindings: number;
  nvdCrossCheckEnabled: boolean;
  nvdRequestCount: number;
  nvdConfirmedFindings: number;
  nvdApiKeyConfigured: boolean;
  onlineReputationEnabled: boolean;
  marketplaceLookupCount: number;
  githubReputationEnabled: boolean;
  githubLookupCount: number;
  githubTokenConfigured: boolean;
  intel: IntelCounters;
}

interface CachedScanEntry {
  cacheKey: string;
  cachedAt: number;
  findings: SecurityFinding[];
  signals: CommunityReputation[];
  bundle?: ExtensionInfo['bundle'];
  trustTier?: ExtensionInfo['trustTier'];
}

interface DependencyRecord {
  name: string;
  version: string;
  declaredRange?: string;
  installed: boolean;
  dev: boolean;
}

interface RuleMatchState {
  rule: DetectionRule;
  regex: RegExp;
  occurrences: number;
  files: Set<string>;
  locations: CodeLocation[];
}

const CODE_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx']);
const SCRIPT_EXTENSIONS = new Set(['.ps1', '.psm1', '.sh', '.bash', '.zsh', '.bat', '.cmd', '.vbs', '.py']);
/** Hands control back to the extension host between files so a scan never freezes other extensions. */
const yieldToEventLoop = (): Promise<void> => new Promise(resolve => setImmediate(resolve));

const SKIP_DIRS = new Set(['node_modules', '.git', '.vscode-test', 'test', 'tests', '__tests__', 'fixtures', 'fixture', 'coverage', '__mocks__', 'typings', '@types']);
const MAX_LOCATIONS_PER_RULE = 5;
const MAX_OSV_DETAILS_PER_EXTENSION = 40;
const MAX_DEPENDENCIES_PER_EXTENSION = 400;

/**
 * Static analysis engine: manifest, bundle, source patterns, dependencies (OSV + NVD + offline
 * baseline), provenance and reputation. Produces one aggregated finding per rule per extension.
 */
export class StaticScannerService {
  private scanCache: Map<string, CachedScanEntry> = new Map();
  private activeTelemetry: ScannerTelemetrySnapshot;
  private lastTelemetry: ScannerTelemetrySnapshot;
  private settings: ScanSettings = readScanSettings();
  private nvdKeyConfigured = false;
  private githubTokenConfigured = false;

  constructor(
    private readonly selfExtensionId: string | undefined,
    private readonly intel: IntelServices,
    private readonly discovery: ExtensionDiscoveryService = new ExtensionDiscoveryService()
  ) {
    this.activeTelemetry = this.createTelemetrySnapshot();
    this.lastTelemetry = this.createTelemetrySnapshot();
  }

  public async startTelemetrySession(): Promise<void> {
    this.settings = readScanSettings();
    await this.intel.startSession();
    this.nvdKeyConfigured = await this.intel.hasNvdApiKey();
    this.githubTokenConfigured = await this.intel.hasGitHubToken();
    this.activeTelemetry = this.createTelemetrySnapshot();
  }

  public completeTelemetrySession(): ScannerTelemetrySnapshot {
    this.activeTelemetry.sessionEndedAt = new Date();
    this.activeTelemetry.intel = this.intel.getCounters();
    this.activeTelemetry.nvdRequestCount = this.activeTelemetry.intel.nvdRequests;
    this.activeTelemetry.liveCveRequestCount = this.activeTelemetry.intel.osvRequests;
    this.activeTelemetry.marketplaceLookupCount = this.activeTelemetry.intel.marketplaceRequests + this.activeTelemetry.intel.marketplaceCacheHits;
    this.activeTelemetry.githubLookupCount = this.activeTelemetry.intel.githubRequests + this.activeTelemetry.intel.githubCacheHits;
    this.lastTelemetry = this.cloneTelemetry(this.activeTelemetry);
    return this.cloneTelemetry(this.lastTelemetry);
  }

  public getLastTelemetry(): ScannerTelemetrySnapshot {
    return this.cloneTelemetry(this.lastTelemetry);
  }

  public getSettings(): ScanSettings {
    return { ...this.settings };
  }

  private createTelemetrySnapshot(): ScannerTelemetrySnapshot {
    const settings = this.settings;
    return {
      sessionStartedAt: new Date(),
      scannedExtensions: 0,
      scanErrors: 0,
      cacheHits: 0,
      cacheMisses: 0,
      suppressedFindings: 0,
      filesScanned: 0,
      filesSkipped: 0,
      bytesScanned: 0,
      dependencyExtensions: 0,
      dependenciesChecked: 0,
      aiMonitoringEnabled: settings.aiMonitoring,
      aiPatternMatches: 0,
      liveCveEnabled: settings.liveCve,
      liveCveQueries: 0,
      liveCveRequestCount: 0,
      liveCveFindings: 0,
      kevFindings: 0,
      maliciousPackageFindings: 0,
      nvdCrossCheckEnabled: settings.nvdCrossCheck,
      nvdRequestCount: 0,
      nvdConfirmedFindings: 0,
      nvdApiKeyConfigured: this.nvdKeyConfigured,
      onlineReputationEnabled: settings.onlineReputation,
      marketplaceLookupCount: 0,
      githubReputationEnabled: settings.githubReputation,
      githubLookupCount: 0,
      githubTokenConfigured: this.githubTokenConfigured,
      intel: createIntelCounters()
    };
  }

  private cloneTelemetry(snapshot: ScannerTelemetrySnapshot): ScannerTelemetrySnapshot {
    return {
      ...snapshot,
      intel: { ...snapshot.intel },
      sessionStartedAt: new Date(snapshot.sessionStartedAt),
      sessionEndedAt: snapshot.sessionEndedAt ? new Date(snapshot.sessionEndedAt) : undefined
    };
  }

  // ───────────────────────────────────────────────────────────────────────────
  // Entry point
  // ───────────────────────────────────────────────────────────────────────────

  public async scanExtension(extensionInfo: ExtensionInfo, token?: vscode.CancellationToken): Promise<SecurityFinding[]> {
    logInfo(`Scanning ${extensionInfo.id}`);
    this.activeTelemetry.scannedExtensions += 1;

    if (this.isSelfExtension(extensionInfo)) {
      extensionInfo.trustTier = extensionInfo.trustTier || 'community';
      this.scanCache.set(extensionInfo.id, { cacheKey: this.buildScanCacheKey(extensionInfo), cachedAt: Date.now(), findings: [], signals: [] });
      return [];
    }

    const cacheKey = this.buildScanCacheKey(extensionInfo);
    const cachedEntry = this.scanCache.get(extensionInfo.id);
    if (cachedEntry && cachedEntry.cacheKey === cacheKey && this.isCacheEntryFresh(cachedEntry)) {
      this.activeTelemetry.cacheHits += 1;
      extensionInfo.communitySignals = cachedEntry.signals;
      extensionInfo.communityReputation = cachedEntry.signals.find(s => s.source === 'vscode-marketplace');
      extensionInfo.bundle = cachedEntry.bundle;
      extensionInfo.trustTier = cachedEntry.trustTier;
      const suppression = await this.applySuppressionRules(extensionInfo.id, cachedEntry.findings.map(f => ({ ...f })));
      this.activeTelemetry.suppressedFindings += suppression.suppressedCount;
      return suppression.findings;
    }

    this.activeTelemetry.cacheMisses += 1;
    const findings: SecurityFinding[] = [];
    const signals: CommunityReputation[] = [];
    const trustedPublisher = Boolean(getTrustedPublisherMatch(extensionInfo.publisher)) || extensionInfo.isBuiltin;

    try {
      // 1. Reputation first so trust tier can inform capability severities.
      let marketplaceSignal: CommunityReputation | undefined;
      if (this.settings.onlineReputation && !token?.isCancellationRequested) {
        marketplaceSignal = await this.fetchMarketplaceSignal(extensionInfo);
        signals.push(marketplaceSignal);
        if (this.settings.githubReputation) {
          const githubSignal = await this.fetchGitHubSignal(extensionInfo, marketplaceSignal);
          if (githubSignal) {
            signals.push(githubSignal);
          }
        }
      }
      extensionInfo.communitySignals = signals;
      extensionInfo.communityReputation = marketplaceSignal;
      extensionInfo.trustTier = computeTrustTier(extensionInfo, marketplaceSignal);
      const trusted = trustedPublisher || extensionInfo.trustTier === 'verified-established';

      // 2. Bundle statistics and manifest.
      extensionInfo.bundle = this.discovery.collectBundleStats(extensionInfo);
      findings.push(...this.scanManifest(extensionInfo, trusted));
      findings.push(...this.scanBundle(extensionInfo, trusted));

      // 3. Source code patterns.
      if (!token?.isCancellationRequested) {
        findings.push(...await this.scanSourceCode(extensionInfo));
      }

      // 4. Dependencies (installed node_modules first, declared second).
      if (!token?.isCancellationRequested) {
        findings.push(...await this.scanDependencies(extensionInfo, trusted));
      }

      // 5. Provenance and reputation findings.
      findings.push(...this.buildReputationFindings(extensionInfo, signals, trusted));

      const impersonation = detectImpersonation(extensionInfo);
      if (impersonation && !trusted) {
        const installs = marketplaceSignal?.installs || 0;
        findings.push({
          id: 'IMP_001',
          severity: installs >= 50_000 ? Severity.MEDIUM : Severity.HIGH,
          category: FindingCategory.IMPERSONATION,
          findingType: FindingType.BEHAVIORAL,
          title: `Looks like "${impersonation.genuineName}" but comes from a different publisher`,
          description: `The extension's ${impersonation.reason.replace(/-/g, ' ')} matches the well-known extension ${impersonation.genuineId}, yet it is published by "${extensionInfo.publisher}". Typosquatted copies of popular extensions are the most common way malicious extensions reach developers.`,
          evidence: `installed=${extensionInfo.id} (${extensionInfo.displayName}); genuine=${impersonation.genuineId}; marketplace installs=${installs.toLocaleString()}`,
          recommendation: `Verify you intended to install this publisher's version. If you wanted ${impersonation.genuineName}, uninstall this extension and install ${impersonation.genuineId} instead.`,
          confidence: impersonation.reason === 'same-display-name' ? 0.8 : 0.65,
          source: 'provenance',
          references: [{ label: 'Genuine extension on Marketplace', url: `https://marketplace.visualstudio.com/items?itemName=${encodeURIComponent(impersonation.genuineId)}` }]
        });
      }

      this.scanCache.set(extensionInfo.id, {
        cacheKey,
        cachedAt: Date.now(),
        findings: findings.map(f => ({ ...f })),
        signals,
        bundle: extensionInfo.bundle,
        trustTier: extensionInfo.trustTier
      });

      logInfo(`Scan complete for ${extensionInfo.id}: ${findings.length} finding(s)`);
    } catch (error) {
      logError(`Error scanning extension ${extensionInfo.id}`, error);
      this.activeTelemetry.scanErrors += 1;
      findings.push({
        id: 'SCAN_ERROR',
        severity: Severity.INFO,
        category: FindingCategory.SUSPICIOUS_API,
        findingType: FindingType.BEHAVIORAL,
        title: 'Scan did not complete',
        description: `The scanner hit an error and results for this extension may be incomplete: ${(error as Error).message || String(error)}`,
        evidence: String((error as Error).stack || error).slice(0, 400),
        recommendation: 'Re-run the scan. If the error persists, open the BEYLIM output channel and report the issue.',
        confidence: 1,
        source: 'scanner'
      });
    }

    const suppression = await this.applySuppressionRules(extensionInfo.id, findings);
    this.activeTelemetry.suppressedFindings += suppression.suppressedCount;
    return suppression.findings;
  }

  // ───────────────────────────────────────────────────────────────────────────
  // Manifest and bundle
  // ───────────────────────────────────────────────────────────────────────────

  private scanManifest(extensionInfo: ExtensionInfo, trusted: boolean): SecurityFinding[] {
    const findings: SecurityFinding[] = [];
    const pkg = extensionInfo.packageJSON;

    if (Array.isArray(pkg.activationEvents) && pkg.activationEvents.includes('*')) {
      findings.push({
        id: 'PKG_001',
        severity: trusted ? Severity.INFO : Severity.LOW,
        category: FindingCategory.PERMISSIONS,
        findingType: FindingType.OVER_PRIVILEGED,
        title: 'Activates on every startup',
        description: 'The extension declares activationEvents ["*"], so its code runs in every VS Code window regardless of workspace content. This widens the window in which any vulnerability or malicious behaviour can act.',
        evidence: 'activationEvents: ["*"]',
        recommendation: trusted ? 'Expected for some platform extensions.' : 'Prefer extensions that activate on specific languages, commands or files.',
        confidence: 0.9,
        source: 'manifest'
      });
    }

    if (pkg.scripts) {
      for (const script of ['preinstall', 'install', 'postinstall']) {
        const body = pkg.scripts[script];
        if (typeof body !== 'string' || body.trim().length === 0) {
          continue;
        }
        const dangerous = /\b(?:curl|wget|powershell|pwsh|iwr|Invoke-WebRequest|node\s+-e|bash\s+-c|sh\s+-c|base64|certutil)\b/i.test(body);
        findings.push({
          id: 'PKG_002',
          severity: dangerous ? Severity.MEDIUM : Severity.INFO,
          category: FindingCategory.CODE_EXECUTION,
          findingType: FindingType.BEHAVIORAL,
          title: dangerous ? 'Install script downloads or executes code' : 'Package has an npm install lifecycle script',
          description: dangerous
            ? `The ${script} script invokes a downloader or interpreter. VS Code does not run npm scripts when installing extensions, but anyone who clones and builds the project would.`
            : `A ${script} script is declared. VS Code does not execute it, so this is informational for installed extensions.`,
          evidence: `${script}: ${body.slice(0, 200)}`,
          recommendation: dangerous ? 'Review the script before building from source.' : 'No action needed.',
          confidence: dangerous ? 0.7 : 0.9,
          source: 'manifest'
        });
        break;
      }
    }

    if (!pkg.publisher || pkg.publisher.length < 3) {
      findings.push({
        id: 'PKG_003',
        severity: Severity.LOW,
        category: FindingCategory.REPUTATION,
        findingType: FindingType.REPUTATION,
        title: 'Missing or unusual publisher identifier',
        description: 'The manifest lacks a proper publisher id. Marketplace extensions always carry one; its absence suggests a locally built or hand-edited package.',
        evidence: `publisher: ${pkg.publisher || '(none)'}`,
        recommendation: 'Verify where the extension came from.',
        confidence: 0.7,
        source: 'manifest'
      });
    }

    if (Array.isArray(pkg.enabledApiProposals) && pkg.enabledApiProposals.length > 0 && !extensionInfo.isBuiltin) {
      findings.push({
        id: 'PKG_005',
        severity: Severity.INFO,
        category: FindingCategory.PERMISSIONS,
        findingType: FindingType.OVER_PRIVILEGED,
        title: 'Uses proposed VS Code APIs',
        description: 'Proposed APIs are unstable and normally restricted to built-in or specially allow-listed extensions.',
        evidence: `enabledApiProposals: ${pkg.enabledApiProposals.slice(0, 8).join(', ')}`,
        recommendation: 'No action needed; informational.',
        confidence: 0.9,
        source: 'manifest'
      });
    }

    const untrusted = pkg.capabilities?.untrustedWorkspaces?.supported;
    if (untrusted === true) {
      findings.push({
        id: 'PKG_006',
        severity: Severity.INFO,
        category: FindingCategory.PERMISSIONS,
        findingType: FindingType.OVER_PRIVILEGED,
        title: 'Runs fully in Restricted Mode (untrusted workspaces)',
        description: 'The extension declares full support for untrusted workspaces, so it stays active when you open code you have not trusted.',
        evidence: 'capabilities.untrustedWorkspaces.supported: true',
        recommendation: 'Acceptable for themes, viewers and formatters; review for extensions that execute workspace code.',
        confidence: 0.9,
        source: 'manifest'
      });
    }

    if (pkg.contributes?.debuggers) {
      findings.push({
        id: 'PERM_001',
        severity: trusted ? Severity.INFO : Severity.LOW,
        category: FindingCategory.PERMISSIONS,
        findingType: FindingType.OVER_PRIVILEGED,
        title: 'Contributes a debugger',
        description: 'Debug adapters launch and attach to processes on your machine.',
        evidence: 'contributes.debuggers present',
        recommendation: trusted ? 'Expected for this publisher.' : 'Confirm debugging is the extension\'s purpose.',
        confidence: 0.8,
        source: 'manifest'
      });
    }

    if (pkg.contributes?.terminal) {
      findings.push({
        id: 'PERM_002',
        severity: trusted ? Severity.INFO : Severity.LOW,
        category: FindingCategory.PERMISSIONS,
        findingType: FindingType.OVER_PRIVILEGED,
        title: 'Contributes terminal profiles',
        description: 'Terminal contributions let the extension define shells that run commands on your behalf.',
        evidence: 'contributes.terminal present',
        recommendation: 'Confirm terminal integration is expected.',
        confidence: 0.8,
        source: 'manifest'
      });
    }

    return findings;
  }

  private scanBundle(extensionInfo: ExtensionInfo, trusted: boolean): SecurityFinding[] {
    const findings: SecurityFinding[] = [];
    const bundle = extensionInfo.bundle;
    if (!bundle) {
      return findings;
    }

    if (bundle.nativeBinaries.length > 0) {
      findings.push({
        id: 'CAP_001',
        severity: trusted ? Severity.INFO : Severity.LOW,
        category: FindingCategory.PERMISSIONS,
        findingType: FindingType.OVER_PRIVILEGED,
        title: `Ships ${bundle.nativeBinaries.length} native Node add-on${bundle.nativeBinaries.length === 1 ? '' : 's'}`,
        description: 'Compiled .node binaries run with full process privileges and cannot be reviewed by static analysis. They are common in terminal, file-watcher and database extensions.',
        evidence: bundle.nativeBinaries.slice(0, 6).join(', ') + (bundle.nativeBinaries.length > 6 ? ` (+${bundle.nativeBinaries.length - 6} more)` : ''),
        recommendation: 'Prefer publishers who build binaries in public CI from an open repository.',
        confidence: 0.9,
        source: 'bundle'
      });
    }

    if (bundle.executables.length > 0) {
      findings.push({
        id: 'CAP_002',
        severity: trusted ? Severity.INFO : Severity.MEDIUM,
        category: FindingCategory.PERMISSIONS,
        findingType: FindingType.OVER_PRIVILEGED,
        title: `Ships ${bundle.executables.length} executable or shared librar${bundle.executables.length === 1 ? 'y' : 'ies'}`,
        description: 'Bundled executables (.exe/.dll/.so/.dylib) are opaque to review and run outside the extension host sandbox.',
        evidence: bundle.executables.slice(0, 6).join(', ') + (bundle.executables.length > 6 ? ` (+${bundle.executables.length - 6} more)` : ''),
        recommendation: 'Confirm the binaries are documented language servers or tools and match the publisher\'s release artifacts.',
        confidence: 0.85,
        source: 'bundle'
      });
    }

    if (bundle.scripts.length > 0) {
      findings.push({
        id: 'CAP_003',
        severity: Severity.INFO,
        category: FindingCategory.PERMISSIONS,
        findingType: FindingType.OVER_PRIVILEGED,
        title: `Ships ${bundle.scripts.length} shell or PowerShell script${bundle.scripts.length === 1 ? '' : 's'}`,
        description: 'Scripts are scanned for dangerous commands like any other source file; this entry records that they exist.',
        evidence: bundle.scripts.slice(0, 6).join(', ') + (bundle.scripts.length > 6 ? ` (+${bundle.scripts.length - 6} more)` : ''),
        recommendation: 'No action needed unless script-related findings appear.',
        confidence: 0.9,
        source: 'bundle'
      });
    }

    return findings;
  }

  // ───────────────────────────────────────────────────────────────────────────
  // Source code
  // ───────────────────────────────────────────────────────────────────────────

  private async scanSourceCode(extensionInfo: ExtensionInfo): Promise<SecurityFinding[]> {
    const files = await this.collectScanFiles(extensionInfo);
    const states = new Map<string, RuleMatchState>();
    for (const rule of ALL_RULES) {
      if (rule.category === FindingCategory.AI_INTEGRATION && !this.settings.aiMonitoring) {
        continue;
      }
      const flags = rule.pattern.flags.includes('g') ? rule.pattern.flags : rule.pattern.flags + 'g';
      states.set(rule.id, { rule, regex: new RegExp(rule.pattern.source, flags), occurrences: 0, files: new Set(), locations: [] });
    }

    let bundlerDetected = false;
    let minifiedWithoutMarkers: string[] = [];

    let processed = 0;
    for (const file of files) {
      if (processed++ % 3 === 0) {
        await yieldToEventLoop();
      }
      let content: string;
      try {
        content = await fs.promises.readFile(file.fullPath, 'utf8');
      } catch {
        this.activeTelemetry.filesSkipped += 1;
        continue;
      }
      this.activeTelemetry.filesScanned += 1;
      this.activeTelemetry.bytesScanned += content.length;

      const isBundle = looksLikeBundlerOutput(content, file.relativePath);
      bundlerDetected = bundlerDetected || isBundle;
      if (!isBundle && hasLongLines(content) && !/\.d\.ts$/.test(file.relativePath)) {
        minifiedWithoutMarkers.push(file.relativePath);
      }

      let lineStarts: number[] | undefined;
      for (const state of states.values()) {
        if (state.rule.skipInBundles && isBundle) {
          continue;
        }
        if (state.rule.fileFilter && !state.rule.fileFilter.test(file.relativePath)) {
          continue;
        }
        state.regex.lastIndex = 0;
        let match: RegExpExecArray | null;
        let fileMatches = 0;
        while ((match = state.regex.exec(content)) !== null) {
          fileMatches += 1;
          if (match[0].length === 0) {
            state.regex.lastIndex += 1;
          }
          if (state.locations.length < MAX_LOCATIONS_PER_RULE) {
            lineStarts = lineStarts || buildLineIndex(content);
            const { line, column } = locate(lineStarts, match.index);
            const lineText = content.slice(lineStarts[line - 1], lineStarts[line] !== undefined ? lineStarts[line] - 1 : undefined);
            state.locations.push({
              file: file.relativePath,
              line,
              column,
              snippet: excerpt(lineText, column, match[0].length)
            });
          }
          if (fileMatches > 5000) {
            break;
          }
        }
        if (fileMatches > 0) {
          state.occurrences += fileMatches;
          state.files.add(file.relativePath);
          if (state.rule.category === FindingCategory.AI_INTEGRATION) {
            this.activeTelemetry.aiPatternMatches += fileMatches;
          }
        }
      }
    }

    if (extensionInfo.bundle) {
      extensionInfo.bundle.bundlerDetected = bundlerDetected;
      extensionInfo.bundle.scannedFiles = files.length;
    }

    const findings: SecurityFinding[] = [];
    for (const state of states.values()) {
      if (state.occurrences === 0) {
        continue;
      }
      if (state.rule.minOccurrences && state.occurrences < state.rule.minOccurrences) {
        continue;
      }
      findings.push(this.toRuleFinding(state));
    }

    minifiedWithoutMarkers = minifiedWithoutMarkers.slice(0, 5);
    if (minifiedWithoutMarkers.length > 0 && !bundlerDetected) {
      findings.push({
        id: 'CODE_001',
        severity: Severity.INFO,
        category: FindingCategory.OBFUSCATION,
        findingType: FindingType.BEHAVIORAL,
        title: 'Minified code without build-tool markers',
        description: 'Some files are minified but carry no webpack/esbuild/rollup signatures or source-map references. This is unusual for Marketplace builds and makes the code harder to review.',
        evidence: minifiedWithoutMarkers.join(', '),
        recommendation: 'Compare with the publisher\'s public repository if one exists.',
        confidence: 0.5,
        source: 'static',
        locations: minifiedWithoutMarkers.map(file => ({ file }))
      });
    }

    return findings;
  }

  private toRuleFinding(state: RuleMatchState): SecurityFinding {
    const { rule } = state;
    const fileCount = state.files.size;
    const first = state.locations[0];
    let severity = rule.severity;
    let confidence = rule.confidence;
    let description = rule.description;
    if (rule.id === 'EXEC_004' && state.locations.length > 0) {
      const snippets = state.locations.map(l => l.snippet ?? '');
      const allKnown = snippets.every(s => KNOWN_INSTALLER_HOSTS.test(s));
      if (allKnown) {
        severity = Severity.MEDIUM;
        confidence = 0.6;
        description += ' Every matched command targets an official installer endpoint (for example astral.sh or rustup.rs), which is the documented install path of a well-known tool rather than a stager.';
      }
    }
    return {
      id: rule.id,
      severity,
      category: rule.category,
      findingType: rule.findingType,
      title: rule.name,
      description,
      evidence: `${state.occurrences} match${state.occurrences === 1 ? '' : 'es'} in ${fileCount} file${fileCount === 1 ? '' : 's'}` + (first ? ` — first at ${first.file}${first.line ? ':' + first.line : ''}` : ''),
      recommendation: rule.recommendation,
      confidence,
      cwe: rule.cwe,
      occurrences: state.occurrences,
      location: first,
      locations: state.locations,
      source: 'static',
      hard: rule.hard
    };
  }

  private async collectScanFiles(extensionInfo: ExtensionInfo): Promise<Array<{ fullPath: string; relativePath: string; size: number }>> {
    const root = extensionInfo.installPath;
    const files: Array<{ fullPath: string; relativePath: string; size: number; priority: number }> = [];
    const mainEntry = extensionInfo.mainEntry ? path.resolve(root, extensionInfo.mainEntry) : undefined;
    const queue: Array<{ dir: string; depth: number }> = [{ dir: root, depth: 0 }];

    while (queue.length > 0) {
      const current = queue.shift();
      if (!current) { break; }
      await yieldToEventLoop();
      let entries: fs.Dirent[];
      try {
        entries = await fs.promises.readdir(current.dir, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const entry of entries) {
        const full = path.join(current.dir, entry.name);
        if (entry.isDirectory()) {
          if (SKIP_DIRS.has(entry.name) || current.depth >= 10) {
            continue;
          }
          queue.push({ dir: full, depth: current.depth + 1 });
          continue;
        }
        if (!entry.isFile()) {
          continue;
        }
        const ext = path.extname(entry.name).toLowerCase();
        if (!CODE_EXTENSIONS.has(ext) && !SCRIPT_EXTENSIONS.has(ext)) {
          continue;
        }
        if (/\.d\.(?:m|c)?ts$/i.test(entry.name) || /\.map$/i.test(entry.name)) {
          continue;
        }
        let size = 0;
        try {
          size = (await fs.promises.stat(full)).size;
        } catch {
          continue;
        }
        const isMain = mainEntry !== undefined && path.resolve(full) === mainEntry;
        if (!isMain && size > this.settings.maxFileSizeBytes) {
          this.activeTelemetry.filesSkipped += 1;
          continue;
        }
        if (isMain && size > 24 * 1024 * 1024) {
          this.activeTelemetry.filesSkipped += 1;
          continue;
        }
        files.push({
          fullPath: full,
          relativePath: path.relative(root, full).replace(/\\/g, '/'),
          size,
          priority: isMain ? 0 : /^(?:out|dist|build|lib|src)\//.test(path.relative(root, full).replace(/\\/g, '/')) ? 1 : 2
        });
      }
    }

    files.sort((a, b) => a.priority - b.priority || a.size - b.size);

    const selected: Array<{ fullPath: string; relativePath: string; size: number }> = [];
    let budget = this.settings.maxTotalBytes;
    for (const file of files) {
      if (selected.length >= this.settings.maxFilesPerExtension || (budget - file.size < 0 && file.priority !== 0)) {
        this.activeTelemetry.filesSkipped += 1;
        continue;
      }
      budget -= file.size;
      selected.push(file);
    }
    return selected;
  }

  // ───────────────────────────────────────────────────────────────────────────
  // Dependencies
  // ───────────────────────────────────────────────────────────────────────────

  private async scanDependencies(extensionInfo: ExtensionInfo, trusted: boolean): Promise<SecurityFinding[]> {
    const findings: SecurityFinding[] = [];
    const records = await this.collectDependencies(extensionInfo);
    if (records.length === 0) {
      return findings;
    }

    this.activeTelemetry.dependencyExtensions += 1;
    this.activeTelemetry.dependenciesChecked += records.length;

    for (const capability of CAPABILITY_DEPENDENCIES) {
      const record = records.find(r => r.name === capability.name);
      if (record) {
        findings.push({
          id: `DEP_${capability.name.replace(/[^a-z0-9]+/gi, '_').toUpperCase()}`,
          severity: trusted && capability.severity !== Severity.MEDIUM ? Severity.INFO : capability.severity,
          category: FindingCategory.PERMISSIONS,
          findingType: FindingType.OVER_PRIVILEGED,
          title: `Depends on ${capability.name} (${capability.capability})`,
          description: `${capability.note} The dependency itself is not a vulnerability; it records a capability the extension has.`,
          evidence: `${capability.name}@${record.version}${record.installed ? ' (installed)' : ' (declared)'}`,
          recommendation: 'Confirm the capability matches the extension\'s documented features.',
          confidence: record.installed ? 0.9 : 0.7,
          source: 'dependency',
          package: { name: record.name, version: record.version, installed: record.installed, declaredRange: record.declaredRange }
        });
      }
    }

    const seenAdvisories = new Set<string>();

    if (this.settings.liveCve) {
      const liveFindings = await this.scanDependenciesWithOsv(records, seenAdvisories);
      findings.push(...liveFindings);
    }

    for (const record of records) {
      for (const rule of KNOWN_CVE_DEPENDENCIES) {
        if (rule.packageName !== record.name) {
          continue;
        }
        if (!semver.valid(record.version) || !semver.satisfies(record.version, rule.vulnerableRange, { includePrerelease: true })) {
          continue;
        }
        const dedupeKey = `${rule.cveId}|${record.name}`;
        if (seenAdvisories.has(dedupeKey) || (rule.ghsaId && seenAdvisories.has(`${rule.ghsaId}|${record.name}`))) {
          continue;
        }
        seenAdvisories.add(dedupeKey);
        const severity = this.mapSeverity(rule.severity);
        findings.push({
          id: `CVE_${rule.cveId}_${record.name}`,
          severity,
          category: FindingCategory.UNSAFE_DEPENDENCY,
          findingType: FindingType.CVE,
          title: `${rule.cveId} in ${record.name}@${record.version}`,
          description: rule.description + (record.installed ? '' : ' The version was inferred from the declared range because the package is bundled; the shipped build may differ.'),
          evidence: `${record.name}@${record.version} satisfies vulnerable range ${rule.vulnerableRange} (offline baseline)`,
          recommendation: rule.fixedVersion ? `Upgrade ${record.name} to ${rule.fixedVersion} or later.` : 'No fixed version is available; replace the dependency.',
          confidence: record.installed ? 0.9 : 0.6,
          cveId: rule.cveId,
          cvss: rule.cvss ? { score: rule.cvss, version: '3.1' } : undefined,
          source: 'offline-db',
          references: [
            { label: 'NVD', url: `https://nvd.nist.gov/vuln/detail/${rule.cveId}` },
            ...(rule.ghsaId ? [{ label: 'GitHub Advisory', url: `https://github.com/advisories/${rule.ghsaId}` }] : [])
          ],
          package: { name: record.name, version: record.version, installed: record.installed, declaredRange: record.declaredRange, fixedVersion: rule.fixedVersion },
          hard: record.installed && (severity === Severity.CRITICAL || severity === Severity.HIGH)
        });
      }
    }

    return findings;
  }

  private async collectDependencies(extensionInfo: ExtensionInfo): Promise<DependencyRecord[]> {
    const pkg = extensionInfo.packageJSON;
    const records = new Map<string, DependencyRecord>();
    const declared = { ...(pkg.dependencies || {}) };
    const dev = this.settings.scanDevDependencies ? { ...(pkg.devDependencies || {}) } : {};

    const installed = await this.readInstalledPackages(path.join(extensionInfo.installPath, 'node_modules'));
    for (const [name, version] of installed) {
      records.set(name, { name, version, installed: true, dev: false, declaredRange: declared[name] || dev[name] });
    }

    for (const [source, isDev] of [[declared, false], [dev, true]] as const) {
      for (const [name, range] of Object.entries(source)) {
        if (records.has(name) || typeof range !== 'string') {
          continue;
        }
        const coerced = this.normalizeDependencyVersion(range);
        if (!coerced) {
          continue;
        }
        records.set(name, { name, version: coerced, declaredRange: range, installed: false, dev: isDev });
      }
    }

    return Array.from(records.values()).slice(0, MAX_DEPENDENCIES_PER_EXTENSION);
  }

  private async readInstalledPackages(nodeModulesDir: string): Promise<Map<string, string>> {
    const result = new Map<string, string>();
    const visit = async (dir: string, depth: number): Promise<void> => {
      if (depth > 3 || result.size >= MAX_DEPENDENCIES_PER_EXTENSION) {
        return;
      }
      await yieldToEventLoop();
      let entries: fs.Dirent[];
      try {
        entries = await fs.promises.readdir(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const entry of entries) {
        if (!entry.isDirectory() || entry.name.startsWith('.')) {
          continue;
        }
        const full = path.join(dir, entry.name);
        if (entry.name.startsWith('@')) {
          await visit(full, depth);
          continue;
        }
        try {
          const manifest = JSON.parse(await fs.promises.readFile(path.join(full, 'package.json'), 'utf8'));
          const name = typeof manifest.name === 'string' ? manifest.name : path.basename(dir).startsWith('@') ? `${path.basename(dir)}/${entry.name}` : entry.name;
          const version = typeof manifest.version === 'string' ? semver.valid(manifest.version) : null;
          if (version && !result.has(name)) {
            result.set(name, version);
          }
        } catch {
          // not a package directory
        }
        const nested = path.join(full, 'node_modules');
        if (fs.existsSync(nested)) {
          await visit(nested, depth + 1);
        }
      }
    };
    await visit(nodeModulesDir, 0);
    return result;
  }

  private async scanDependenciesWithOsv(records: DependencyRecord[], seenAdvisories: Set<string>): Promise<SecurityFinding[]> {
    const findings: SecurityFinding[] = [];
    const queries = records
      .filter(r => semver.valid(r.version))
      .sort((a, b) => Number(b.installed) - Number(a.installed))
      .map(r => ({ name: r.name, version: r.version }));

    if (queries.length === 0) {
      return findings;
    }

    this.activeTelemetry.liveCveQueries += queries.length;
    const matches = await this.intel.osv.queryBatch(queries);

    const detailJobs: Array<{ record: DependencyRecord; vulnId: string }> = [];
    for (const record of records) {
      const ids = matches.get(`${record.name}@${record.version}`) || [];
      for (const vulnId of ids) {
        detailJobs.push({ record, vulnId });
      }
    }

    if (detailJobs.length === 0) {
      return findings;
    }

    const nvdCandidates: SecurityFinding[] = [];
    for (const job of detailJobs.slice(0, MAX_OSV_DETAILS_PER_EXTENSION)) {
      const vuln = await this.intel.osv.getVulnerability(job.vulnId);
      if (!vuln || vuln.withdrawn) {
        continue;
      }
      const finding = this.toOsvFinding(vuln, job.record);
      const dedupe = `${finding.cveId || vuln.id}|${job.record.name}`;
      if (seenAdvisories.has(dedupe)) {
        continue;
      }
      seenAdvisories.add(dedupe);
      if (vuln.id.startsWith('GHSA-')) {
        seenAdvisories.add(`${vuln.id}|${job.record.name}`);
      }
      findings.push(finding);
      this.activeTelemetry.liveCveFindings += 1;
      if (vuln.id.startsWith('MAL-')) {
        this.activeTelemetry.maliciousPackageFindings += 1;
      } else if (finding.cveId && finding.cveId.startsWith('CVE-')) {
        nvdCandidates.push(finding);
      }
    }

    if (detailJobs.length > MAX_OSV_DETAILS_PER_EXTENSION) {
      logWarn(`OSV returned ${detailJobs.length} advisories; detail lookups capped at ${MAX_OSV_DETAILS_PER_EXTENSION}.`);
    }

    if (this.settings.nvdCrossCheck && nvdCandidates.length > 0) {
      await this.corroborateWithNvd(nvdCandidates);
    }

    return findings;
  }

  private toOsvFinding(vuln: OsvVulnerability, record: DependencyRecord): SecurityFinding {
    const assessment = OsvClient.assessSeverity(vuln);
    const cveId = OsvClient.findCveAlias(vuln);
    const ghsaId = OsvClient.findGhsaAlias(vuln);
    const fixedVersion = OsvClient.findFixedVersion(vuln, record.name, record.version);
    const isMalicious = vuln.id.startsWith('MAL-');
    const severity = isMalicious ? Severity.CRITICAL : this.mapSeverity(assessment.severity);
    const cwes = OsvClient.cweIds(vuln);

    const references = [{ label: 'OSV', url: `https://osv.dev/vulnerability/${vuln.id}` }];
    if (ghsaId) {
      references.push({ label: 'GitHub Advisory', url: `https://github.com/advisories/${ghsaId}` });
    }
    if (cveId) {
      references.push({ label: 'NVD', url: `https://nvd.nist.gov/vuln/detail/${cveId}` });
    }
    for (const ref of (vuln.references || []).filter(r => r.type === 'FIX' || r.type === 'ADVISORY').slice(0, 2)) {
      if (ref.url && !references.some(existing => existing.url === ref.url)) {
        references.push({ label: ref.type === 'FIX' ? 'Fix' : 'Advisory', url: ref.url });
      }
    }

    const summary = vuln.summary || (vuln.details ? vuln.details.split(/\n+/)[0].slice(0, 200) : undefined) || 'Published advisory affecting this package version.';
    const label = cveId || ghsaId || vuln.id;
    const provenanceNote = record.installed
      ? ''
      : ' The version was inferred from the declared range because the package is bundled; the shipped build may differ.';

    return {
      id: `OSV_${vuln.id}_${record.name}`,
      severity,
      category: FindingCategory.UNSAFE_DEPENDENCY,
      findingType: FindingType.CVE,
      title: isMalicious
        ? `Known malicious package: ${record.name}@${record.version}`
        : `${label} in ${record.name}@${record.version}`,
      description: (isMalicious
        ? `OSV (OpenSSF malicious-packages) lists this exact package version as malicious. ${summary}`
        : summary) + provenanceNote,
      evidence: `${record.name}@${record.version}${record.installed ? ' installed in node_modules' : ` declared as ${record.declaredRange}`}; advisory ${vuln.id}${ghsaId && ghsaId !== vuln.id ? ` (${ghsaId})` : ''}${assessment.cvssScore !== undefined ? `; CVSS ${assessment.cvssScore.toFixed(1)}` : ''}`,
      recommendation: isMalicious
        ? 'Uninstall the extension immediately and rotate any credentials available to VS Code.'
        : fixedVersion
          ? `Upgrade ${record.name} to ${fixedVersion} or later (the extension publisher must ship the fix).`
          : 'No fixed version is published yet; check the advisory for mitigations.',
      confidence: isMalicious ? 0.98 : record.installed ? 0.95 : 0.6,
      cveId: cveId || vuln.id,
      cwe: cwes[0],
      cvss: assessment.cvssScore !== undefined
        ? { score: assessment.cvssScore, vector: assessment.cvssVector, version: assessment.cvssVersion, source: 'osv' }
        : undefined,
      source: 'osv',
      references,
      package: { name: record.name, version: record.version, declaredRange: record.declaredRange, installed: record.installed, fixedVersion },
      hard: isMalicious || (record.installed && (severity === Severity.CRITICAL || severity === Severity.HIGH))
    };
  }

  private async corroborateWithNvd(findings: SecurityFinding[]): Promise<void> {
    const byCve = new Map<string, SecurityFinding[]>();
    for (const finding of findings) {
      if (finding.cveId && finding.cveId.startsWith('CVE-')) {
        const list = byCve.get(finding.cveId) || [];
        list.push(finding);
        byCve.set(finding.cveId, list);
      }
    }

    const ordered = Array.from(byCve.entries()).sort((a, b) => {
      const rank = (list: SecurityFinding[]): number => Math.min(...list.map(f => severityOrdinal(f.severity)));
      return rank(a[1]) - rank(b[1]);
    });

    for (const [cveId, list] of ordered) {
      const result = await this.intel.nvd.getCve(cveId);
      if (result.status === 'budget-exhausted' || result.status === 'rate-limited') {
        for (const finding of list) {
          finding.evidence += `; NVD corroboration pending (${result.status === 'rate-limited' ? 'rate limited' : 'session budget reached'})`;
        }
        if (result.status === 'budget-exhausted') {
          break;
        }
        continue;
      }
      if (result.status !== 'found') {
        continue;
      }

      const record = result.record;
      for (const finding of list) {
        this.activeTelemetry.nvdConfirmedFindings += 1;
        finding.source = 'nvd';
        finding.confidence = Math.min(1, Number((finding.confidence + 0.03).toFixed(2)));
        finding.evidence += `; corroborated by NVD (${record.vulnStatus || 'analysed'})`;
        if (record.cvss) {
          finding.cvss = { score: record.cvss.score, vector: record.cvss.vector, version: record.cvss.version, source: 'nvd' };
          const nvdSeverity = this.mapSeverity(record.cvss.severity);
          if (severityOrdinal(nvdSeverity) < severityOrdinal(finding.severity)) {
            finding.severity = nvdSeverity;
          }
        }
        if (record.cwes.length > 0 && !finding.cwe) {
          finding.cwe = record.cwes[0];
        }
        if (record.description && finding.description.length < 80) {
          finding.description = record.description;
        }
        if (record.kev) {
          finding.kev = true;
          finding.severity = Severity.CRITICAL;
          finding.hard = true;
          finding.confidence = 0.99;
          finding.title = `Actively exploited: ${finding.title}`;
          finding.description = `CISA lists this CVE in the Known Exploited Vulnerabilities catalog (added ${record.kevDateAdded || 'date unknown'}). ${finding.description}`;
          finding.references = [...(finding.references || []), { label: 'CISA KEV', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog' }];
          this.activeTelemetry.kevFindings += 1;
        }
        if (finding.package && (finding.severity === Severity.CRITICAL || finding.severity === Severity.HIGH) && finding.package.installed) {
          finding.hard = true;
        }
      }
    }
  }

  // ───────────────────────────────────────────────────────────────────────────
  // Reputation and provenance
  // ───────────────────────────────────────────────────────────────────────────

  private async fetchMarketplaceSignal(extensionInfo: ExtensionInfo): Promise<CommunityReputation> {
    if (extensionInfo.isBuiltin) {
      return {
        source: 'vscode-marketplace',
        marketplaceFound: false,
        installedVersion: extensionInfo.version,
        sentiment: 'positive',
        summary: 'Built-in VS Code extension; shipped with the editor and not listed separately on the Marketplace.'
      };
    }

    const listing = await this.intel.marketplace.lookup(extensionInfo.id);
    if (listing.lookupError) {
      return {
        source: 'vscode-marketplace',
        marketplaceFound: undefined,
        lookupError: listing.lookupError,
        installedVersion: extensionInfo.version,
        sentiment: 'unknown',
        summary: `Marketplace lookup unavailable (${listing.lookupError}).`
      };
    }
    if (!listing.found) {
      return {
        source: 'vscode-marketplace',
        marketplaceFound: false,
        installedVersion: extensionInfo.version,
        sentiment: 'caution',
        summary: `No Marketplace listing found for ${extensionInfo.id}.`
      };
    }

    const installs = listing.installs || 0;
    const rating = listing.averageRating || 0;
    const ratingCount = listing.ratingCount || 0;
    const updateAvailable = listing.latestVersion && !(listing.latestIsPreRelease && !extensionInfo.isPreRelease)
      ? this.isVersionBehind(extensionInfo.version, listing.latestVersion)
      : undefined;

    let sentiment: CommunityReputation['sentiment'] = 'mixed';
    if (listing.publisherVerified && installs >= 10_000) {
      sentiment = 'positive';
    } else if (installs >= 500_000 && rating >= 4) {
      sentiment = 'positive';
    } else if (installs < 1_000 && !listing.publisherVerified) {
      sentiment = 'caution';
    }

    return {
      source: 'vscode-marketplace',
      marketplaceFound: true,
      installs,
      averageRating: rating,
      ratingCount,
      latestVersion: listing.latestVersion,
      installedVersion: extensionInfo.version,
      updateAvailable,
      publisherVerified: listing.publisherVerified,
      publisherDomain: listing.publisherDomain,
      publisherDisplayName: listing.publisherDisplayName,
      releaseDate: listing.releaseDate,
      lastUpdated: listing.lastUpdated,
      preview: listing.preview,
      sourceUrl: listing.sourceUrl,
      sentiment,
      summary: `${installs.toLocaleString()} installs · rating ${rating.toFixed(1)} (${ratingCount}) · publisher ${listing.publisherVerified ? 'verified' : 'unverified'}${listing.publisherDomain ? ` (${listing.publisherDomain})` : ''} · latest ${listing.latestVersion || 'unknown'}`
    };
  }

  private async fetchGitHubSignal(extensionInfo: ExtensionInfo, marketplace?: CommunityReputation): Promise<CommunityReputation | undefined> {
    if (extensionInfo.isBuiltin) {
      // Every built-in points at microsoft/vscode; one lookup per built-in only burns the GitHub quota.
      return undefined;
    }
    const repoUrl = this.extractRepositoryUrl(extensionInfo, marketplace);
    if (!repoUrl) {
      return {
        source: 'github',
        repositoryFound: false,
        sentiment: 'unknown',
        summary: 'No source repository is declared in the manifest or Marketplace listing.'
      };
    }

    const parsed = GitHubClient.parseOwnerRepo(repoUrl);
    if (!parsed) {
      return {
        source: 'github',
        repositoryFound: false,
        repositoryUrl: repoUrl,
        sentiment: 'unknown',
        summary: 'Repository is not hosted on GitHub; maintenance signals unavailable.'
      };
    }

    const info = await this.intel.github.getRepository(parsed.owner, parsed.repo);
    if (!info.found) {
      return {
        source: 'github',
        repositoryFound: info.rateLimited ? undefined : false,
        repositoryUrl: repoUrl,
        lookupError: info.error,
        sentiment: 'unknown',
        summary: info.error || 'GitHub lookup failed.'
      };
    }

    const stars = info.stars || 0;
    const monthsSincePush = info.pushedAt ? (Date.now() - Date.parse(info.pushedAt)) / (30 * 24 * 60 * 60 * 1000) : undefined;
    let sentiment: CommunityReputation['sentiment'] = 'mixed';
    if (info.archived || (monthsSincePush !== undefined && monthsSincePush > 24)) {
      sentiment = 'caution';
    } else if (stars >= 200 && monthsSincePush !== undefined && monthsSincePush <= 12) {
      sentiment = 'positive';
    }

    return {
      source: 'github',
      repositoryFound: true,
      repositoryUrl: info.url || repoUrl,
      stars,
      openIssues: info.openIssues,
      archived: info.archived,
      pushedAt: info.pushedAt,
      license: info.license,
      sentiment,
      summary: `${stars.toLocaleString()} stars · ${info.openIssues ?? 0} open issues · last push ${info.pushedAt ? info.pushedAt.slice(0, 10) : 'unknown'}${info.archived ? ' · archived' : ''}${info.license ? ` · ${info.license}` : ''}`
    };
  }

  private extractRepositoryUrl(extensionInfo: ExtensionInfo, marketplace?: CommunityReputation): string | undefined {
    const pkg = extensionInfo.packageJSON;
    const repository = pkg.repository;
    if (typeof repository === 'string' && repository.trim()) {
      return repository.trim();
    }
    if (repository && typeof repository === 'object') {
      if (typeof repository.url === 'string' && repository.url.trim()) {
        return repository.url.trim();
      }
      if (typeof repository.repo === 'string' && repository.repo.trim()) {
        return repository.repo.trim();
      }
    }
    if (marketplace?.sourceUrl) {
      return marketplace.sourceUrl;
    }
    const bugs = pkg.bugs;
    if (typeof bugs === 'string' && /github\.com/i.test(bugs)) {
      return bugs.replace(/\/issues\/?$/, '');
    }
    if (bugs && typeof bugs === 'object' && typeof bugs.url === 'string' && /github\.com/i.test(bugs.url)) {
      return bugs.url.replace(/\/issues\/?$/, '');
    }
    if (typeof pkg.homepage === 'string' && /github\.com/i.test(pkg.homepage)) {
      return pkg.homepage;
    }
    return undefined;
  }

  private buildReputationFindings(extensionInfo: ExtensionInfo, signals: CommunityReputation[], trusted: boolean): SecurityFinding[] {
    const findings: SecurityFinding[] = [];
    if (extensionInfo.isBuiltin) {
      return findings;
    }

    const marketplace = signals.find(s => s.source === 'vscode-marketplace');
    const github = signals.find(s => s.source === 'github');
    const unlisted = marketplace?.marketplaceFound === false;

    if (extensionInfo.provenance === 'vsix' && !trusted) {
      findings.push({
        id: 'REP_008',
        severity: unlisted ? Severity.MEDIUM : Severity.LOW,
        category: FindingCategory.REPUTATION,
        findingType: FindingType.REPUTATION,
        title: unlisted ? 'Sideloaded from a VSIX and not on the Marketplace' : 'Sideloaded from a VSIX file',
        description: unlisted
          ? 'The extension was installed from a local VSIX and no Marketplace listing exists for its id, so it bypassed Marketplace malware scanning and publisher verification entirely.'
          : 'The extension was installed from a local VSIX rather than the Marketplace. The installed build may differ from the published one.',
        evidence: `source=vsix; installed ${extensionInfo.installedAt ? new Date(extensionInfo.installedAt).toISOString().slice(0, 10) : 'unknown'}${unlisted ? '; no Marketplace listing' : ''}`,
        recommendation: unlisted
          ? 'Confirm you obtained the VSIX from the publisher directly. If this is your own development build, allowlist it.'
          : 'Prefer installing from the Marketplace so updates and signature checks apply.',
        confidence: 0.85,
        source: 'provenance'
      });
    }

    if (marketplace) {
      if (unlisted && extensionInfo.provenance !== 'vsix') {
        findings.push({
          id: 'REP_001',
          severity: Severity.LOW,
          category: FindingCategory.REPUTATION,
          findingType: FindingType.REPUTATION,
          title: 'No Marketplace listing found',
          description: 'The extension id could not be matched to a Visual Studio Marketplace listing. It may have been removed, renamed, or installed from another registry such as Open VSX.',
          evidence: `No Marketplace entry for ${extensionInfo.id}`,
          recommendation: 'Verify the extension\'s origin. Removed listings sometimes indicate a takedown.',
          confidence: 0.7,
          source: 'marketplace'
        });
      } else if (marketplace.marketplaceFound) {
        const installs = marketplace.installs || 0;
        if (!marketplace.publisherVerified && installs < 1_000 && !trusted) {
          findings.push({
            id: 'REP_002',
            severity: installs < 100 ? Severity.MEDIUM : Severity.LOW,
            category: FindingCategory.REPUTATION,
            findingType: FindingType.REPUTATION,
            title: 'Unverified publisher with very low adoption',
            description: 'The publisher has not verified a domain and the extension has few installs, so there is little community review to rely on.',
            evidence: `installs=${installs.toLocaleString()}, ratings=${marketplace.ratingCount || 0}, publisher verified=no`,
            recommendation: 'Review the source repository before relying on the extension, especially if other findings are present.',
            confidence: 0.7,
            source: 'marketplace'
          });
        }
        if (marketplace.updateAvailable) {
          findings.push({
            id: 'REP_006',
            severity: Severity.INFO,
            category: FindingCategory.REPUTATION,
            findingType: FindingType.REPUTATION,
            title: 'Newer version available on the Marketplace',
            description: 'A newer release is published. Updates often include dependency and security fixes.',
            evidence: `installed=${marketplace.installedVersion}, latest=${marketplace.latestVersion}`,
            recommendation: 'Update when convenient.',
            confidence: 0.85,
            source: 'marketplace'
          });
        }
        if (extensionInfo.isPreRelease) {
          findings.push({
            id: 'REP_009',
            severity: Severity.INFO,
            category: FindingCategory.REPUTATION,
            findingType: FindingType.REPUTATION,
            title: 'Pre-release version installed',
            description: 'Pre-release builds receive less testing than stable releases.',
            evidence: `version ${extensionInfo.version} flagged as pre-release`,
            recommendation: 'Switch to the release channel if stability matters.',
            confidence: 0.9,
            source: 'marketplace'
          });
        }
      }
    }

    if (github?.repositoryFound) {
      if (github.archived) {
        findings.push({
          id: 'REP_004',
          severity: Severity.LOW,
          category: FindingCategory.REPUTATION,
          findingType: FindingType.REPUTATION,
          title: 'Source repository is archived',
          description: 'The linked repository is archived, so vulnerabilities in the extension or its dependencies will not be fixed.',
          evidence: `${github.repositoryUrl} (archived)`,
          recommendation: 'Prefer an actively maintained alternative.',
          confidence: 0.85,
          source: 'github'
        });
      } else if (github.pushedAt) {
        const months = (Date.now() - Date.parse(github.pushedAt)) / (30 * 24 * 60 * 60 * 1000);
        if (months > 24) {
          findings.push({
            id: 'REP_007',
            severity: Severity.LOW,
            category: FindingCategory.REPUTATION,
            findingType: FindingType.REPUTATION,
            title: 'Source repository has not changed in over two years',
            description: 'Stale repositories accumulate unpatched dependency vulnerabilities and are attractive takeover targets.',
            evidence: `${github.repositoryUrl} last push ${github.pushedAt.slice(0, 10)}`,
            recommendation: 'Check whether the project is still maintained.',
            confidence: 0.7,
            source: 'github'
          });
        }
      }
    }

    return findings;
  }

  // ───────────────────────────────────────────────────────────────────────────
  // Helpers
  // ───────────────────────────────────────────────────────────────────────────

  private mapSeverity(severity: string): Severity {
    switch ((severity || '').toLowerCase()) {
      case 'critical': return Severity.CRITICAL;
      case 'high': return Severity.HIGH;
      case 'moderate':
      case 'medium': return Severity.MEDIUM;
      case 'low': return Severity.LOW;
      default: return Severity.INFO;
    }
  }

  private normalizeDependencyVersion(range: string): string | null {
    const trimmed = range.trim();
    if (!trimmed || /^(?:\*|latest|next|x|file:|link:|git|github:|https?:|workspace:)/i.test(trimmed)) {
      return null;
    }
    const minimum = semver.minVersion(trimmed);
    if (minimum) {
      return minimum.version;
    }
    const coerced = semver.coerce(trimmed.replace(/^[~^><=\s]+/, ''));
    return coerced ? coerced.version : null;
  }

  private isVersionBehind(installed: string, latest: string | undefined): boolean | undefined {
    if (!latest) { return undefined; }
    if (installed === latest) { return false; }
    const installedCoerced = semver.coerce(installed);
    const latestCoerced = semver.coerce(latest);
    if (installedCoerced && latestCoerced) {
      return semver.lt(installedCoerced, latestCoerced);
    }
    return undefined;
  }

  private buildScanCacheKey(extensionInfo: ExtensionInfo): string {
    const s = this.settings;
    return [
      extensionInfo.version,
      String(this.getInstallModifiedTimestamp(extensionInfo.installPath)),
      s.aiMonitoring ? 'ai1' : 'ai0',
      s.liveCve ? 'cve1' : 'cve0',
      s.nvdCrossCheck ? 'nvd1' : 'nvd0',
      s.onlineReputation ? 'rep1' : 'rep0',
      s.githubReputation ? 'gh1' : 'gh0',
      s.scanDevDependencies ? 'dev1' : 'dev0',
      'rules-v2'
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
    const maxAgeMinutes = this.settings.cacheMaxAgeMinutes;
    if (maxAgeMinutes <= 0) {
      return false;
    }
    return (Date.now() - entry.cachedAt) < maxAgeMinutes * 60 * 1000;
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
      try {
        await config.update('suppressedFindings', cleanup.config, vscode.ConfigurationTarget.Global);
      } catch {
        // configuration may be read-only in some hosts
      }
    }

    const suppressedIds = getSuppressedFindingIds(cleanup.config, extensionId);
    if (suppressedIds.size === 0) {
      return { findings, suppressedCount: 0 };
    }

    const filtered = findings.filter(finding => !suppressedIds.has(finding.id));
    return { findings: filtered, suppressedCount: findings.length - filtered.length };
  }

  private isSelfExtension(extensionInfo: ExtensionInfo): boolean {
    if (!this.selfExtensionId) {
      return false;
    }
    return (extensionInfo.id || '').toLowerCase() === this.selfExtensionId.toLowerCase();
  }

  public clearCache(): void {
    this.scanCache.clear();
  }
}

function severityOrdinal(severity: Severity): number {
  switch (severity) {
    case Severity.CRITICAL: return 0;
    case Severity.HIGH: return 1;
    case Severity.MEDIUM: return 2;
    case Severity.LOW: return 3;
    default: return 4;
  }
}

function buildLineIndex(content: string): number[] {
  const starts = [0];
  for (let i = 0; i < content.length; i++) {
    if (content.charCodeAt(i) === 10) {
      starts.push(i + 1);
    }
  }
  return starts;
}

function locate(lineStarts: number[], offset: number): { line: number; column: number } {
  let low = 0;
  let high = lineStarts.length - 1;
  while (low < high) {
    const mid = (low + high + 1) >> 1;
    if (lineStarts[mid] <= offset) {
      low = mid;
    } else {
      high = mid - 1;
    }
  }
  return { line: low + 1, column: offset - lineStarts[low] + 1 };
}

function excerpt(lineText: string, column: number, matchLength: number): string {
  const trimmed = lineText.replace(/\r$/, '');
  if (trimmed.length <= 180) {
    return trimmed.trim();
  }
  const start = Math.max(0, column - 60);
  const end = Math.min(trimmed.length, column + matchLength + 80);
  return `${start > 0 ? '…' : ''}${trimmed.slice(start, end).trim()}${end < trimmed.length ? '…' : ''}`;
}
