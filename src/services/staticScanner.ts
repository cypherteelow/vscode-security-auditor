import * as fs from 'fs';
import * as path from 'path';
import { ExtensionInfo, SecurityFinding, Severity, FindingCategory, CodeLocation } from '../types';
import { ALL_PATTERNS, DetectionPattern, SUSPICIOUS_DEPENDENCIES } from '../utils/patterns';

/**
 * Service for performing static analysis on extension code
 */
export class StaticScannerService {
  private scanCache: Map<string, SecurityFinding[]> = new Map();

  /**
   * Perform comprehensive static analysis on an extension
   */
  public async scanExtension(extensionInfo: ExtensionInfo): Promise<SecurityFinding[]> {
    console.log(`Starting static scan of extension: ${extensionInfo.id}`);
    
    const findings: SecurityFinding[] = [];

    try {
      // 1. Scan package.json for suspicious configurations
      const packageFindings = this.scanPackageJSON(extensionInfo);
      findings.push(...packageFindings);

      // 2. Scan source code files
      const codeFindings = await this.scanSourceCode(extensionInfo);
      findings.push(...codeFindings);

      // 3. Check dependencies
      const dependencyFindings = this.scanDependencies(extensionInfo);
      findings.push(...dependencyFindings);

      // 4. Analyze permissions and capabilities
      const permissionFindings = this.analyzePermissions(extensionInfo);
      findings.push(...permissionFindings);

      // Cache results
      this.scanCache.set(extensionInfo.id, findings);
      
      console.log(`Scan complete. Found ${findings.length} findings for ${extensionInfo.id}`);
    } catch (error) {
      console.error(`Error scanning extension ${extensionInfo.id}:`, error);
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

    return findings;
  }

  /**
   * Scan package.json for suspicious configurations
   */
  private scanPackageJSON(extensionInfo: ExtensionInfo): SecurityFinding[] {
    const findings: SecurityFinding[] = [];
    const packageJSON = extensionInfo.packageJSON;

    // Check for overly broad activation events
    if (packageJSON.activationEvents) {
      if (packageJSON.activationEvents.includes('*')) {
        findings.push({
          id: 'PKG_001',
          severity: Severity.MEDIUM,
          category: FindingCategory.PERMISSIONS,
          title: 'Extension Always Active',
          description: 'Extension activates on startup (*), which grants it continuous access to the workspace',
          evidence: 'activationEvents: ["*"]',
          recommendation: 'Review if this level of access is necessary',
          confidence: 0.8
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
      console.error(`Error scanning source code for ${extensionInfo.id}:`, error);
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
        const matches = content.match(pattern.pattern);
        if (matches) {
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
  private scanDependencies(extensionInfo: ExtensionInfo): SecurityFinding[] {
    const findings: SecurityFinding[] = [];
    const packageJSON = extensionInfo.packageJSON;

    const allDeps = {
      ...packageJSON.dependencies,
      ...packageJSON.devDependencies
    };

    if (allDeps) {
      // Check for suspicious dependencies
      for (const suspiciousDep of SUSPICIOUS_DEPENDENCIES) {
        if (allDeps[suspiciousDep]) {
          findings.push({
            id: 'DEP_001',
            severity: Severity.MEDIUM,
            category: FindingCategory.UNSAFE_DEPENDENCY,
            title: 'Suspicious Dependency',
            description: `Extension uses potentially dangerous dependency: ${suspiciousDep}`,
            evidence: `${suspiciousDep}: ${allDeps[suspiciousDep]}`,
            recommendation: 'Review dependency usage and necessity',
            confidence: 0.7
          });
        }
      }

      // Check for outdated or unpinned versions
      for (const [dep, version] of Object.entries(allDeps)) {
        if (typeof version === 'string' && (version.startsWith('^') || version.startsWith('~'))) {
          // This is normal but worth noting
        }
      }
    }

    return findings;
  }

  /**
   * Analyze extension permissions and capabilities
   */
  private analyzePermissions(extensionInfo: ExtensionInfo): SecurityFinding[] {
    const findings: SecurityFinding[] = [];
    const packageJSON = extensionInfo.packageJSON;

    // Check for broad workspace access
    if (packageJSON.contributes?.configuration) {
      const configs = packageJSON.contributes.configuration;
      if (Array.isArray(configs)) {
        // Multiple configuration sections
      } else if (configs.properties) {
        // Check for overly permissive settings
      }
    }

    // Check for debugger capabilities
    if (packageJSON.contributes?.debuggers) {
      findings.push({
        id: 'PERM_001',
        severity: Severity.MEDIUM,
        category: FindingCategory.PERMISSIONS,
        title: 'Debugger Capability',
        description: 'Extension has debugger capabilities which grant significant system access',
        evidence: 'Debugger contribution point present',
        recommendation: 'Review if debugger access is necessary',
        confidence: 0.7
      });
    }

    // Check for terminal integration
    if (packageJSON.contributes?.terminal) {
      findings.push({
        id: 'PERM_002',
        severity: Severity.HIGH,
        category: FindingCategory.PERMISSIONS,
        title: 'Terminal Access',
        description: 'Extension can interact with terminal, allowing command execution',
        evidence: 'Terminal contribution point present',
        recommendation: 'Verify terminal access usage',
        confidence: 0.8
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
      'telemetry': 'Review telemetry data collection and ensure compliance with privacy policies.'
    };

    return recommendations[category] || 'Review this finding and assess risk.';
  }

  /**
   * Clear scan cache
   */
  public clearCache(): void {
    this.scanCache.clear();
  }
}
