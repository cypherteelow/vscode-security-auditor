import {
  ExtensionInfo,
  SecurityFinding,
  RiskLevel,
  Severity,
  ScanResult,
  ScanSummary,
  FindingCategory,
  FindingType,
  RiskScoreBreakdown,
  RiskTypeContributions
} from '../types';
import { getTrustAssessment, isTrustedExtension } from '../utils/trustProfiles';
import * as vscode from 'vscode';

/**
 * Service for analyzing security findings and calculating risk scores
 */
export class RiskAnalyzerService {
  /**
   * Calculate comprehensive risk score for an extension
   */
  public calculateRiskScore(extensionInfo: ExtensionInfo, findings: SecurityFinding[]): number {
    return this.buildRiskScoreBreakdown(extensionInfo, findings).finalScore;
  }

  public getRiskScoreBreakdown(extensionInfo: ExtensionInfo, findings: SecurityFinding[]): RiskScoreBreakdown {
    return this.buildRiskScoreBreakdown(extensionInfo, findings);
  }

  /**
   * Return top individual finding contributions used to build risk score context.
   * This is intentionally pre-multiplier (before extension characteristic scaling).
   */
  public getTopFindingContributions(
    findings: SecurityFinding[],
    limit: number = 3
  ): Array<{
    findingId: string;
    title: string;
    type: FindingType;
    severity: Severity;
    confidence: number;
    weightedValue: number;
  }> {
    const normalizedLimit = Math.max(1, Math.floor(limit));
    const configuredWeights = this.getConfiguredFindingTypeWeights();

    return [...findings]
      .map(finding => {
        const type = this.getFindingType(finding);
        const weightedValue = this.getSeverityScore(finding.severity) * finding.confidence * this.getFindingTypeWeight(type, configuredWeights);

        return {
          findingId: finding.id,
          title: finding.title,
          type,
          severity: finding.severity,
          confidence: finding.confidence,
          weightedValue: Number(weightedValue.toFixed(2))
        };
      })
      .sort((left, right) => right.weightedValue - left.weightedValue)
      .slice(0, normalizedLimit);
  }

  /**
   * Determine risk level from score
   */
  public getRiskLevel(score: number): RiskLevel {
    if (score >= 80) {
      return RiskLevel.CRITICAL;
    } else if (score >= 60) {
      return RiskLevel.HIGH;
    } else if (score >= 40) {
      return RiskLevel.MEDIUM;
    } else if (score >= 20) {
      return RiskLevel.LOW;
    } else {
      return RiskLevel.SAFE;
    }
  }

  /**
   * Get severity score for risk calculation
   */
  private getSeverityScore(severity: Severity): number {
    switch (severity) {
      case Severity.CRITICAL:
        return 25;
      case Severity.HIGH:
        return 15;
      case Severity.MEDIUM:
        return 8;
      case Severity.LOW:
        return 3;
      case Severity.INFO:
        return 1;
      default:
        return 0;
    }
  }

  /**
   * Calculate multiplier based on extension characteristics
   */
  private getExtensionCharacteristicsMultiplier(extensionInfo: ExtensionInfo, findings: SecurityFinding[], trustedExtension: boolean): number {
    let multiplier = 1.0;
    const trustSensitivity = this.getTrustedVendorSensitivity();

    // Built-in extensions get trust bonus
    if (extensionInfo.isBuiltin) {
      multiplier *= 0.5;
    }

    if (trustedExtension) {
      if (trustSensitivity === 'strict') {
        multiplier *= 0.85;
      } else if (trustSensitivity === 'lenient') {
        multiplier *= 0.6;
      } else {
        multiplier *= 0.7;
      }
    }

    if (trustedExtension) {
      const hasCve = findings.some(f => this.getFindingType(f) === FindingType.CVE);
      const hasBehavioralHighRisk = findings.some(f =>
        this.getFindingType(f) === FindingType.BEHAVIORAL &&
        (f.severity === Severity.HIGH || f.severity === Severity.CRITICAL)
      );

      if (!hasCve && !hasBehavioralHighRisk) {
        if (trustSensitivity === 'strict') {
          multiplier *= 0.9;
        } else if (trustSensitivity === 'lenient') {
          multiplier *= 0.6;
        } else {
          multiplier *= 0.7;
        }
      }
    }

    // Check if extension is very new (might be higher risk)
    // This would require installation date tracking

    // Check version (0.x versions might be less stable)
    if (extensionInfo.version.startsWith('0.')) {
      multiplier *= 1.2;
    }

    return multiplier;
  }

  private getTrustedVendorSensitivity(): 'strict' | 'normal' | 'lenient' {
    const config = vscode.workspace.getConfiguration('securityAuditor');
    const value = config.get<string>('trustedVendorSensitivity', 'normal');

    if (value === 'strict' || value === 'lenient' || value === 'normal') {
      return value;
    }

    return 'normal';
  }

  private getDefaultFindingTypeWeights(): Record<FindingType, number> {
    return {
      [FindingType.CVE]: 1.6,
      [FindingType.VULNERABILITY]: 1.2,
      [FindingType.OVER_PRIVILEGED]: 0.75,
      [FindingType.REPUTATION]: 0.5,
      [FindingType.BEHAVIORAL]: 1.3
    };
  }

  private normalizeFindingTypeWeight(value: unknown, fallback: number): number {
    if (typeof value !== 'number' || !Number.isFinite(value)) {
      return fallback;
    }

    const bounded = Math.min(5, Math.max(0, value));
    return Number(bounded.toFixed(2));
  }

  private getConfiguredFindingTypeWeights(): Record<FindingType, number> {
    const defaults = this.getDefaultFindingTypeWeights();
    const config = vscode.workspace.getConfiguration('securityAuditor');
    const configured = config.get<Record<string, unknown>>('findingTypeWeights', {});

    return {
      [FindingType.CVE]: this.normalizeFindingTypeWeight(configured.cve, defaults[FindingType.CVE]),
      [FindingType.VULNERABILITY]: this.normalizeFindingTypeWeight(configured.vulnerability, defaults[FindingType.VULNERABILITY]),
      [FindingType.OVER_PRIVILEGED]: this.normalizeFindingTypeWeight(
        configured.overPrivileged ?? configured['over-privileged'],
        defaults[FindingType.OVER_PRIVILEGED]
      ),
      [FindingType.REPUTATION]: this.normalizeFindingTypeWeight(configured.reputation, defaults[FindingType.REPUTATION]),
      [FindingType.BEHAVIORAL]: this.normalizeFindingTypeWeight(configured.behavioral, defaults[FindingType.BEHAVIORAL])
    };
  }

  private getFindingTypeWeight(type: FindingType, configuredWeights?: Record<FindingType, number>): number {
    const weights = configuredWeights || this.getConfiguredFindingTypeWeights();

    switch (type) {
      case FindingType.CVE:
        return weights[FindingType.CVE];
      case FindingType.VULNERABILITY:
        return weights[FindingType.VULNERABILITY];
      case FindingType.OVER_PRIVILEGED:
        return weights[FindingType.OVER_PRIVILEGED];
      case FindingType.REPUTATION:
        return weights[FindingType.REPUTATION];
      case FindingType.BEHAVIORAL:
      default:
        return weights[FindingType.BEHAVIORAL];
    }
  }

  private getFindingType(finding: SecurityFinding): FindingType {
    if (finding.findingType) {
      return finding.findingType;
    }

    if (finding.cveId) {
      return FindingType.CVE;
    }

    if (finding.category === FindingCategory.PERMISSIONS) {
      return FindingType.OVER_PRIVILEGED;
    }

    if (finding.category === FindingCategory.UNSAFE_DEPENDENCY) {
      return FindingType.VULNERABILITY;
    }

    if (finding.category === FindingCategory.REPUTATION) {
      return FindingType.REPUTATION;
    }

    return FindingType.BEHAVIORAL;
  }

  /**
   * Calculate additional risk based on finding categories
   */
  private getCategoryRiskBonus(findings: SecurityFinding[]): number {
    let bonus = 0;

    // Count findings by category
    const categoryCounts = new Map<FindingCategory, number>();
    for (const finding of findings) {
      const count = categoryCounts.get(finding.category) || 0;
      categoryCounts.set(finding.category, count + 1);
    }

    // Multiple instances of high-risk categories increase risk
    const highRiskCategories = [
      FindingCategory.MALICIOUS_PATTERN,
      FindingCategory.DATA_EXFILTRATION,
      FindingCategory.CREDENTIAL_ACCESS,
      FindingCategory.CODE_EXECUTION
    ];

    for (const category of highRiskCategories) {
      const count = categoryCounts.get(category) || 0;
      if (count > 1) {
        bonus += count * 5;
      }
    }

    // Combination of certain categories is especially risky
    const hasNetworkActivity = categoryCounts.has(FindingCategory.NETWORK_ACTIVITY);
    const hasFileAccess = categoryCounts.has(FindingCategory.FILE_ACCESS);
    const hasCredentialAccess = categoryCounts.has(FindingCategory.CREDENTIAL_ACCESS);

    if (hasNetworkActivity && hasFileAccess) {
      bonus += 10; // Can read files and send them out
    }

    if (hasNetworkActivity && hasCredentialAccess) {
      bonus += 15; // Can steal credentials
    }

    return bonus;
  }

  /**
   * Generate comprehensive scan result
   */
  public generateScanResult(extensionInfo: ExtensionInfo, findings: SecurityFinding[]): ScanResult {
    const riskBreakdown = this.buildRiskScoreBreakdown(extensionInfo, findings);
    const riskScore = riskBreakdown.finalScore;
    const riskLevel = this.getRiskLevel(riskScore);

    // Update extension info
    extensionInfo.riskScore = riskScore;
    extensionInfo.riskLevel = riskLevel;
    extensionInfo.findings = findings;
    extensionInfo.lastScanned = new Date();

    const summary = this.generateSummary(findings);

    return {
      extensionInfo,
      scanDate: new Date(),
      riskScore,
      riskLevel,
      findings,
      summary,
      riskBreakdown
    };
  }

  private isTrustedVendorScoringEnabled(): boolean {
    const config = vscode.workspace.getConfiguration('securityAuditor');
    return config.get<boolean>('enableTrustedVendorScoring', true);
  }

  private buildRiskScoreBreakdown(extensionInfo: ExtensionInfo, findings: SecurityFinding[]): RiskScoreBreakdown {
    const trustedExtension = this.isTrustedVendorScoringEnabled() && isTrustedExtension(extensionInfo);
    const configuredWeights = this.getConfiguredFindingTypeWeights();
    const typeContributions: RiskTypeContributions = {
      cve: 0,
      vulnerability: 0,
      overPrivileged: 0,
      behavioral: 0,
      reputation: 0
    };

    for (const finding of findings) {
      const findingType = this.getFindingType(finding);
      const weightedSeverity = this.getSeverityScore(finding.severity) * finding.confidence * this.getFindingTypeWeight(findingType, configuredWeights);

      switch (findingType) {
        case FindingType.CVE:
          typeContributions.cve += weightedSeverity;
          break;
        case FindingType.VULNERABILITY:
          typeContributions.vulnerability += weightedSeverity;
          break;
        case FindingType.OVER_PRIVILEGED:
          typeContributions.overPrivileged += weightedSeverity;
          break;
        case FindingType.REPUTATION:
          typeContributions.reputation += weightedSeverity;
          break;
        case FindingType.BEHAVIORAL:
        default:
          typeContributions.behavioral += weightedSeverity;
          break;
      }
    }

    const weightedFindingScore = Object.values(typeContributions)
      .reduce((sum, value) => sum + value, 0);

    const characteristicsMultiplier = this.getExtensionCharacteristicsMultiplier(extensionInfo, findings, trustedExtension);
    const categoryBonus = this.getCategoryRiskBonus(findings);
    // Category bonus is also scaled by the trust multiplier so trusted vendors
    // get consistent reduction across all scoring components.
    const scaledCategoryBonus = trustedExtension ? categoryBonus * characteristicsMultiplier : categoryBonus;
    const preNormalizationScore = weightedFindingScore * characteristicsMultiplier + scaledCategoryBonus;

    let finalScore = Math.round(Math.min(100, Math.max(0, preNormalizationScore)));

    // Trusted extensions without CVEs or high-severity behavioral findings
    // are capped at HIGH (79) — they should not reach CRITICAL on
    // over-privileged / reputation signals alone.
    if (trustedExtension && finalScore >= 80) {
      const hasCve = findings.some(f => this.getFindingType(f) === FindingType.CVE);
      const hasBehavioralHighRisk = findings.some(f =>
        this.getFindingType(f) === FindingType.BEHAVIORAL &&
        (f.severity === Severity.HIGH || f.severity === Severity.CRITICAL)
      );
      if (!hasCve && !hasBehavioralHighRisk) {
        finalScore = 79;
      }
    }

    return {
      weightedFindingScore: Number(weightedFindingScore.toFixed(2)),
      typeContributions: {
        cve: Number(typeContributions.cve.toFixed(2)),
        vulnerability: Number(typeContributions.vulnerability.toFixed(2)),
        overPrivileged: Number(typeContributions.overPrivileged.toFixed(2)),
        behavioral: Number(typeContributions.behavioral.toFixed(2)),
        reputation: Number(typeContributions.reputation.toFixed(2))
      },
      characteristicsMultiplier: Number(characteristicsMultiplier.toFixed(2)),
      // Store the trust-adjusted bonus so the breakdown math is self-consistent:
      // weightedFindingScore × characteristicsMultiplier + categoryBonus = preNormalizationScore
      categoryBonus: Number(scaledCategoryBonus.toFixed(2)),
      preNormalizationScore: Number(preNormalizationScore.toFixed(2)),
      finalScore
    };
  }

  /**
   * Generate summary of findings
   */
  private generateSummary(findings: SecurityFinding[]): ScanSummary {
    const summary: ScanSummary = {
      totalFindings: findings.length,
      criticalFindings: 0,
      highFindings: 0,
      mediumFindings: 0,
      lowFindings: 0,
      infoFindings: 0,
      categoryCounts: new Map()
    };

    for (const finding of findings) {
      // Count by severity
      switch (finding.severity) {
        case Severity.CRITICAL:
          summary.criticalFindings++;
          break;
        case Severity.HIGH:
          summary.highFindings++;
          break;
        case Severity.MEDIUM:
          summary.mediumFindings++;
          break;
        case Severity.LOW:
          summary.lowFindings++;
          break;
        case Severity.INFO:
          summary.infoFindings++;
          break;
      }

      // Count by category
      const categoryCount = summary.categoryCounts.get(finding.category) || 0;
      summary.categoryCounts.set(finding.category, categoryCount + 1);
    }

    return summary;
  }

  /**
   * Compare two scan results to detect changes
   */
  public compareScans(previous: ScanResult, current: ScanResult): {
    newFindings: SecurityFinding[];
    resolvedFindings: SecurityFinding[];
    riskScoreChange: number;
  } {
    const newFindings: SecurityFinding[] = [];
    const resolvedFindings: SecurityFinding[] = [];

    // Find new findings
    for (const finding of current.findings) {
      if (!previous.findings.some(f => f.id === finding.id && f.evidence === finding.evidence)) {
        newFindings.push(finding);
      }
    }

    // Find resolved findings
    for (const finding of previous.findings) {
      if (!current.findings.some(f => f.id === finding.id && f.evidence === finding.evidence)) {
        resolvedFindings.push(finding);
      }
    }

    const riskScoreChange = current.riskScore - previous.riskScore;

    return {
      newFindings,
      resolvedFindings,
      riskScoreChange
    };
  }

  /**
   * Get risk assessment explanation
   */
  public explainRiskScore(scanResult: ScanResult): string {
    const { riskScore, riskLevel, findings, summary } = scanResult;
    const trustAssessment = getTrustAssessment(scanResult.extensionInfo);
    const trustSensitivity = this.getTrustedVendorSensitivity();
    const configuredWeights = this.getConfiguredFindingTypeWeights();
    const cveFindings = findings.filter(f => this.getFindingType(f) === FindingType.CVE).length;
    const vulnerabilityFindings = findings.filter(f => this.getFindingType(f) === FindingType.VULNERABILITY).length;
    const vulnerabilityExposure = cveFindings + vulnerabilityFindings;
    const privilegeFindings = findings.filter(f => this.getFindingType(f) === FindingType.OVER_PRIVILEGED).length;
    const reputationFindings = findings.filter(f => this.getFindingType(f) === FindingType.REPUTATION).length;
    const behavioralFindings = findings.filter(f => this.getFindingType(f) === FindingType.BEHAVIORAL).length;
    const hasCveOrHighRiskBehavioral = findings.some(finding =>
      this.getFindingType(finding) === FindingType.CVE
      || (this.getFindingType(finding) === FindingType.BEHAVIORAL
        && (finding.severity === Severity.HIGH || finding.severity === Severity.CRITICAL))
    );

    const trustedVendorFactor = trustSensitivity === 'strict'
      ? 0.85
      : trustSensitivity === 'lenient'
        ? 0.6
        : 0.7;

    const additionalTrustFactor = trustSensitivity === 'strict'
      ? 0.9
      : trustSensitivity === 'lenient'
        ? 0.6
        : 0.7;

    const typeContributionEntries = scanResult.riskBreakdown
      ? [
        { name: 'CVE', value: scanResult.riskBreakdown.typeContributions.cve },
        { name: 'Vulnerability', value: scanResult.riskBreakdown.typeContributions.vulnerability },
        { name: 'Over-Privileged', value: scanResult.riskBreakdown.typeContributions.overPrivileged },
        { name: 'Behavioral', value: scanResult.riskBreakdown.typeContributions.behavioral },
        { name: 'Reputation', value: scanResult.riskBreakdown.typeContributions.reputation }
      ].sort((left, right) => right.value - left.value)
      : [];
    
    let explanation = `Risk Level: ${riskLevel.toUpperCase()} (Score: ${riskScore}/100)\n\n`;

    explanation += 'Risk Thresholds:\n';
    explanation += '  - SAFE: 0-19\n';
    explanation += '  - LOW: 20-39\n';
    explanation += '  - MEDIUM: 40-59\n';
    explanation += '  - HIGH: 60-79\n';
    explanation += '  - CRITICAL: 80-100\n\n';

    explanation += 'Score Model Summary:\n';
    explanation += '  - Score combines finding severity, confidence, and risk type, then applies extension context and category effects\n';
    explanation += `  - Type weights: CVE x${configuredWeights[FindingType.CVE]}, Vulnerability x${configuredWeights[FindingType.VULNERABILITY]}, Over-Privileged x${configuredWeights[FindingType.OVER_PRIVILEGED]}, Reputation x${configuredWeights[FindingType.REPUTATION]}, Behavioral x${configuredWeights[FindingType.BEHAVIORAL]}\n`;
    explanation += '  - Final score is normalized to 0-100 for prioritization\n\n';

    explanation += 'Vendor/Trust Context:\n';
    explanation += `  - Built-in VS Code extension: ${scanResult.extensionInfo.isBuiltin ? 'Yes (x0.5 built-in factor applied)' : 'No'}\n`;
    explanation += `  - Trusted profile: ${trustAssessment.trusted ? 'Yes' : 'No'}\n`;
    explanation += `  - Classification: ${trustAssessment.reason}\n`;
    if (trustAssessment.trusted) {
      explanation += `  - Trusted vendor sensitivity (${trustSensitivity}) factor: x${trustedVendorFactor}\n`;
      if (!hasCveOrHighRiskBehavioral) {
        explanation += `  - Additional trusted factor (no CVE/high-risk behavioral findings): x${additionalTrustFactor}\n`;
      } else {
        explanation += '  - Additional trusted factor skipped due CVE or high-risk behavioral findings\n';
      }
    }

    if (trustAssessment.trusted && (riskLevel === RiskLevel.HIGH || riskLevel === RiskLevel.CRITICAL)) {
      explanation += '  - Note: Trusted/built-in status lowers score but does not override serious findings\n';
    }

    explanation += '\n';
    
    explanation += `Total Findings: ${summary.totalFindings}\n`;
    if (summary.criticalFindings > 0) {
      explanation += `  - Critical: ${summary.criticalFindings}\n`;
    }
    if (summary.highFindings > 0) {
      explanation += `  - High: ${summary.highFindings}\n`;
    }
    if (summary.mediumFindings > 0) {
      explanation += `  - Medium: ${summary.mediumFindings}\n`;
    }
    if (summary.lowFindings > 0) {
      explanation += `  - Low: ${summary.lowFindings}\n`;
    }

    explanation += '\nFinding Types:\n';
    explanation += `  - CVEs: ${cveFindings}\n`;
    explanation += `  - Vulnerability Exposure (CVE + Vulnerability): ${vulnerabilityExposure}\n`;
    explanation += `  - Non-CVE Vulnerabilities: ${vulnerabilityFindings}\n`;
    explanation += `  - Over-privileged: ${privilegeFindings}\n`;
    explanation += `  - Community Reputation Signals: ${reputationFindings}\n`;
    explanation += `  - Behavioral Patterns: ${behavioralFindings}\n`;

    if (scanResult.riskBreakdown) {
      explanation += '\nScore Breakdown:\n';
      explanation += `  - Weighted findings sum: ${scanResult.riskBreakdown.weightedFindingScore}\n`;
      explanation += `  - CVE weighted contribution: ${scanResult.riskBreakdown.typeContributions.cve}\n`;
      explanation += `  - Vulnerability weighted contribution: ${scanResult.riskBreakdown.typeContributions.vulnerability}\n`;
      explanation += `  - Over-privileged weighted contribution: ${scanResult.riskBreakdown.typeContributions.overPrivileged}\n`;
      explanation += `  - Behavioral weighted contribution: ${scanResult.riskBreakdown.typeContributions.behavioral}\n`;
      explanation += `  - Reputation weighted contribution: ${scanResult.riskBreakdown.typeContributions.reputation}\n`;
      explanation += `  - Characteristics multiplier: x${scanResult.riskBreakdown.characteristicsMultiplier}\n`;
      explanation += `  - Category bonus: +${scanResult.riskBreakdown.categoryBonus}\n`;
      explanation += `  - Raw score before clamp: ${scanResult.riskBreakdown.preNormalizationScore}\n`;

      if (typeContributionEntries.length > 0) {
        explanation += '  - Top score drivers: '
          + typeContributionEntries
            .filter(entry => entry.value > 0)
            .slice(0, 3)
            .map(entry => `${entry.name} (${entry.value})`)
            .join(', ')
          + '\n';
      }
    }

    explanation += '\nKey Risk Factors:\n';
    
    // Identify top risk factors
    const topFindings = findings
      .filter(f => f.severity === Severity.CRITICAL || f.severity === Severity.HIGH)
      .slice(0, 5);

    for (const finding of topFindings) {
      explanation += `  - ${finding.title} (${finding.severity})\n`;
    }

    // Provide recommendations
    if (riskLevel === RiskLevel.CRITICAL || riskLevel === RiskLevel.HIGH) {
      explanation += '\n⚠️ RECOMMENDATION: Consider disabling or removing this extension.\n';
    } else if (riskLevel === RiskLevel.MEDIUM) {
      explanation += '\n⚠️ RECOMMENDATION: Review findings and monitor this extension closely.\n';
    } else if (riskLevel === RiskLevel.LOW) {
      explanation += '\n✓ RECOMMENDATION: This extension appears relatively safe, but review findings.\n';
    } else {
      explanation += '\n✓ RECOMMENDATION: This extension appears safe for use.\n';
    }

    return explanation;
  }

  /**
   * Get prioritized list of recommended actions
   */
  public getRecommendedActions(scanResult: ScanResult): string[] {
    const actions: string[] = [];
    const { riskLevel, findings } = scanResult;

    if (riskLevel === RiskLevel.CRITICAL) {
      actions.push('🔴 IMMEDIATE ACTION: Disable this extension immediately');
      actions.push('Investigate all critical and high-severity findings');
      actions.push('Consider blocking this extension in security policies');
    } else if (riskLevel === RiskLevel.HIGH) {
      actions.push('🟠 HIGH PRIORITY: Review this extension carefully');
      actions.push('Monitor runtime behavior');
      actions.push('Consider alternative extensions with better security posture');
    } else if (riskLevel === RiskLevel.MEDIUM) {
      actions.push('🟡 MEDIUM PRIORITY: Review findings and assess necessity');
      actions.push('Enable runtime monitoring');
      actions.push('Verify extension source and publisher reputation');
    }

    // Category-specific actions
    const categories = new Set(findings.map(f => f.category));
    
    if (categories.has(FindingCategory.CREDENTIAL_ACCESS)) {
      actions.push('Review credential access patterns and verify necessity');
    }
    
    if (categories.has(FindingCategory.NETWORK_ACTIVITY)) {
      actions.push('Monitor network traffic from this extension');
    }
    
    if (categories.has(FindingCategory.CODE_EXECUTION)) {
      actions.push('Review command execution usage and input validation');
    }
    
    if (categories.has(FindingCategory.AI_INTEGRATION)) {
      actions.push('Verify data transmission to AI services complies with policies');
    }

    return actions;
  }
}
