import { ExtensionInfo, SecurityFinding, RiskLevel, Severity, ScanResult, ScanSummary, FindingCategory } from '../types';

/**
 * Service for analyzing security findings and calculating risk scores
 */
export class RiskAnalyzerService {
  /**
   * Calculate comprehensive risk score for an extension
   */
  public calculateRiskScore(extensionInfo: ExtensionInfo, findings: SecurityFinding[]): number {
    let riskScore = 0;

    // Base score based on findings severity
    for (const finding of findings) {
      riskScore += this.getSeverityScore(finding.severity) * finding.confidence;
    }

    // Apply multipliers based on extension characteristics
    riskScore *= this.getExtensionCharacteristicsMultiplier(extensionInfo);

    // Apply category-based risk adjustments
    riskScore += this.getCategoryRiskBonus(findings);

    // Normalize to 0-100 scale
    riskScore = Math.min(100, Math.max(0, riskScore));

    return Math.round(riskScore);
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
  private getExtensionCharacteristicsMultiplier(extensionInfo: ExtensionInfo): number {
    let multiplier = 1.0;

    // Built-in extensions get trust bonus
    if (extensionInfo.isBuiltin) {
      multiplier *= 0.5;
    }

    // Check publisher reputation
    const trustedPublishers = ['microsoft', 'redhat', 'ms-vscode', 'ms-python', 'github'];
    if (trustedPublishers.some(tp => extensionInfo.publisher.toLowerCase().includes(tp))) {
      multiplier *= 0.7;
    }

    // Check if extension is very new (might be higher risk)
    // This would require installation date tracking

    // Check version (0.x versions might be less stable)
    if (extensionInfo.version.startsWith('0.')) {
      multiplier *= 1.2;
    }

    return multiplier;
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
    const riskScore = this.calculateRiskScore(extensionInfo, findings);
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
      summary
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
    
    let explanation = `Risk Level: ${riskLevel.toUpperCase()} (Score: ${riskScore}/100)\n\n`;
    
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
