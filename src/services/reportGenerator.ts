import * as vscode from 'vscode';
import * as fs from 'fs';
import * as path from 'path';
import { AuditReport, ExtensionInfo, FindingCategory, FindingType, RiskLevel, SecurityFinding, ScanResult, ScanTrendSummary } from '../types';
import { countFindingsByType, resolveFindingType } from '../utils/findingType';
import { getTrustAssessment, TrustAssessment } from '../utils/trustProfiles';

export interface ExtensionReportContext {
  trustAssessment?: TrustAssessment;
  explanation?: string;
  actions?: string[];
  policyRecommendation?: string;
}

interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

interface CveDetailRow {
  cveId: string;
  source: 'OSV' | 'NVD';
  nvdCorroborated: boolean;
  severity: string;
  title: string;
  description: string;
  evidence: string;
  recommendation: string;
}

interface OverPrivilegedDetailRow {
  severity: string;
  title: string;
  description: string;
  evidence: string;
  recommendation: string;
}

interface ExtensionCveDetailRow extends CveDetailRow {
  extensionName: string;
  extensionId: string;
}

interface ExtensionOverPrivilegedDetailRow extends OverPrivilegedDetailRow {
  extensionName: string;
  extensionId: string;
}

interface GenericFindingDetailRow {
  severity: string;
  title: string;
  description: string;
  evidence: string;
  recommendation: string;
}

interface ExtensionGenericFindingDetailRow extends GenericFindingDetailRow {
  extensionName: string;
  extensionId: string;
}

interface ExtensionFindingCountRow {
  extensionName: string;
  extensionId: string;
  count: number;
}

interface FindingTypeSeverityCounts {
  cve: SeverityCounts;
  vulnerability: SeverityCounts;
  overPrivileged: SeverityCounts;
  reputation: SeverityCounts;
  behavioral: SeverityCounts;
}

/**
 * Service for generating security audit reports
 */
export class ReportGeneratorService {
  /**
   * Generate comprehensive audit report
   */
  public generateAuditReport(scanResults: ScanResult[], trend?: ScanTrendSummary): AuditReport {
    const riskDistribution = new Map<RiskLevel, number>();
    const allFindings: SecurityFinding[] = [];
    
    // Initialize risk distribution
    Object.values(RiskLevel).forEach(level => {
      riskDistribution.set(level, 0);
    });

    // Aggregate data
    for (const result of scanResults) {
      const count = riskDistribution.get(result.riskLevel) || 0;
      riskDistribution.set(result.riskLevel, count + 1);
      allFindings.push(...result.findings);
    }

    // Sort extensions by risk score
    const sortedResults = [...scanResults]
      .sort((a, b) => b.riskScore - a.riskScore);

    const topRisks = sortedResults
      .slice(0, 10)
      .map(r => r.extensionInfo);

    const recommendations = this.generateRecommendations(scanResults);

    return {
      generatedAt: new Date(),
      totalExtensions: scanResults.length,
      scannedExtensions: scanResults.length,
      riskDistribution,
      topRisks,
      findings: allFindings,
      recommendations,
      scanResults: [...scanResults],
      trend
    };
  }

  /**
   * Generate recommendations based on scan results
   */
  private generateRecommendations(scanResults: ScanResult[]): string[] {
    const recommendations: string[] = [];

    const criticalCount = scanResults.filter(r => r.riskLevel === RiskLevel.CRITICAL).length;
    const highCount = scanResults.filter(r => r.riskLevel === RiskLevel.HIGH).length;

    if (criticalCount > 0) {
      recommendations.push(`⚠️ ${criticalCount} critical-risk extension(s) detected - immediate action required`);
      recommendations.push('Review and disable critical-risk extensions immediately');
    }

    if (highCount > 0) {
      recommendations.push(`⚠️ ${highCount} high-risk extension(s) detected`);
      recommendations.push('Evaluate necessity of high-risk extensions');
    }

    // Check for common issues
    const extensionsWithNetworkActivity = scanResults.filter(r => 
      r.findings.some(f => f.category === 'network-activity')
    ).length;

    if (extensionsWithNetworkActivity > scanResults.length * 0.3) {
      recommendations.push('High percentage of extensions with network activity - review data transmission');
    }

    // Generic recommendations
    recommendations.push('Enable automatic scanning to continuously monitor extensions');
    recommendations.push('Implement extension allowlist/blocklist policies');
    recommendations.push('Review extension permissions regularly');

    return recommendations;
  }

  /**
   * Export report to JSON
   */
  public async exportToJSON(report: AuditReport): Promise<string> {
    const severityCounts = this.getSeverityCounts(report.findings);
    const cveRows = this.collectReportCveRows(report);
    const overPrivilegedRows = this.collectReportOverPrivilegedRows(report);
    const vulnerabilityRows = this.collectReportGenericFindingRows(report, FindingType.VULNERABILITY);
    const behavioralRows = this.collectReportGenericFindingRows(report, FindingType.BEHAVIORAL);
    const reputationRows = this.collectReportGenericFindingRows(report, FindingType.REPUTATION);
    const cveSeverityCounts = this.getSeverityCountsFromRows(cveRows);
    const overPrivilegedSeverityCounts = this.getSeverityCountsFromRows(overPrivilegedRows);
    const detailedTypeFilter = this.getDetailedFindingTypeFilter();
    const detailedFindings = this.filterFindingsByDetailedType(report.findings, detailedTypeFilter).map(finding => ({
      ...finding,
      resolvedFindingType: this.findingTypeLabel(resolveFindingType(finding))
    }));

    const cveRowsDetailed = this.filterCveRowsByDetailedType(cveRows, detailedTypeFilter);
    const overPrivilegedRowsDetailed = this.filterOverPrivilegedRowsByDetailedType(overPrivilegedRows, detailedTypeFilter);

    const cveRegistry = cveRowsDetailed.map(row => ({
      cveId: row.cveId,
      findingType: this.findingTypeLabel(FindingType.CVE),
      extensionName: row.extensionName,
      extensionId: row.extensionId,
      source: row.source,
      nvdCorroborated: row.nvdCorroborated,
      severity: row.severity,
      title: row.title,
      explanation: row.description,
      evidence: row.evidence,
      recommendation: row.recommendation,
      advisoryUrl: this.cveReferenceUrl(row.cveId, row.source)
    }));
    const overPrivilegedRegistry = overPrivilegedRowsDetailed.map(row => ({
      findingType: this.findingTypeLabel(FindingType.OVER_PRIVILEGED),
      extensionName: row.extensionName,
      extensionId: row.extensionId,
      severity: row.severity,
      title: row.title,
      explanation: row.description,
      evidence: row.evidence,
      recommendation: row.recommendation
    }));

    const mapGenericRows = (rows: ExtensionGenericFindingDetailRow[], typeLabel: string) => rows.map(row => ({
      findingType: typeLabel,
      extensionName: row.extensionName,
      extensionId: row.extensionId,
      severity: row.severity,
      title: row.title,
      explanation: row.description,
      evidence: row.evidence,
      recommendation: row.recommendation
    }));

    const vulnerabilityRegistry = mapGenericRows(vulnerabilityRows, this.findingTypeLabel(FindingType.VULNERABILITY));
    const behavioralRegistry = mapGenericRows(behavioralRows, this.findingTypeLabel(FindingType.BEHAVIORAL));
    const reputationRegistry = mapGenericRows(reputationRows, this.findingTypeLabel(FindingType.REPUTATION));

    const aiRows = this.collectAiServiceFindingsFromReport(report);
    const aiServiceUsage = {
      detected: aiRows.length > 0,
      totalFindings: aiRows.length,
      extensions: [...new Set(aiRows.map(r => r.extensionId))].map(id => {
        const matches = aiRows.filter(r => r.extensionId === id);
        return {
          extensionName: matches[0].extensionName,
          extensionId: id,
          findings: matches.map(m => ({
            severity: m.finding.severity,
            title: m.finding.title,
            description: m.finding.description,
            evidence: m.finding.evidence
          }))
        };
      })
    };

    // Convert Map to object for JSON serialization
    const reportData = {
      ...report,
      riskDistribution: Object.fromEntries(report.riskDistribution),
      severityCounts,
      cveSeverityCounts,
      overPrivilegedSeverityCounts,
      detailedFindingTypeFilter: this.formatDetailedFindingTypeFilter(detailedTypeFilter),
      detailedFindings,
      cveRegistry,
      overPrivilegedRegistry,
      vulnerabilityRegistry,
      behavioralRegistry,
      reputationRegistry,
      aiServiceUsage
    };

    return JSON.stringify(reportData, null, 2);
  }

  /**
   * Export report to Markdown
   */
  public async exportToMarkdown(report: AuditReport): Promise<string> {
    const typeCounts = countFindingsByType(report.findings);
    const findingSeverityCounts = this.getSeverityCounts(report.findings);
    const cveRows = this.collectReportCveRows(report);
    const overPrivilegedRows = this.collectReportOverPrivilegedRows(report);
    const vulnerabilityRows = this.collectReportGenericFindingRows(report, FindingType.VULNERABILITY);
    const behavioralRows = this.collectReportGenericFindingRows(report, FindingType.BEHAVIORAL);
    const reputationRows = this.collectReportGenericFindingRows(report, FindingType.REPUTATION);
    const detailedTypeFilter = this.getDetailedFindingTypeFilter();
    const cveRowsDetailed = this.filterCveRowsByDetailedType(cveRows, detailedTypeFilter);
    const overPrivilegedRowsDetailed = this.filterOverPrivilegedRowsByDetailedType(overPrivilegedRows, detailedTypeFilter);
    const cveSeverityCounts = this.getSeverityCountsFromRows(cveRows);
    const overPrivilegedSeverityCounts = this.getSeverityCountsFromRows(overPrivilegedRows);
    const cveByExtension = this.summarizeRowsByExtension(cveRows);
    const overPrivilegedByExtension = this.summarizeRowsByExtension(overPrivilegedRows);

    let md = '# VSCode Security Audit Report\n\n';
    md += `**Generated:** ${report.generatedAt.toLocaleString()}\n\n`;
    md += `**Total Extensions:** ${report.totalExtensions}\n`;
    md += `**Scanned Extensions:** ${report.scannedExtensions}\n`;
    md += `**Detailed Findings Filter:** ${this.formatDetailedFindingTypeFilter(detailedTypeFilter)}\n\n`;

    md += '## Extension Risk Level Distribution\n\n';
    md += '| Risk Level | Count |\n';
    md += '|---|---:|\n';
    for (const [level, count] of report.riskDistribution.entries()) {
      md += `| ${this.markdownSeverityLabel(level)} | ${count} |\n`;
    }
    md += '\n';

    md += '## Critical and High Comparison\n\n';
    md += '| Metric | Critical | High |\n';
    md += '|---|---:|---:|\n';
    md += `| Extensions (risk level) | ${report.riskDistribution.get(RiskLevel.CRITICAL) || 0} | ${report.riskDistribution.get(RiskLevel.HIGH) || 0} |\n`;
    md += `| Findings (severity) | ${findingSeverityCounts.critical} | ${findingSeverityCounts.high} |\n\n`;

    md += '## Finding Severity Breakdown (All Findings)\n\n';
    md += '| Severity | Count |\n';
    md += '|---|---:|\n';
    md += `| ${this.markdownSeverityLabel('critical')} | ${findingSeverityCounts.critical} |\n`;
    md += `| ${this.markdownSeverityLabel('high')} | ${findingSeverityCounts.high} |\n`;
    md += `| ${this.markdownSeverityLabel('medium')} | ${findingSeverityCounts.medium} |\n`;
    md += `| ${this.markdownSeverityLabel('low')} | ${findingSeverityCounts.low} |\n`;
    md += `| ${this.markdownSeverityLabel('info')} | ${findingSeverityCounts.info} |\n\n`;

    md += '## CVE Severity Breakdown\n\n';
    md += '| Severity | Count |\n';
    md += '|---|---:|\n';
    md += `| ${this.markdownSeverityLabel('critical')} | ${cveSeverityCounts.critical} |\n`;
    md += `| ${this.markdownSeverityLabel('high')} | ${cveSeverityCounts.high} |\n`;
    md += `| ${this.markdownSeverityLabel('medium')} | ${cveSeverityCounts.medium} |\n`;
    md += `| ${this.markdownSeverityLabel('low')} | ${cveSeverityCounts.low} |\n`;
    md += `| ${this.markdownSeverityLabel('info')} | ${cveSeverityCounts.info} |\n\n`;

    md += '## CVE Findings by Extension\n\n';
    if (cveByExtension.length === 0) {
      md += '- No CVE findings were mapped to scanned extensions.\n\n';
    } else {
      md += '| Extension | Extension ID | CVE Findings |\n';
      md += '|---|---|---:|\n';
      for (const row of cveByExtension) {
        md += `| ${this.markdownCell(row.extensionName)} | ${this.markdownCell(row.extensionId)} | ${row.count} |\n`;
      }
      md += '\n';
    }

    md += '## Over-Privileged Severity Breakdown\n\n';
    md += '| Severity | Count |\n';
    md += '|---|---:|\n';
    md += `| ${this.markdownSeverityLabel('critical')} | ${overPrivilegedSeverityCounts.critical} |\n`;
    md += `| ${this.markdownSeverityLabel('high')} | ${overPrivilegedSeverityCounts.high} |\n`;
    md += `| ${this.markdownSeverityLabel('medium')} | ${overPrivilegedSeverityCounts.medium} |\n`;
    md += `| ${this.markdownSeverityLabel('low')} | ${overPrivilegedSeverityCounts.low} |\n`;
    md += `| ${this.markdownSeverityLabel('info')} | ${overPrivilegedSeverityCounts.info} |\n\n`;

    md += '## Over-Privileged Findings by Extension\n\n';
    if (overPrivilegedByExtension.length === 0) {
      md += '- No over-privileged findings were mapped to scanned extensions.\n\n';
    } else {
      md += '| Extension | Extension ID | Over-Privileged Findings |\n';
      md += '|---|---|---:|\n';
      for (const row of overPrivilegedByExtension) {
        md += `| ${this.markdownCell(row.extensionName)} | ${this.markdownCell(row.extensionId)} | ${row.count} |\n`;
      }
      md += '\n';
    }

    md += '## Finding Type Summary\n\n';
    md += '| Type | Count |\n';
    md += '|---|---:|\n';
    md += `| CVE | ${typeCounts.cve} |\n`;
    md += `| Non-CVE Vulnerability | ${typeCounts.vulnerability} |\n`;
    md += `| Over-Privileged | ${typeCounts.overPrivileged} |\n`;
    md += `| Reputation | ${typeCounts.reputation} |\n`;
    md += `| Behavioral | ${typeCounts.behavioral} |\n\n`;

    const aiReportRows = this.collectAiServiceFindingsFromReport(report);
    md += '## AI Service Usage\n\n';
    if (aiReportRows.length === 0) {
      md += '- No AI service integrations were detected.\n\n';
    } else {
      const aiExtIds = [...new Set(aiReportRows.map(r => r.extensionId))];
      md += `**${aiReportRows.length}** AI-related finding(s) detected across **${aiExtIds.length}** extension(s).\n\n`;
      md += '| Extension | Extension ID | Finding | Severity | Evidence |\n';
      md += '|---|---|---|---|---|\n';
      for (const row of aiReportRows) {
        md += `| ${this.markdownCell(row.extensionName)} | ${this.markdownCell(row.extensionId)} | ${this.markdownCell(row.finding.title)} | ${this.markdownSeverityLabel(row.finding.severity)} | ${this.markdownCell(row.finding.evidence)} |\n`;
      }
      md += '\n';
    }

    md += '## Since Last Scan\n\n';
    if (report.trend?.hasBaseline) {
      md += `- Previous scan: ${report.trend.previousScannedAt}\n`;
      md += `- Current scan: ${report.trend.currentScannedAt}\n`;
      md += `- Risk movement: ${report.trend.movedToHigherRisk} higher, ${report.trend.movedToLowerRisk} lower, ${report.trend.unchangedRisk} unchanged\n`;
      md += `- Population change: ${report.trend.newlyObserved} newly observed, ${report.trend.noLongerObserved} no longer observed\n`;
      md += `- Distribution delta: Critical ${report.trend.riskDistributionDelta.critical >= 0 ? '+' : ''}${report.trend.riskDistributionDelta.critical}, High ${report.trend.riskDistributionDelta.high >= 0 ? '+' : ''}${report.trend.riskDistributionDelta.high}, Medium ${report.trend.riskDistributionDelta.medium >= 0 ? '+' : ''}${report.trend.riskDistributionDelta.medium}, Low ${report.trend.riskDistributionDelta.low >= 0 ? '+' : ''}${report.trend.riskDistributionDelta.low}, Safe ${report.trend.riskDistributionDelta.safe >= 0 ? '+' : ''}${report.trend.riskDistributionDelta.safe}\n\n`;
    } else {
      md += '- No prior scan baseline is available yet.\n\n';
    }

    md += '## Top Risk Extensions\n\n';
    md += '| # | Extension | Publisher | Risk Score | Risk Level | Findings | Critical | High | Medium |\n';
    md += '|---:|---|---|---:|---|---:|---:|---:|---:|\n';
    for (let i = 0; i < Math.min(10, report.topRisks.length); i++) {
      const ext = report.topRisks[i];
      const findings = ext.findings || [];
      md += `| ${i + 1} | ${this.markdownCell(ext.displayName)} | ${this.markdownCell(ext.publisher)} | ${ext.riskScore || 0} | ${this.markdownCell((ext.riskLevel || 'unknown').toUpperCase())} | ${findings.length} | ${findings.filter(f => f.severity === 'critical').length} | ${findings.filter(f => f.severity === 'high').length} | ${findings.filter(f => f.severity === 'medium').length} |\n`;
    }
    md += '\n';

    md += '## CVE Register (with Source and Explanation)\n\n';
    if (!detailedTypeFilter.has(FindingType.CVE)) {
      md += this.detailedTypeFilteredMarkdownMessage(FindingType.CVE);
    } else if (cveRowsDetailed.length === 0) {
      md += '- No CVE findings were detected.\n\n';
    } else {
      md += '| CVE | Source | Type | Severity | Extension | Extension ID | Explanation | Advisory |\n';
      md += '|---|---|---|---|---|---|---|---|\n';
      for (const row of cveRowsDetailed) {
        const dualSource = row.nvdCorroborated;
        const sourceLabel = this.cveSourceLabel(row.source, dualSource);
        const advisoryLinks = this.cveAdvisoryMarkdown(row.cveId, row.source, dualSource);
        md += `| ${this.markdownCell(row.cveId)} | ${this.markdownCell(sourceLabel)} | ${this.markdownCell(this.findingTypeLabel(FindingType.CVE))} | ${this.markdownSeverityLabel(row.severity)} | ${this.markdownCell(row.extensionName)} | ${this.markdownCell(row.extensionId)} | ${this.markdownCell(row.description)} | ${advisoryLinks} |\n`;
      }
      md += '\n';
    }

    md += '## Over-Privileged Findings\n\n';
    if (!detailedTypeFilter.has(FindingType.OVER_PRIVILEGED)) {
      md += this.detailedTypeFilteredMarkdownMessage(FindingType.OVER_PRIVILEGED);
    } else if (overPrivilegedRowsDetailed.length === 0) {
      md += '- No over-privileged findings were detected.\n\n';
    } else {
      md += '| Severity | Type | Extension | Extension ID | Finding | Explanation | Recommendation |\n';
      md += '|---|---|---|---|---|---|---|\n';
      for (const row of overPrivilegedRowsDetailed) {
        md += `| ${this.markdownSeverityLabel(row.severity)} | ${this.markdownCell(this.findingTypeLabel(FindingType.OVER_PRIVILEGED))} | ${this.markdownCell(row.extensionName)} | ${this.markdownCell(row.extensionId)} | ${this.markdownCell(row.title)} | ${this.markdownCell(row.description)} | ${this.markdownCell(row.recommendation)} |\n`;
      }
      md += '\n';
    }

    md += '## Vulnerability Findings (Non-CVE)\n\n';
    if (!detailedTypeFilter.has(FindingType.VULNERABILITY)) {
      md += this.detailedTypeFilteredMarkdownMessage(FindingType.VULNERABILITY);
    } else if (vulnerabilityRows.length === 0) {
      md += '- No non-CVE vulnerability findings were detected.\n\n';
    } else {
      const vulnerabilityRowsDetailed = this.filterGenericRowsByDetailedType(vulnerabilityRows, detailedTypeFilter, FindingType.VULNERABILITY);
      md += '| Severity | Extension | Extension ID | Finding | Explanation | Recommendation |\n';
      md += '|---|---|---|---|---|---|\n';
      for (const row of vulnerabilityRowsDetailed) {
        md += `| ${this.markdownSeverityLabel(row.severity)} | ${this.markdownCell(row.extensionName)} | ${this.markdownCell(row.extensionId)} | ${this.markdownCell(row.title)} | ${this.markdownCell(row.description)} | ${this.markdownCell(row.recommendation)} |\n`;
      }
      md += '\n';
    }

    md += '## Behavioral Findings\n\n';
    if (!detailedTypeFilter.has(FindingType.BEHAVIORAL)) {
      md += this.detailedTypeFilteredMarkdownMessage(FindingType.BEHAVIORAL);
    } else if (behavioralRows.length === 0) {
      md += '- No behavioral findings were detected.\n\n';
    } else {
      const behavioralRowsDetailed = this.filterGenericRowsByDetailedType(behavioralRows, detailedTypeFilter, FindingType.BEHAVIORAL);
      md += '| Severity | Extension | Extension ID | Finding | Explanation | Recommendation |\n';
      md += '|---|---|---|---|---|---|\n';
      for (const row of behavioralRowsDetailed) {
        md += `| ${this.markdownSeverityLabel(row.severity)} | ${this.markdownCell(row.extensionName)} | ${this.markdownCell(row.extensionId)} | ${this.markdownCell(row.title)} | ${this.markdownCell(row.description)} | ${this.markdownCell(row.recommendation)} |\n`;
      }
      md += '\n';
    }

    md += '## Reputation Findings\n\n';
    if (!detailedTypeFilter.has(FindingType.REPUTATION)) {
      md += this.detailedTypeFilteredMarkdownMessage(FindingType.REPUTATION);
    } else if (reputationRows.length === 0) {
      md += '- No reputation findings were detected.\n\n';
    } else {
      const reputationRowsDetailed = this.filterGenericRowsByDetailedType(reputationRows, detailedTypeFilter, FindingType.REPUTATION);
      md += '| Severity | Extension | Extension ID | Finding | Explanation | Recommendation |\n';
      md += '|---|---|---|---|---|---|\n';
      for (const row of reputationRowsDetailed) {
        md += `| ${this.markdownSeverityLabel(row.severity)} | ${this.markdownCell(row.extensionName)} | ${this.markdownCell(row.extensionId)} | ${this.markdownCell(row.title)} | ${this.markdownCell(row.description)} | ${this.markdownCell(row.recommendation)} |\n`;
      }
      md += '\n';
    }

    md += '## Recommendations\n\n';
    for (const rec of report.recommendations) {
      md += `- ${rec}\n`;
    }

    md += '\n## Summary Statistics\n\n';
    md += `- **Total Findings:** ${report.findings.length}\n`;
    md += `- **CVE Findings Listed:** ${cveRowsDetailed.length}\n`;
    md += `- **Over-Privileged Findings Listed:** ${overPrivilegedRowsDetailed.length}\n\n`;

    return md;
  }

  /**
   * Generate one-page executive view markdown
   */
  public generateExecutiveViewMarkdown(scanResults: ScanResult[]): string {
    const generatedAt = new Date();
    const totalExtensions = scanResults.length;
    const critical = scanResults.filter(r => r.riskLevel === RiskLevel.CRITICAL).length;
    const high = scanResults.filter(r => r.riskLevel === RiskLevel.HIGH).length;
    const medium = scanResults.filter(r => r.riskLevel === RiskLevel.MEDIUM).length;
    const cveRows = this.collectCveRowsFromScanResults(scanResults);
    const overPrivilegedRows = this.collectOverPrivilegedRowsFromScanResults(scanResults);
    const vulnerabilityRows = this.collectGenericFindingRowsFromScanResults(scanResults, FindingType.VULNERABILITY);
    const behavioralRows = this.collectGenericFindingRowsFromScanResults(scanResults, FindingType.BEHAVIORAL);
    const reputationRows = this.collectGenericFindingRowsFromScanResults(scanResults, FindingType.REPUTATION);
    const detailedTypeFilter = this.getDetailedFindingTypeFilter();
    const cveRowsDetailed = this.filterCveRowsByDetailedType(cveRows, detailedTypeFilter);
    const overPrivilegedRowsDetailed = this.filterOverPrivilegedRowsByDetailedType(overPrivilegedRows, detailedTypeFilter);
    const cveSeverityCounts = this.getSeverityCountsFromRows(cveRows);
    const overPrivilegedSeverityCounts = this.getSeverityCountsFromRows(overPrivilegedRows);
    const findingSeverityCounts = this.getSeverityCounts(scanResults.flatMap(result => result.findings));

    const cveFindings = cveRows.length;

    const updateGaps = scanResults
      .map(result => {
        const marketSignal = result.extensionInfo.communitySignals?.find(signal => signal.source === 'vscode-marketplace');
        return {
          result,
          marketSignal
        };
      })
      .filter(item => item.marketSignal?.updateAvailable);

    const topRisks = [...scanResults]
      .sort((a, b) => b.riskScore - a.riskScore)
      .slice(0, 5);

    const config = vscode.workspace.getConfiguration('securityAuditor');
    const allowList = config.get<string[]>('allowedExtensions') || [];
    const blockList = config.get<string[]>('blockedExtensions') || [];
    const riskThreshold = config.get<string>('riskThreshold', 'medium');
    const trustedVendorSensitivity = config.get<string>('trustedVendorSensitivity', 'normal');
    const enableLiveCveChecks = config.get<boolean>('enableLiveCveChecks', true);
    const enableOnlineReputation = config.get<boolean>('enableOnlineReputation', true);
    const enableGitHubReputation = config.get<boolean>('enableGitHubReputation', true);

    let md = '# BEYLIM VSC Scanner Executive View\n\n';
    md += `**Generated:** ${generatedAt.toLocaleString()}  \n`;
    md += `**Scope:** ${totalExtensions} installed extensions scanned\n`;
    md += `**Detailed Findings Filter:** ${this.formatDetailedFindingTypeFilter(detailedTypeFilter)}\n\n`;

    md += '## Executive Snapshot\n\n';
    md += `- **Critical Risk Extensions:** ${critical}\n`;
    md += `- **High Risk Extensions:** ${high}\n`;
    md += `- **Medium Risk Extensions:** ${medium}\n`;
    md += `- **Known CVE Findings:** ${cveFindings}\n`;
    md += `- **Over-Privileged Findings:** ${overPrivilegedRows.length}\n`;
    md += `- **Extensions Behind Latest Version:** ${updateGaps.length}\n`;
    const aiExecRows = this.collectAiServiceFindingsFromScanResults(scanResults);
    md += `- **AI Service Findings:** ${aiExecRows.length}\n\n`;

    md += '## Critical and High Comparison\n\n';
    md += '| Metric | Critical | High |\n';
    md += '|---|---:|---:|\n';
    md += `| Extensions (risk level) | ${critical} | ${high} |\n`;
    md += `| Findings (severity) | ${findingSeverityCounts.critical} | ${findingSeverityCounts.high} |\n\n`;

    md += '## CVE Severity Breakdown\n\n';
    md += '| Severity | Count |\n';
    md += '|---|---:|\n';
    md += `| ${this.markdownSeverityLabel('critical')} | ${cveSeverityCounts.critical} |\n`;
    md += `| ${this.markdownSeverityLabel('high')} | ${cveSeverityCounts.high} |\n`;
    md += `| ${this.markdownSeverityLabel('medium')} | ${cveSeverityCounts.medium} |\n`;
    md += `| ${this.markdownSeverityLabel('low')} | ${cveSeverityCounts.low} |\n`;
    md += `| ${this.markdownSeverityLabel('info')} | ${cveSeverityCounts.info} |\n\n`;

    md += '## Over-Privileged Severity Breakdown\n\n';
    md += '| Severity | Count |\n';
    md += '|---|---:|\n';
    md += `| ${this.markdownSeverityLabel('critical')} | ${overPrivilegedSeverityCounts.critical} |\n`;
    md += `| ${this.markdownSeverityLabel('high')} | ${overPrivilegedSeverityCounts.high} |\n`;
    md += `| ${this.markdownSeverityLabel('medium')} | ${overPrivilegedSeverityCounts.medium} |\n`;
    md += `| ${this.markdownSeverityLabel('low')} | ${overPrivilegedSeverityCounts.low} |\n`;
    md += `| ${this.markdownSeverityLabel('info')} | ${overPrivilegedSeverityCounts.info} |\n\n`;

    md += '## Policy Posture\n\n';
    md += `- **Risk Threshold Policy:** ${riskThreshold}\n`;
    md += `- **Allowlist Count:** ${allowList.length}\n`;
    md += `- **Blocklist Count:** ${blockList.length}\n`;
    md += `- **Live CVE Intelligence:** ${enableLiveCveChecks ? 'Enabled' : 'Disabled'}\n`;
    md += `- **Marketplace Intelligence:** ${enableOnlineReputation ? 'Enabled' : 'Disabled'}\n`;
    md += `- **GitHub Intelligence:** ${enableGitHubReputation ? 'Enabled' : 'Disabled'}\n`;
    md += `- **Trusted Vendor Sensitivity:** ${trustedVendorSensitivity}\n\n`;

    md += '## Highest-Risk Extensions\n\n';
    md += '| Extension | Publisher | Risk Score | Risk Level | CVEs | Update Gap |\n';
    md += '|---|---|---:|---|---:|---|\n';
    for (const result of topRisks) {
      const cveCount = countFindingsByType(result.findings).cve;
      const marketSignal = result.extensionInfo.communitySignals?.find(signal => signal.source === 'vscode-marketplace');
      const updateGap = marketSignal?.updateAvailable
        ? `${marketSignal.installedVersion || '?'} → ${marketSignal.latestVersion || '?'}`
        : 'No';
      md += `| ${this.markdownCell(result.extensionInfo.displayName)} | ${this.markdownCell(result.extensionInfo.publisher)} | ${result.riskScore}/100 | ${this.markdownCell(result.riskLevel.toUpperCase())} | ${cveCount} | ${this.markdownCell(updateGap)} |\n`;
    }
    md += '\n';

    md += '## CVE Register (Source: OSV or NVD)\n\n';
    if (!detailedTypeFilter.has(FindingType.CVE)) {
      md += this.detailedTypeFilteredMarkdownMessage(FindingType.CVE);
    } else if (cveRowsDetailed.length === 0) {
      md += '- No CVE findings were detected in this scan.\n\n';
    } else {
      md += '| CVE | Source | Type | Severity | Extension | Extension ID | Explanation | Advisory |\n';
      md += '|---|---|---|---|---|---|---|---|\n';
      for (const row of cveRowsDetailed) {
        const dualSource = row.nvdCorroborated;
        const sourceLabel = this.cveSourceLabel(row.source, dualSource);
        const advisoryLinks = this.cveAdvisoryMarkdown(row.cveId, row.source, dualSource);
        md += `| ${this.markdownCell(row.cveId)} | ${this.markdownCell(sourceLabel)} | ${this.markdownCell(this.findingTypeLabel(FindingType.CVE))} | ${this.markdownSeverityLabel(row.severity)} | ${this.markdownCell(row.extensionName)} | ${this.markdownCell(row.extensionId)} | ${this.markdownCell(row.description)} | ${advisoryLinks} |\n`;
      }
      md += '\n';
    }

    md += '## Over-Privileged Findings\n\n';
    if (!detailedTypeFilter.has(FindingType.OVER_PRIVILEGED)) {
      md += this.detailedTypeFilteredMarkdownMessage(FindingType.OVER_PRIVILEGED);
    } else if (overPrivilegedRowsDetailed.length === 0) {
      md += '- No over-privileged findings were detected in this scan.\n\n';
    } else {
      md += '| Severity | Type | Extension | Extension ID | Finding | Explanation |\n';
      md += '|---|---|---|---|---|---|\n';
      for (const row of overPrivilegedRowsDetailed) {
        md += `| ${this.markdownSeverityLabel(row.severity)} | ${this.markdownCell(this.findingTypeLabel(FindingType.OVER_PRIVILEGED))} | ${this.markdownCell(row.extensionName)} | ${this.markdownCell(row.extensionId)} | ${this.markdownCell(row.title)} | ${this.markdownCell(row.description)} |\n`;
      }
      md += '\n';
    }

    md += '## Vulnerability Findings (Non-CVE)\n\n';
    if (!detailedTypeFilter.has(FindingType.VULNERABILITY)) {
      md += this.detailedTypeFilteredMarkdownMessage(FindingType.VULNERABILITY);
    } else if (vulnerabilityRows.length === 0) {
      md += '- No non-CVE vulnerability findings were detected in this scan.\n\n';
    } else {
      const vulnRowsDetailed = this.filterGenericRowsByDetailedType(vulnerabilityRows, detailedTypeFilter, FindingType.VULNERABILITY);
      md += '| Severity | Extension | Extension ID | Finding | Explanation |\n';
      md += '|---|---|---|---|---|\n';
      for (const row of vulnRowsDetailed) {
        md += `| ${this.markdownSeverityLabel(row.severity)} | ${this.markdownCell(row.extensionName)} | ${this.markdownCell(row.extensionId)} | ${this.markdownCell(row.title)} | ${this.markdownCell(row.description)} |\n`;
      }
      md += '\n';
    }

    md += '## Behavioral Findings\n\n';
    if (!detailedTypeFilter.has(FindingType.BEHAVIORAL)) {
      md += this.detailedTypeFilteredMarkdownMessage(FindingType.BEHAVIORAL);
    } else if (behavioralRows.length === 0) {
      md += '- No behavioral findings were detected in this scan.\n\n';
    } else {
      const behavRowsDetailed = this.filterGenericRowsByDetailedType(behavioralRows, detailedTypeFilter, FindingType.BEHAVIORAL);
      md += '| Severity | Extension | Extension ID | Finding | Explanation |\n';
      md += '|---|---|---|---|---|\n';
      for (const row of behavRowsDetailed) {
        md += `| ${this.markdownSeverityLabel(row.severity)} | ${this.markdownCell(row.extensionName)} | ${this.markdownCell(row.extensionId)} | ${this.markdownCell(row.title)} | ${this.markdownCell(row.description)} |\n`;
      }
      md += '\n';
    }

    md += '## Reputation Findings\n\n';
    if (!detailedTypeFilter.has(FindingType.REPUTATION)) {
      md += this.detailedTypeFilteredMarkdownMessage(FindingType.REPUTATION);
    } else if (reputationRows.length === 0) {
      md += '- No reputation findings were detected in this scan.\n\n';
    } else {
      const repRowsDetailed = this.filterGenericRowsByDetailedType(reputationRows, detailedTypeFilter, FindingType.REPUTATION);
      md += '| Severity | Extension | Extension ID | Finding | Explanation |\n';
      md += '|---|---|---|---|---|\n';
      for (const row of repRowsDetailed) {
        md += `| ${this.markdownSeverityLabel(row.severity)} | ${this.markdownCell(row.extensionName)} | ${this.markdownCell(row.extensionId)} | ${this.markdownCell(row.title)} | ${this.markdownCell(row.description)} |\n`;
      }
      md += '\n';
    }

    md += '## AI Service Usage\n\n';
    if (aiExecRows.length === 0) {
      md += '- No AI service integrations were detected.\n\n';
    } else {
      const aiExecExtIds = [...new Set(aiExecRows.map(r => r.extensionId))];
      md += `**${aiExecRows.length}** AI-related finding(s) across **${aiExecExtIds.length}** extension(s).\n\n`;
      md += '| Extension | Extension ID | Finding | Severity |\n';
      md += '|---|---|---|---|\n';
      for (const row of aiExecRows) {
        md += `| ${this.markdownCell(row.extensionName)} | ${this.markdownCell(row.extensionId)} | ${this.markdownCell(row.finding.title)} | ${this.markdownSeverityLabel(row.finding.severity)} |\n`;
      }
      md += '\n';
    }

    md += '## Update Gaps\n\n';
    if (updateGaps.length === 0) {
      md += '- No update gaps detected from Marketplace signals.\n\n';
    } else {
      for (const item of updateGaps.slice(0, 10)) {
        const signal = item.marketSignal;
        md += `- ${item.result.extensionInfo.displayName}: ${signal?.installedVersion || '?'} → ${signal?.latestVersion || '?'}\n`;
      }
      md += '\n';
    }

    md += '## Recommended Actions (Next 7 Days)\n\n';
    if (critical > 0) {
      md += '- **Immediate:** Triage and decide on containment for all Critical-risk extensions.\n';
    }
    if (high > 0) {
      md += '- **Priority:** Review business necessity and mitigation plan for High-risk extensions.\n';
    }
    if (updateGaps.length > 0) {
      md += '- **Hygiene:** Plan controlled updates for extensions behind latest secure versions.\n';
    }
    md += '- **Governance:** Expand allowlist coverage to approved extensions used by development teams.\n';
    md += '- **Monitoring:** Keep live CVE and online intelligence enabled for continuous visibility.\n\n';

    return md;
  }

  /**
   * Export one-page executive summary as HTML
   */
  public async exportExecutiveViewToHTML(scanResults: ScanResult[]): Promise<string> {
    const generatedAt = new Date();
    const totalExtensions = scanResults.length;
    const critical = scanResults.filter(r => r.riskLevel === RiskLevel.CRITICAL).length;
    const high = scanResults.filter(r => r.riskLevel === RiskLevel.HIGH).length;
    const medium = scanResults.filter(r => r.riskLevel === RiskLevel.MEDIUM).length;
    const cveRows = this.collectCveRowsFromScanResults(scanResults);
    const overPrivilegedRows = this.collectOverPrivilegedRowsFromScanResults(scanResults);
    const vulnerabilityRows = this.collectGenericFindingRowsFromScanResults(scanResults, FindingType.VULNERABILITY);
    const behavioralRows = this.collectGenericFindingRowsFromScanResults(scanResults, FindingType.BEHAVIORAL);
    const reputationRows = this.collectGenericFindingRowsFromScanResults(scanResults, FindingType.REPUTATION);
    const detailedTypeFilter = this.getDetailedFindingTypeFilter();
    const cveRowsDetailed = this.filterCveRowsByDetailedType(cveRows, detailedTypeFilter);
    const overPrivilegedRowsDetailed = this.filterOverPrivilegedRowsByDetailedType(overPrivilegedRows, detailedTypeFilter);
    const cveSeverityCounts = this.getSeverityCountsFromRows(cveRows);
    const overPrivilegedSeverityCounts = this.getSeverityCountsFromRows(overPrivilegedRows);
    const cveFindings = cveRows.length;
    const findingSeverityCounts = this.getSeverityCounts(scanResults.flatMap(result => result.findings));
    const aiHtmlExecRows = this.collectAiServiceFindingsFromScanResults(scanResults);

    const topRisks = [...scanResults]
      .sort((a, b) => b.riskScore - a.riskScore)
      .slice(0, 6);

    const updateGaps = scanResults
      .map(result => {
        const marketSignal = result.extensionInfo.communitySignals?.find(signal => signal.source === 'vscode-marketplace');
        return { result, marketSignal };
      })
      .filter(item => item.marketSignal?.updateAvailable)
      .slice(0, 8);

    const config = vscode.workspace.getConfiguration('securityAuditor');
    const allowList = config.get<string[]>('allowedExtensions') || [];
    const blockList = config.get<string[]>('blockedExtensions') || [];

    const topRiskMarkup = topRisks.length > 0
      ? topRisks.map((result, index) => {
        const cveCount = countFindingsByType(result.findings).cve;
        const riskClass = this.toRiskClass(result.riskLevel);
        return `
        <article class="risk-card">
          <div class="risk-rank">${index + 1}</div>
          <div class="risk-main">
            <h3>${this.escapeHtml(result.extensionInfo.displayName)}</h3>
            <div class="risk-meta">${this.escapeHtml(result.extensionInfo.publisher)} | ${this.escapeHtml(result.extensionInfo.id)}</div>
            <div class="risk-pill ${riskClass}">${result.riskLevel.toUpperCase()}</div>
          </div>
          <div class="risk-score">
            <div class="risk-value">${result.riskScore}</div>
            <div class="risk-label">Score</div>
            <div class="risk-cve">CVEs ${cveCount}</div>
          </div>
        </article>`;
      }).join('')
      : '<div class="empty-state">No high-risk extensions found.</div>';

    const updateGapMarkup = updateGaps.length > 0
      ? updateGaps.map(item => `
        <li>
          <strong>${this.escapeHtml(item.result.extensionInfo.displayName)}</strong>
          <span>${this.escapeHtml(item.marketSignal?.installedVersion || '?')} -> ${this.escapeHtml(item.marketSignal?.latestVersion || '?')}</span>
        </li>`).join('')
      : '<li>No update gaps detected from Marketplace signals.</li>';

    const cveSeverityRows = [
      { label: 'Critical', count: cveSeverityCounts.critical, cssClass: 'severity-critical' },
      { label: 'High', count: cveSeverityCounts.high, cssClass: 'severity-high' },
      { label: 'Medium', count: cveSeverityCounts.medium, cssClass: 'severity-medium' },
      { label: 'Low', count: cveSeverityCounts.low, cssClass: 'severity-low' },
      { label: 'Info', count: cveSeverityCounts.info, cssClass: 'severity-info' }
    ].map(row => `
      <tr>
        <td><span class="severity-badge ${row.cssClass}">${this.escapeHtml(row.label.toUpperCase())}</span></td>
        <td>${row.count}</td>
      </tr>`).join('');

    const overPrivilegedSeverityRows = [
      { label: 'Critical', count: overPrivilegedSeverityCounts.critical, cssClass: 'severity-critical' },
      { label: 'High', count: overPrivilegedSeverityCounts.high, cssClass: 'severity-high' },
      { label: 'Medium', count: overPrivilegedSeverityCounts.medium, cssClass: 'severity-medium' },
      { label: 'Low', count: overPrivilegedSeverityCounts.low, cssClass: 'severity-low' },
      { label: 'Info', count: overPrivilegedSeverityCounts.info, cssClass: 'severity-info' }
    ].map(row => `
      <tr>
        <td><span class="severity-badge ${row.cssClass}">${this.escapeHtml(row.label.toUpperCase())}</span></td>
        <td>${row.count}</td>
      </tr>`).join('');

    const cveRegistryMarkup = !detailedTypeFilter.has(FindingType.CVE)
      ? this.detailedTypeFilteredHtmlMessage(FindingType.CVE)
      : cveRowsDetailed.length > 0
      ? `
      <table class="registry-table">
        <thead>
          <tr>
            <th>CVE</th>
            <th>Source</th>
            <th>Type</th>
            <th>Severity</th>
            <th>Extension</th>
            <th>Extension ID</th>
            <th>Explanation</th>
            <th>Advisory</th>
          </tr>
        </thead>
        <tbody>
          ${cveRowsDetailed.map(row => {
            const dualSource = row.nvdCorroborated;
            const sourceLabel = this.cveSourceLabel(row.source, dualSource);
            const advisoryLinks = this.cveAdvisoryHtml(row.cveId, row.source, dualSource);

            return `
            <tr>
              <td>${this.escapeHtml(row.cveId)}</td>
              <td>${this.escapeHtml(sourceLabel)}</td>
              <td>${this.escapeHtml(this.findingTypeLabel(FindingType.CVE))}</td>
              <td>${this.severityBadgeHtml(row.severity)}</td>
              <td>${this.escapeHtml(row.extensionName)}</td>
              <td>${this.escapeHtml(row.extensionId)}</td>
              <td>${this.escapeHtml(row.description)}</td>
              <td>${advisoryLinks}</td>
            </tr>`;
          }).join('')}
        </tbody>
      </table>`
      : '<div class="empty-state">No CVE findings were detected in this scan.</div>';

    const overPrivilegedRegistryMarkup = !detailedTypeFilter.has(FindingType.OVER_PRIVILEGED)
      ? this.detailedTypeFilteredHtmlMessage(FindingType.OVER_PRIVILEGED)
      : overPrivilegedRowsDetailed.length > 0
      ? `
      <table class="registry-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Type</th>
            <th>Extension</th>
            <th>Extension ID</th>
            <th>Finding</th>
            <th>Explanation</th>
          </tr>
        </thead>
        <tbody>
          ${overPrivilegedRowsDetailed.map(row => `
            <tr>
              <td>${this.severityBadgeHtml(row.severity)}</td>
              <td>${this.escapeHtml(this.findingTypeLabel(FindingType.OVER_PRIVILEGED))}</td>
              <td>${this.escapeHtml(row.extensionName)}</td>
              <td>${this.escapeHtml(row.extensionId)}</td>
              <td>${this.escapeHtml(row.title)}</td>
              <td>${this.escapeHtml(row.description)}</td>
            </tr>`).join('')}
        </tbody>
      </table>`
      : '<div class="empty-state">No over-privileged findings were detected in this scan.</div>';

    const vulnerabilityRegistryMarkup = !detailedTypeFilter.has(FindingType.VULNERABILITY)
      ? this.detailedTypeFilteredHtmlMessage(FindingType.VULNERABILITY)
      : vulnerabilityRows.length > 0
      ? `
      <table class="registry-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Extension</th>
            <th>Extension ID</th>
            <th>Finding</th>
            <th>Explanation</th>
          </tr>
        </thead>
        <tbody>
          ${vulnerabilityRows.map(row => `
            <tr>
              <td>${this.severityBadgeHtml(row.severity)}</td>
              <td>${this.escapeHtml(row.extensionName)}</td>
              <td>${this.escapeHtml(row.extensionId)}</td>
              <td>${this.escapeHtml(row.title)}</td>
              <td>${this.escapeHtml(row.description)}</td>
            </tr>`).join('')}
        </tbody>
      </table>`
      : '<div class="empty-state">No non-CVE vulnerability findings were detected in this scan.</div>';

    const behavioralRegistryMarkup = !detailedTypeFilter.has(FindingType.BEHAVIORAL)
      ? this.detailedTypeFilteredHtmlMessage(FindingType.BEHAVIORAL)
      : behavioralRows.length > 0
      ? `
      <table class="registry-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Extension</th>
            <th>Extension ID</th>
            <th>Finding</th>
            <th>Explanation</th>
          </tr>
        </thead>
        <tbody>
          ${behavioralRows.map(row => `
            <tr>
              <td>${this.severityBadgeHtml(row.severity)}</td>
              <td>${this.escapeHtml(row.extensionName)}</td>
              <td>${this.escapeHtml(row.extensionId)}</td>
              <td>${this.escapeHtml(row.title)}</td>
              <td>${this.escapeHtml(row.description)}</td>
            </tr>`).join('')}
        </tbody>
      </table>`
      : '<div class="empty-state">No behavioral findings were detected in this scan.</div>';

    const reputationRegistryMarkup = !detailedTypeFilter.has(FindingType.REPUTATION)
      ? this.detailedTypeFilteredHtmlMessage(FindingType.REPUTATION)
      : reputationRows.length > 0
      ? `
      <table class="registry-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Extension</th>
            <th>Extension ID</th>
            <th>Finding</th>
            <th>Explanation</th>
          </tr>
        </thead>
        <tbody>
          ${reputationRows.map(row => `
            <tr>
              <td>${this.severityBadgeHtml(row.severity)}</td>
              <td>${this.escapeHtml(row.extensionName)}</td>
              <td>${this.escapeHtml(row.extensionId)}</td>
              <td>${this.escapeHtml(row.title)}</td>
              <td>${this.escapeHtml(row.description)}</td>
            </tr>`).join('')}
        </tbody>
      </table>`
      : '<div class="empty-state">No reputation findings were detected in this scan.</div>';

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Executive Security View</title>
  <style>
    :root {
      --ink-900: #10222f;
      --ink-700: #32495a;
      --ink-500: #5c7386;
      --line: #d8e0e8;
      --card: #ffffff;
      --bg-a: #f4f8fc;
      --bg-b: #edf4f7;
      --accent-a: #1f83d6;
      --accent-b: #00a86b;
      --critical: #c93a3a;
      --high: #d97a1a;
      --medium: #b7a120;
      --shadow: 0 10px 28px rgba(16, 34, 47, 0.12);
      --radius-lg: 14px;
      --radius-md: 10px;
      --radius-sm: 8px;
    }

    * { box-sizing: border-box; }

    body {
      margin: 0;
      background:
        radial-gradient(120% 90% at -10% -20%, rgba(31, 131, 214, 0.20), transparent 65%),
        radial-gradient(120% 90% at 110% -10%, rgba(0, 168, 107, 0.16), transparent 60%),
        linear-gradient(170deg, var(--bg-a), var(--bg-b));
      color: var(--ink-900);
      font-family: 'Segoe UI Variable Text', 'Trebuchet MS', 'Verdana', sans-serif;
      line-height: 1.45;
    }

    .shell {
      max-width: 980px;
      margin: 20px auto 36px;
      padding: 0 16px;
      display: grid;
      gap: 14px;
    }

    .hero,
    .panel {
      background: var(--card);
      border: 1px solid var(--line);
      border-radius: var(--radius-lg);
      box-shadow: var(--shadow);
    }

    .hero {
      padding: 18px;
      background: linear-gradient(130deg, rgba(31, 131, 214, 0.14), rgba(0, 168, 107, 0.08), #ffffff 66%);
    }

    .eyebrow {
      margin: 0;
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.1em;
      font-weight: 700;
      color: var(--ink-500);
    }

    h1 {
      margin: 6px 0;
      font-size: 30px;
      line-height: 1.1;
      font-family: 'Bahnschrift', 'Segoe UI Semibold', 'Trebuchet MS', sans-serif;
    }

    .hero-copy {
      margin: 0;
      color: var(--ink-700);
      font-size: 14px;
      max-width: 70ch;
    }

    .hero-chips {
      margin-top: 10px;
      display: flex;
      flex-wrap: wrap;
      gap: 7px;
    }

    .chip {
      border: 1px solid var(--line);
      border-radius: 999px;
      padding: 4px 10px;
      font-size: 12px;
      color: var(--ink-700);
      background: rgba(255, 255, 255, 0.85);
    }

    .metrics {
      padding: 12px;
      display: grid;
      gap: 8px;
      grid-template-columns: repeat(6, minmax(110px, 1fr));
    }

    .metric {
      border: 1px solid var(--line);
      border-radius: var(--radius-md);
      background: linear-gradient(160deg, #ffffff, #f8fcff);
      padding: 10px;
    }

    .metric-value {
      font-size: 26px;
      line-height: 1;
      font-weight: 800;
      font-family: 'Bahnschrift', 'Segoe UI Semibold', 'Trebuchet MS', sans-serif;
    }

    .metric-label {
      margin-top: 4px;
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--ink-500);
      font-weight: 700;
    }

    .critical { color: var(--critical); }
    .high { color: var(--high); }
    .medium { color: var(--medium); }

    .panel {
      padding: 12px;
    }

    .panel-title {
      margin: 0 0 8px;
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--ink-500);
      font-family: 'Bahnschrift', 'Segoe UI Semibold', 'Trebuchet MS', sans-serif;
    }

    .risk-list {
      display: grid;
      gap: 8px;
    }

    .risk-card {
      border: 1px solid var(--line);
      border-radius: var(--radius-md);
      padding: 10px;
      display: grid;
      grid-template-columns: 34px minmax(0, 1fr) 84px;
      gap: 10px;
      background: linear-gradient(160deg, #ffffff, #f7fbfe);
    }

    .risk-rank {
      width: 34px;
      height: 34px;
      border-radius: 50%;
      border: 1px solid var(--line);
      display: grid;
      place-items: center;
      font-weight: 800;
      color: var(--ink-700);
      background: #edf4fb;
      font-family: 'Bahnschrift', 'Segoe UI Semibold', 'Trebuchet MS', sans-serif;
    }

    .risk-main h3 {
      margin: 1px 0 4px;
      font-size: 15px;
      line-height: 1.25;
      overflow-wrap: anywhere;
    }

    .risk-meta {
      color: var(--ink-500);
      font-size: 12px;
      overflow-wrap: anywhere;
    }

    .risk-pill {
      margin-top: 7px;
      display: inline-block;
      border-radius: 999px;
      border: 1px solid currentColor;
      padding: 3px 8px;
      font-size: 11px;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      font-weight: 700;
    }

    .risk-critical { color: var(--critical); }
    .risk-high { color: var(--high); }
    .risk-medium { color: var(--medium); }
    .risk-low { color: #3e8f4a; }
    .risk-safe { color: #2f7f7f; }
    .risk-unknown { color: #6f7f8f; }

    .risk-score {
      border-left: 1px solid var(--line);
      padding-left: 8px;
    }

    .risk-value {
      font-size: 30px;
      line-height: 1;
      font-weight: 800;
      font-family: 'Bahnschrift', 'Segoe UI Semibold', 'Trebuchet MS', sans-serif;
    }

    .risk-label,
    .risk-cve {
      margin-top: 4px;
      font-size: 11px;
      color: var(--ink-500);
      letter-spacing: 0.07em;
      text-transform: uppercase;
      font-weight: 700;
    }

    .split {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 12px;
    }

    ul {
      margin: 0;
      padding-left: 18px;
      display: grid;
      gap: 6px;
    }

    li span {
      color: var(--ink-500);
      margin-left: 4px;
    }

    .empty-state {
      border: 1px dashed var(--line);
      border-radius: var(--radius-sm);
      padding: 10px;
      color: var(--ink-500);
      font-size: 13px;
      background: #f7fbff;
    }

    .registry-table {
      width: 100%;
      border-collapse: collapse;
      border: 1px solid var(--line);
      border-radius: var(--radius-sm);
      overflow: hidden;
      background: #ffffff;
    }

    .registry-table th,
    .registry-table td {
      text-align: left;
      border-bottom: 1px solid var(--line);
      padding: 9px;
      vertical-align: top;
      font-size: 12px;
      color: var(--ink-700);
    }

    .registry-table th {
      background: #edf4fb;
      color: var(--ink-500);
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.07em;
      font-weight: 700;
    }

    .severity-badge {
      display: inline-block;
      border-radius: 999px;
      border: 1px solid currentColor;
      font-size: 10px;
      letter-spacing: 0.06em;
      font-weight: 700;
      text-transform: uppercase;
      padding: 2px 7px;
      white-space: nowrap;
    }

    .severity-critical { color: var(--critical); }
    .severity-high { color: var(--high); }
    .severity-medium { color: var(--medium); }
    .severity-low { color: #2f7f7f; }
    .severity-info { color: #507089; }

    @media (max-width: 880px) {
      .metrics { grid-template-columns: repeat(3, minmax(110px, 1fr)); }
      .split { grid-template-columns: 1fr; }
    }

    @media (max-width: 620px) {
      .metrics { grid-template-columns: repeat(2, minmax(110px, 1fr)); }
      .risk-card { grid-template-columns: 1fr; }
      .risk-score {
        border-left: none;
        border-top: 1px solid var(--line);
        padding-left: 0;
        padding-top: 7px;
      }
    }
  </style>
</head>
<body>
  <main class="shell">
    <section class="hero">
      <p class="eyebrow">Executive Summary</p>
      <h1>Security Executive View</h1>
      <p class="hero-copy">A concise snapshot designed for leadership updates and fast security posture reviews.</p>
      <div class="hero-chips">
        <span class="chip">Generated: ${this.escapeHtml(generatedAt.toLocaleString())}</span>
        <span class="chip">Extensions scanned: ${totalExtensions}</span>
        <span class="chip">Allowlist: ${allowList.length}</span>
        <span class="chip">Blocklist: ${blockList.length}</span>
        <span class="chip">Detailed filter: ${this.escapeHtml(this.formatDetailedFindingTypeFilter(detailedTypeFilter))}</span>
      </div>
    </section>

    <section class="panel metrics">
      <article class="metric"><div class="metric-value">${totalExtensions}</div><div class="metric-label">Scanned</div></article>
      <article class="metric"><div class="metric-value critical">${critical}</div><div class="metric-label">Critical</div></article>
      <article class="metric"><div class="metric-value high">${high}</div><div class="metric-label">High</div></article>
      <article class="metric"><div class="metric-value medium">${medium}</div><div class="metric-label">Medium</div></article>
      <article class="metric"><div class="metric-value">${cveFindings}</div><div class="metric-label">Known CVEs</div></article>
      <article class="metric"><div class="metric-value">${updateGaps.length}</div><div class="metric-label">Update Gaps</div></article>
      <article class="metric"><div class="metric-value">${aiHtmlExecRows.length}</div><div class="metric-label">AI Service</div></article>
    </section>

    <section class="panel">
      <h2 class="panel-title">Critical and High Side-by-Side</h2>
      <table class="registry-table">
        <thead>
          <tr>
            <th>Metric</th>
            <th>Critical</th>
            <th>High</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>Extensions (risk level)</td>
            <td class="critical">${critical}</td>
            <td class="high">${high}</td>
          </tr>
          <tr>
            <td>Findings (severity)</td>
            <td class="critical">${findingSeverityCounts.critical}</td>
            <td class="high">${findingSeverityCounts.high}</td>
          </tr>
        </tbody>
      </table>
    </section>

    <section class="split">
      <article class="panel">
        <h2 class="panel-title">CVE Severity Breakdown</h2>
        <table class="registry-table">
          <thead>
            <tr>
              <th>Severity</th>
              <th>Count</th>
            </tr>
          </thead>
          <tbody>
            ${cveSeverityRows}
          </tbody>
        </table>
      </article>
      <article class="panel">
        <h2 class="panel-title">Over-Privileged Severity Breakdown</h2>
        <table class="registry-table">
          <thead>
            <tr>
              <th>Severity</th>
              <th>Count</th>
            </tr>
          </thead>
          <tbody>
            ${overPrivilegedSeverityRows}
          </tbody>
        </table>
      </article>
    </section>

    <section class="panel">
      <h2 class="panel-title">Highest-Risk Extensions</h2>
      <div class="risk-list">${topRiskMarkup}</div>
    </section>

    <section class="split">
      <article class="panel">
        <h2 class="panel-title">Update Gaps</h2>
        <ul>${updateGapMarkup}</ul>
      </article>
      <article class="panel">
        <h2 class="panel-title">Recommended Actions</h2>
        <ul>
          ${critical > 0 ? '<li><strong>Immediate:</strong> Contain and review all critical-risk extensions.</li>' : ''}
          ${high > 0 ? '<li><strong>Priority:</strong> Review business necessity and mitigation for high-risk extensions.</li>' : ''}
          ${updateGaps.length > 0 ? '<li><strong>Hygiene:</strong> Plan controlled updates for outdated extensions.</li>' : ''}
          <li><strong>Governance:</strong> Keep allowlist/blocklist policy current for approved tooling.</li>
          <li><strong>Monitoring:</strong> Keep live security intelligence enabled for continuous visibility.</li>
        </ul>
      </article>
    </section>

    <section class="panel">
      <h2 class="panel-title">CVE Register (Source + Explanation)</h2>
      ${cveRegistryMarkup}
    </section>

    <section class="panel">
      <h2 class="panel-title">Over-Privileged Findings</h2>
      ${overPrivilegedRegistryMarkup}
    </section>

    <section class="panel">
      <h2 class="panel-title">Vulnerability Findings (Non-CVE)</h2>
      ${vulnerabilityRegistryMarkup}
    </section>

    <section class="panel">
      <h2 class="panel-title">Behavioral Findings</h2>
      ${behavioralRegistryMarkup}
    </section>

    <section class="panel">
      <h2 class="panel-title">Reputation Findings</h2>
      ${reputationRegistryMarkup}
    </section>

    <section class="panel">
      <h2 class="panel-title">AI Service Usage</h2>
      ${aiHtmlExecRows.length > 0
        ? `<p><strong>${aiHtmlExecRows.length}</strong> AI-related finding(s) across <strong>${[...new Set(aiHtmlExecRows.map(r => r.extensionId))].length}</strong> extension(s).</p>
      <table class="registry-table">
        <thead>
          <tr>
            <th>Extension</th>
            <th>Extension ID</th>
            <th>Finding</th>
            <th>Severity</th>
          </tr>
        </thead>
        <tbody>
          ${aiHtmlExecRows.map(row => `
            <tr>
              <td>${this.escapeHtml(row.extensionName)}</td>
              <td>${this.escapeHtml(row.extensionId)}</td>
              <td>${this.escapeHtml(row.finding.title)}</td>
              <td>${this.severityBadgeHtml(row.finding.severity)}</td>
            </tr>`).join('')}
        </tbody>
      </table>`
        : '<div class="empty-state">No AI service integrations were detected.</div>'}
    </section>
  </main>
</body>
</html>`;
  }

  /**
   * Generate individual extension breakdown report (Markdown)
   */
  public generateExtensionReportMarkdown(scanResult: ScanResult): string {
    const extension = scanResult.extensionInfo;
    const extensionFindings = scanResult.findings;
    const detailedTypeFilter = this.getDetailedFindingTypeFilter();
    const detailedFindings = this.filterFindingsByDetailedType(extensionFindings, detailedTypeFilter);
    const typeCounts = countFindingsByType(extensionFindings);
    const cveRows = this.collectCveRows(extensionFindings);
    const overPrivilegedRows = this.collectOverPrivilegedRows(extensionFindings);
    const vulnerabilityRows = this.collectGenericFindingRows(extensionFindings, FindingType.VULNERABILITY);
    const behavioralRows = this.collectGenericFindingRows(extensionFindings, FindingType.BEHAVIORAL);
    const reputationRows = this.collectGenericFindingRows(extensionFindings, FindingType.REPUTATION);
    const cveRowsDetailed = this.filterCveRowsByDetailedType(cveRows, detailedTypeFilter);
    const overPrivilegedRowsDetailed = this.filterOverPrivilegedRowsByDetailedType(overPrivilegedRows, detailedTypeFilter);
    const severityCounts = this.getSeverityCounts(extensionFindings);
    const cveSeverityCounts = this.getSeverityCountsFromRows(cveRows);
    const overPrivilegedSeverityCounts = this.getSeverityCountsFromRows(overPrivilegedRows);
    const typeSeverityCounts = this.getSeverityCountsByFindingType(extensionFindings);

    let md = `# Extension Security Breakdown: ${extension.displayName}\n\n`;
    md += `**Generated:** ${new Date().toLocaleString()}\n`;
    md += `**Extension ID:** ${extension.id}\n`;
    md += `**Publisher:** ${extension.publisher}\n`;
    md += `**Version:** ${extension.version}\n`;
    md += `**Risk Score:** ${scanResult.riskScore}/100\n`;
    md += `**Risk Level:** ${scanResult.riskLevel.toUpperCase()}\n`;
    md += `**Scope:** This report includes findings for this extension only (${extension.id}).\n`;
    md += `**Detailed Findings Filter:** ${this.formatDetailedFindingTypeFilter(detailedTypeFilter)}\n\n`;

    md += '## All Findings Severity Breakdown\n\n';
    md += '| Severity | Count |\n';
    md += '|---|---:|\n';
    md += `| ${this.markdownSeverityLabel('critical')} | ${severityCounts.critical} |\n`;
    md += `| ${this.markdownSeverityLabel('high')} | ${severityCounts.high} |\n`;
    md += `| ${this.markdownSeverityLabel('medium')} | ${severityCounts.medium} |\n`;
    md += `| ${this.markdownSeverityLabel('low')} | ${severityCounts.low} |\n`;
    md += `| ${this.markdownSeverityLabel('info')} | ${severityCounts.info} |\n\n`;

    md += '## Finding Type and Severity Mapping\n\n';
    md += '| Type | Critical | High | Medium | Low | Info | Total |\n';
    md += '|---|---:|---:|---:|---:|---:|---:|\n';
    md += `| CVE | ${typeSeverityCounts.cve.critical} | ${typeSeverityCounts.cve.high} | ${typeSeverityCounts.cve.medium} | ${typeSeverityCounts.cve.low} | ${typeSeverityCounts.cve.info} | ${this.getSeverityTotal(typeSeverityCounts.cve)} |\n`;
    md += `| Non-CVE Vulnerability | ${typeSeverityCounts.vulnerability.critical} | ${typeSeverityCounts.vulnerability.high} | ${typeSeverityCounts.vulnerability.medium} | ${typeSeverityCounts.vulnerability.low} | ${typeSeverityCounts.vulnerability.info} | ${this.getSeverityTotal(typeSeverityCounts.vulnerability)} |\n`;
    md += `| Over-Privileged | ${typeSeverityCounts.overPrivileged.critical} | ${typeSeverityCounts.overPrivileged.high} | ${typeSeverityCounts.overPrivileged.medium} | ${typeSeverityCounts.overPrivileged.low} | ${typeSeverityCounts.overPrivileged.info} | ${this.getSeverityTotal(typeSeverityCounts.overPrivileged)} |\n`;
    md += `| Reputation | ${typeSeverityCounts.reputation.critical} | ${typeSeverityCounts.reputation.high} | ${typeSeverityCounts.reputation.medium} | ${typeSeverityCounts.reputation.low} | ${typeSeverityCounts.reputation.info} | ${this.getSeverityTotal(typeSeverityCounts.reputation)} |\n`;
    md += `| Behavioral | ${typeSeverityCounts.behavioral.critical} | ${typeSeverityCounts.behavioral.high} | ${typeSeverityCounts.behavioral.medium} | ${typeSeverityCounts.behavioral.low} | ${typeSeverityCounts.behavioral.info} | ${this.getSeverityTotal(typeSeverityCounts.behavioral)} |\n\n`;

    md += '## CVE Severity Breakdown (CVE Findings Only)\n\n';
    md += '| Severity | Count |\n';
    md += '|---|---:|\n';
    md += `| ${this.markdownSeverityLabel('critical')} | ${cveSeverityCounts.critical} |\n`;
    md += `| ${this.markdownSeverityLabel('high')} | ${cveSeverityCounts.high} |\n`;
    md += `| ${this.markdownSeverityLabel('medium')} | ${cveSeverityCounts.medium} |\n`;
    md += `| ${this.markdownSeverityLabel('low')} | ${cveSeverityCounts.low} |\n`;
    md += `| ${this.markdownSeverityLabel('info')} | ${cveSeverityCounts.info} |\n\n`;

    md += '## Over-Privileged Severity Breakdown (Over-Privileged Findings Only)\n\n';
    md += '| Severity | Count |\n';
    md += '|---|---:|\n';
    md += `| ${this.markdownSeverityLabel('critical')} | ${overPrivilegedSeverityCounts.critical} |\n`;
    md += `| ${this.markdownSeverityLabel('high')} | ${overPrivilegedSeverityCounts.high} |\n`;
    md += `| ${this.markdownSeverityLabel('medium')} | ${overPrivilegedSeverityCounts.medium} |\n`;
    md += `| ${this.markdownSeverityLabel('low')} | ${overPrivilegedSeverityCounts.low} |\n`;
    md += `| ${this.markdownSeverityLabel('info')} | ${overPrivilegedSeverityCounts.info} |\n\n`;

    md += '## Finding Types\n\n';
    md += '| Type | Count |\n';
    md += '|---|---:|\n';
    md += `| CVE | ${typeCounts.cve} |\n`;
    md += `| Non-CVE Vulnerability | ${typeCounts.vulnerability} |\n`;
    md += `| Over-Privileged | ${typeCounts.overPrivileged} |\n`;
    md += `| Reputation | ${typeCounts.reputation} |\n`;
    md += `| Behavioral | ${typeCounts.behavioral} |\n\n`;

    const aiExtRows = this.collectAiServiceFindings(extensionFindings);
    md += '## AI Service Usage\n\n';
    if (aiExtRows.length === 0) {
      md += '- No AI service integrations were detected for this extension.\n\n';
    } else {
      md += `**${aiExtRows.length}** AI-related finding(s) detected.\n\n`;
      md += '| Finding | Severity | Evidence |\n';
      md += '|---|---|---|\n';
      for (const f of aiExtRows) {
        md += `| ${this.markdownCell(f.title)} | ${this.markdownSeverityLabel(f.severity)} | ${this.markdownCell(f.evidence)} |\n`;
      }
      md += '\n';
    }

    if (scanResult.riskBreakdown) {
      const contributionRows = [
        { label: 'CVE', value: scanResult.riskBreakdown.typeContributions.cve },
        { label: 'Vulnerability', value: scanResult.riskBreakdown.typeContributions.vulnerability },
        { label: 'Over-Privileged', value: scanResult.riskBreakdown.typeContributions.overPrivileged },
        { label: 'Behavioral', value: scanResult.riskBreakdown.typeContributions.behavioral },
        { label: 'Reputation', value: scanResult.riskBreakdown.typeContributions.reputation }
      ].sort((a, b) => b.value - a.value);

      md += '## Risk Score Breakdown\n\n';
      md += `**Final Score:** ${scanResult.riskBreakdown.finalScore}/100 (${scanResult.riskLevel.toUpperCase()})\n\n`;

      md += '### Top Score Drivers\n\n';
      const positiveDrivers = contributionRows.filter(row => row.value > 0);
      if (positiveDrivers.length === 0) {
        md += '- No positive type contributions were recorded in this scan result.\n\n';
      } else {
        for (const row of positiveDrivers.slice(0, 3)) {
          md += `- ${row.label}: ${row.value}\n`;
        }
        md += '\n';
      }

      md += '### Score Inputs\n\n';
      md += '| Input | Value |\n';
      md += '|---|---:|\n';
      md += `| Weighted finding subtotal | ${scanResult.riskBreakdown.weightedFindingScore} |\n`;
      md += `| CVE weighted contribution | ${scanResult.riskBreakdown.typeContributions.cve} |\n`;
      md += `| Vulnerability weighted contribution | ${scanResult.riskBreakdown.typeContributions.vulnerability} |\n`;
      md += `| Over-Privileged weighted contribution | ${scanResult.riskBreakdown.typeContributions.overPrivileged} |\n`;
      md += `| Behavioral weighted contribution | ${scanResult.riskBreakdown.typeContributions.behavioral} |\n`;
      md += `| Reputation weighted contribution | ${scanResult.riskBreakdown.typeContributions.reputation} |\n`;
      md += `| Characteristics multiplier | x${scanResult.riskBreakdown.characteristicsMultiplier} |\n`;
      md += `| Category bonus | +${scanResult.riskBreakdown.categoryBonus} |\n`;
      md += `| Pre-normalization score | ${scanResult.riskBreakdown.preNormalizationScore} |\n`;
      md += `| Final score | ${scanResult.riskBreakdown.finalScore} |\n\n`;

      md += `**Cross-check with findings:** Critical ${severityCounts.critical}, High ${severityCounts.high}, Medium ${severityCounts.medium}, Low ${severityCounts.low}, Info ${severityCounts.info}.\n\n`;
      md += '- If CVE and Over-Privileged tables are zero, score can still be driven by Behavioral, Reputation, or Vulnerability findings, plus multiplier and category bonus.\n\n';
    }

    md += '## CVE Register (Source: OSV or NVD)\n\n';
    if (!detailedTypeFilter.has(FindingType.CVE)) {
      md += this.detailedTypeFilteredMarkdownMessage(FindingType.CVE);
    } else if (cveRowsDetailed.length === 0) {
      md += '- No CVE findings were detected for this extension.\n\n';
    } else {
      md += '| CVE | Source | Type | Severity | Explanation | Advisory |\n';
      md += '|---|---|---|---|---|---|\n';
      for (const row of cveRowsDetailed) {
        const dualSource = row.nvdCorroborated;
        const sourceLabel = this.cveSourceLabel(row.source, dualSource);
        const advisoryLinks = this.cveAdvisoryMarkdown(row.cveId, row.source, dualSource);
        md += `| ${this.markdownCell(row.cveId)} | ${this.markdownCell(sourceLabel)} | ${this.markdownCell(this.findingTypeLabel(FindingType.CVE))} | ${this.markdownSeverityLabel(row.severity)} | ${this.markdownCell(row.description)} | ${advisoryLinks} |\n`;
      }
      md += '\n';
    }

    md += '## Over-Privileged Findings\n\n';
    if (!detailedTypeFilter.has(FindingType.OVER_PRIVILEGED)) {
      md += this.detailedTypeFilteredMarkdownMessage(FindingType.OVER_PRIVILEGED);
    } else if (overPrivilegedRowsDetailed.length === 0) {
      md += '- No over-privileged findings were detected for this extension.\n\n';
    } else {
      md += '| Severity | Type | Finding | Explanation | Recommendation |\n';
      md += '|---|---|---|---|---|\n';
      for (const row of overPrivilegedRowsDetailed) {
        md += `| ${this.markdownSeverityLabel(row.severity)} | ${this.markdownCell(this.findingTypeLabel(FindingType.OVER_PRIVILEGED))} | ${this.markdownCell(row.title)} | ${this.markdownCell(row.description)} | ${this.markdownCell(row.recommendation)} |\n`;
      }
      md += '\n';
    }

    md += '## Vulnerability Findings (Non-CVE)\n\n';
    if (!detailedTypeFilter.has(FindingType.VULNERABILITY)) {
      md += this.detailedTypeFilteredMarkdownMessage(FindingType.VULNERABILITY);
    } else if (vulnerabilityRows.length === 0) {
      md += '- No non-CVE vulnerability findings were detected for this extension.\n\n';
    } else {
      md += '| Severity | Finding | Explanation | Recommendation |\n';
      md += '|---|---|---|---|\n';
      for (const row of vulnerabilityRows) {
        md += `| ${this.markdownSeverityLabel(row.severity)} | ${this.markdownCell(row.title)} | ${this.markdownCell(row.description)} | ${this.markdownCell(row.recommendation)} |\n`;
      }
      md += '\n';
    }

    md += '## Behavioral Findings\n\n';
    if (!detailedTypeFilter.has(FindingType.BEHAVIORAL)) {
      md += this.detailedTypeFilteredMarkdownMessage(FindingType.BEHAVIORAL);
    } else if (behavioralRows.length === 0) {
      md += '- No behavioral findings were detected for this extension.\n\n';
    } else {
      md += '| Severity | Finding | Explanation | Recommendation |\n';
      md += '|---|---|---|---|\n';
      for (const row of behavioralRows) {
        md += `| ${this.markdownSeverityLabel(row.severity)} | ${this.markdownCell(row.title)} | ${this.markdownCell(row.description)} | ${this.markdownCell(row.recommendation)} |\n`;
      }
      md += '\n';
    }

    md += '## Reputation Findings\n\n';
    if (!detailedTypeFilter.has(FindingType.REPUTATION)) {
      md += this.detailedTypeFilteredMarkdownMessage(FindingType.REPUTATION);
    } else if (reputationRows.length === 0) {
      md += '- No reputation findings were detected for this extension.\n\n';
    } else {
      md += '| Severity | Finding | Explanation | Recommendation |\n';
      md += '|---|---|---|---|\n';
      for (const row of reputationRows) {
        md += `| ${this.markdownSeverityLabel(row.severity)} | ${this.markdownCell(row.title)} | ${this.markdownCell(row.description)} | ${this.markdownCell(row.recommendation)} |\n`;
      }
      md += '\n';
    }

    md += '## Detailed Findings\n\n';
    if (extensionFindings.length === 0) {
      md += '- No findings detected for this extension.\n';
      return md;
    }

    if (detailedFindings.length === 0) {
      md += `- No findings match the active detailed filter (${this.formatDetailedFindingTypeFilter(detailedTypeFilter)}).\n`;
      return md;
    }

    for (const finding of detailedFindings) {
      md += `### ${finding.title}\n`;
      md += `- Type: ${this.findingTypeLabel(resolveFindingType(finding))}\n`;
      md += `- Severity: ${finding.severity}\n`;
      md += `- Category: ${finding.category}\n`;
      if (finding.cveId) {
        md += `- CVE: ${finding.cveId}\n`;
        const source = this.getCveSource(finding);
        md += `- Source: ${source}${source === 'OSV' && this.isNvdCorroborated(finding) ? ' (NVD corroborated)' : ''}\n`;
      }
      md += `- Explanation: ${finding.description}\n`;
      md += `- Evidence: ${finding.evidence}\n`;
      md += `- Recommendation: ${finding.recommendation}\n`;
      md += `- Confidence: ${(finding.confidence * 100).toFixed(0)}%\n`;
      if (finding.location) {
        md += `- Location: ${finding.location.file}`;
        if (finding.location.line) {
          md += `:${finding.location.line}`;
        }
        md += '\n';
      }
      md += '\n';
    }

    return md;
  }

  /**
   * Export individual extension breakdown report to HTML
   */
  public async exportExtensionReportToHTML(scanResult: ScanResult, context?: ExtensionReportContext): Promise<string> {
    const extension = scanResult.extensionInfo;
    const trust = context?.trustAssessment ?? getTrustAssessment(extension);
    const riskColorMap: Record<string, string> = {
      safe: '#00a86b', low: '#34b97b', medium: '#e0a030', high: '#e06030', critical: '#d42020'
    };
    const riskColor = riskColorMap[scanResult.riskLevel] || '#5c7386';
    const riskLabel = scanResult.riskLevel.toUpperCase();
    const policyRec = context?.policyRecommendation ?? '';
    const actions = context?.actions ?? [];
    const extensionFindings = scanResult.findings;
    const detailedTypeFilter = this.getDetailedFindingTypeFilter();
    const detailedFindings = this.filterFindingsByDetailedType(extensionFindings, detailedTypeFilter);
    const typeCounts = countFindingsByType(extensionFindings);
    const cveRows = this.collectCveRows(extensionFindings);
    const overPrivilegedRows = this.collectOverPrivilegedRows(extensionFindings);
    const vulnerabilityRows = this.collectGenericFindingRows(extensionFindings, FindingType.VULNERABILITY);
    const behavioralRows = this.collectGenericFindingRows(extensionFindings, FindingType.BEHAVIORAL);
    const reputationRows = this.collectGenericFindingRows(extensionFindings, FindingType.REPUTATION);
    const cveRowsDetailed = this.filterCveRowsByDetailedType(cveRows, detailedTypeFilter);
    const overPrivilegedRowsDetailed = this.filterOverPrivilegedRowsByDetailedType(overPrivilegedRows, detailedTypeFilter);
    const severityCounts = this.getSeverityCounts(extensionFindings);
    const cveSeverityCounts = this.getSeverityCountsFromRows(cveRows);
    const overPrivilegedSeverityCounts = this.getSeverityCountsFromRows(overPrivilegedRows);
    const typeSeverityCounts = this.getSeverityCountsByFindingType(extensionFindings);

    const findingMarkup = detailedFindings.length > 0
      ? detailedFindings.map((finding, index) => {
        const severityClass = this.toSeverityClass(finding.severity);
        const locationLabel = finding.location
          ? `${finding.location.file}${finding.location.line ? `:${finding.location.line}` : ''}`
          : 'N/A';
        const cveSourceTag = finding.cveId
          ? `<span class="tag">${this.escapeHtml(this.getCveSource(finding))}${this.getCveSource(finding) === 'OSV' && this.isNvdCorroborated(finding) ? ' + NVD' : ''}</span>`
          : '';

        return `
        <article class="finding-card">
          <div class="finding-index">${index + 1}</div>
          <div class="finding-main">
            <h3>${this.escapeHtml(finding.title)}</h3>
            <div class="finding-tags">
              <span class="tag ${severityClass}">${this.escapeHtml(finding.severity.toUpperCase())}</span>
              <span class="tag">${this.escapeHtml(this.findingTypeLabel(resolveFindingType(finding)))}</span>
              <span class="tag">${this.escapeHtml(finding.category)}</span>
              ${finding.cveId ? `<span class="tag">${this.escapeHtml(finding.cveId)}</span>` : ''}
              ${cveSourceTag}
            </div>
            <p><strong>Explanation:</strong> ${this.escapeHtml(finding.description)}</p>
            <p><strong>Evidence:</strong> ${this.escapeHtml(finding.evidence)}</p>
            <p><strong>Recommendation:</strong> ${this.escapeHtml(finding.recommendation)}</p>
            <p><strong>Location:</strong> ${this.escapeHtml(locationLabel)}</p>
            <p><strong>Confidence:</strong> ${(finding.confidence * 100).toFixed(0)}%</p>
          </div>
        </article>`;
      }).join('')
      : `<div class="empty-state">No findings match the active detailed filter (${this.escapeHtml(this.formatDetailedFindingTypeFilter(detailedTypeFilter))}).</div>`;

    const scoreBreakdownMarkup = scanResult.riskBreakdown
      ? (() => {
        const contributionRows = [
          { label: 'CVE', value: scanResult.riskBreakdown.typeContributions.cve },
          { label: 'Vulnerability', value: scanResult.riskBreakdown.typeContributions.vulnerability },
          { label: 'Over-Privileged', value: scanResult.riskBreakdown.typeContributions.overPrivileged },
          { label: 'Behavioral', value: scanResult.riskBreakdown.typeContributions.behavioral },
          { label: 'Reputation', value: scanResult.riskBreakdown.typeContributions.reputation }
        ].sort((a, b) => b.value - a.value);

        const topDriversMarkup = contributionRows.filter(row => row.value > 0).length > 0
          ? `<ul>${contributionRows
            .filter(row => row.value > 0)
            .slice(0, 3)
            .map(row => `<li><strong>${this.escapeHtml(row.label)}:</strong> ${row.value}</li>`)
            .join('')}</ul>`
          : '<div class="empty-state">No positive weighted type contributions were recorded in this scan result.</div>';

        return `
      <p class="context-note"><strong>Final score:</strong> ${scanResult.riskBreakdown.finalScore}/100 (${this.escapeHtml(scanResult.riskLevel.toUpperCase())})</p>
      <p class="context-note"><strong>Top score drivers:</strong></p>
      ${topDriversMarkup}
      <table class="registry-table">
        <thead>
          <tr>
            <th>Input</th>
            <th>Value</th>
          </tr>
        </thead>
        <tbody>
          <tr><td>Weighted finding subtotal</td><td>${scanResult.riskBreakdown.weightedFindingScore}</td></tr>
          <tr><td>CVE weighted contribution</td><td>${scanResult.riskBreakdown.typeContributions.cve}</td></tr>
          <tr><td>Vulnerability weighted contribution</td><td>${scanResult.riskBreakdown.typeContributions.vulnerability}</td></tr>
          <tr><td>Over-Privileged weighted contribution</td><td>${scanResult.riskBreakdown.typeContributions.overPrivileged}</td></tr>
          <tr><td>Behavioral weighted contribution</td><td>${scanResult.riskBreakdown.typeContributions.behavioral}</td></tr>
          <tr><td>Reputation weighted contribution</td><td>${scanResult.riskBreakdown.typeContributions.reputation}</td></tr>
          <tr><td>Characteristics multiplier</td><td>x${scanResult.riskBreakdown.characteristicsMultiplier}</td></tr>
          <tr><td>Category bonus</td><td>+${scanResult.riskBreakdown.categoryBonus}</td></tr>
          <tr><td>Pre-normalization score</td><td>${scanResult.riskBreakdown.preNormalizationScore}</td></tr>
          <tr><td>Final score</td><td>${scanResult.riskBreakdown.finalScore}</td></tr>
        </tbody>
      </table>
      <p class="context-note">Cross-check: critical ${severityCounts.critical}, high ${severityCounts.high}, medium ${severityCounts.medium}, low ${severityCounts.low}, info ${severityCounts.info}.</p>
      <p class="context-note">If CVE and Over-Privileged tables are zero, score can still be driven by Behavioral, Reputation, or Vulnerability findings, plus multiplier and category bonus.</p>`;
      })()
      : '<div class="empty-state">Risk breakdown is not available for this result.</div>';

    const allFindingsSeveritySummaryMarkup = `
      <table class="registry-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Count</th>
          </tr>
        </thead>
        <tbody>
          <tr><td>${this.severityBadgeHtml('critical')}</td><td>${severityCounts.critical}</td></tr>
          <tr><td>${this.severityBadgeHtml('high')}</td><td>${severityCounts.high}</td></tr>
          <tr><td>${this.severityBadgeHtml('medium')}</td><td>${severityCounts.medium}</td></tr>
          <tr><td>${this.severityBadgeHtml('low')}</td><td>${severityCounts.low}</td></tr>
          <tr><td>${this.severityBadgeHtml('info')}</td><td>${severityCounts.info}</td></tr>
        </tbody>
      </table>`;

    const findingTypeSeverityMappingMarkup = `
      <table class="registry-table">
        <thead>
          <tr>
            <th>Type</th>
            <th>Critical</th>
            <th>High</th>
            <th>Medium</th>
            <th>Low</th>
            <th>Info</th>
            <th>Total</th>
          </tr>
        </thead>
        <tbody>
          <tr><td>CVE</td><td>${typeSeverityCounts.cve.critical}</td><td>${typeSeverityCounts.cve.high}</td><td>${typeSeverityCounts.cve.medium}</td><td>${typeSeverityCounts.cve.low}</td><td>${typeSeverityCounts.cve.info}</td><td>${this.getSeverityTotal(typeSeverityCounts.cve)}</td></tr>
          <tr><td>Non-CVE Vulnerability</td><td>${typeSeverityCounts.vulnerability.critical}</td><td>${typeSeverityCounts.vulnerability.high}</td><td>${typeSeverityCounts.vulnerability.medium}</td><td>${typeSeverityCounts.vulnerability.low}</td><td>${typeSeverityCounts.vulnerability.info}</td><td>${this.getSeverityTotal(typeSeverityCounts.vulnerability)}</td></tr>
          <tr><td>Over-Privileged</td><td>${typeSeverityCounts.overPrivileged.critical}</td><td>${typeSeverityCounts.overPrivileged.high}</td><td>${typeSeverityCounts.overPrivileged.medium}</td><td>${typeSeverityCounts.overPrivileged.low}</td><td>${typeSeverityCounts.overPrivileged.info}</td><td>${this.getSeverityTotal(typeSeverityCounts.overPrivileged)}</td></tr>
          <tr><td>Reputation</td><td>${typeSeverityCounts.reputation.critical}</td><td>${typeSeverityCounts.reputation.high}</td><td>${typeSeverityCounts.reputation.medium}</td><td>${typeSeverityCounts.reputation.low}</td><td>${typeSeverityCounts.reputation.info}</td><td>${this.getSeverityTotal(typeSeverityCounts.reputation)}</td></tr>
          <tr><td>Behavioral</td><td>${typeSeverityCounts.behavioral.critical}</td><td>${typeSeverityCounts.behavioral.high}</td><td>${typeSeverityCounts.behavioral.medium}</td><td>${typeSeverityCounts.behavioral.low}</td><td>${typeSeverityCounts.behavioral.info}</td><td>${this.getSeverityTotal(typeSeverityCounts.behavioral)}</td></tr>
        </tbody>
      </table>`;

    const cveSeveritySummaryMarkup = `
      <table class="registry-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Count</th>
          </tr>
        </thead>
        <tbody>
          <tr><td>${this.severityBadgeHtml('critical')}</td><td>${cveSeverityCounts.critical}</td></tr>
          <tr><td>${this.severityBadgeHtml('high')}</td><td>${cveSeverityCounts.high}</td></tr>
          <tr><td>${this.severityBadgeHtml('medium')}</td><td>${cveSeverityCounts.medium}</td></tr>
          <tr><td>${this.severityBadgeHtml('low')}</td><td>${cveSeverityCounts.low}</td></tr>
          <tr><td>${this.severityBadgeHtml('info')}</td><td>${cveSeverityCounts.info}</td></tr>
        </tbody>
      </table>`;

    const overPrivilegedSeveritySummaryMarkup = `
      <table class="registry-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Count</th>
          </tr>
        </thead>
        <tbody>
          <tr><td>${this.severityBadgeHtml('critical')}</td><td>${overPrivilegedSeverityCounts.critical}</td></tr>
          <tr><td>${this.severityBadgeHtml('high')}</td><td>${overPrivilegedSeverityCounts.high}</td></tr>
          <tr><td>${this.severityBadgeHtml('medium')}</td><td>${overPrivilegedSeverityCounts.medium}</td></tr>
          <tr><td>${this.severityBadgeHtml('low')}</td><td>${overPrivilegedSeverityCounts.low}</td></tr>
          <tr><td>${this.severityBadgeHtml('info')}</td><td>${overPrivilegedSeverityCounts.info}</td></tr>
        </tbody>
      </table>`;

    const cveRegistryMarkup = !detailedTypeFilter.has(FindingType.CVE)
      ? this.detailedTypeFilteredHtmlMessage(FindingType.CVE)
      : cveRowsDetailed.length > 0
      ? `
      <table class="registry-table">
        <thead>
          <tr>
            <th>CVE</th>
            <th>Source</th>
            <th>Type</th>
            <th>Severity</th>
            <th>Explanation</th>
            <th>Advisory</th>
          </tr>
        </thead>
        <tbody>
          ${cveRowsDetailed.map(row => {
            const dualSource = row.nvdCorroborated;
            const sourceLabel = this.cveSourceLabel(row.source, dualSource);
            const advisoryLinks = this.cveAdvisoryHtml(row.cveId, row.source, dualSource);

            return `
            <tr>
              <td>${this.escapeHtml(row.cveId)}</td>
              <td>${this.escapeHtml(sourceLabel)}</td>
              <td>${this.escapeHtml(this.findingTypeLabel(FindingType.CVE))}</td>
              <td>${this.severityBadgeHtml(row.severity)}</td>
              <td>${this.escapeHtml(row.description)}</td>
              <td>${advisoryLinks}</td>
            </tr>`;
          }).join('')}
        </tbody>
      </table>`
      : '<div class="empty-state">No CVE findings were detected for this extension.</div>';

    const overPrivilegedRegistryMarkup = !detailedTypeFilter.has(FindingType.OVER_PRIVILEGED)
      ? this.detailedTypeFilteredHtmlMessage(FindingType.OVER_PRIVILEGED)
      : overPrivilegedRowsDetailed.length > 0
      ? `
      <table class="registry-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Type</th>
            <th>Finding</th>
            <th>Explanation</th>
            <th>Recommendation</th>
          </tr>
        </thead>
        <tbody>
          ${overPrivilegedRowsDetailed.map(row => `
            <tr>
              <td>${this.severityBadgeHtml(row.severity)}</td>
              <td>${this.escapeHtml(this.findingTypeLabel(FindingType.OVER_PRIVILEGED))}</td>
              <td>${this.escapeHtml(row.title)}</td>
              <td>${this.escapeHtml(row.description)}</td>
              <td>${this.escapeHtml(row.recommendation)}</td>
            </tr>`).join('')}
        </tbody>
      </table>`
      : '<div class="empty-state">No over-privileged findings were detected for this extension.</div>';

    const vulnerabilityRegistryMarkup = !detailedTypeFilter.has(FindingType.VULNERABILITY)
      ? this.detailedTypeFilteredHtmlMessage(FindingType.VULNERABILITY)
      : vulnerabilityRows.length > 0
      ? `
      <table class="registry-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Finding</th>
            <th>Explanation</th>
            <th>Recommendation</th>
          </tr>
        </thead>
        <tbody>
          ${vulnerabilityRows.map(row => `
            <tr>
              <td>${this.severityBadgeHtml(row.severity)}</td>
              <td>${this.escapeHtml(row.title)}</td>
              <td>${this.escapeHtml(row.description)}</td>
              <td>${this.escapeHtml(row.recommendation)}</td>
            </tr>`).join('')}
        </tbody>
      </table>`
      : '<div class="empty-state">No non-CVE vulnerability findings were detected for this extension.</div>';

    const behavioralRegistryMarkup = !detailedTypeFilter.has(FindingType.BEHAVIORAL)
      ? this.detailedTypeFilteredHtmlMessage(FindingType.BEHAVIORAL)
      : behavioralRows.length > 0
      ? `
      <table class="registry-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Finding</th>
            <th>Explanation</th>
            <th>Recommendation</th>
          </tr>
        </thead>
        <tbody>
          ${behavioralRows.map(row => `
            <tr>
              <td>${this.severityBadgeHtml(row.severity)}</td>
              <td>${this.escapeHtml(row.title)}</td>
              <td>${this.escapeHtml(row.description)}</td>
              <td>${this.escapeHtml(row.recommendation)}</td>
            </tr>`).join('')}
        </tbody>
      </table>`
      : '<div class="empty-state">No behavioral findings were detected for this extension.</div>';

    const reputationRegistryMarkup = !detailedTypeFilter.has(FindingType.REPUTATION)
      ? this.detailedTypeFilteredHtmlMessage(FindingType.REPUTATION)
      : reputationRows.length > 0
      ? `
      <table class="registry-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Finding</th>
            <th>Explanation</th>
            <th>Recommendation</th>
          </tr>
        </thead>
        <tbody>
          ${reputationRows.map(row => `
            <tr>
              <td>${this.severityBadgeHtml(row.severity)}</td>
              <td>${this.escapeHtml(row.title)}</td>
              <td>${this.escapeHtml(row.description)}</td>
              <td>${this.escapeHtml(row.recommendation)}</td>
            </tr>`).join('')}
        </tbody>
      </table>`
      : '<div class="empty-state">No reputation findings were detected for this extension.</div>';

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Extension Security Breakdown</title>
  <style>
    :root {
      --ink-900: #10222f;
      --ink-700: #32495a;
      --ink-500: #5c7386;
      --line: #d8e0e8;
      --card: #ffffff;
      --bg-a: #f4f8fc;
      --bg-b: #edf4f7;
      --accent-a: #1f83d6;
      --accent-b: #00a86b;
      --critical: #c93a3a;
      --high: #d97a1a;
      --medium: #b7a120;
      --low: #2f7f7f;
      --shadow: 0 10px 26px rgba(16, 34, 47, 0.12);
      --radius-lg: 14px;
      --radius-md: 10px;
      --radius-sm: 8px;
    }

    * { box-sizing: border-box; }

    body {
      margin: 0;
      background:
        radial-gradient(120% 90% at -10% -20%, rgba(31, 131, 214, 0.20), transparent 65%),
        radial-gradient(120% 90% at 110% -10%, rgba(0, 168, 107, 0.16), transparent 60%),
        linear-gradient(170deg, var(--bg-a), var(--bg-b));
      color: var(--ink-900);
      font-family: 'Segoe UI Variable Text', 'Trebuchet MS', 'Verdana', sans-serif;
      line-height: 1.45;
    }

    .shell {
      max-width: 1040px;
      margin: 20px auto 36px;
      padding: 0 16px;
      display: grid;
      gap: 14px;
    }

    .hero,
    .panel {
      background: var(--card);
      border: 1px solid var(--line);
      border-radius: var(--radius-lg);
      box-shadow: var(--shadow);
    }

    .hero {
      padding: 18px;
      background: linear-gradient(130deg, rgba(31, 131, 214, 0.14), rgba(0, 168, 107, 0.08), #ffffff 66%);
    }

    .eyebrow {
      margin: 0;
      font-size: 11px;
      letter-spacing: 0.1em;
      text-transform: uppercase;
      color: var(--ink-500);
      font-weight: 700;
    }

    h1 {
      margin: 6px 0;
      font-size: 28px;
      line-height: 1.1;
      font-family: 'Bahnschrift', 'Segoe UI Semibold', 'Trebuchet MS', sans-serif;
      overflow-wrap: anywhere;
    }

    .meta-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(180px, 1fr));
      gap: 10px;
      margin-top: 14px;
    }

    .meta-item { display: flex; flex-direction: column; gap: 2px; }

    .meta-key {
      font-size: 10px;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--ink-500);
      font-weight: 700;
    }

    .meta-val {
      font-size: 14px;
      color: var(--ink-900);
      font-weight: 500;
    }

    .trust-yes { color: #00a86b; font-weight: 700; }
    .trust-no  { color: var(--ink-500); }

    .risk-banner {
      display: flex;
      align-items: center;
      gap: 16px;
      border: 1px solid var(--line);
      border-radius: var(--radius-md);
      background: var(--card);
      box-shadow: var(--shadow);
      padding: 16px 22px;
    }

    .risk-ring {
      width: 60px;
      height: 60px;
      border-radius: 50%;
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 20px;
      font-weight: 800;
      color: #fff;
      flex-shrink: 0;
      font-family: 'Bahnschrift', 'Segoe UI Semibold', sans-serif;
    }

    .risk-info { flex: 1; }

    .risk-label {
      font-size: 18px;
      font-weight: 700;
      font-family: 'Bahnschrift', 'Segoe UI Semibold', sans-serif;
    }

    .risk-sub {
      font-size: 12px;
      color: var(--ink-500);
      margin-top: 2px;
    }

    .sev-bar { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 10px; }

    .sev-chip {
      font-size: 11px;
      font-weight: 700;
      padding: 3px 10px;
      border-radius: 20px;
      color: #fff;
    }

    .sev-c { background: var(--critical); }
    .sev-h { background: var(--high); }
    .sev-m { background: var(--medium); }
    .sev-l { background: var(--low); }
    .sev-i { background: var(--accent-a); }

    .hero-meta {
      display: flex;
      flex-wrap: wrap;
      gap: 7px;
      margin-top: 8px;
    }

    .chip {
      border: 1px solid var(--line);
      border-radius: 999px;
      padding: 4px 9px;
      font-size: 12px;
      color: var(--ink-700);
      background: rgba(255, 255, 255, 0.85);
    }

    .panel {
      padding: 12px;
    }

    .panel-title {
      margin: 0 0 8px;
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--ink-500);
      font-family: 'Bahnschrift', 'Segoe UI Semibold', 'Trebuchet MS', sans-serif;
    }

    .metrics {
      display: grid;
      gap: 8px;
      grid-template-columns: repeat(6, minmax(110px, 1fr));
    }

    .metric {
      border: 1px solid var(--line);
      border-radius: var(--radius-md);
      background: linear-gradient(160deg, #ffffff, #f8fcff);
      padding: 10px;
    }

    .metric-value {
      font-size: 24px;
      line-height: 1;
      font-weight: 800;
      font-family: 'Bahnschrift', 'Segoe UI Semibold', 'Trebuchet MS', sans-serif;
    }

    .metric-label {
      margin-top: 4px;
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--ink-500);
      font-weight: 700;
    }

    .finding-list {
      display: grid;
      gap: 8px;
    }

    .finding-card {
      border: 1px solid var(--line);
      border-radius: var(--radius-md);
      padding: 10px;
      display: grid;
      grid-template-columns: 34px minmax(0, 1fr);
      gap: 10px;
      background: linear-gradient(160deg, #ffffff, #f7fbfe);
    }

    .finding-index {
      width: 34px;
      height: 34px;
      border-radius: 50%;
      border: 1px solid var(--line);
      display: grid;
      place-items: center;
      background: #edf4fb;
      color: var(--ink-700);
      font-weight: 800;
      font-family: 'Bahnschrift', 'Segoe UI Semibold', 'Trebuchet MS', sans-serif;
    }

    .finding-main h3 {
      margin: 1px 0 6px;
      font-size: 15px;
      line-height: 1.3;
      overflow-wrap: anywhere;
    }

    .finding-main p {
      margin: 6px 0;
      color: var(--ink-700);
      overflow-wrap: anywhere;
    }

    .finding-tags {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      margin-bottom: 4px;
    }

    .tag {
      border: 1px solid var(--line);
      border-radius: 999px;
      padding: 2px 8px;
      font-size: 11px;
      letter-spacing: 0.05em;
      text-transform: uppercase;
      color: var(--ink-700);
      background: #f5f9fd;
      font-weight: 700;
    }

    .severity-critical { color: var(--critical); border-color: color-mix(in srgb, var(--critical) 45%, var(--line)); }
    .severity-high { color: var(--high); border-color: color-mix(in srgb, var(--high) 45%, var(--line)); }
    .severity-medium { color: var(--medium); border-color: color-mix(in srgb, var(--medium) 45%, var(--line)); }
    .severity-low,
    .severity-info { color: var(--low); border-color: color-mix(in srgb, var(--low) 45%, var(--line)); }

    .empty-state {
      border: 1px dashed var(--line);
      border-radius: var(--radius-sm);
      padding: 10px;
      color: var(--ink-500);
      font-size: 13px;
      background: #f7fbff;
    }

    .registry-table {
      width: 100%;
      border-collapse: collapse;
      border: 1px solid var(--line);
      border-radius: var(--radius-sm);
      overflow: hidden;
      background: #ffffff;
    }

    .registry-table th,
    .registry-table td {
      text-align: left;
      border-bottom: 1px solid var(--line);
      padding: 9px;
      vertical-align: top;
      font-size: 12px;
      color: var(--ink-700);
    }

    .registry-table th {
      background: #edf4fb;
      color: var(--ink-500);
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.07em;
      font-weight: 700;
    }

    .severity-badge {
      display: inline-block;
      border-radius: 999px;
      border: 1px solid currentColor;
      font-size: 10px;
      letter-spacing: 0.06em;
      font-weight: 700;
      text-transform: uppercase;
      padding: 2px 7px;
      white-space: nowrap;
    }

    .severity-critical { color: var(--critical); }
    .severity-high { color: var(--high); }
    .severity-medium { color: var(--medium); }
    .severity-low { color: var(--low); }
    .severity-info { color: #507089; }

    .context-note {
      margin: 6px 0 10px;
      color: var(--ink-500);
      font-size: 12px;
    }

    .scope-note {
      margin: 8px 0 0;
      color: var(--ink-500);
      font-size: 12px;
      font-weight: 600;
      letter-spacing: 0.02em;
    }

    @media (max-width: 880px) {
      .metrics { grid-template-columns: repeat(3, minmax(110px, 1fr)); }
    }

    @media (max-width: 620px) {
      .metrics { grid-template-columns: repeat(2, minmax(110px, 1fr)); }
      .finding-card { grid-template-columns: 1fr; }
    }
  </style>
</head>
<body>
  <main class="shell">
    <section class="hero">
      <p class="eyebrow">BEYLIM VSC Scanner &mdash; Extension Breakdown Report</p>
      <h1>${this.escapeHtml(extension.displayName)}</h1>
      <div class="meta-grid">
        <div class="meta-item"><span class="meta-key">Publisher</span><span class="meta-val">${this.escapeHtml(extension.publisher)}</span></div>
        <div class="meta-item"><span class="meta-key">Version</span><span class="meta-val">${this.escapeHtml(extension.version)}</span></div>
        <div class="meta-item"><span class="meta-key">Extension ID</span><span class="meta-val">${this.escapeHtml(extension.id)}</span></div>
        <div class="meta-item"><span class="meta-key">Built-in</span><span class="meta-val">${extension.isBuiltin ? 'Yes' : 'No'}</span></div>
        <div class="meta-item"><span class="meta-key">Verified Vendor</span><span class="meta-val ${trust.trusted ? 'trust-yes' : 'trust-no'}">${trust.trusted ? '&#10003; Verified' : 'Not verified'}</span></div>
        <div class="meta-item"><span class="meta-key">Classification</span><span class="meta-val">${this.escapeHtml(trust.reason)}</span></div>
      </div>
      <div class="hero-meta">
        <span class="chip">Generated: ${this.escapeHtml(new Date().toLocaleString())}</span>
        <span class="chip">Detailed filter: ${this.escapeHtml(this.formatDetailedFindingTypeFilter(detailedTypeFilter))}</span>
      </div>
    </section>

    <section class="risk-banner">
      <div class="risk-ring" style="background:${riskColor}">${scanResult.riskScore}</div>
      <div class="risk-info">
        <div class="risk-label" style="color:${riskColor}">${riskLabel} RISK &mdash; ${scanResult.riskScore} / 100</div>
        ${policyRec ? `<div class="risk-sub">${this.escapeHtml(policyRec)}</div>` : ''}
        <div class="sev-bar">
          ${severityCounts.critical > 0 ? `<span class="sev-chip sev-c">${severityCounts.critical} Critical</span>` : ''}
          ${severityCounts.high > 0 ? `<span class="sev-chip sev-h">${severityCounts.high} High</span>` : ''}
          ${severityCounts.medium > 0 ? `<span class="sev-chip sev-m">${severityCounts.medium} Medium</span>` : ''}
          ${severityCounts.low > 0 ? `<span class="sev-chip sev-l">${severityCounts.low} Low</span>` : ''}
          ${severityCounts.info > 0 ? `<span class="sev-chip sev-i">${severityCounts.info} Info</span>` : ''}
        </div>
      </div>
    </section>

    <section class="panel">
      <h2 class="panel-title">Findings Summary (This Extension Only)</h2>
      <div class="metrics">
        <article class="metric"><div class="metric-value">${extensionFindings.length}</div><div class="metric-label">Total</div></article>
        <article class="metric"><div class="metric-value severity-critical">${severityCounts.critical}</div><div class="metric-label">Critical</div></article>
        <article class="metric"><div class="metric-value severity-high">${severityCounts.high}</div><div class="metric-label">High</div></article>
        <article class="metric"><div class="metric-value severity-medium">${severityCounts.medium}</div><div class="metric-label">Medium</div></article>
        <article class="metric"><div class="metric-value">${typeCounts.cve}</div><div class="metric-label">CVE</div></article>
        <article class="metric"><div class="metric-value">${typeCounts.vulnerability}</div><div class="metric-label">Non-CVE Vuln</div></article>
        <article class="metric"><div class="metric-value">${typeCounts.overPrivileged}</div><div class="metric-label">Over-Privileged</div></article>
        <article class="metric"><div class="metric-value">${typeCounts.behavioral}</div><div class="metric-label">Behavioral</div></article>
        <article class="metric"><div class="metric-value">${typeCounts.reputation}</div><div class="metric-label">Reputation</div></article>
        <article class="metric"><div class="metric-value">${this.collectAiServiceFindings(extensionFindings).length}</div><div class="metric-label">AI Service</div></article>
      </div>
    </section>

    <section class="panel">
      <h2 class="panel-title">All Findings Severity Breakdown (This Extension Only)</h2>
      ${allFindingsSeveritySummaryMarkup}
    </section>

    <section class="panel">
      <h2 class="panel-title">Finding Type and Severity Mapping (This Extension Only)</h2>
      ${findingTypeSeverityMappingMarkup}
    </section>

    <section class="panel">
      <h2 class="panel-title">CVE Severity Breakdown (CVE Findings Only)</h2>
      <p class="context-note">This table only counts CVE findings.</p>
      ${cveSeveritySummaryMarkup}
    </section>

    <section class="panel">
      <h2 class="panel-title">Over-Privileged Severity Breakdown (Over-Privileged Findings Only)</h2>
      <p class="context-note">This table only counts over-privileged findings.</p>
      ${overPrivilegedSeveritySummaryMarkup}
    </section>

    <section class="panel">
      <h2 class="panel-title">CVE Register (Source + Explanation)</h2>
      ${cveRegistryMarkup}
    </section>

    <section class="panel">
      <h2 class="panel-title">Over-Privileged Findings</h2>
      ${overPrivilegedRegistryMarkup}
    </section>

    <section class="panel">
      <h2 class="panel-title">Vulnerability Findings (Non-CVE)</h2>
      ${vulnerabilityRegistryMarkup}
    </section>

    <section class="panel">
      <h2 class="panel-title">Behavioral Findings</h2>
      ${behavioralRegistryMarkup}
    </section>

    <section class="panel">
      <h2 class="panel-title">Reputation Findings</h2>
      ${reputationRegistryMarkup}
    </section>

    <section class="panel">
      <h2 class="panel-title">AI Service Usage</h2>
      ${(() => {
        const aiExtFindings = this.collectAiServiceFindings(extensionFindings);
        return aiExtFindings.length > 0
          ? `<p><strong>${aiExtFindings.length}</strong> AI-related finding(s) detected.</p>
      <table class="registry-table">
        <thead>
          <tr>
            <th>Finding</th>
            <th>Severity</th>
            <th>Evidence</th>
          </tr>
        </thead>
        <tbody>
          ${aiExtFindings.map(f => `
            <tr>
              <td>${this.escapeHtml(f.title)}</td>
              <td>${this.severityBadgeHtml(f.severity)}</td>
              <td>${this.escapeHtml(f.evidence)}</td>
            </tr>`).join('')}
        </tbody>
      </table>`
          : '<div class="empty-state">No AI service integrations were detected for this extension.</div>';
      })()}
    </section>

    <section class="panel">
      <h2 class="panel-title">Risk Score Breakdown</h2>
      ${scoreBreakdownMarkup}
    </section>

    <section class="panel">
      <h2 class="panel-title">Detailed Findings</h2>
      <div class="finding-list">${findingMarkup}</div>
    </section>
  </main>
</body>
</html>`;
  }

  /**
   * Export report to HTML
   */
  public async exportToHTML(report: AuditReport): Promise<string> {
    const criticalCount = report.riskDistribution.get(RiskLevel.CRITICAL) || 0;
    const highCount = report.riskDistribution.get(RiskLevel.HIGH) || 0;
    const mediumCount = report.riskDistribution.get(RiskLevel.MEDIUM) || 0;
    const lowCount = report.riskDistribution.get(RiskLevel.LOW) || 0;
    const safeCount = report.riskDistribution.get(RiskLevel.SAFE) || 0;
    const findingCounts = countFindingsByType(report.findings);
    const findingSeverityCounts = this.getSeverityCounts(report.findings);
    const cveRows = this.collectReportCveRows(report);
    const overPrivilegedRows = this.collectReportOverPrivilegedRows(report);
    const vulnerabilityRows = this.collectReportGenericFindingRows(report, FindingType.VULNERABILITY);
    const behavioralRows = this.collectReportGenericFindingRows(report, FindingType.BEHAVIORAL);
    const reputationRows = this.collectReportGenericFindingRows(report, FindingType.REPUTATION);
    const detailedTypeFilter = this.getDetailedFindingTypeFilter();
    const cveRowsDetailed = this.filterCveRowsByDetailedType(cveRows, detailedTypeFilter);
    const overPrivilegedRowsDetailed = this.filterOverPrivilegedRowsByDetailedType(overPrivilegedRows, detailedTypeFilter);
    const cveSeverityCounts = this.getSeverityCountsFromRows(cveRows);
    const overPrivilegedSeverityCounts = this.getSeverityCountsFromRows(overPrivilegedRows);
    const cveByExtension = this.summarizeRowsByExtension(cveRows);
    const overPrivilegedByExtension = this.summarizeRowsByExtension(overPrivilegedRows);

    const trendMarkup = report.trend?.hasBaseline
      ? `
      <div class="trend-grid">
        <div class="trend-cell"><strong>Previous Scan</strong><span>${this.escapeHtml(report.trend.previousScannedAt || 'unknown')}</span></div>
        <div class="trend-cell"><strong>Current Scan</strong><span>${this.escapeHtml(report.trend.currentScannedAt)}</span></div>
        <div class="trend-cell"><strong>Risk Movement</strong><span>Higher ${report.trend.movedToHigherRisk} | Lower ${report.trend.movedToLowerRisk} | Unchanged ${report.trend.unchangedRisk}</span></div>
        <div class="trend-cell"><strong>Population Change</strong><span>New ${report.trend.newlyObserved} | Removed ${report.trend.noLongerObserved}</span></div>
        <div class="trend-cell"><strong>Critical Delta</strong><span>${report.trend.riskDistributionDelta.critical >= 0 ? '+' : ''}${report.trend.riskDistributionDelta.critical}</span></div>
        <div class="trend-cell"><strong>High Delta</strong><span>${report.trend.riskDistributionDelta.high >= 0 ? '+' : ''}${report.trend.riskDistributionDelta.high}</span></div>
        <div class="trend-cell"><strong>Medium Delta</strong><span>${report.trend.riskDistributionDelta.medium >= 0 ? '+' : ''}${report.trend.riskDistributionDelta.medium}</span></div>
        <div class="trend-cell"><strong>Low Delta</strong><span>${report.trend.riskDistributionDelta.low >= 0 ? '+' : ''}${report.trend.riskDistributionDelta.low}</span></div>
        <div class="trend-cell"><strong>Safe Delta</strong><span>${report.trend.riskDistributionDelta.safe >= 0 ? '+' : ''}${report.trend.riskDistributionDelta.safe}</span></div>
      </div>`
      : '<div class="empty-state">No previous baseline is available yet for trend comparison.</div>';

    const riskRows = [
      { label: 'Critical', count: criticalCount, cssClass: 'risk-critical' },
      { label: 'High', count: highCount, cssClass: 'risk-high' },
      { label: 'Medium', count: mediumCount, cssClass: 'risk-medium' },
      { label: 'Low', count: lowCount, cssClass: 'risk-low' },
      { label: 'Safe', count: safeCount, cssClass: 'risk-safe' }
    ].map(row => `
      <tr>
        <td><span class="risk-dot ${row.cssClass}"></span>${row.label}</td>
        <td>${row.count}</td>
      </tr>`).join('');

    const topRiskMarkup = report.topRisks.length > 0
      ? report.topRisks.slice(0, 10).map((ext, index) => {
        const riskClass = this.toRiskClass(ext.riskLevel);
        const riskLabel = ext.riskLevel ? ext.riskLevel.toUpperCase() : 'UNSCANNED';
        const findingsCount = ext.findings?.length || 0;

        return `
      <article class="extension-card">
        <div class="card-index">${index + 1}</div>
        <div class="card-main">
          <h3>${this.escapeHtml(ext.displayName)}</h3>
          <p class="meta">ID: <span>${this.escapeHtml(ext.id)}</span></p>
          <p class="meta">Publisher: <span>${this.escapeHtml(ext.publisher)}</span></p>
          <p class="meta">Version: <span>${this.escapeHtml(ext.version)}</span></p>
          <div class="risk-pill ${riskClass}">${riskLabel}</div>
        </div>
        <div class="card-score">
          <div class="score-value">${ext.riskScore}</div>
          <div class="score-label">Risk Score</div>
          <div class="score-findings">Findings: ${findingsCount}</div>
        </div>
      </article>`;
      }).join('')
      : '<div class="empty-state">No risky extensions were found in the latest scan.</div>';

    const recommendationMarkup = report.recommendations.length > 0
      ? report.recommendations.map(rec => `<li>${this.escapeHtml(rec)}</li>`).join('')
      : '<li>No recommendations were generated for this report.</li>';

    const cveSeverityRows = [
      { label: 'Critical', count: cveSeverityCounts.critical, cssClass: 'severity-critical' },
      { label: 'High', count: cveSeverityCounts.high, cssClass: 'severity-high' },
      { label: 'Medium', count: cveSeverityCounts.medium, cssClass: 'severity-medium' },
      { label: 'Low', count: cveSeverityCounts.low, cssClass: 'severity-low' },
      { label: 'Info', count: cveSeverityCounts.info, cssClass: 'severity-info' }
    ].map(row => `
      <tr>
        <td><span class="severity-badge ${row.cssClass}">${this.escapeHtml(row.label.toUpperCase())}</span></td>
        <td>${row.count}</td>
      </tr>`).join('');

    const overPrivilegedSeverityRows = [
      { label: 'Critical', count: overPrivilegedSeverityCounts.critical, cssClass: 'severity-critical' },
      { label: 'High', count: overPrivilegedSeverityCounts.high, cssClass: 'severity-high' },
      { label: 'Medium', count: overPrivilegedSeverityCounts.medium, cssClass: 'severity-medium' },
      { label: 'Low', count: overPrivilegedSeverityCounts.low, cssClass: 'severity-low' },
      { label: 'Info', count: overPrivilegedSeverityCounts.info, cssClass: 'severity-info' }
    ].map(row => `
      <tr>
        <td><span class="severity-badge ${row.cssClass}">${this.escapeHtml(row.label.toUpperCase())}</span></td>
        <td>${row.count}</td>
      </tr>`).join('');

    const cveByExtensionMarkup = cveByExtension.length > 0
      ? `
      <table class="registry-table">
        <thead>
          <tr>
            <th>Extension</th>
            <th>Extension ID</th>
            <th>CVE Findings</th>
          </tr>
        </thead>
        <tbody>
          ${cveByExtension.map(row => `
            <tr>
              <td>${this.escapeHtml(row.extensionName)}</td>
              <td>${this.escapeHtml(row.extensionId)}</td>
              <td>${row.count}</td>
            </tr>`).join('')}
        </tbody>
      </table>`
      : '<div class="empty-state">No CVE findings were mapped to scanned extensions.</div>';

    const overPrivilegedByExtensionMarkup = overPrivilegedByExtension.length > 0
      ? `
      <table class="registry-table">
        <thead>
          <tr>
            <th>Extension</th>
            <th>Extension ID</th>
            <th>Over-Privileged Findings</th>
          </tr>
        </thead>
        <tbody>
          ${overPrivilegedByExtension.map(row => `
            <tr>
              <td>${this.escapeHtml(row.extensionName)}</td>
              <td>${this.escapeHtml(row.extensionId)}</td>
              <td>${row.count}</td>
            </tr>`).join('')}
        </tbody>
      </table>`
      : '<div class="empty-state">No over-privileged findings were mapped to scanned extensions.</div>';

    const cveRegistryMarkup = !detailedTypeFilter.has(FindingType.CVE)
      ? this.detailedTypeFilteredHtmlMessage(FindingType.CVE)
      : cveRowsDetailed.length > 0
      ? `
      <table class="registry-table">
        <thead>
          <tr>
            <th>CVE</th>
            <th>Source</th>
            <th>Type</th>
            <th>Severity</th>
            <th>Extension</th>
            <th>Extension ID</th>
            <th>Explanation</th>
            <th>Advisory</th>
          </tr>
        </thead>
        <tbody>
          ${cveRowsDetailed.map(row => {
            const dualSource = row.nvdCorroborated;
            const sourceLabel = this.cveSourceLabel(row.source, dualSource);
            const advisoryLinks = this.cveAdvisoryHtml(row.cveId, row.source, dualSource);

            return `
            <tr>
              <td>${this.escapeHtml(row.cveId)}</td>
              <td>${this.escapeHtml(sourceLabel)}</td>
              <td>${this.escapeHtml(this.findingTypeLabel(FindingType.CVE))}</td>
              <td>${this.severityBadgeHtml(row.severity)}</td>
              <td>${this.escapeHtml(row.extensionName)}</td>
              <td>${this.escapeHtml(row.extensionId)}</td>
              <td>${this.escapeHtml(row.description)}</td>
              <td>${advisoryLinks}</td>
            </tr>`;
          }).join('')}
        </tbody>
      </table>`
      : '<div class="empty-state">No CVE findings were detected in this report.</div>';

    const overPrivilegedRegistryMarkup = !detailedTypeFilter.has(FindingType.OVER_PRIVILEGED)
      ? this.detailedTypeFilteredHtmlMessage(FindingType.OVER_PRIVILEGED)
      : overPrivilegedRowsDetailed.length > 0
      ? `
      <table class="registry-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Type</th>
            <th>Extension</th>
            <th>Extension ID</th>
            <th>Finding</th>
            <th>Explanation</th>
            <th>Recommendation</th>
          </tr>
        </thead>
        <tbody>
          ${overPrivilegedRowsDetailed.map(row => `
            <tr>
              <td>${this.severityBadgeHtml(row.severity)}</td>
              <td>${this.escapeHtml(this.findingTypeLabel(FindingType.OVER_PRIVILEGED))}</td>
              <td>${this.escapeHtml(row.extensionName)}</td>
              <td>${this.escapeHtml(row.extensionId)}</td>
              <td>${this.escapeHtml(row.title)}</td>
              <td>${this.escapeHtml(row.description)}</td>
              <td>${this.escapeHtml(row.recommendation)}</td>
            </tr>`).join('')}
        </tbody>
      </table>`
      : '<div class="empty-state">No over-privileged findings were detected in this report.</div>';

    const vulnerabilityRegistryMarkup = !detailedTypeFilter.has(FindingType.VULNERABILITY)
      ? this.detailedTypeFilteredHtmlMessage(FindingType.VULNERABILITY)
      : vulnerabilityRows.length > 0
      ? `
      <table class="registry-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Extension</th>
            <th>Extension ID</th>
            <th>Finding</th>
            <th>Explanation</th>
            <th>Recommendation</th>
          </tr>
        </thead>
        <tbody>
          ${vulnerabilityRows.map(row => `
            <tr>
              <td>${this.severityBadgeHtml(row.severity)}</td>
              <td>${this.escapeHtml(row.extensionName)}</td>
              <td>${this.escapeHtml(row.extensionId)}</td>
              <td>${this.escapeHtml(row.title)}</td>
              <td>${this.escapeHtml(row.description)}</td>
              <td>${this.escapeHtml(row.recommendation)}</td>
            </tr>`).join('')}
        </tbody>
      </table>`
      : '<div class="empty-state">No non-CVE vulnerability findings were detected in this report.</div>';

    const behavioralRegistryMarkup = !detailedTypeFilter.has(FindingType.BEHAVIORAL)
      ? this.detailedTypeFilteredHtmlMessage(FindingType.BEHAVIORAL)
      : behavioralRows.length > 0
      ? `
      <table class="registry-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Extension</th>
            <th>Extension ID</th>
            <th>Finding</th>
            <th>Explanation</th>
            <th>Recommendation</th>
          </tr>
        </thead>
        <tbody>
          ${behavioralRows.map(row => `
            <tr>
              <td>${this.severityBadgeHtml(row.severity)}</td>
              <td>${this.escapeHtml(row.extensionName)}</td>
              <td>${this.escapeHtml(row.extensionId)}</td>
              <td>${this.escapeHtml(row.title)}</td>
              <td>${this.escapeHtml(row.description)}</td>
              <td>${this.escapeHtml(row.recommendation)}</td>
            </tr>`).join('')}
        </tbody>
      </table>`
      : '<div class="empty-state">No behavioral findings were detected in this report.</div>';

    const reputationRegistryMarkup = !detailedTypeFilter.has(FindingType.REPUTATION)
      ? this.detailedTypeFilteredHtmlMessage(FindingType.REPUTATION)
      : reputationRows.length > 0
      ? `
      <table class="registry-table">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Extension</th>
            <th>Extension ID</th>
            <th>Finding</th>
            <th>Explanation</th>
            <th>Recommendation</th>
          </tr>
        </thead>
        <tbody>
          ${reputationRows.map(row => `
            <tr>
              <td>${this.severityBadgeHtml(row.severity)}</td>
              <td>${this.escapeHtml(row.extensionName)}</td>
              <td>${this.escapeHtml(row.extensionId)}</td>
              <td>${this.escapeHtml(row.title)}</td>
              <td>${this.escapeHtml(row.description)}</td>
              <td>${this.escapeHtml(row.recommendation)}</td>
            </tr>`).join('')}
        </tbody>
      </table>`
      : '<div class="empty-state">No reputation findings were detected in this report.</div>';

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>VSCode Security Audit Report</title>
  <style>
    :root {
      --ink-900: #10222f;
      --ink-700: #32495a;
      --ink-500: #5c7386;
      --line: #d8e0e8;
      --card: #ffffff;
      --bg-a: #f4f8fc;
      --bg-b: #edf4f7;
      --accent-a: #1f83d6;
      --accent-b: #00a86b;
      --critical: #c93a3a;
      --high: #d97a1a;
      --medium: #b7a120;
      --low: #3e8f4a;
      --safe: #2f7f7f;
      --shadow: 0 12px 34px rgba(16, 34, 47, 0.12);
      --radius-xl: 18px;
      --radius-lg: 14px;
      --radius-md: 10px;
      --radius-sm: 8px;
    }

    * {
      box-sizing: border-box;
    }

    body {
      margin: 0;
      background:
        radial-gradient(120% 90% at -10% -20%, rgba(31, 131, 214, 0.20), transparent 65%),
        radial-gradient(120% 90% at 110% -10%, rgba(0, 168, 107, 0.16), transparent 60%),
        linear-gradient(170deg, var(--bg-a), var(--bg-b));
      color: var(--ink-900);
      font-family: 'Segoe UI Variable Text', 'Trebuchet MS', 'Verdana', sans-serif;
      line-height: 1.45;
    }

    .shell {
      max-width: 1120px;
      margin: 22px auto 40px;
      padding: 0 18px;
      display: grid;
      gap: 16px;
    }

    .hero,
    .panel {
      background: var(--card);
      border: 1px solid var(--line);
      border-radius: var(--radius-xl);
      box-shadow: var(--shadow);
      overflow: hidden;
      animation: rise 420ms ease forwards;
      opacity: 0;
      transform: translateY(10px);
    }

    .hero {
      padding: 20px;
      position: relative;
      animation-delay: 30ms;
    }

    .hero::after {
      content: '';
      position: absolute;
      inset: 0;
      pointer-events: none;
      background: linear-gradient(130deg, rgba(31, 131, 214, 0.16), rgba(0, 168, 107, 0.08), transparent 70%);
    }

    .hero > * {
      position: relative;
      z-index: 1;
    }

    .eyebrow {
      margin: 0;
      font-size: 11px;
      letter-spacing: 0.1em;
      text-transform: uppercase;
      color: var(--ink-500);
      font-weight: 700;
    }

    h1 {
      margin: 6px 0 8px;
      font-size: 32px;
      line-height: 1.1;
      font-family: 'Bahnschrift', 'Segoe UI Semibold', 'Trebuchet MS', sans-serif;
    }

    .hero-copy {
      margin: 0;
      color: var(--ink-700);
      max-width: 76ch;
    }

    .hero-meta {
      margin-top: 12px;
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
    }

    .meta-chip {
      border: 1px solid var(--line);
      border-radius: 999px;
      padding: 5px 10px;
      font-size: 12px;
      color: var(--ink-700);
      background: rgba(255, 255, 255, 0.78);
    }

    .stats {
      display: grid;
      grid-template-columns: repeat(6, minmax(120px, 1fr));
      gap: 10px;
      animation-delay: 90ms;
    }

    .stat-card {
      border-radius: var(--radius-md);
      border: 1px solid var(--line);
      padding: 12px;
      background: linear-gradient(160deg, #ffffff, #f9fcff);
    }

    .stat-value {
      font-size: 28px;
      font-weight: 800;
      line-height: 1;
      margin-bottom: 4px;
      font-family: 'Bahnschrift', 'Segoe UI Semibold', 'Trebuchet MS', sans-serif;
    }

    .stat-label {
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--ink-500);
      font-weight: 700;
    }

    .critical { color: var(--critical); }
    .high { color: var(--high); }
    .medium { color: var(--medium); }

    .split {
      display: grid;
      grid-template-columns: 1.15fr 0.85fr;
      gap: 14px;
      animation-delay: 130ms;
    }

    .panel {
      padding: 14px;
    }

    .panel-title {
      margin: 0 0 10px;
      font-size: 13px;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--ink-500);
      font-family: 'Bahnschrift', 'Segoe UI Semibold', 'Trebuchet MS', sans-serif;
    }

    table {
      width: 100%;
      border-collapse: collapse;
      border-radius: var(--radius-sm);
      overflow: hidden;
      border: 1px solid var(--line);
      background: #ffffff;
    }

    th,
    td {
      text-align: left;
      padding: 10px;
      border-bottom: 1px solid var(--line);
    }

    th {
      background: #edf4fb;
      color: var(--ink-700);
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
    }

    .risk-dot {
      display: inline-block;
      width: 9px;
      height: 9px;
      border-radius: 50%;
      margin-right: 8px;
      vertical-align: middle;
    }

    .risk-critical { background: var(--critical); color: var(--critical); }
    .risk-high { background: var(--high); color: var(--high); }
    .risk-medium { background: var(--medium); color: var(--medium); }
    .risk-low { background: var(--low); color: var(--low); }
    .risk-safe { background: var(--safe); color: var(--safe); }
    .risk-unknown { background: #6f7f8f; color: #6f7f8f; }

    .finding-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 8px;
    }

    .trend-grid {
      display: grid;
      grid-template-columns: repeat(3, minmax(180px, 1fr));
      gap: 8px;
    }

    .trend-cell {
      border: 1px solid var(--line);
      border-radius: var(--radius-sm);
      padding: 10px;
      background: linear-gradient(160deg, #ffffff, #f8fcff);
      display: grid;
      gap: 5px;
    }

    .trend-cell strong {
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.07em;
      color: var(--ink-500);
    }

    .trend-cell span {
      color: var(--ink-700);
      font-size: 13px;
    }

    .finding-card {
      border: 1px solid var(--line);
      border-radius: var(--radius-sm);
      padding: 10px;
      background: linear-gradient(150deg, #ffffff, #f7fbff);
    }

    .finding-count {
      font-size: 22px;
      font-weight: 800;
      line-height: 1;
      margin-bottom: 4px;
      color: var(--ink-900);
      font-family: 'Bahnschrift', 'Segoe UI Semibold', 'Trebuchet MS', sans-serif;
    }

    .finding-label {
      font-size: 11px;
      color: var(--ink-500);
      text-transform: uppercase;
      letter-spacing: 0.07em;
      font-weight: 700;
    }

    .extensions {
      animation-delay: 180ms;
    }

    .extension-list {
      display: grid;
      grid-template-columns: 1fr;
      gap: 10px;
    }

    .extension-card {
      border: 1px solid var(--line);
      border-radius: var(--radius-md);
      padding: 12px;
      display: grid;
      grid-template-columns: 34px minmax(0, 1fr) 100px;
      gap: 12px;
      align-items: start;
      background: linear-gradient(160deg, #ffffff, #f8fbfd);
    }

    .card-index {
      width: 34px;
      height: 34px;
      border-radius: 50%;
      background: #edf4fb;
      border: 1px solid var(--line);
      display: grid;
      place-items: center;
      font-weight: 800;
      color: var(--ink-700);
      font-family: 'Bahnschrift', 'Segoe UI Semibold', 'Trebuchet MS', sans-serif;
    }

    .card-main h3 {
      margin: 1px 0 6px;
      font-size: 16px;
      line-height: 1.25;
      overflow-wrap: anywhere;
    }

    .meta {
      margin: 3px 0;
      font-size: 12px;
      color: var(--ink-500);
    }

    .meta span {
      color: var(--ink-700);
      font-family: 'Cascadia Mono', 'Consolas', 'Courier New', monospace;
      overflow-wrap: anywhere;
    }

    .risk-pill {
      margin-top: 8px;
      display: inline-block;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.07em;
      text-transform: uppercase;
      border: 1px solid currentColor;
    }

    .card-score {
      border-left: 1px solid var(--line);
      padding-left: 10px;
      min-width: 90px;
    }

    .score-value {
      font-size: 34px;
      line-height: 1;
      font-weight: 800;
      font-family: 'Bahnschrift', 'Segoe UI Semibold', 'Trebuchet MS', sans-serif;
      color: var(--ink-900);
    }

    .score-label,
    .score-findings {
      font-size: 11px;
      color: var(--ink-500);
      text-transform: uppercase;
      letter-spacing: 0.07em;
      font-weight: 700;
      margin-top: 4px;
    }

    .recommendations {
      animation-delay: 220ms;
    }

    .recommendations-list {
      margin: 0;
      padding-left: 18px;
      display: grid;
      gap: 8px;
    }

    .recommendations-list li {
      color: var(--ink-700);
    }

    .empty-state {
      border: 1px dashed var(--line);
      border-radius: var(--radius-sm);
      padding: 12px;
      color: var(--ink-500);
      font-size: 13px;
      background: #f7fbff;
    }

    .registry-table {
      width: 100%;
      border-collapse: collapse;
      border: 1px solid var(--line);
      border-radius: var(--radius-sm);
      overflow: hidden;
      background: #ffffff;
    }

    .registry-table th,
    .registry-table td {
      text-align: left;
      border-bottom: 1px solid var(--line);
      padding: 9px;
      vertical-align: top;
      font-size: 12px;
      color: var(--ink-700);
    }

    .registry-table th {
      background: #edf4fb;
      color: var(--ink-500);
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.07em;
      font-weight: 700;
    }

    .severity-badge {
      display: inline-block;
      border-radius: 999px;
      border: 1px solid currentColor;
      font-size: 10px;
      letter-spacing: 0.06em;
      font-weight: 700;
      text-transform: uppercase;
      padding: 2px 7px;
      white-space: nowrap;
    }

    .severity-critical { color: var(--critical); }
    .severity-high { color: var(--high); }
    .severity-medium { color: var(--medium); }
    .severity-low { color: var(--low); }
    .severity-info { color: #507089; }

    @keyframes rise {
      from {
        opacity: 0;
        transform: translateY(10px);
      }
      to {
        opacity: 1;
        transform: translateY(0);
      }
    }

    @media (max-width: 980px) {
      .stats {
        grid-template-columns: repeat(3, minmax(120px, 1fr));
      }

      .trend-grid {
        grid-template-columns: repeat(2, minmax(180px, 1fr));
      }

      .split {
        grid-template-columns: 1fr;
      }
    }

    @media (max-width: 720px) {
      .shell {
        padding: 0 12px;
      }

      h1 {
        font-size: 26px;
      }

      .stats {
        grid-template-columns: repeat(2, minmax(120px, 1fr));
      }

      .trend-grid {
        grid-template-columns: 1fr;
      }

      .extension-card {
        grid-template-columns: 1fr;
      }

      .card-score {
        border-left: none;
        border-top: 1px solid var(--line);
        padding-left: 0;
        padding-top: 8px;
      }
    }
  </style>
</head>
<body>
  <main class="shell">
    <section class="hero">
      <p class="eyebrow">Security posture report</p>
      <h1>VSCode Security Audit Report</h1>
      <p class="hero-copy">A consolidated view of extension security risk, findings, and recommended actions for governance and remediation.</p>
      <div class="hero-meta">
        <span class="meta-chip">Generated: ${this.escapeHtml(report.generatedAt.toLocaleString())}</span>
        <span class="meta-chip">Scanned extensions: ${report.scannedExtensions}</span>
        <span class="meta-chip">Total findings: ${report.findings.length}</span>
        <span class="meta-chip">Detailed filter: ${this.escapeHtml(this.formatDetailedFindingTypeFilter(detailedTypeFilter))}</span>
      </div>
    </section>

    <section class="panel stats">
      <article class="stat-card"><div class="stat-value">${report.totalExtensions}</div><div class="stat-label">Total Extensions</div></article>
      <article class="stat-card"><div class="stat-value">${report.scannedExtensions}</div><div class="stat-label">Scanned</div></article>
      <article class="stat-card"><div class="stat-value critical">${criticalCount}</div><div class="stat-label">Critical Extensions</div></article>
      <article class="stat-card"><div class="stat-value high">${highCount}</div><div class="stat-label">High Extensions</div></article>
      <article class="stat-card"><div class="stat-value medium">${mediumCount}</div><div class="stat-label">Medium Extensions</div></article>
      <article class="stat-card"><div class="stat-value">${report.findings.length}</div><div class="stat-label">Findings (All)</div></article>
    </section>

    <section class="panel">
      <h2 class="panel-title">Critical and High Side-by-Side</h2>
      <table class="registry-table">
        <thead>
          <tr>
            <th>Metric</th>
            <th>Critical</th>
            <th>High</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>Extensions (risk level)</td>
            <td class="critical">${criticalCount}</td>
            <td class="high">${highCount}</td>
          </tr>
          <tr>
            <td>Findings (severity)</td>
            <td class="critical">${findingSeverityCounts.critical}</td>
            <td class="high">${findingSeverityCounts.high}</td>
          </tr>
        </tbody>
      </table>
    </section>

    <section class="panel">
      <h2 class="panel-title">Since Last Scan</h2>
      ${trendMarkup}
    </section>

    <section class="split">
      <article class="panel">
        <h2 class="panel-title">Extension Risk Level Distribution</h2>
        <table>
          <thead>
            <tr>
              <th>Risk Level</th>
              <th>Count</th>
            </tr>
          </thead>
          <tbody>
            ${riskRows}
          </tbody>
        </table>
      </article>

      <article class="panel">
        <h2 class="panel-title">Findings Mix and Severity</h2>
        <div class="finding-grid">
          <div class="finding-card"><div class="finding-count critical">${findingSeverityCounts.critical}</div><div class="finding-label">Critical Findings</div></div>
          <div class="finding-card"><div class="finding-count high">${findingSeverityCounts.high}</div><div class="finding-label">High Findings</div></div>
          <div class="finding-card"><div class="finding-count">${findingCounts.cve}</div><div class="finding-label">Known CVEs</div></div>
          <div class="finding-card"><div class="finding-count">${findingCounts.vulnerability}</div><div class="finding-label">Non-CVE Vulnerability</div></div>
          <div class="finding-card"><div class="finding-count">${findingCounts.overPrivileged}</div><div class="finding-label">Over-Privileged</div></div>
          <div class="finding-card"><div class="finding-count">${findingCounts.behavioral}</div><div class="finding-label">Behavioral</div></div>
          <div class="finding-card"><div class="finding-count">${findingCounts.reputation}</div><div class="finding-label">Reputation</div></div>
        </div>
      </article>
    </section>

    <section class="split">
      <article class="panel">
        <h2 class="panel-title">CVE Severity Breakdown (Finding Count)</h2>
        <table class="registry-table">
          <thead>
            <tr>
              <th>Severity</th>
              <th>Count</th>
            </tr>
          </thead>
          <tbody>
            ${cveSeverityRows}
          </tbody>
        </table>
      </article>
      <article class="panel">
        <h2 class="panel-title">Over-Privileged Severity Breakdown (Finding Count)</h2>
        <table class="registry-table">
          <thead>
            <tr>
              <th>Severity</th>
              <th>Count</th>
            </tr>
          </thead>
          <tbody>
            ${overPrivilegedSeverityRows}
          </tbody>
        </table>
      </article>
    </section>

    <section class="split">
      <article class="panel">
        <h2 class="panel-title">CVE Findings by Extension</h2>
        ${cveByExtensionMarkup}
      </article>
      <article class="panel">
        <h2 class="panel-title">Over-Privileged Findings by Extension</h2>
        ${overPrivilegedByExtensionMarkup}
      </article>
    </section>

    <section class="panel extensions">
      <h2 class="panel-title">Top Risk Extensions</h2>
      <div class="extension-list">
        ${topRiskMarkup}
      </div>
    </section>

    <section class="panel">
      <h2 class="panel-title">CVE Register (Source + Explanation)</h2>
      ${cveRegistryMarkup}
    </section>

    <section class="panel">
      <h2 class="panel-title">Over-Privileged Findings</h2>
      ${overPrivilegedRegistryMarkup}
    </section>

    <section class="panel">
      <h2 class="panel-title">Vulnerability Findings (Non-CVE)</h2>
      ${vulnerabilityRegistryMarkup}
    </section>

    <section class="panel">
      <h2 class="panel-title">Behavioral Findings</h2>
      ${behavioralRegistryMarkup}
    </section>

    <section class="panel">
      <h2 class="panel-title">Reputation Findings</h2>
      ${reputationRegistryMarkup}
    </section>

    <section class="panel">
      <h2 class="panel-title">AI Service Usage</h2>
      ${(() => {
        const aiCompRows = this.collectAiServiceFindingsFromReport(report);
        return aiCompRows.length > 0
          ? `<p><strong>${aiCompRows.length}</strong> AI-related finding(s) across <strong>${[...new Set(aiCompRows.map(r => r.extensionId))].length}</strong> extension(s).</p>
      <table class="registry-table">
        <thead>
          <tr>
            <th>Extension</th>
            <th>Extension ID</th>
            <th>Finding</th>
            <th>Severity</th>
            <th>Evidence</th>
          </tr>
        </thead>
        <tbody>
          ${aiCompRows.map(row => `
            <tr>
              <td>${this.escapeHtml(row.extensionName)}</td>
              <td>${this.escapeHtml(row.extensionId)}</td>
              <td>${this.escapeHtml(row.finding.title)}</td>
              <td>${this.severityBadgeHtml(row.finding.severity)}</td>
              <td>${this.escapeHtml(row.finding.evidence)}</td>
            </tr>`).join('')}
        </tbody>
      </table>`
          : '<div class="empty-state">No AI service integrations were detected.</div>';
      })()}
    </section>

    <section class="panel recommendations">
      <h2 class="panel-title">Recommended Actions</h2>
      <ul class="recommendations-list">
        ${recommendationMarkup}
      </ul>
    </section>
  </main>
</body>
</html>`;
  }

  private getSeverityCounts(findings: SecurityFinding[]): SeverityCounts {
    const counts: SeverityCounts = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0
    };

    for (const finding of findings) {
      switch ((finding.severity || '').toLowerCase()) {
        case 'critical':
          counts.critical += 1;
          break;
        case 'high':
          counts.high += 1;
          break;
        case 'medium':
          counts.medium += 1;
          break;
        case 'low':
          counts.low += 1;
          break;
        default:
          counts.info += 1;
          break;
      }
    }

    return counts;
  }

  private getSeverityCountsByFindingType(findings: SecurityFinding[]): FindingTypeSeverityCounts {
    return {
      cve: this.getSeverityCounts(findings.filter(finding => resolveFindingType(finding) === FindingType.CVE)),
      vulnerability: this.getSeverityCounts(findings.filter(finding => resolveFindingType(finding) === FindingType.VULNERABILITY)),
      overPrivileged: this.getSeverityCounts(findings.filter(finding => resolveFindingType(finding) === FindingType.OVER_PRIVILEGED)),
      reputation: this.getSeverityCounts(findings.filter(finding => resolveFindingType(finding) === FindingType.REPUTATION)),
      behavioral: this.getSeverityCounts(findings.filter(finding => resolveFindingType(finding) === FindingType.BEHAVIORAL))
    };
  }

  private getSeverityTotal(counts: SeverityCounts): number {
    return counts.critical + counts.high + counts.medium + counts.low + counts.info;
  }

  private getDefaultDetailedFindingTypes(): FindingType[] {
    return [
      FindingType.CVE,
      FindingType.VULNERABILITY,
      FindingType.OVER_PRIVILEGED,
      FindingType.REPUTATION,
      FindingType.BEHAVIORAL
    ];
  }

  private isFindingTypeValue(value: string): value is FindingType {
    return this.getDefaultDetailedFindingTypes().includes(value as FindingType);
  }

  private getDetailedFindingTypeFilter(): Set<FindingType> {
    const defaults = this.getDefaultDetailedFindingTypes();
    const config = vscode.workspace.getConfiguration('securityAuditor');
    const configured = config.get<string[]>('reportDetailedFindingTypes', defaults);
    const selected = new Set<FindingType>();

    for (const value of configured) {
      if (this.isFindingTypeValue(value)) {
        selected.add(value);
      }
    }

    if (selected.size === 0) {
      for (const type of defaults) {
        selected.add(type);
      }
    }

    return selected;
  }

  private formatDetailedFindingTypeFilter(filter: Set<FindingType>): string {
    const orderedTypes = this.getDefaultDetailedFindingTypes().filter(type => filter.has(type));
    return orderedTypes.map(type => this.findingTypeLabel(type)).join(', ');
  }

  private filterFindingsByDetailedType(findings: SecurityFinding[], filter: Set<FindingType>): SecurityFinding[] {
    return findings.filter(finding => filter.has(resolveFindingType(finding)))
      .sort((a, b) => this.severityRank(a.severity) - this.severityRank(b.severity));
  }

  private filterCveRowsByDetailedType<T>(rows: T[], filter: Set<FindingType>): T[] {
    return filter.has(FindingType.CVE) ? rows : [];
  }

  private filterOverPrivilegedRowsByDetailedType<T>(rows: T[], filter: Set<FindingType>): T[] {
    return filter.has(FindingType.OVER_PRIVILEGED) ? rows : [];
  }

  private detailedTypeFilteredMarkdownMessage(type: FindingType): string {
    return `- ${this.findingTypeLabel(type)} detailed findings are hidden by \`securityAuditor.reportDetailedFindingTypes\`.\n\n`;
  }

  private detailedTypeFilteredHtmlMessage(type: FindingType): string {
    return `<div class="empty-state">${this.escapeHtml(`${this.findingTypeLabel(type)} detailed findings are hidden by securityAuditor.reportDetailedFindingTypes.`)}</div>`;
  }

  private getSeverityCountsFromRows(rows: Array<{ severity: string }>): SeverityCounts {
    const counts: SeverityCounts = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0
    };

    for (const row of rows) {
      switch ((row.severity || '').toLowerCase()) {
        case 'critical':
          counts.critical += 1;
          break;
        case 'high':
          counts.high += 1;
          break;
        case 'medium':
          counts.medium += 1;
          break;
        case 'low':
          counts.low += 1;
          break;
        default:
          counts.info += 1;
          break;
      }
    }

    return counts;
  }

  private collectReportCveRows(report: AuditReport): ExtensionCveDetailRow[] {
    if (report.scanResults && report.scanResults.length > 0) {
      return this.collectCveRowsFromScanResults(report.scanResults);
    }

    return this.collectCveRows(report.findings).map(row => ({
      ...row,
      extensionName: 'Unknown extension',
      extensionId: 'unknown-extension'
    }));
  }

  private collectReportOverPrivilegedRows(report: AuditReport): ExtensionOverPrivilegedDetailRow[] {
    if (report.scanResults && report.scanResults.length > 0) {
      return this.collectOverPrivilegedRowsFromScanResults(report.scanResults);
    }

    return this.collectOverPrivilegedRows(report.findings).map(row => ({
      ...row,
      extensionName: 'Unknown extension',
      extensionId: 'unknown-extension'
    }));
  }

  private summarizeRowsByExtension<T extends { extensionName: string; extensionId: string }>(rows: T[]): ExtensionFindingCountRow[] {
    const counts = new Map<string, ExtensionFindingCountRow>();

    for (const row of rows) {
      const key = `${row.extensionId}||${row.extensionName}`;
      const existing = counts.get(key);
      if (existing) {
        existing.count += 1;
      } else {
        counts.set(key, {
          extensionName: row.extensionName,
          extensionId: row.extensionId,
          count: 1
        });
      }
    }

    return Array.from(counts.values())
      .sort((a, b) => {
        if (b.count !== a.count) {
          return b.count - a.count;
        }

        return a.extensionName.localeCompare(b.extensionName);
      });
  }

  private collectCveRows(findings: SecurityFinding[]): CveDetailRow[] {
    return findings
      .filter(finding => finding.findingType === 'cve' || !!finding.cveId || this.extractCveId(finding) !== undefined)
      .sort((a, b) => this.severityRank(a.severity) - this.severityRank(b.severity))
      .map(finding => {
        const cveId = finding.cveId || this.extractCveId(finding) || 'CVE-UNKNOWN';
        const source = this.getCveSource(finding);

        return {
          cveId,
          source,
          nvdCorroborated: this.isNvdCorroborated(finding),
          severity: finding.severity,
          title: finding.title,
          description: finding.description,
          evidence: finding.evidence,
          recommendation: finding.recommendation
        };
      });
  }

  private collectOverPrivilegedRows(findings: SecurityFinding[]): OverPrivilegedDetailRow[] {
    return findings
      .filter(finding => {
        if (finding.findingType === 'over-privileged') {
          return true;
        }

        if (finding.category === FindingCategory.PERMISSIONS) {
          return true;
        }

        // Fallback for legacy findings that may not include type/category metadata.
        if (finding.findingType || finding.category) {
          return false;
        }

        const text = `${finding.title} ${finding.description} ${finding.category}`.toLowerCase();
        return text.includes('over-privileged');
      })
      .sort((a, b) => this.severityRank(a.severity) - this.severityRank(b.severity))
      .map(finding => ({
        severity: finding.severity,
        title: finding.title,
        description: finding.description,
        evidence: finding.evidence,
        recommendation: finding.recommendation
      }));
  }

  private collectCveRowsFromScanResults(scanResults: ScanResult[]): ExtensionCveDetailRow[] {
    const rows: ExtensionCveDetailRow[] = [];

    for (const result of scanResults) {
      for (const row of this.collectCveRows(result.findings)) {
        rows.push({
          ...row,
          extensionName: result.extensionInfo.displayName,
          extensionId: result.extensionInfo.id
        });
      }
    }

    return rows.sort((a, b) => this.severityRank(a.severity) - this.severityRank(b.severity));
  }

  private collectOverPrivilegedRowsFromScanResults(scanResults: ScanResult[]): ExtensionOverPrivilegedDetailRow[] {
    const rows: ExtensionOverPrivilegedDetailRow[] = [];

    for (const result of scanResults) {
      for (const row of this.collectOverPrivilegedRows(result.findings)) {
        rows.push({
          ...row,
          extensionName: result.extensionInfo.displayName,
          extensionId: result.extensionInfo.id
        });
      }
    }

    return rows.sort((a, b) => this.severityRank(a.severity) - this.severityRank(b.severity));
  }

  private collectGenericFindingRows(findings: SecurityFinding[], type: FindingType): GenericFindingDetailRow[] {
    return findings
      .filter(finding => resolveFindingType(finding) === type)
      .sort((a, b) => this.severityRank(a.severity) - this.severityRank(b.severity))
      .map(finding => ({
        severity: finding.severity,
        title: finding.title,
        description: finding.description,
        evidence: finding.evidence,
        recommendation: finding.recommendation
      }));
  }

  private collectGenericFindingRowsFromScanResults(scanResults: ScanResult[], type: FindingType): ExtensionGenericFindingDetailRow[] {
    const rows: ExtensionGenericFindingDetailRow[] = [];

    for (const result of scanResults) {
      for (const row of this.collectGenericFindingRows(result.findings, type)) {
        rows.push({
          ...row,
          extensionName: result.extensionInfo.displayName,
          extensionId: result.extensionInfo.id
        });
      }
    }

    return rows.sort((a, b) => this.severityRank(a.severity) - this.severityRank(b.severity));
  }

  private collectReportGenericFindingRows(report: AuditReport, type: FindingType): ExtensionGenericFindingDetailRow[] {
    if (report.scanResults && report.scanResults.length > 0) {
      return this.collectGenericFindingRowsFromScanResults(report.scanResults, type);
    }

    return this.collectGenericFindingRows(report.findings, type).map(row => ({
      ...row,
      extensionName: 'Unknown extension',
      extensionId: 'unknown-extension'
    }));
  }

  private filterGenericRowsByDetailedType(rows: ExtensionGenericFindingDetailRow[], filter: Set<FindingType>, type: FindingType): ExtensionGenericFindingDetailRow[] {
    return filter.has(type) ? rows : [];
  }

  private extractCveId(finding: SecurityFinding): string | undefined {
    const candidates = [finding.cveId, finding.id, finding.title, finding.description, finding.evidence]
      .filter((value): value is string => typeof value === 'string' && value.length > 0);

    for (const candidate of candidates) {
      const match = candidate.match(/CVE-\d{4}-\d{4,8}/i);
      if (match) {
        return match[0].toUpperCase();
      }
    }

    return undefined;
  }

  private severityRank(severity: string): number {
    switch ((severity || '').toLowerCase()) {
      case 'critical': return 0;
      case 'high': return 1;
      case 'medium': return 2;
      case 'low': return 3;
      case 'info': return 4;
      default: return 5;
    }
  }

  private getCveSource(finding: SecurityFinding): 'OSV' | 'NVD' {
    const combined = `${finding.id || ''} ${finding.title || ''} ${finding.description || ''} ${finding.evidence || ''}`.toLowerCase();
    if (this.isNvdCorroborated(finding) || combined.includes('source: nvd')) {
      return 'NVD';
    }

    if (combined.includes('osv') || (finding.id || '').startsWith('LIVE_')) {
      return 'OSV';
    }

    return 'NVD';
  }

  private isNvdCorroborated(finding: SecurityFinding): boolean {
    const evidence = finding.evidence || '';
    return /corroborated by nvd|corroborated with osv/i.test(evidence);
  }

  private cveReferenceUrl(cveId: string, source: 'OSV' | 'NVD'): string {
    const encodedCveId = encodeURIComponent(cveId);
    if (source === 'NVD') {
      return `https://nvd.nist.gov/vuln/detail/${encodedCveId}`;
    }

    return `https://osv.dev/vulnerability/${encodedCveId}`;
  }

  private cveSourceLabel(source: 'OSV' | 'NVD', dualSource: boolean): string {
    if (!dualSource) {
      return source;
    }

    return source === 'NVD' ? 'NVD (OSV corroborated)' : 'OSV (NVD corroborated)';
  }

  private cveAdvisoryMarkdown(cveId: string, source: 'OSV' | 'NVD', dualSource: boolean): string {
    const primaryAdvisory = `[${source}](${this.cveReferenceUrl(cveId, source)})`;
    if (!dualSource) {
      return primaryAdvisory;
    }

    const corroborationSource = source === 'NVD' ? 'OSV' : 'NVD';
    return `${primaryAdvisory} / [${corroborationSource}](${this.cveReferenceUrl(cveId, corroborationSource)})`;
  }

  private cveAdvisoryHtml(cveId: string, source: 'OSV' | 'NVD', dualSource: boolean): string {
    const primaryAdvisory = `<a href="${this.escapeHtml(this.cveReferenceUrl(cveId, source))}" target="_blank" rel="noreferrer">${this.escapeHtml(source)}</a>`;
    if (!dualSource) {
      return primaryAdvisory;
    }

    const corroborationSource = source === 'NVD' ? 'OSV' : 'NVD';
    const corroborationAdvisory = `<a href="${this.escapeHtml(this.cveReferenceUrl(cveId, corroborationSource))}" target="_blank" rel="noreferrer">${this.escapeHtml(corroborationSource)}</a>`;
    return `${primaryAdvisory} / ${corroborationAdvisory}`;
  }

  private severityBadgeHtml(severity: string): string {
    const label = (severity || 'info').toUpperCase();
    const cssClass = this.toSeverityClass(severity || 'info');
    return `<span class="severity-badge ${cssClass}">${this.escapeHtml(label)}</span>`;
  }

  private markdownCell(value: unknown): string {
    return String(value ?? '')
      .replace(/\|/g, '\\|')
      .replace(/\r?\n/g, '<br>')
      .trim();
  }

  private markdownSeverityLabel(severity: string): string {
    return `**${this.markdownCell((severity || 'info').toUpperCase())}**`;
  }

  private findingTypeLabel(type: FindingType): string {
    switch (type) {
      case FindingType.CVE:
        return 'CVE';
      case FindingType.VULNERABILITY:
        return 'Non-CVE Vulnerability';
      case FindingType.OVER_PRIVILEGED:
        return 'Over-Privileged';
      case FindingType.REPUTATION:
        return 'Reputation';
      case FindingType.BEHAVIORAL:
      default:
        return 'Behavioral';
    }
  }

  private toRiskClass(level?: RiskLevel): string {
    switch (level) {
      case RiskLevel.CRITICAL:
        return 'risk-critical';
      case RiskLevel.HIGH:
        return 'risk-high';
      case RiskLevel.MEDIUM:
        return 'risk-medium';
      case RiskLevel.LOW:
        return 'risk-low';
      case RiskLevel.SAFE:
        return 'risk-safe';
      default:
        return 'risk-unknown';
    }
  }

  private toSeverityClass(severity: string): string {
    switch ((severity || '').toLowerCase()) {
      case 'critical':
        return 'severity-critical';
      case 'high':
        return 'severity-high';
      case 'medium':
        return 'severity-medium';
      case 'low':
        return 'severity-low';
      default:
        return 'severity-info';
    }
  }

  private escapeHtml(value: string): string {
    return value
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  private collectAiServiceFindings(findings: SecurityFinding[]): SecurityFinding[] {
    return findings.filter(f => f.category === FindingCategory.AI_INTEGRATION);
  }

  private collectAiServiceFindingsFromScanResults(scanResults: ScanResult[]): { extensionName: string; extensionId: string; finding: SecurityFinding }[] {
    const rows: { extensionName: string; extensionId: string; finding: SecurityFinding }[] = [];
    for (const result of scanResults) {
      for (const finding of result.findings) {
        if (finding.category === FindingCategory.AI_INTEGRATION) {
          rows.push({ extensionName: result.extensionInfo.displayName, extensionId: result.extensionInfo.id, finding });
        }
      }
    }
    return rows;
  }

  private collectAiServiceFindingsFromReport(report: AuditReport): { extensionName: string; extensionId: string; finding: SecurityFinding }[] {
    if (report.scanResults && report.scanResults.length > 0) {
      return this.collectAiServiceFindingsFromScanResults(report.scanResults);
    }
    return this.collectAiServiceFindings(report.findings).map(f => ({ extensionName: 'Unknown', extensionId: 'unknown', finding: f }));
  }

  /**
   * Save report to file
   */
  public async saveReport(report: AuditReport, format: 'json' | 'markdown' | 'html' = 'json'): Promise<string | undefined> {
    let content: string;
    let extension: string;

    switch (format) {
      case 'json':
        content = await this.exportToJSON(report);
        extension = 'json';
        break;
      case 'markdown':
        content = await this.exportToMarkdown(report);
        extension = 'md';
        break;
      case 'html':
        content = await this.exportToHTML(report);
        extension = 'html';
        break;
    }

    const defaultUri = vscode.Uri.file(
      path.join(
        vscode.workspace.workspaceFolders?.[0]?.uri.fsPath || '',
        `security-audit-report-${Date.now()}.${extension}`
      )
    );

    const uri = await vscode.window.showSaveDialog({
      defaultUri: defaultUri,
      filters: {
        [format.toUpperCase()]: [extension]
      }
    });

    if (uri) {
      fs.writeFileSync(uri.fsPath, content, 'utf-8');
      return uri.fsPath;
    }

    return undefined;
  }

  /**
   * Save executive one-page view to file
   */
  public async saveExecutiveView(scanResults: ScanResult[], format: 'markdown' | 'html' = 'html'): Promise<string | undefined> {
    let content: string;
    let extension: string;
    let filterLabel: string;

    if (format === 'html') {
      content = await this.exportExecutiveViewToHTML(scanResults);
      extension = 'html';
      filterLabel = 'HTML';
    } else {
      content = this.generateExecutiveViewMarkdown(scanResults);
      extension = 'md';
      filterLabel = 'Markdown';
    }

    const defaultUri = vscode.Uri.file(
      path.join(
        vscode.workspace.workspaceFolders?.[0]?.uri.fsPath || '',
        `security-executive-view-${Date.now()}.${extension}`
      )
    );

    const uri = await vscode.window.showSaveDialog({
      defaultUri,
      filters: {
        [filterLabel]: [extension]
      }
    });

    if (uri) {
      fs.writeFileSync(uri.fsPath, content, 'utf-8');
      return uri.fsPath;
    }

    return undefined;
  }

  /**
   * Save individual extension breakdown to file
   */
  public async saveExtensionReport(scanResult: ScanResult, format: 'markdown' | 'html' = 'html', context?: ExtensionReportContext): Promise<string | undefined> {
    let content: string;
    let extension: string;
    let filterLabel: string;

    if (format === 'html') {
      content = await this.exportExtensionReportToHTML(scanResult, context);
      extension = 'html';
      filterLabel = 'HTML';
    } else {
      content = this.generateExtensionReportMarkdown(scanResult);
      extension = 'md';
      filterLabel = 'Markdown';
    }

    const safeExtensionId = this.sanitizeForFileName(scanResult.extensionInfo.id);
    const defaultUri = vscode.Uri.file(
      path.join(
        vscode.workspace.workspaceFolders?.[0]?.uri.fsPath || '',
        `security-extension-report-${safeExtensionId}-${Date.now()}.${extension}`
      )
    );

    const uri = await vscode.window.showSaveDialog({
      defaultUri,
      filters: {
        [filterLabel]: [extension]
      }
    });

    if (uri) {
      fs.writeFileSync(uri.fsPath, content, 'utf-8');
      return uri.fsPath;
    }

    return undefined;
  }

  /**
   * Backward-compatible wrapper retained for older call sites.
   */
  public async saveExecutiveViewMarkdown(markdown: string): Promise<string | undefined> {
    const defaultUri = vscode.Uri.file(
      path.join(
        vscode.workspace.workspaceFolders?.[0]?.uri.fsPath || '',
        `security-executive-view-${Date.now()}.md`
      )
    );

    const uri = await vscode.window.showSaveDialog({
      defaultUri,
      filters: {
        Markdown: ['md']
      }
    });

    if (uri) {
      fs.writeFileSync(uri.fsPath, markdown, 'utf-8');
      return uri.fsPath;
    }

    return undefined;
  }

  private sanitizeForFileName(value: string): string {
    return value
      .toLowerCase()
      .replace(/[^a-z0-9._-]+/g, '-')
      .replace(/-+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 80) || 'extension';
  }

  /**
   * Generate executive summary
   */
  public generateExecutiveSummary(report: AuditReport): string {
    const critical = report.riskDistribution.get(RiskLevel.CRITICAL) || 0;
    const high = report.riskDistribution.get(RiskLevel.HIGH) || 0;
    const medium = report.riskDistribution.get(RiskLevel.MEDIUM) || 0;

    let summary = `Security Audit Summary for ${report.totalExtensions} extensions:\n\n`;

    if (critical > 0) {
      summary += `🔴 CRITICAL: ${critical} extension(s) pose severe security risks\n`;
    }
    if (high > 0) {
      summary += `🟠 HIGH: ${high} extension(s) have significant security concerns\n`;
    }
    if (medium > 0) {
      summary += `🟡 MEDIUM: ${medium} extension(s) have moderate security findings\n`;
    }

    summary += `\nTotal security findings: ${report.findings.length}\n`;

    if (critical + high > 0) {
      summary += '\n⚠️ Immediate action recommended for high-risk extensions.';
    }

    return summary;
  }
}

