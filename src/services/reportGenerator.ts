import * as vscode from 'vscode';
import * as fs from 'fs';
import * as path from 'path';
import { AuditReport, ExtensionInfo, RiskLevel, SecurityFinding, ScanResult, ScanTrendSummary } from '../types';
import { countFindingsByType, getVulnerabilityExposureCount } from '../utils/findingType';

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
    const sortedResults = scanResults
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
    // Convert Map to object for JSON serialization
    const reportData = {
      ...report,
      riskDistribution: Object.fromEntries(report.riskDistribution)
    };

    return JSON.stringify(reportData, null, 2);
  }

  /**
   * Export report to Markdown
   */
  public async exportToMarkdown(report: AuditReport): Promise<string> {
    let md = '# VSCode Security Audit Report\n\n';
    md += `**Generated:** ${report.generatedAt.toLocaleString()}\n\n`;
    md += `**Total Extensions:** ${report.totalExtensions}\n`;
    md += `**Scanned Extensions:** ${report.scannedExtensions}\n\n`;

    md += '## Risk Distribution\n\n';
    md += '| Risk Level | Count |\n';
    md += '|------------|-------|\n';
    for (const [level, count] of report.riskDistribution.entries()) {
      md += `| ${level.toUpperCase()} | ${count} |\n`;
    }
    md += '\n';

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
    for (let i = 0; i < Math.min(10, report.topRisks.length); i++) {
      const ext = report.topRisks[i];
      md += `### ${i + 1}. ${ext.displayName}\n`;
      md += `- **ID:** ${ext.id}\n`;
      md += `- **Publisher:** ${ext.publisher}\n`;
      md += `- **Version:** ${ext.version}\n`;
      md += `- **Risk Score:** ${ext.riskScore}/100 (${ext.riskLevel?.toUpperCase()})\n`;
      
      if (ext.findings && ext.findings.length > 0) {
        md += `- **Findings:** ${ext.findings.length}\n`;
        md += '  - Critical: ' + ext.findings.filter(f => f.severity === 'critical').length + '\n';
        md += '  - High: ' + ext.findings.filter(f => f.severity === 'high').length + '\n';
        md += '  - Medium: ' + ext.findings.filter(f => f.severity === 'medium').length + '\n';
      }
      md += '\n';
    }

    md += '## Recommendations\n\n';
    for (const rec of report.recommendations) {
      md += `- ${rec}\n`;
    }

    md += '\n## Summary Statistics\n\n';
    const totalFindings = report.findings.length;
    const criticalFindings = report.findings.filter(f => f.severity === 'critical').length;
    const highFindings = report.findings.filter(f => f.severity === 'high').length;
    const typeCounts = countFindingsByType(report.findings);
    const cveFindings = typeCounts.cve;
    const vulnerabilityFindings = getVulnerabilityExposureCount(typeCounts);
    const overPrivilegedFindings = typeCounts.overPrivileged;
    const behavioralFindings = typeCounts.behavioral;
    
    md += `- **Total Findings:** ${totalFindings}\n`;
    md += `- **Critical Findings:** ${criticalFindings}\n`;
    md += `- **High Severity Findings:** ${highFindings}\n`;
    md += `- **Known CVEs:** ${cveFindings}\n`;
    md += `- **Vulnerability Exposure (CVE + Vulnerability):** ${vulnerabilityFindings}\n`;
    md += `- **Over-Privileged Findings:** ${overPrivilegedFindings}\n`;
    md += `- **Behavioral Findings:** ${behavioralFindings}\n`;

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

    const cveFindings = scanResults.reduce((count, result) => {
      const typeCounts = countFindingsByType(result.findings);
      return count + typeCounts.cve;
    }, 0);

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
    md += `**Scope:** ${totalExtensions} installed extensions scanned\n\n`;

    md += '## Executive Snapshot\n\n';
    md += `- **Critical Risk Extensions:** ${critical}\n`;
    md += `- **High Risk Extensions:** ${high}\n`;
    md += `- **Medium Risk Extensions:** ${medium}\n`;
    md += `- **Known CVE Findings:** ${cveFindings}\n`;
    md += `- **Extensions Behind Latest Version:** ${updateGaps.length}\n\n`;

    md += '## Policy Posture\n\n';
    md += `- **Risk Threshold Policy:** ${riskThreshold}\n`;
    md += `- **Allowlist Count:** ${allowList.length}\n`;
    md += `- **Blocklist Count:** ${blockList.length}\n`;
    md += `- **Live CVE Intelligence:** ${enableLiveCveChecks ? 'Enabled' : 'Disabled'}\n`;
    md += `- **Marketplace Intelligence:** ${enableOnlineReputation ? 'Enabled' : 'Disabled'}\n`;
    md += `- **GitHub Intelligence:** ${enableGitHubReputation ? 'Enabled' : 'Disabled'}\n`;
    md += `- **Trusted Vendor Sensitivity:** ${trustedVendorSensitivity}\n\n`;

    md += '## Highest-Risk Extensions\n\n';
    md += '| Extension | Publisher | Risk Score | CVEs | Update Gap |\n';
    md += '|---|---|---:|---:|---|\n';
    for (const result of topRisks) {
      const cveCount = countFindingsByType(result.findings).cve;
      const marketSignal = result.extensionInfo.communitySignals?.find(signal => signal.source === 'vscode-marketplace');
      const updateGap = marketSignal?.updateAvailable
        ? `${marketSignal.installedVersion || '?'} → ${marketSignal.latestVersion || '?'}`
        : 'No';
      md += `| ${result.extensionInfo.displayName} | ${result.extensionInfo.publisher} | ${result.riskScore}/100 | ${cveCount} | ${updateGap} |\n`;
    }
    md += '\n';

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
    md += '- **Monitoring:** Keep live CVE and online intelligence enabled for continuous visibility.\n';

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

    const cveFindings = scanResults.reduce((count, result) => {
      const typeCounts = countFindingsByType(result.findings);
      return count + typeCounts.cve;
    }, 0);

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
      </div>
    </section>

    <section class="panel metrics">
      <article class="metric"><div class="metric-value">${totalExtensions}</div><div class="metric-label">Scanned</div></article>
      <article class="metric"><div class="metric-value critical">${critical}</div><div class="metric-label">Critical</div></article>
      <article class="metric"><div class="metric-value high">${high}</div><div class="metric-label">High</div></article>
      <article class="metric"><div class="metric-value medium">${medium}</div><div class="metric-label">Medium</div></article>
      <article class="metric"><div class="metric-value">${cveFindings}</div><div class="metric-label">Known CVEs</div></article>
      <article class="metric"><div class="metric-value">${updateGaps.length}</div><div class="metric-label">Update Gaps</div></article>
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
  </main>
</body>
</html>`;
  }

  /**
   * Generate individual extension breakdown report (Markdown)
   */
  public generateExtensionReportMarkdown(scanResult: ScanResult): string {
    const extension = scanResult.extensionInfo;
    const typeCounts = countFindingsByType(scanResult.findings);
    const severityCounts = {
      critical: scanResult.findings.filter(f => f.severity === 'critical').length,
      high: scanResult.findings.filter(f => f.severity === 'high').length,
      medium: scanResult.findings.filter(f => f.severity === 'medium').length,
      low: scanResult.findings.filter(f => f.severity === 'low').length,
      info: scanResult.findings.filter(f => f.severity === 'info').length
    };

    let md = `# Extension Security Breakdown: ${extension.displayName}\n\n`;
    md += `**Generated:** ${new Date().toLocaleString()}\n`;
    md += `**Extension ID:** ${extension.id}\n`;
    md += `**Publisher:** ${extension.publisher}\n`;
    md += `**Version:** ${extension.version}\n`;
    md += `**Risk Score:** ${scanResult.riskScore}/100\n`;
    md += `**Risk Level:** ${scanResult.riskLevel.toUpperCase()}\n\n`;

    md += '## Findings Snapshot\n\n';
    md += `- Total Findings: ${scanResult.findings.length}\n`;
    md += `- Critical: ${severityCounts.critical}\n`;
    md += `- High: ${severityCounts.high}\n`;
    md += `- Medium: ${severityCounts.medium}\n`;
    md += `- Low: ${severityCounts.low}\n`;
    md += `- Info: ${severityCounts.info}\n\n`;

    md += '## Finding Types\n\n';
    md += `- CVE: ${typeCounts.cve}\n`;
    md += `- Vulnerability Exposure (CVE + Vulnerability): ${getVulnerabilityExposureCount(typeCounts)}\n`;
    md += `- Non-CVE Vulnerability: ${typeCounts.vulnerability}\n`;
    md += `- Over-Privileged: ${typeCounts.overPrivileged}\n`;
    md += `- Reputation: ${typeCounts.reputation}\n`;
    md += `- Behavioral: ${typeCounts.behavioral}\n\n`;

    if (scanResult.riskBreakdown) {
      md += '## Risk Score Breakdown\n\n';
      md += `- Weighted finding subtotal: ${scanResult.riskBreakdown.weightedFindingScore}\n`;
      md += `- CVE weighted contribution: ${scanResult.riskBreakdown.typeContributions.cve}\n`;
      md += `- Vulnerability weighted contribution: ${scanResult.riskBreakdown.typeContributions.vulnerability}\n`;
      md += `- Over-privileged weighted contribution: ${scanResult.riskBreakdown.typeContributions.overPrivileged}\n`;
      md += `- Behavioral weighted contribution: ${scanResult.riskBreakdown.typeContributions.behavioral}\n`;
      md += `- Reputation weighted contribution: ${scanResult.riskBreakdown.typeContributions.reputation}\n`;
      md += `- Characteristics multiplier: x${scanResult.riskBreakdown.characteristicsMultiplier}\n`;
      md += `- Category bonus: +${scanResult.riskBreakdown.categoryBonus}\n`;
      md += `- Pre-normalization score: ${scanResult.riskBreakdown.preNormalizationScore}\n`;
      md += `- Final score (0-100): ${scanResult.riskBreakdown.finalScore}\n\n`;
    }

    md += '## Detailed Findings\n\n';
    if (scanResult.findings.length === 0) {
      md += '- No findings detected for this extension.\n';
      return md;
    }

    for (const finding of scanResult.findings) {
      md += `### ${finding.title}\n`;
      md += `- Severity: ${finding.severity}\n`;
      md += `- Category: ${finding.category}\n`;
      if (finding.cveId) {
        md += `- CVE: ${finding.cveId}\n`;
      }
      md += `- Description: ${finding.description}\n`;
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
  public async exportExtensionReportToHTML(scanResult: ScanResult): Promise<string> {
    const extension = scanResult.extensionInfo;
    const typeCounts = countFindingsByType(scanResult.findings);
    const severityCounts = {
      critical: scanResult.findings.filter(f => f.severity === 'critical').length,
      high: scanResult.findings.filter(f => f.severity === 'high').length,
      medium: scanResult.findings.filter(f => f.severity === 'medium').length,
      low: scanResult.findings.filter(f => f.severity === 'low').length,
      info: scanResult.findings.filter(f => f.severity === 'info').length
    };

    const findingMarkup = scanResult.findings.length > 0
      ? scanResult.findings.map((finding, index) => {
        const severityClass = this.toSeverityClass(finding.severity);
        const locationLabel = finding.location
          ? `${finding.location.file}${finding.location.line ? `:${finding.location.line}` : ''}`
          : 'N/A';

        return `
        <article class="finding-card">
          <div class="finding-index">${index + 1}</div>
          <div class="finding-main">
            <h3>${this.escapeHtml(finding.title)}</h3>
            <div class="finding-tags">
              <span class="tag ${severityClass}">${this.escapeHtml(finding.severity.toUpperCase())}</span>
              <span class="tag">${this.escapeHtml(finding.category)}</span>
              ${finding.cveId ? `<span class="tag">${this.escapeHtml(finding.cveId)}</span>` : ''}
            </div>
            <p>${this.escapeHtml(finding.description)}</p>
            <p><strong>Evidence:</strong> ${this.escapeHtml(finding.evidence)}</p>
            <p><strong>Recommendation:</strong> ${this.escapeHtml(finding.recommendation)}</p>
            <p><strong>Location:</strong> ${this.escapeHtml(locationLabel)}</p>
            <p><strong>Confidence:</strong> ${(finding.confidence * 100).toFixed(0)}%</p>
          </div>
        </article>`;
      }).join('')
      : '<div class="empty-state">No findings were detected for this extension.</div>';

    const scoreBreakdownMarkup = scanResult.riskBreakdown
      ? `
      <ul>
        <li><strong>Weighted finding subtotal:</strong> ${scanResult.riskBreakdown.weightedFindingScore}</li>
        <li><strong>CVE weighted:</strong> ${scanResult.riskBreakdown.typeContributions.cve}</li>
        <li><strong>Vulnerability weighted:</strong> ${scanResult.riskBreakdown.typeContributions.vulnerability}</li>
        <li><strong>Over-privileged weighted:</strong> ${scanResult.riskBreakdown.typeContributions.overPrivileged}</li>
        <li><strong>Behavior weighted:</strong> ${scanResult.riskBreakdown.typeContributions.behavioral}</li>
        <li><strong>Reputation weighted:</strong> ${scanResult.riskBreakdown.typeContributions.reputation}</li>
        <li><strong>Characteristics multiplier:</strong> x${scanResult.riskBreakdown.characteristicsMultiplier}</li>
        <li><strong>Category bonus:</strong> +${scanResult.riskBreakdown.categoryBonus}</li>
        <li><strong>Pre-normalization score:</strong> ${scanResult.riskBreakdown.preNormalizationScore}</li>
        <li><strong>Final score:</strong> ${scanResult.riskBreakdown.finalScore}</li>
      </ul>`
      : '<div class="empty-state">Risk breakdown is not available for this result.</div>';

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
      <p class="eyebrow">Extension Breakdown</p>
      <h1>${this.escapeHtml(extension.displayName)}</h1>
      <div class="hero-meta">
        <span class="chip">Generated: ${this.escapeHtml(new Date().toLocaleString())}</span>
        <span class="chip">Publisher: ${this.escapeHtml(extension.publisher)}</span>
        <span class="chip">Version: ${this.escapeHtml(extension.version)}</span>
        <span class="chip">Risk: ${scanResult.riskLevel.toUpperCase()} (${scanResult.riskScore}/100)</span>
      </div>
    </section>

    <section class="panel">
      <h2 class="panel-title">Findings Summary</h2>
      <div class="metrics">
        <article class="metric"><div class="metric-value">${scanResult.findings.length}</div><div class="metric-label">Total</div></article>
        <article class="metric"><div class="metric-value">${severityCounts.critical}</div><div class="metric-label">Critical</div></article>
        <article class="metric"><div class="metric-value">${severityCounts.high}</div><div class="metric-label">High</div></article>
        <article class="metric"><div class="metric-value">${typeCounts.cve}</div><div class="metric-label">CVE</div></article>
        <article class="metric"><div class="metric-value">${getVulnerabilityExposureCount(typeCounts)}</div><div class="metric-label">Vuln Exposure</div></article>
        <article class="metric"><div class="metric-value">${typeCounts.overPrivileged}</div><div class="metric-label">Over-Privileged</div></article>
      </div>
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
      </div>
    </section>

    <section class="panel stats">
      <article class="stat-card"><div class="stat-value">${report.totalExtensions}</div><div class="stat-label">Total Extensions</div></article>
      <article class="stat-card"><div class="stat-value">${report.scannedExtensions}</div><div class="stat-label">Scanned</div></article>
      <article class="stat-card"><div class="stat-value critical">${criticalCount}</div><div class="stat-label">Critical</div></article>
      <article class="stat-card"><div class="stat-value high">${highCount}</div><div class="stat-label">High</div></article>
      <article class="stat-card"><div class="stat-value medium">${mediumCount}</div><div class="stat-label">Medium</div></article>
      <article class="stat-card"><div class="stat-value">${report.findings.length}</div><div class="stat-label">Findings</div></article>
    </section>

    <section class="panel">
      <h2 class="panel-title">Since Last Scan</h2>
      ${trendMarkup}
    </section>

    <section class="split">
      <article class="panel">
        <h2 class="panel-title">Risk Distribution</h2>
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
        <h2 class="panel-title">Findings Mix</h2>
        <div class="finding-grid">
          <div class="finding-card"><div class="finding-count">${findingCounts.cve}</div><div class="finding-label">Known CVEs</div></div>
          <div class="finding-card"><div class="finding-count">${getVulnerabilityExposureCount(findingCounts)}</div><div class="finding-label">Vulnerability Exposure</div></div>
          <div class="finding-card"><div class="finding-count">${findingCounts.overPrivileged}</div><div class="finding-label">Over-Privileged</div></div>
          <div class="finding-card"><div class="finding-count">${findingCounts.behavioral}</div><div class="finding-label">Behavioral</div></div>
          <div class="finding-card"><div class="finding-count">${findingCounts.reputation}</div><div class="finding-label">Reputation</div></div>
        </div>
      </article>
    </section>

    <section class="panel extensions">
      <h2 class="panel-title">Top Risk Extensions</h2>
      <div class="extension-list">
        ${topRiskMarkup}
      </div>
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
  public async saveExtensionReport(scanResult: ScanResult, format: 'markdown' | 'html' = 'html'): Promise<string | undefined> {
    let content: string;
    let extension: string;
    let filterLabel: string;

    if (format === 'html') {
      content = await this.exportExtensionReportToHTML(scanResult);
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

