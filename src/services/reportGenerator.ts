import * as vscode from 'vscode';
import * as fs from 'fs';
import * as path from 'path';
import { AuditReport, ExtensionInfo, RiskLevel, SecurityFinding, ScanResult, FindingType } from '../types';

/**
 * Service for generating security audit reports
 */
export class ReportGeneratorService {
  /**
   * Generate comprehensive audit report
   */
  public generateAuditReport(scanResults: ScanResult[]): AuditReport {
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
      recommendations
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
    const cveFindings = report.findings.filter(f => f.findingType === FindingType.CVE || Boolean(f.cveId)).length;
    const vulnerabilityFindings = report.findings.filter(f => f.findingType === FindingType.VULNERABILITY).length;
    const overPrivilegedFindings = report.findings.filter(f => f.findingType === FindingType.OVER_PRIVILEGED).length;
    const behavioralFindings = report.findings.filter(f => !f.findingType || f.findingType === FindingType.BEHAVIORAL).length;
    
    md += `- **Total Findings:** ${totalFindings}\n`;
    md += `- **Critical Findings:** ${criticalFindings}\n`;
    md += `- **High Severity Findings:** ${highFindings}\n`;
    md += `- **Known CVEs:** ${cveFindings}\n`;
    md += `- **Vulnerabilities:** ${vulnerabilityFindings}\n`;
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

    const cveFindings = scanResults.reduce(
      (count, result) => count + result.findings.filter(f => f.findingType === FindingType.CVE || Boolean(f.cveId)).length,
      0
    );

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

    let md = '# Security Auditor Executive View\n\n';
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
      const cveCount = result.findings.filter(f => f.findingType === FindingType.CVE || Boolean(f.cveId)).length;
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
   * Export report to HTML
   */
  public async exportToHTML(report: AuditReport): Promise<string> {
    let html = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VSCode Security Audit Report</title>
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
            background-color: #f5f5f5;
        }
        .header {
            background-color: #fff;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            margin-bottom: 20px;
        }
        h1 { color: #333; margin: 0 0 10px 0; }
        h2 { color: #555; border-bottom: 2px solid #007acc; padding-bottom: 10px; }
        .stats {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin: 20px 0;
        }
        .stat-card {
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        .stat-value {
            font-size: 32px;
            font-weight: bold;
            color: #007acc;
        }
        .stat-label {
            color: #666;
            font-size: 14px;
        }
        .risk-critical { color: #d73a49; }
        .risk-high { color: #e36209; }
        .risk-medium { color: #dbab09; }
        .risk-low { color: #28a745; }
        table {
            width: 100%;
            border-collapse: collapse;
            background: white;
            margin: 20px 0;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        th, td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }
        th {
            background-color: #007acc;
            color: white;
        }
        .extension-card {
            background: white;
            padding: 20px;
            margin: 10px 0;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        .recommendations {
            background: #fff3cd;
            border-left: 4px solid #ffc107;
            padding: 15px;
            margin: 20px 0;
        }
    </style>
</head>
<body>
    <div class="header">
        <h1>🔒 VSCode Security Audit Report</h1>
        <p><strong>Generated:</strong> ${report.generatedAt.toLocaleString()}</p>
    </div>

    <div class="stats">
        <div class="stat-card">
            <div class="stat-value">${report.totalExtensions}</div>
            <div class="stat-label">Total Extensions</div>
        </div>
        <div class="stat-card">
            <div class="stat-value risk-critical">${report.riskDistribution.get(RiskLevel.CRITICAL) || 0}</div>
            <div class="stat-label">Critical Risk</div>
        </div>
        <div class="stat-card">
            <div class="stat-value risk-high">${report.riskDistribution.get(RiskLevel.HIGH) || 0}</div>
            <div class="stat-label">High Risk</div>
        </div>
        <div class="stat-card">
            <div class="stat-value">${report.findings.length}</div>
            <div class="stat-label">Total Findings</div>
        </div>
    </div>

    <h2>📊 Risk Distribution</h2>
    <table>
        <tr>
            <th>Risk Level</th>
            <th>Count</th>
        </tr>`;

    for (const [level, count] of report.riskDistribution.entries()) {
      html += `<tr><td class="risk-${level}">${level.toUpperCase()}</td><td>${count}</td></tr>`;
    }

    html += `
    </table>

    <h2>⚠️ Top Risk Extensions</h2>`;

    for (let i = 0; i < Math.min(10, report.topRisks.length); i++) {
      const ext = report.topRisks[i];
      const riskClass = `risk-${ext.riskLevel}`;
      html += `
    <div class="extension-card">
        <h3>${i + 1}. ${ext.displayName}</h3>
        <p><strong>ID:</strong> ${ext.id}</p>
        <p><strong>Publisher:</strong> ${ext.publisher}</p>
        <p><strong>Version:</strong> ${ext.version}</p>
        <p><strong>Risk Score:</strong> <span class="${riskClass}">${ext.riskScore}/100 (${ext.riskLevel?.toUpperCase()})</span></p>
        <p><strong>Findings:</strong> ${ext.findings?.length || 0}</p>
    </div>`;
    }

    html += `
    <h2>💡 Recommendations</h2>
    <div class="recommendations">
        <ul>`;

    for (const rec of report.recommendations) {
      html += `<li>${rec}</li>`;
    }

    html += `
        </ul>
    </div>

</body>
</html>`;

    return html;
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
   * Save executive view markdown to file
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
