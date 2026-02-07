import * as vscode from 'vscode';
import { ExtensionDiscoveryService } from './services/extensionDiscovery';
import { StaticScannerService } from './services/staticScanner';
import { RiskAnalyzerService } from './services/riskAnalyzer';
import { RuntimeMonitorService } from './services/runtimeMonitor';
import { ReportGeneratorService } from './services/reportGenerator';
import { PolicyManagerService } from './config/policyManager';
import { SecurityTreeViewProvider } from './ui/securityTreeView';
import { CommandPaletteProvider } from './ui/commandPalette';
import { ExtensionInfo, ScanResult, RiskLevel } from './types';

let discoveryService: ExtensionDiscoveryService;
let scannerService: StaticScannerService;
let riskAnalyzer: RiskAnalyzerService;
let runtimeMonitor: RuntimeMonitorService;
let reportGenerator: ReportGeneratorService;
let policyManager: PolicyManagerService;
let treeViewProvider: SecurityTreeViewProvider;
let commandPaletteProvider: CommandPaletteProvider;
let scanInProgress: boolean = false;

export async function activate(context: vscode.ExtensionContext) {
  console.log('VSCode Security Auditor extension is now active');

  // Initialize services
  discoveryService = new ExtensionDiscoveryService();
  scannerService = new StaticScannerService();
  riskAnalyzer = new RiskAnalyzerService();
  runtimeMonitor = new RuntimeMonitorService();
  reportGenerator = new ReportGeneratorService();
  policyManager = new PolicyManagerService();

  // Initialize tree view
  treeViewProvider = new SecurityTreeViewProvider();
  const treeView = vscode.window.createTreeView('securityAuditorView', {
    treeDataProvider: treeViewProvider,
    showCollapseAll: true
  });
  context.subscriptions.push(treeView);

  // Initialize command palette view
  commandPaletteProvider = new CommandPaletteProvider();
  const commandPaletteView = vscode.window.createTreeView('commandPaletteView', {
    treeDataProvider: commandPaletteProvider,
    showCollapseAll: false
  });
  context.subscriptions.push(commandPaletteView);

  // Initialize runtime monitoring if enabled
  const config = vscode.workspace.getConfiguration('securityAuditor');
  if (config.get<boolean>('enableRuntimeMonitoring')) {
    runtimeMonitor.initialize(context);
  }

  // Register commands
  registerCommands(context);

  // Show welcome message
  vscode.window.showInformationMessage('VSCode Security Auditor activated. Run "Scan All Extensions" to begin.');

  // Auto-scan on startup if enabled
  if (config.get<boolean>('autoScanOnStartup')) {
    // Delay scan slightly to not impact startup performance
    setTimeout(() => {
      vscode.commands.executeCommand('vscode-security-auditor.scanAllExtensions');
    }, 2000);
  }
}

function registerCommands(context: vscode.ExtensionContext) {
  // Scan all extensions
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.scanAllExtensions', async () => {
      await scanAllExtensions();
    })
  );

  // Scan specific extension
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.scanExtension', async () => {
      await scanSpecificExtension();
    })
  );

  // Show security report
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.showReport', async () => {
      await showSecurityReport();
    })
  );

  // Export report
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.exportReport', async () => {
      await exportReport();
    })
  );

  // Refresh extension list
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.refreshExtensions', async () => {
      treeViewProvider.refresh();
      vscode.window.showInformationMessage('Extension list refreshed');
    })
  );

  // View extension details
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.viewExtensionDetails', async (extensionInfo: ExtensionInfo) => {
      await showExtensionDetails(extensionInfo);
    })
  );

  // Block extension
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.blockExtension', async (item?: any) => {
      const extensionInfo = item?.extensionInfo;
      if (extensionInfo) {
        await policyManager.addToBlockList(extensionInfo.id);
        vscode.window.showInformationMessage(`Extension "${extensionInfo.displayName}" has been blocked`);
      }
    })
  );

  // Allow extension
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.allowExtension', async (item?: any) => {
      const extensionInfo = item?.extensionInfo;
      if (extensionInfo) {
        await policyManager.addToAllowList(extensionInfo.id);
        vscode.window.showInformationMessage(`Extension "${extensionInfo.displayName}" has been allowed`);
      }
    })
  );

  // Open settings
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.openSettings', () => {
      vscode.commands.executeCommand('workbench.action.openSettings', 'securityAuditor');
    })
  );
}

/**
 * Scan all installed extensions
 */
async function scanAllExtensions(): Promise<void> {
  if (scanInProgress) {
    vscode.window.showWarningMessage('Scan already in progress');
    return;
  }

  scanInProgress = true;

  try {
    await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: 'Security Auditor',
        cancellable: false
      },
      async (progress) => {
        progress.report({ message: 'Discovering extensions...' });
        const extensions = await discoveryService.discoverExtensions();
        
        const scanResults: ScanResult[] = [];
        const total = extensions.length;

        for (let i = 0; i < extensions.length; i++) {
          const ext = extensions[i];
          progress.report({
            message: `Scanning ${ext.displayName} (${i + 1}/${total})`,
            increment: (100 / total)
          });

          const findings = await scannerService.scanExtension(ext);
          const scanResult = riskAnalyzer.generateScanResult(ext, findings);
          scanResults.push(scanResult);

          // Check for high-risk extensions
          if (scanResult.riskLevel === RiskLevel.CRITICAL || scanResult.riskLevel === RiskLevel.HIGH) {
            const config = vscode.workspace.getConfiguration('securityAuditor');
            if (config.get<boolean>('alertOnHighRisk')) {
              vscode.window.showWarningMessage(
                `⚠️ High-risk extension detected: ${ext.displayName} (Risk: ${scanResult.riskLevel})`,
                'View Details'
              ).then(selection => {
                if (selection === 'View Details') {
                  showExtensionDetails(ext);
                }
              });
            }
          }
        }

        // Update tree view
        treeViewProvider.updateScanResults(scanResults);

        // Show summary
        const summary = generateScanSummary(scanResults);
        vscode.window.showInformationMessage(summary, 'View Report').then(selection => {
          if (selection === 'View Report') {
            showSecurityReport();
          }
        });
      }
    );
  } catch (error) {
    vscode.window.showErrorMessage(`Scan failed: ${error}`);
    console.error('Scan error:', error);
  } finally {
    scanInProgress = false;
  }
}

/**
 * Scan a specific extension
 */
async function scanSpecificExtension(): Promise<void> {
  const extensions = await discoveryService.discoverExtensions();
  const items = extensions.map(ext => ({
    label: ext.displayName,
    description: ext.id,
    extension: ext
  }));

  const selected = await vscode.window.showQuickPick(items, {
    placeHolder: 'Select an extension to scan'
  });

  if (selected) {
    await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: `Scanning ${selected.extension.displayName}...`
      },
      async () => {
        const findings = await scannerService.scanExtension(selected.extension);
        const scanResult = riskAnalyzer.generateScanResult(selected.extension, findings);
        
        // Update tree view with this single result
        const currentResults = treeViewProvider.getAllScanResults();
        const otherResults = currentResults.filter(r => r.extensionInfo.id !== selected.extension.id);
        treeViewProvider.updateScanResults([...otherResults, scanResult]);

        await showExtensionDetails(selected.extension);
      }
    );
  }
}

/**
 * Show security report
 */
async function showSecurityReport(): Promise<void> {
  const scanResults = treeViewProvider.getAllScanResults();
  
  if (scanResults.length === 0) {
    vscode.window.showInformationMessage('No scan results available. Run a scan first.');
    return;
  }

  const report = reportGenerator.generateAuditReport(scanResults);
  const markdown = await reportGenerator.exportToMarkdown(report);

  // Create and show document
  const doc = await vscode.workspace.openTextDocument({
    content: markdown,
    language: 'markdown'
  });
  await vscode.window.showTextDocument(doc, { preview: false });
}

/**
 * Export report
 */
async function exportReport(): Promise<void> {
  const scanResults = treeViewProvider.getAllScanResults();
  
  if (scanResults.length === 0) {
    vscode.window.showInformationMessage('No scan results available. Run a scan first.');
    return;
  }

  const format = await vscode.window.showQuickPick(
    [
      { label: 'JSON', value: 'json' },
      { label: 'Markdown', value: 'markdown' },
      { label: 'HTML', value: 'html' }
    ],
    { placeHolder: 'Select export format' }
  );

  if (format) {
    const report = reportGenerator.generateAuditReport(scanResults);
    const savedPath = await reportGenerator.saveReport(report, format.value as any);
    
    if (savedPath) {
      vscode.window.showInformationMessage(`Report saved to ${savedPath}`, 'Open').then(selection => {
        if (selection === 'Open') {
          vscode.commands.executeCommand('vscode.open', vscode.Uri.file(savedPath));
        }
      });
    }
  }
}

/**
 * Show detailed information about an extension
 */
async function showExtensionDetails(extensionInfo: ExtensionInfo): Promise<void> {
  const scanResult = treeViewProvider.getScanResult(extensionInfo.id);
  
  if (!scanResult) {
    vscode.window.showInformationMessage('Extension not scanned yet');
    return;
  }

  const explanation = riskAnalyzer.explainRiskScore(scanResult);
  const actions = riskAnalyzer.getRecommendedActions(scanResult);
  const policyRecommendation = policyManager.getEnforcementRecommendation(extensionInfo);

  let content = `# Security Analysis: ${extensionInfo.displayName}\n\n`;
  content += `**Publisher:** ${extensionInfo.publisher}\n`;
  content += `**Version:** ${extensionInfo.version}\n`;
  content += `**Extension ID:** ${extensionInfo.id}\n\n`;
  
  content += `## ${policyRecommendation}\n\n`;
  
  content += `## Risk Assessment\n\n`;
  content += explanation + '\n\n';
  
  if (actions.length > 0) {
    content += `## Recommended Actions\n\n`;
    for (const action of actions) {
      content += `- ${action}\n`;
    }
    content += '\n';
  }

  if (scanResult.findings.length > 0) {
    content += `## Detailed Findings\n\n`;
    
    // Group findings by severity
    const critical = scanResult.findings.filter(f => f.severity === 'critical');
    const high = scanResult.findings.filter(f => f.severity === 'high');
    const medium = scanResult.findings.filter(f => f.severity === 'medium');
    const low = scanResult.findings.filter(f => f.severity === 'low');

    const addFindings = (findings: any[], severity: string) => {
      if (findings.length > 0) {
        content += `### ${severity.toUpperCase()} Severity (${findings.length})\n\n`;
        for (const finding of findings) {
          content += `#### ${finding.title}\n`;
          content += `- **Category:** ${finding.category}\n`;
          content += `- **Description:** ${finding.description}\n`;
          content += `- **Evidence:** ${finding.evidence}\n`;
          content += `- **Recommendation:** ${finding.recommendation}\n`;
          content += `- **Confidence:** ${(finding.confidence * 100).toFixed(0)}%\n`;
          if (finding.location) {
            content += `- **Location:** ${finding.location.file}`;
            if (finding.location.line) {
              content += `:${finding.location.line}`;
            }
            content += '\n';
          }
          content += '\n';
        }
      }
    };

    addFindings(critical, 'Critical');
    addFindings(high, 'High');
    addFindings(medium, 'Medium');
    addFindings(low, 'Low');
  }

  // Create and show document
  const doc = await vscode.workspace.openTextDocument({
    content: content,
    language: 'markdown'
  });
  await vscode.window.showTextDocument(doc, { preview: false });
}

/**
 * Generate scan summary
 */
function generateScanSummary(results: ScanResult[]): string {
  const critical = results.filter(r => r.riskLevel === RiskLevel.CRITICAL).length;
  const high = results.filter(r => r.riskLevel === RiskLevel.HIGH).length;
  const medium = results.filter(r => r.riskLevel === RiskLevel.MEDIUM).length;

  let summary = `Scanned ${results.length} extensions. `;
  
  if (critical > 0) {
    summary += `🔴 ${critical} critical, `;
  }
  if (high > 0) {
    summary += `🟠 ${high} high, `;
  }
  if (medium > 0) {
    summary += `🟡 ${medium} medium risk`;
  } else if (critical === 0 && high === 0) {
    summary += `No high-risk extensions found`;
  }

  return summary;
}

export function deactivate() {
  console.log('VSCode Security Auditor extension deactivated');
}
