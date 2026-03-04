import * as vscode from 'vscode';
import { ExtensionDiscoveryService } from './services/extensionDiscovery';
import { StaticScannerService, ScannerTelemetrySnapshot } from './services/staticScanner';
import { RiskAnalyzerService } from './services/riskAnalyzer';
import { RuntimeMonitorService } from './services/runtimeMonitor';
import { ReportGeneratorService } from './services/reportGenerator';
import { PolicyManagerService } from './config/policyManager';
import { SecurityTreeViewProvider } from './ui/securityTreeView';
import { CommandPaletteProvider } from './ui/commandPalette';
import { DashboardViewProvider } from './ui/dashboardView';
import { ExtensionInfo, ScanResult, RiskLevel, FindingType, SecurityFinding, FindingCategory } from './types';
import { isTrustedExtension } from './utils/trustProfiles';

let discoveryService: ExtensionDiscoveryService;
let scannerService: StaticScannerService;
let riskAnalyzer: RiskAnalyzerService;
let runtimeMonitor: RuntimeMonitorService;
let reportGenerator: ReportGeneratorService;
let policyManager: PolicyManagerService;
let treeViewProvider: SecurityTreeViewProvider;
let commandPaletteProvider: CommandPaletteProvider;
let dashboardViewProvider: DashboardViewProvider;
let scanInProgress: boolean = false;
let runtimeMonitoringInitialized: boolean = false;
let autoScanOnStartupEnabled: boolean = false;
let configuredScanIntervalMs: number = 0;
let autoRescanActive: boolean = false;

interface ScanExecutionEvidence {
  scanMode: 'all' | 'single';
  scannedAt: Date;
  scannedExtensions: number;
  riskThreshold: RiskLevel;
  alertOnHighRisk: boolean;
  alertEligibleCount: number;
  alertsShown: number;
  scannerTelemetry: ScannerTelemetrySnapshot;
}

let lastScanEvidence: ScanExecutionEvidence | undefined;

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

  // Initialize dashboard view
  dashboardViewProvider = new DashboardViewProvider();
  context.subscriptions.push(
    vscode.window.registerWebviewViewProvider(DashboardViewProvider.viewType, dashboardViewProvider)
  );

  // Initialize runtime monitoring if enabled
  const config = vscode.workspace.getConfiguration('securityAuditor');
  autoScanOnStartupEnabled = config.get<boolean>('autoScanOnStartup', true);
  configuredScanIntervalMs = Math.max(0, config.get<number>('scanInterval', 3600000));

  if (config.get<boolean>('enableRuntimeMonitoring')) {
    runtimeMonitor.initialize(context);
    runtimeMonitoringInitialized = true;
  }

  // Register commands
  registerCommands(context);

  // Show welcome message
  vscode.window.showInformationMessage(
    'VSCode Security Auditor activated.',
    'Open Dashboard',
    'Scan All Extensions'
  ).then(selection => {
    if (selection === 'Open Dashboard') {
      vscode.commands.executeCommand('vscode-security-auditor.openDashboard');
    } else if (selection === 'Scan All Extensions') {
      vscode.commands.executeCommand('vscode-security-auditor.scanAllExtensions');
    }
  });

  // Auto-scan on startup if enabled
  if (autoScanOnStartupEnabled) {
    // Delay scan slightly to not impact startup performance
    setTimeout(() => {
      vscode.commands.executeCommand('vscode-security-auditor.scanAllExtensions');
    }, 2000);
  }

  if (autoScanOnStartupEnabled && configuredScanIntervalMs > 0) {
    const intervalHandle = setInterval(() => {
      if (!scanInProgress) {
        void vscode.commands.executeCommand('vscode-security-auditor.scanAllExtensions');
      }
    }, configuredScanIntervalMs);

    autoRescanActive = true;
    context.subscriptions.push({
      dispose: () => {
        clearInterval(intervalHandle);
        autoRescanActive = false;
      }
    });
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

  // Show executive view
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.showExecutiveView', async () => {
      await showExecutiveView();
    })
  );

  // Export report
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.exportReport', async () => {
      await exportReport();
    })
  );

  // Export executive view
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.exportExecutiveView', async () => {
      await exportExecutiveView();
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
      const target = extensionInfo ?? await pickExtensionForAction('Select an extension to view details');
      if (target) {
        await showExtensionDetails(target);
      }
    })
  );

  // Block extension
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.blockExtension', async (item?: any) => {
      const extensionInfo = item?.extensionInfo ?? await pickExtensionForAction('Select an extension to block');
      if (extensionInfo) {
        await policyManager.addToBlockList(extensionInfo.id, false);
        vscode.window.showInformationMessage(`Extension "${extensionInfo.displayName}" has been blocked`);
      }
    })
  );

  // Allow extension
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.allowExtension', async (item?: any) => {
      const extensionInfo = item?.extensionInfo ?? await pickExtensionForAction('Select an extension to allow');
      if (extensionInfo) {
        await policyManager.addToAllowList(extensionInfo.id);
        vscode.window.showInformationMessage(`Extension "${extensionInfo.displayName}" has been allowed`);
      }
    })
  );

  // Open settings
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.openSettings', () => {
      vscode.commands.executeCommand('workbench.action.openSettings', '@ext:security-tools.vscode-security-auditor');
    })
  );

  // Manage allowlist
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.manageAllowList', async () => {
      await managePolicyList('allow');
    })
  );

  // Manage blocklist
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.manageBlockList', async () => {
      await managePolicyList('block');
    })
  );

  // Verify settings with runtime evidence
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.verifySettings', async () => {
      await showSettingsVerificationReport();
    })
  );

  // Open dashboard view
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.openDashboard', () => {
      vscode.commands.executeCommand('workbench.view.extension.securityAuditorPanel');
    })
  );

  // Explain scan model and finding types
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.explainScanModel', async () => {
      await showScanModelExplanation();
    })
  );
}

async function pickExtensionForAction(placeHolder: string): Promise<ExtensionInfo | undefined> {
  const extensions = await discoveryService.discoverExtensions();
  const items = extensions.map(ext => ({
    label: ext.displayName,
    description: ext.id,
    extension: ext
  }));

  const selected = await vscode.window.showQuickPick(items, { placeHolder });
  return selected?.extension;
}

interface PolicyQuickPickItem extends vscode.QuickPickItem {
  extensionId: string;
}

async function managePolicyList(mode: 'allow' | 'block'): Promise<void> {
  const listKey = mode === 'allow' ? 'allowedExtensions' : 'blockedExtensions';
  const oppositeKey = mode === 'allow' ? 'blockedExtensions' : 'allowedExtensions';
  const listName = mode === 'allow' ? 'allowlist' : 'blocklist';
  const config = vscode.workspace.getConfiguration('securityAuditor');
  const currentList = config.get<string[]>(listKey) || [];
  const currentOppositeList = config.get<string[]>(oppositeKey) || [];

  const discovered = await discoveryService.discoverExtensions();
  const discoveredMap = new Map(discovered.map(ext => [ext.id, ext]));

  const installedItems: PolicyQuickPickItem[] = [...discovered]
    .sort((a, b) => a.displayName.localeCompare(b.displayName))
    .map(ext => ({
      label: ext.displayName,
      description: ext.id,
      detail: currentList.includes(ext.id) ? `Currently in ${listName}` : undefined,
      picked: currentList.includes(ext.id),
      extensionId: ext.id
    }));

  const nonInstalledIds = currentList
    .filter(id => !discoveredMap.has(id))
    .sort((a, b) => a.localeCompare(b));

  const nonInstalledItems: PolicyQuickPickItem[] = nonInstalledIds.map(id => ({
    label: id,
    description: 'Not currently installed',
    detail: `Currently in ${listName}`,
    picked: true,
    extensionId: id
  }));

  const items: PolicyQuickPickItem[] = [...installedItems, ...nonInstalledItems];

  const selected = await vscode.window.showQuickPick(items, {
    title: mode === 'allow' ? 'Manage Allowlist' : 'Manage Blocklist',
    placeHolder: `Checked items are currently ${mode === 'allow' ? 'allowed' : 'blocked'}. Select or deselect and press Enter to save.`,
    canPickMany: true,
    matchOnDescription: true,
    matchOnDetail: true,
    ignoreFocusOut: true
  });

  if (!selected) {
    return;
  }

  const selectedIds = Array.from(new Set(selected.map(item => item.extensionId)));
  const toAdd = selectedIds.filter(id => !currentList.includes(id));
  const toRemove = currentList.filter(id => !selectedIds.includes(id));

  for (const id of toAdd) {
    if (mode === 'allow') {
      await policyManager.addToAllowList(id);
    } else {
      await policyManager.addToBlockList(id, false);
    }
  }

  for (const id of toRemove) {
    if (mode === 'allow') {
      await policyManager.removeFromAllowList(id);
    } else {
      await policyManager.removeFromBlockList(id);
    }
  }

  const removedFromOpposite = toAdd.filter(id => currentOppositeList.includes(id)).length;
  const updatedList = (vscode.workspace.getConfiguration('securityAuditor').get<string[]>(listKey) || []).length;

  treeViewProvider.refresh();
  dashboardViewProvider.updateScanResults(treeViewProvider.getAllScanResults());

  let message = `${mode === 'allow' ? 'Allowlist' : 'Blocklist'} updated (${updatedList} total): ${toAdd.length} added, ${toRemove.length} removed.`;
  if (removedFromOpposite > 0) {
    message += ` ${removedFromOpposite} removed from ${mode === 'allow' ? 'blocklist' : 'allowlist'} to avoid conflicts.`;
  }

  vscode.window.showInformationMessage(message);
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
  scannerService.startTelemetrySession();
  const config = vscode.workspace.getConfiguration('securityAuditor');
  const alertOnHighRisk = config.get<boolean>('alertOnHighRisk', true);
  const riskThreshold = parseRiskLevel(config.get<string>('riskThreshold', 'medium'));
  let alertEligibleCount = 0;
  let alertsShown = 0;
  let telemetryCompleted = false;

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

          if (isRiskAtOrAbove(scanResult.riskLevel, riskThreshold)) {
            alertEligibleCount++;
            if (alertOnHighRisk) {
              alertsShown++;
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
        dashboardViewProvider.updateScanResults(scanResults);

        const scannerTelemetry = scannerService.completeTelemetrySession();
        telemetryCompleted = true;
        lastScanEvidence = {
          scanMode: 'all',
          scannedAt: new Date(),
          scannedExtensions: scanResults.length,
          riskThreshold,
          alertOnHighRisk,
          alertEligibleCount,
          alertsShown,
          scannerTelemetry
        };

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
    if (!telemetryCompleted) {
      const scannerTelemetry = scannerService.completeTelemetrySession();
      lastScanEvidence = {
        scanMode: 'all',
        scannedAt: new Date(),
        scannedExtensions: scannerTelemetry.scannedExtensions,
        riskThreshold,
        alertOnHighRisk,
        alertEligibleCount,
        alertsShown,
        scannerTelemetry
      };
    }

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
    scannerService.startTelemetrySession();
    const config = vscode.workspace.getConfiguration('securityAuditor');
    const alertOnHighRisk = config.get<boolean>('alertOnHighRisk', true);
    const riskThreshold = parseRiskLevel(config.get<string>('riskThreshold', 'medium'));
    let alertEligibleCount = 0;
    let alertsShown = 0;

    await vscode.window.withProgress(
      {
        location: vscode.ProgressLocation.Notification,
        title: `Scanning ${selected.extension.displayName}...`
      },
      async () => {
        const findings = await scannerService.scanExtension(selected.extension);
        const scanResult = riskAnalyzer.generateScanResult(selected.extension, findings);

        if (isRiskAtOrAbove(scanResult.riskLevel, riskThreshold)) {
          alertEligibleCount++;
          if (alertOnHighRisk) {
            alertsShown++;
            vscode.window.showWarningMessage(
              `⚠️ High-risk extension detected: ${selected.extension.displayName} (Risk: ${scanResult.riskLevel})`,
              'View Details'
            ).then(choice => {
              if (choice === 'View Details') {
                showExtensionDetails(selected.extension);
              }
            });
          }
        }
        
        // Update tree view with this single result
        const currentResults = treeViewProvider.getAllScanResults();
        const otherResults = currentResults.filter(r => r.extensionInfo.id !== selected.extension.id);
        const updatedResults = [...otherResults, scanResult];
        treeViewProvider.updateScanResults(updatedResults);
        dashboardViewProvider.updateScanResults(updatedResults);

        const scannerTelemetry = scannerService.completeTelemetrySession();
        lastScanEvidence = {
          scanMode: 'single',
          scannedAt: new Date(),
          scannedExtensions: 1,
          riskThreshold,
          alertOnHighRisk,
          alertEligibleCount,
          alertsShown,
          scannerTelemetry
        };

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
 * Show executive one-page markdown view
 */
async function showExecutiveView(): Promise<void> {
  const scanResults = treeViewProvider.getAllScanResults();

  if (scanResults.length === 0) {
    vscode.window.showInformationMessage('No scan results available. Run a scan first.');
    return;
  }

  const markdown = reportGenerator.generateExecutiveViewMarkdown(scanResults);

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
 * Export executive one-page markdown view
 */
async function exportExecutiveView(): Promise<void> {
  const scanResults = treeViewProvider.getAllScanResults();

  if (scanResults.length === 0) {
    vscode.window.showInformationMessage('No scan results available. Run a scan first.');
    return;
  }

  const markdown = reportGenerator.generateExecutiveViewMarkdown(scanResults);
  const savedPath = await reportGenerator.saveExecutiveViewMarkdown(markdown);

  if (savedPath) {
    vscode.window.showInformationMessage(`Executive view saved to ${savedPath}`, 'Open').then(selection => {
      if (selection === 'Open') {
        vscode.commands.executeCommand('vscode.open', vscode.Uri.file(savedPath));
      }
    });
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
  const trusted = isTrustedExtension(extensionInfo);

  let content = `# Security Analysis: ${extensionInfo.displayName}\n\n`;
  content += `**Publisher:** ${extensionInfo.publisher}\n`;
  content += `**Version:** ${extensionInfo.version}\n`;
  content += `**Extension ID:** ${extensionInfo.id}\n\n`;
  content += `**Trusted Vendor Profile:** ${trusted ? 'Yes' : 'No'}\n\n`;

  const communitySignals = extensionInfo.communitySignals || (extensionInfo.communityReputation ? [extensionInfo.communityReputation] : []);

  if (communitySignals.length > 0) {
    content += `## Community Reputation (Online)\n\n`;
    for (const rep of communitySignals) {
      const sourceLabel = rep.source === 'vscode-marketplace' ? 'VS Code Marketplace' : 'GitHub';
      content += `### ${sourceLabel}\n`;
      if (rep.source === 'vscode-marketplace') {
        content += `- **Marketplace Found:** ${rep.marketplaceFound ? 'Yes' : 'No'}\n`;
        if (rep.installedVersion) {
          content += `- **Installed Version:** ${rep.installedVersion}\n`;
        }
        if (rep.latestVersion) {
          content += `- **Latest Marketplace Version:** ${rep.latestVersion}\n`;
        }
        if (typeof rep.updateAvailable === 'boolean') {
          content += `- **Update Available:** ${rep.updateAvailable ? 'Yes' : 'No'}\n`;
        }
      }
      if (rep.source === 'github') {
        content += `- **Repository Found:** ${rep.repositoryFound ? 'Yes' : 'No'}\n`;
        if (rep.repositoryUrl) {
          content += `- **Repository URL:** [${rep.repositoryUrl}](${rep.repositoryUrl})\n`;
        }
      }
      if (typeof rep.installs === 'number') {
        content += `- **Installs:** ${rep.installs.toLocaleString()}\n`;
      }
      if (typeof rep.averageRating === 'number') {
        content += `- **Average Rating:** ${rep.averageRating.toFixed(2)}\n`;
      }
      if (typeof rep.ratingCount === 'number') {
        content += `- **Rating Count:** ${rep.ratingCount}\n`;
      }
      if (typeof rep.stars === 'number') {
        content += `- **Stars:** ${rep.stars.toLocaleString()}\n`;
      }
      if (typeof rep.openIssues === 'number') {
        content += `- **Open Issues:** ${rep.openIssues}\n`;
      }
      if (typeof rep.archived === 'boolean') {
        content += `- **Archived:** ${rep.archived ? 'Yes' : 'No'}\n`;
      }
      content += `- **Community Signal:** ${rep.sentiment}\n`;
      content += `- **Summary:** ${rep.summary}\n\n`;
    }
  }
  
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
    content += `## Detailed Findings by Type\n\n`;

    const findingTypeOrder: FindingType[] = [
      FindingType.CVE,
      FindingType.VULNERABILITY,
      FindingType.OVER_PRIVILEGED,
      FindingType.REPUTATION,
      FindingType.BEHAVIORAL
    ];

    const toFindingType = (finding: SecurityFinding): FindingType => {
      if (finding.findingType) {
        return finding.findingType;
      }

      if (finding.cveId) {
        return FindingType.CVE;
      }

      if (finding.category === 'permissions') {
        return FindingType.OVER_PRIVILEGED;
      }

      if (finding.category === 'unsafe-dependency') {
        return FindingType.VULNERABILITY;
      }

      return FindingType.BEHAVIORAL;
    };

    const typeLabels: Record<FindingType, string> = {
      [FindingType.CVE]: 'Known CVEs',
      [FindingType.VULNERABILITY]: 'Vulnerabilities',
      [FindingType.OVER_PRIVILEGED]: 'Over-Privileged Capabilities',
      [FindingType.REPUTATION]: 'Community Reputation Signals',
      [FindingType.BEHAVIORAL]: 'Behavioral / Suspicious Patterns'
    };

    const addFindings = (findings: SecurityFinding[]): void => {
      for (const finding of findings) {
        content += `#### ${finding.title}\n`;
        content += `- **Category:** ${finding.category}\n`;
        if (finding.cveId) {
          content += `- **CVE:** ${finding.cveId}\n`;
          if (finding.cveId.startsWith('CVE-')) {
            content += `- **Advisory:** [NVD Entry](https://nvd.nist.gov/vuln/detail/${finding.cveId})\n`;
          } else {
            content += `- **Advisory:** [OSV Entry](https://osv.dev/vulnerability/${finding.cveId})\n`;
          }
        }
        content += `- **Severity:** ${finding.severity}\n`;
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
    };

    for (const type of findingTypeOrder) {
      const typeFindings = scanResult.findings.filter(f => toFindingType(f) === type);
      if (typeFindings.length > 0) {
        content += `### ${typeLabels[type]} (${typeFindings.length})\n\n`;
        addFindings(typeFindings);
      }
    }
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
  const cveDrivers = results.reduce(
    (count, result) => count + result.findings.filter(f => f.findingType === FindingType.CVE || Boolean(f.cveId)).length,
    0
  );
  const overPrivilegedDrivers = results.reduce(
    (count, result) => count + result.findings.filter(f => f.findingType === FindingType.OVER_PRIVILEGED || f.category === FindingCategory.PERMISSIONS).length,
    0
  );
  const vulnerabilityDrivers = results.reduce(
    (count, result) => count + result.findings.filter(f => f.findingType === FindingType.VULNERABILITY || f.category === FindingCategory.UNSAFE_DEPENDENCY).length,
    0
  );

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

  summary += ` • Drivers: CVE ${cveDrivers}, Over-Privileged ${overPrivilegedDrivers}, Vulnerability ${vulnerabilityDrivers}`;

  return summary;
}

function parseRiskLevel(value: string | undefined): RiskLevel {
  switch ((value || '').toLowerCase()) {
    case RiskLevel.SAFE:
      return RiskLevel.SAFE;
    case RiskLevel.LOW:
      return RiskLevel.LOW;
    case RiskLevel.MEDIUM:
      return RiskLevel.MEDIUM;
    case RiskLevel.HIGH:
      return RiskLevel.HIGH;
    case RiskLevel.CRITICAL:
      return RiskLevel.CRITICAL;
    default:
      return RiskLevel.MEDIUM;
  }
}

function riskRank(level: RiskLevel): number {
  switch (level) {
    case RiskLevel.SAFE:
      return 0;
    case RiskLevel.LOW:
      return 1;
    case RiskLevel.MEDIUM:
      return 2;
    case RiskLevel.HIGH:
      return 3;
    case RiskLevel.CRITICAL:
      return 4;
    default:
      return 2;
  }
}

function isRiskAtOrAbove(level: RiskLevel, threshold: RiskLevel): boolean {
  return riskRank(level) >= riskRank(threshold);
}

function averageRiskScore(results: ScanResult[]): number {
  if (results.length === 0) {
    return 0;
  }

  const total = results.reduce((sum, result) => sum + result.riskScore, 0);
  return total / results.length;
}

async function showSettingsVerificationReport(): Promise<void> {
  const config = vscode.workspace.getConfiguration('securityAuditor');
  const scanResults = treeViewProvider.getAllScanResults();
  const scannerTelemetry = scannerService.getLastTelemetry();

  const autoScanOnStartup = config.get<boolean>('autoScanOnStartup', true);
  const scanInterval = Math.max(0, config.get<number>('scanInterval', 3600000));
  const riskThreshold = parseRiskLevel(config.get<string>('riskThreshold', 'medium'));
  const alertOnHighRisk = config.get<boolean>('alertOnHighRisk', true);
  const enableRuntimeMonitoring = config.get<boolean>('enableRuntimeMonitoring', true);
  const enableAIMonitoring = config.get<boolean>('enableAIMonitoring', true);
  const enableLiveCveChecks = config.get<boolean>('enableLiveCveChecks', true);
  const enableOnlineReputation = config.get<boolean>('enableOnlineReputation', true);
  const enableGitHubReputation = config.get<boolean>('enableGitHubReputation', true);
  const trustedVendorSensitivity = config.get<string>('trustedVendorSensitivity', 'normal');
  const allowList = config.get<string[]>('allowedExtensions') || [];
  const blockList = config.get<string[]>('blockedExtensions') || [];

  const allFindings = scanResults.flatMap(result => result.findings);
  const liveCveFindings = allFindings.filter(finding => finding.id.startsWith('LIVE_')).length;
  const aiFindings = allFindings.filter(finding => finding.category === FindingCategory.AI_INTEGRATION).length;
  const marketplaceSignals = scanResults.filter(result =>
    result.extensionInfo.communitySignals?.some(signal => signal.source === 'vscode-marketplace')
  ).length;
  const githubSignals = scanResults.filter(result =>
    result.extensionInfo.communitySignals?.some(signal => signal.source === 'github')
  ).length;

  const trustedResults = scanResults.filter(result => isTrustedExtension(result.extensionInfo));
  const untrustedResults = scanResults.filter(result => !isTrustedExtension(result.extensionInfo));

  const overlap = allowList.filter(extensionId => blockList.includes(extensionId));
  const toLine = (status: 'pass' | 'warn' | 'fail' | 'info', title: string, detail: string): string => {
    const icon = status === 'pass' ? '✅' : status === 'warn' ? '⚠️' : status === 'fail' ? '❌' : 'ℹ️';
    return `- ${icon} **${title}:** ${detail}\n`;
  };

  let content = '# Security Auditor Settings Verification\n\n';
  content += `**Generated:** ${new Date().toLocaleString()}\n`;
  content += `**Scanned Extensions in Current View:** ${scanResults.length}\n\n`;

  content += '## Last Scan Evidence\n\n';
  if (!lastScanEvidence) {
    content += toLine('info', 'Scan Evidence', 'No recorded scan run yet in this session. Run Scan All Extensions first.');
  } else {
    content += toLine('pass', 'Last Scan Mode', `${lastScanEvidence.scanMode} (${lastScanEvidence.scannedExtensions} extension(s)) at ${lastScanEvidence.scannedAt.toLocaleString()}`);
    content += toLine('pass', 'Alert Threshold in Effect', `${lastScanEvidence.riskThreshold.toUpperCase()} with alertOnHighRisk=${lastScanEvidence.alertOnHighRisk}`);
    content += toLine('info', 'Telemetry', `Dependencies scanned: ${scannerTelemetry.dependencyExtensions}, OSV requests: ${scannerTelemetry.liveCveRequestCount}, Marketplace lookups: ${scannerTelemetry.marketplaceLookupCount}, GitHub lookups: ${scannerTelemetry.githubLookupCount}`);
  }

  content += '\n## Setting Behavior Checks\n\n';

  if (!lastScanEvidence) {
    content += toLine('info', 'enableLiveCveChecks', 'Run a scan to collect proof counters.');
  } else if (!enableLiveCveChecks) {
    content += scannerTelemetry.liveCveRequestCount === 0
      ? toLine('pass', 'enableLiveCveChecks', 'Disabled and no OSV requests were made in the last scan.')
      : toLine('fail', 'enableLiveCveChecks', `Disabled but ${scannerTelemetry.liveCveRequestCount} OSV request(s) were observed.`);
  } else if (scannerTelemetry.dependencyExtensions === 0) {
    content += toLine('info', 'enableLiveCveChecks', 'Enabled, but no extensions with dependencies were scanned.');
  } else {
    content += scannerTelemetry.liveCveRequestCount > 0
      ? toLine('pass', 'enableLiveCveChecks', `Enabled and ${scannerTelemetry.liveCveRequestCount} OSV request(s) were made (${liveCveFindings} live CVE finding(s)).`)
      : toLine('warn', 'enableLiveCveChecks', 'Enabled, dependencies exist, but no OSV request was observed in the last scan.');
  }

  if (!lastScanEvidence) {
    content += toLine('info', 'enableOnlineReputation', 'Run a scan to collect proof counters.');
  } else if (!enableOnlineReputation) {
    content += scannerTelemetry.marketplaceLookupCount === 0
      ? toLine('pass', 'enableOnlineReputation', 'Disabled and no Marketplace lookups were made.')
      : toLine('fail', 'enableOnlineReputation', `Disabled but ${scannerTelemetry.marketplaceLookupCount} Marketplace lookup(s) were observed.`);
  } else {
    content += scannerTelemetry.marketplaceLookupCount > 0
      ? toLine('pass', 'enableOnlineReputation', `Enabled and ${scannerTelemetry.marketplaceLookupCount} Marketplace lookup(s) were made (${marketplaceSignals} extension(s) with Marketplace signal).`)
      : toLine('warn', 'enableOnlineReputation', 'Enabled but no Marketplace lookups were observed in the last scan.');
  }

  if (!enableOnlineReputation) {
    content += toLine('info', 'enableGitHubReputation', 'Online reputation is disabled, so GitHub checks are intentionally skipped.');
  } else if (!enableGitHubReputation) {
    content += scannerTelemetry.githubLookupCount === 0
      ? toLine('pass', 'enableGitHubReputation', 'Disabled and no GitHub lookups were made.')
      : toLine('fail', 'enableGitHubReputation', `Disabled but ${scannerTelemetry.githubLookupCount} GitHub lookup(s) were observed.`);
  } else {
    content += scannerTelemetry.githubLookupCount > 0
      ? toLine('pass', 'enableGitHubReputation', `Enabled and ${scannerTelemetry.githubLookupCount} GitHub lookup(s) were made (${githubSignals} extension(s) with GitHub signal).`)
      : toLine('warn', 'enableGitHubReputation', 'Enabled but no GitHub lookups were observed in the last scan.');
  }

  if (!enableAIMonitoring) {
    content += scannerTelemetry.aiPatternMatches === 0
      ? toLine('pass', 'enableAIMonitoring', 'Disabled and no AI pattern matches were scanned.')
      : toLine('fail', 'enableAIMonitoring', `Disabled but ${scannerTelemetry.aiPatternMatches} AI pattern match(es) were observed.`);
  } else {
    content += toLine('pass', 'enableAIMonitoring', `Enabled with ${scannerTelemetry.aiPatternMatches} AI pattern match(es) and ${aiFindings} AI finding(s).`);
  }

  if (!lastScanEvidence) {
    content += toLine('info', 'riskThreshold + alertOnHighRisk', 'Run a scan to verify alert behavior.');
  } else if (!alertOnHighRisk) {
    content += lastScanEvidence.alertsShown === 0
      ? toLine('pass', 'riskThreshold + alertOnHighRisk', `Alerts disabled, 0 alerts shown (eligible count: ${lastScanEvidence.alertEligibleCount}).`)
      : toLine('fail', 'riskThreshold + alertOnHighRisk', `Alerts disabled, but ${lastScanEvidence.alertsShown} alert(s) were shown.`);
  } else {
    content += lastScanEvidence.alertsShown === lastScanEvidence.alertEligibleCount
      ? toLine('pass', 'riskThreshold + alertOnHighRisk', `Threshold ${riskThreshold.toUpperCase()} produced ${lastScanEvidence.alertEligibleCount} eligible result(s), ${lastScanEvidence.alertsShown} alert(s) shown.`)
      : toLine('warn', 'riskThreshold + alertOnHighRisk', `Threshold eligible=${lastScanEvidence.alertEligibleCount}, alerts shown=${lastScanEvidence.alertsShown}.`);
  }

  if (enableRuntimeMonitoring) {
    content += runtimeMonitoringInitialized
      ? toLine('pass', 'enableRuntimeMonitoring', `Enabled and monitor is active (event capture enabled=${runtimeMonitor.isMonitoringEnabled()}).`)
      : toLine('warn', 'enableRuntimeMonitoring', 'Enabled in settings but runtime monitor is not initialized in this session. Reload window to apply startup settings.');
  } else {
    content += !runtimeMonitoringInitialized
      ? toLine('pass', 'enableRuntimeMonitoring', 'Disabled and runtime monitor is not initialized.')
      : toLine('info', 'enableRuntimeMonitoring', 'Disabled in settings. Runtime monitor was initialized earlier; reload window to fully apply startup change.');
  }

  if (!autoScanOnStartup) {
    content += toLine('info', 'autoScanOnStartup + scanInterval', `autoScanOnStartup is disabled. Interval configured=${scanInterval}ms, active timer=${autoRescanActive}. Reload required after changing startup behavior.`);
  } else if (scanInterval <= 0) {
    content += toLine('info', 'autoScanOnStartup + scanInterval', 'Startup auto-scan is enabled and interval rescans are disabled (scanInterval <= 0).');
  } else {
    content += autoRescanActive
      ? toLine('pass', 'autoScanOnStartup + scanInterval', `Startup auto-scan is enabled with active interval rescan timer (${scanInterval}ms).`)
      : toLine('warn', 'autoScanOnStartup + scanInterval', `Startup auto-scan is enabled with scanInterval=${scanInterval}ms, but no active timer was detected.`);
  }

  content += toLine('info', 'trustedVendorSensitivity', `Current value: ${trustedVendorSensitivity}. Avg trusted risk=${averageRiskScore(trustedResults).toFixed(1)}, avg untrusted risk=${averageRiskScore(untrustedResults).toFixed(1)}.`);

  content += '\n## Policy Lists\n\n';
  content += overlap.length === 0
    ? toLine('pass', 'Allow/Block Consistency', 'No overlaps between allowlist and blocklist.')
    : toLine('fail', 'Allow/Block Consistency', `Overlap detected: ${overlap.join(', ')}`);

  content += `\n### Allowlist (${allowList.length})\n`;
  if (allowList.length === 0) {
    content += '- *(empty)*\n';
  } else {
    for (const extensionId of [...allowList].sort()) {
      content += `- ${extensionId}\n`;
    }
  }

  content += `\n### Blocklist (${blockList.length})\n`;
  if (blockList.length === 0) {
    content += '- *(empty)*\n';
  } else {
    for (const extensionId of [...blockList].sort()) {
      content += `- ${extensionId}\n`;
    }
  }

  const doc = await vscode.workspace.openTextDocument({
    content,
    language: 'markdown'
  });

  await vscode.window.showTextDocument(doc, { preview: false });
}

async function showScanModelExplanation(): Promise<void> {
  const content = `# How Security Auditor Protects Teams\n\n`
    + `Security Auditor is designed for organizations that want safer developer environments without slowing teams down.\n\n`
    + `## What We Check\n`
    + `1. **Known Vulnerabilities (CVEs):** We check extension dependencies against current vulnerability intelligence.\n`
    + `2. **Security Risk Patterns:** We look for risky behavior patterns often linked to abuse or data leakage.\n`
    + `3. **Powerful Permissions:** We flag extensions with broad capabilities that deserve extra review.\n`
    + `4. **Community Trust Signals:** We optionally add context from Marketplace and repository activity.\n\n`
    + `## What This Means for Your Company\n`
    + `- Gives security and platform teams a prioritized review queue.\n`
    + `- Helps enforce extension governance at scale with allow/block workflows.\n`
    + `- Highlights update gaps so teams can stay on supported versions.\n\n`
    + `## Privacy & Transparency\n`
    + `- Scores are risk indicators, not automatic verdicts.\n`
    + `- Community signals are context, not proof of safety.\n`
    + `- We explain the reason for findings without exposing internal detection logic.\n\n`
    + `## Recommended Workflow\n`
    + `- Treat **Critical/High** findings as immediate triage.\n`
    + `- Review **Over-Privileged** findings with business context.\n`
    + `- Use allowlists for approved tools and continuous scans for new risk.\n`;

  const doc = await vscode.workspace.openTextDocument({
    content,
    language: 'markdown'
  });

  await vscode.window.showTextDocument(doc, { preview: false });
}

export function deactivate() {
  console.log('VSCode Security Auditor extension deactivated');
}
