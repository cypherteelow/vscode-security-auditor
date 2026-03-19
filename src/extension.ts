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
import {
  ExtensionInfo,
  ScanResult,
  RiskLevel,
  FindingType,
  SecurityFinding,
  FindingCategory,
  PolicyAction,
  ScanTrendSummary
} from './types';
import { countFindingsByType, resolveFindingType } from './utils/findingType';
import { getTrustAssessment, isTrustedExtension } from './utils/trustProfiles';
import {
  cleanupExpiredSuppressions,
  parseSuppressionConfig,
  upsertSuppressionRule
} from './utils/suppressions';
import { logInfo, logWarn, logError, disposeLogger } from './utils/logger';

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
let extensionContextRef: vscode.ExtensionContext | undefined;
let extensionVersionSnapshot: Map<string, string> = new Map();
let lastScanTrend: ScanTrendSummary | undefined;
let scanLockAcquiredAt: number = 0;

const SCAN_HISTORY_KEY = 'securityAuditor.scanHistory.v1';
const SCAN_RESULTS_KEY = 'securityAuditor.lastScanResults.v1';
const MAX_SCAN_HISTORY = 40;
const SCAN_STALE_LOCK_MS = 10 * 60 * 1000;
const SCAN_CONCURRENCY = 8;

interface StoredScanSnapshot {
  scannedAt: string;
  distribution: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    safe: number;
  };
  extensionRisk: Record<string, { riskLevel: RiskLevel; riskScore: number }>;
}

interface ScanExecutionEvidence {
  scanMode: 'all' | 'single';
  scannedAt: Date;
  scannedExtensions: number;
  riskThreshold: RiskLevel;
  alertSeverityGate: 'high-or-critical';
  alertOnHighRisk: boolean;
  alertEligibleCount: number;
  alertsShown: number;
  scannerTelemetry: ScannerTelemetrySnapshot;
}

let lastScanEvidence: ScanExecutionEvidence | undefined;

function tryAcquireScanLock(operationLabel: string): boolean {
  if (!scanInProgress) {
    scanInProgress = true;
    scanLockAcquiredAt = Date.now();
    return true;
  }

  const lockAgeMs = scanLockAcquiredAt > 0 ? Date.now() - scanLockAcquiredAt : 0;
  if (scanLockAcquiredAt === 0 || lockAgeMs >= SCAN_STALE_LOCK_MS) {
    logWarn(`Recovering stale scan lock (${lockAgeMs}ms) before ${operationLabel}.`);
    scanInProgress = false;
    scanLockAcquiredAt = 0;
    vscode.window.showWarningMessage('Recovered from a stale scan state and started a new scan.');
    scanInProgress = true;
    scanLockAcquiredAt = Date.now();
    return true;
  }

  vscode.window.showWarningMessage('Scan already in progress');
  return false;
}

function releaseScanLock(): void {
  scanInProgress = false;
  scanLockAcquiredAt = 0;
}

export async function activate(context: vscode.ExtensionContext) {
  logInfo('BEYLIM VSC Scanner extension is now active');
  extensionContextRef = context;

  // Initialize services
  discoveryService = new ExtensionDiscoveryService();
  scannerService = new StaticScannerService(context.extension.id);
  riskAnalyzer = new RiskAnalyzerService();
  runtimeMonitor = new RuntimeMonitorService();
  reportGenerator = new ReportGeneratorService();
  policyManager = new PolicyManagerService();
  await policyManager.resolveExistingConflictsWithPrompt();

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
  dashboardViewProvider = new DashboardViewProvider(context);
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

  extensionVersionSnapshot = captureInstalledExtensionVersions();
  context.subscriptions.push(
    vscode.extensions.onDidChange(() => {
      void enforcePolicyOnExtensionLifecycleChanges();
    })
  );

  // Register commands
  registerCommands(context);

  // Restore persisted scan results before showing welcome
  const restoredResults = restoreScanResults(context);
  if (restoredResults.length > 0) {
    treeViewProvider.updateScanResults(restoredResults);
    dashboardViewProvider.updateScanResults(restoredResults);
    logInfo(`Restored ${restoredResults.length} scan results from previous session.`);
  }

  // Show welcome message
  vscode.window.showInformationMessage(
    'BEYLIM VSC Scanner activated.',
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

  // Show individual extension report
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.showExtensionReport', async (item?: unknown) => {
      await showExtensionReport(item);
    })
  );

  // Export report
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.exportReport', async (format?: 'json' | 'markdown' | 'html') => {
      await exportReport(format);
    })
  );

  // Export executive view
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.exportExecutiveView', async (format?: 'markdown' | 'html') => {
      await exportExecutiveView(format);
    })
  );

  // Export individual extension report
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.exportExtensionReport', async (arg1?: unknown, arg2?: unknown) => {
      let extensionInput: unknown;

      if (arg1 === 'markdown' || arg1 === 'html') {
        extensionInput = arg2;
      } else {
        extensionInput = arg1;
      }

      await exportExtensionReport(extensionInput);
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.downloadExtensionDetails', async (item?: unknown) => {
      await downloadExtensionDetails(item);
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
    vscode.commands.registerCommand('vscode-security-auditor.viewExtensionDetails', async (input?: unknown) => {
      const target = toExtensionInfo(input) ?? await pickExtensionForAction('Select an extension to view details');

      if (!target && input) {
        vscode.window.showWarningMessage('Unable to resolve extension details for the selected item.');
        return;
      }

      if (target) {
        await showExtensionDetails(target);
      }
    })
  );

  // Block extension (checklist)
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.blockExtension', async () => {
      await managePolicyChecklist('block');
    })
  );

  // Allow extension (checklist)
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.allowExtension', async () => {
      await managePolicyChecklist('allow');
    })
  );

  // Unblock extension (tree-view context menu shortcut)
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.unblockExtension', async (item?: any) => {
      const extensionId = resolvePolicyExtensionId(item);
      if (!extensionId) {
        return;
      }

      await policyManager.removeFromBlockList(extensionId);
      treeViewProvider.refresh();
      dashboardViewProvider.updateScanResults(treeViewProvider.getAllScanResults());
      vscode.window.showInformationMessage(`Extension "${extensionId}" has been unblocked.`);
    })
  );

  // Open settings
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.openSettings', () => {
      vscode.commands.executeCommand('workbench.action.openSettings', '@ext:security-tools.vscode-security-auditor securityAuditor');
    })
  );

  // Verify settings with runtime evidence
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.verifySettings', async () => {
      await showSettingsVerificationReport();
    })
  );

  // Show trends view
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.showTrendView', async () => {
      await showTrendView();
    })
  );

  // Suppress finding with expiry
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.suppressFinding', async (item?: unknown) => {
      await suppressFindingWithExpiration(item);
    })
  );

  // Open dashboard view
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.openDashboard', () => {
      vscode.commands.executeCommand('workbench.view.extension.securityAuditorPanel');
    })
  );

  // About BEYLIM
  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.openAbout', async () => {
      await vscode.env.openExternal(vscode.Uri.parse('https://beylim.ca/'));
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

function toExtensionInfo(input: unknown): ExtensionInfo | undefined {
  if (!input || typeof input !== 'object') {
    return undefined;
  }

  const asTreeItem = input as { extensionInfo?: ExtensionInfo };
  if (asTreeItem.extensionInfo?.id) {
    return asTreeItem.extensionInfo;
  }

  const asExtension = input as ExtensionInfo;
  if (typeof asExtension.id === 'string' && typeof asExtension.displayName === 'string') {
    return asExtension;
  }

  return undefined;
}

function resolvePolicyExtensionId(input: unknown): string | undefined {
  if (!input || typeof input !== 'object') {
    return undefined;
  }

  const asPolicyItem = input as { policyExtensionId?: string; extensionInfo?: ExtensionInfo };
  if (typeof asPolicyItem.policyExtensionId === 'string' && asPolicyItem.policyExtensionId.length > 0) {
    return asPolicyItem.policyExtensionId;
  }

  if (asPolicyItem.extensionInfo?.id) {
    return asPolicyItem.extensionInfo.id;
  }

  return undefined;
}

async function managePolicyChecklist(mode: 'allow' | 'block'): Promise<void> {
  const listKey = mode === 'allow' ? 'allowedExtensions' : 'blockedExtensions';
  const oppositeKey = mode === 'allow' ? 'blockedExtensions' : 'allowedExtensions';
  const listName = mode === 'allow' ? 'Allowlist' : 'Blocklist';
  const config = vscode.workspace.getConfiguration('securityAuditor');
  const currentList = config.get<string[]>(listKey) || [];
  const currentOppositeList = config.get<string[]>(oppositeKey) || [];

  const discovered = await discoveryService.discoverExtensions();
  const discoveredMap = new Map(discovered.map(ext => [ext.id, ext]));

  interface PolicyPickItem extends vscode.QuickPickItem { extensionId: string }

  const installedItems: PolicyPickItem[] = [...discovered]
    .sort((a, b) => a.displayName.localeCompare(b.displayName))
    .map(ext => ({
      label: ext.displayName,
      description: ext.id,
      detail: currentList.includes(ext.id) ? `Currently in ${listName}` : undefined,
      picked: currentList.includes(ext.id),
      extensionId: ext.id
    }));

  const nonInstalledItems: PolicyPickItem[] = currentList
    .filter(id => !discoveredMap.has(id))
    .sort((a, b) => a.localeCompare(b))
    .map(id => ({
      label: id,
      description: 'Not currently installed',
      detail: `Currently in ${listName}`,
      picked: true,
      extensionId: id
    }));

  const items: PolicyPickItem[] = [...installedItems, ...nonInstalledItems];

  const selected = await vscode.window.showQuickPick(items, {
    title: `${mode === 'allow' ? 'Allow' : 'Block'} Extensions`,
    placeHolder: `Checked = ${mode === 'allow' ? 'allowed' : 'blocked'}. Toggle and press Enter to save.`,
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

  let message = `${listName} updated (${updatedList} total): ${toAdd.length} added, ${toRemove.length} removed.`;
  if (removedFromOpposite > 0) {
    message += ` ${removedFromOpposite} removed from ${mode === 'allow' ? 'blocklist' : 'allowlist'} to avoid conflicts.`;
  }
  message += ` ${policyManager.getPolicyPrecedenceNote()}`;
  vscode.window.showInformationMessage(message);
}

async function pickScannedResultForReport(placeHolder: string): Promise<ScanResult | undefined> {
  const results = treeViewProvider.getAllScanResults();
  if (results.length === 0) {
    vscode.window.showInformationMessage('No scan results available. Run a scan first.');
    return undefined;
  }

  const items = [...results]
    .sort((left, right) => right.riskScore - left.riskScore)
    .map(result => ({
      label: result.extensionInfo.displayName,
      description: result.extensionInfo.id,
      detail: `Risk ${result.riskLevel.toUpperCase()} • Score ${result.riskScore}/100 • Findings ${result.findings.length}`,
      result
    }));

  const selected = await vscode.window.showQuickPick(items, {
    placeHolder,
    matchOnDescription: true,
    matchOnDetail: true
  });

  return selected?.result;
}

async function resolveScanResultForReport(extensionInput: unknown, placeHolder: string): Promise<ScanResult | undefined> {
  const extensionInfo = toExtensionInfo(extensionInput);
  if (extensionInfo) {
    const existingResult = treeViewProvider.getScanResult(extensionInfo.id);
    if (existingResult) {
      return existingResult;
    }

    vscode.window.showInformationMessage(`"${extensionInfo.displayName}" has not been scanned yet. Run a scan first.`);
    return undefined;
  }

  return pickScannedResultForReport(placeHolder);
}

/**
 * Scan all installed extensions
 */
async function scanAllExtensions(): Promise<void> {
  if (!tryAcquireScanLock('running a full extension scan')) {
    return;
  }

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
        title: 'BEYLIM VSC Scanner',
        cancellable: false
      },
      async (progress) => {
        progress.report({ message: 'Discovering extensions...' });
        const previousResultsMap = new Map(treeViewProvider.getAllScanResults().map(result => [result.extensionInfo.id, result]));
        const extensions = await discoveryService.discoverExtensions();
        
        const scanResults: ScanResult[] = [];
        const total = extensions.length;

        // Scan extensions concurrently in batches
        for (let batchStart = 0; batchStart < extensions.length; batchStart += SCAN_CONCURRENCY) {
          const batch = extensions.slice(batchStart, batchStart + SCAN_CONCURRENCY);
          const batchPromises = batch.map(async (ext, idx) => {
            const globalIdx = batchStart + idx;
            progress.report({
              message: `Scanning ${ext.displayName} (${globalIdx + 1}/${total})`,
              increment: (100 / total)
            });

            const findings = await scannerService.scanExtension(ext);
            return riskAnalyzer.generateScanResult(ext, findings);
          });

          const batchResults = await Promise.all(batchPromises);
          for (const scanResult of batchResults) {
            scanResults.push(scanResult);
            if (isHighOrCriticalRisk(scanResult.riskLevel)) {
              alertEligibleCount++;
              if (alertOnHighRisk) {
                alertsShown++;
                void showHighRiskAlertWithActions(scanResult);
              }
            }
          }
        }

        // Update tree view
        treeViewProvider.updateScanResults(scanResults);
        dashboardViewProvider.updateScanResults(scanResults);
        persistScanResults(scanResults);
        void enforcePolicyOnScanResults(scanResults, 'scan').catch(error => {
          logError('Policy enforcement notification failed', error);
        });
        void alertOnAllowlistedRiskEscalation(scanResults, previousResultsMap).catch(error => {
          logError('Allowlisted risk escalation alert failed', error);
        });
        lastScanTrend = await appendScanHistoryAndBuildTrend(scanResults);

        const scannerTelemetry = scannerService.completeTelemetrySession();
        telemetryCompleted = true;
        lastScanEvidence = {
          scanMode: 'all',
          scannedAt: new Date(),
          scannedExtensions: scanResults.length,
          riskThreshold,
          alertSeverityGate: 'high-or-critical',
          alertOnHighRisk,
          alertEligibleCount,
          alertsShown,
          scannerTelemetry
        };

        // Show summary
        const summary = generateScanSummary(scanResults, lastScanTrend);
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
        alertSeverityGate: 'high-or-critical',
        alertOnHighRisk,
        alertEligibleCount,
        alertsShown,
        scannerTelemetry
      };
    }

    vscode.window.showErrorMessage(`Scan failed: ${error}`);
    logError('Scan error', error);
  } finally {
    releaseScanLock();
  }
}

/**
 * Scan a specific extension
 */
async function scanSpecificExtension(): Promise<void> {
  if (!tryAcquireScanLock('running a single extension scan')) {
    return;
  }

  try {
    const extensions = await discoveryService.discoverExtensions();
    const items = extensions.map(ext => ({
      label: ext.displayName,
      description: ext.id,
      extension: ext
    }));

    const selected = await vscode.window.showQuickPick(items, {
      placeHolder: 'Select an extension to scan'
    });

    if (!selected) {
      return;
    }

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
          title: `Scanning ${selected.extension.displayName}...`
        },
        async () => {
          const previousResultsMap = new Map(treeViewProvider.getAllScanResults().map(result => [result.extensionInfo.id, result]));
          const findings = await scannerService.scanExtension(selected.extension);
          const scanResult = riskAnalyzer.generateScanResult(selected.extension, findings);

          if (isHighOrCriticalRisk(scanResult.riskLevel)) {
            alertEligibleCount++;
            if (alertOnHighRisk) {
              alertsShown++;
              void showHighRiskAlertWithActions(scanResult);
            }
          }

          // Update tree view with this single result
          const currentResults = treeViewProvider.getAllScanResults();
          const otherResults = currentResults.filter(r => r.extensionInfo.id !== selected.extension.id);
          const updatedResults = [...otherResults, scanResult];
          treeViewProvider.updateScanResults(updatedResults);
          dashboardViewProvider.updateScanResults(updatedResults);
          persistScanResults(updatedResults);
          void enforcePolicyOnScanResults([scanResult], 'scan').catch(error => {
            logError('Policy enforcement notification failed', error);
          });
          void alertOnAllowlistedRiskEscalation(updatedResults, previousResultsMap).catch(error => {
            logError('Allowlisted risk escalation alert failed', error);
          });
          lastScanTrend = await appendScanHistoryAndBuildTrend(updatedResults);

          const scannerTelemetry = scannerService.completeTelemetrySession();
          telemetryCompleted = true;
          lastScanEvidence = {
            scanMode: 'single',
            scannedAt: new Date(),
            scannedExtensions: 1,
            riskThreshold,
            alertSeverityGate: 'high-or-critical',
            alertOnHighRisk,
            alertEligibleCount,
            alertsShown,
            scannerTelemetry
          };

          await showExtensionDetails(selected.extension, scanResult);
        }
      );
    } catch (error) {
      if (!telemetryCompleted) {
        const scannerTelemetry = scannerService.completeTelemetrySession();
        lastScanEvidence = {
          scanMode: 'single',
          scannedAt: new Date(),
          scannedExtensions: scannerTelemetry.scannedExtensions,
          riskThreshold,
          alertSeverityGate: 'high-or-critical',
          alertOnHighRisk,
          alertEligibleCount,
          alertsShown,
          scannerTelemetry
        };
      }

      vscode.window.showErrorMessage(`Scan failed: ${error}`);
      logError('Single extension scan error', error);
    }
  } finally {
    releaseScanLock();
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

  const report = reportGenerator.generateAuditReport(scanResults, lastScanTrend);
  const html = await reportGenerator.exportToHTML(report);

  const panelTitle = `Security Audit Report (${report.generatedAt.toLocaleString()})`;
  const reportPanel = vscode.window.createWebviewPanel(
    'securityAuditReportView',
    panelTitle,
    vscode.ViewColumn.Active,
    {
      enableScripts: false,
      retainContextWhenHidden: true
    }
  );

  reportPanel.webview.html = html;
}

/**
 * Show executive one-page view (HTML)
 */
async function showExecutiveView(): Promise<void> {
  const scanResults = treeViewProvider.getAllScanResults();

  if (scanResults.length === 0) {
    vscode.window.showInformationMessage('No scan results available. Run a scan first.');
    return;
  }

  const html = await reportGenerator.exportExecutiveViewToHTML(scanResults);
  const panelTitle = `Executive Security View (${new Date().toLocaleString()})`;
  const executivePanel = vscode.window.createWebviewPanel(
    'securityExecutiveView',
    panelTitle,
    vscode.ViewColumn.Active,
    {
      enableScripts: false,
      retainContextWhenHidden: true
    }
  );

  executivePanel.webview.html = html;
}

/**
 * Export report
 */
async function exportReport(preselectedFormat?: 'json' | 'markdown' | 'html'): Promise<void> {
  const scanResults = treeViewProvider.getAllScanResults();
  
  if (scanResults.length === 0) {
    vscode.window.showInformationMessage('No scan results available. Run a scan first.');
    return;
  }

  let selectedFormat: 'json' | 'markdown' | 'html' | undefined = preselectedFormat;

  if (!selectedFormat) {
    const format = await vscode.window.showQuickPick(
      [
        { label: 'JSON', value: 'json' },
        { label: 'Markdown', value: 'markdown' },
        { label: 'HTML', value: 'html' }
      ],
      { placeHolder: 'Select export format' }
    );

    selectedFormat = format?.value as 'json' | 'markdown' | 'html' | undefined;
  }

  if (!selectedFormat) {
    return;
  }

  const report = reportGenerator.generateAuditReport(scanResults, lastScanTrend);
  const savedPath = await reportGenerator.saveReport(report, selectedFormat);

  if (savedPath) {
    await dashboardViewProvider.recordExportedReport(savedPath);
    vscode.window.showInformationMessage(`Report saved to ${savedPath}`, 'Open').then(selection => {
      if (selection === 'Open') {
        vscode.commands.executeCommand('vscode.open', vscode.Uri.file(savedPath));
      }
    });
  }
}

/**
 * Export executive one-page view
 */
async function exportExecutiveView(preselectedFormat?: 'markdown' | 'html'): Promise<void> {
  const scanResults = treeViewProvider.getAllScanResults();

  if (scanResults.length === 0) {
    vscode.window.showInformationMessage('No scan results available. Run a scan first.');
    return;
  }

  let selectedFormat: 'markdown' | 'html' | undefined = preselectedFormat;

  if (!selectedFormat) {
    const format = await vscode.window.showQuickPick(
      [
        { label: 'HTML (Recommended)', value: 'html' },
        { label: 'Markdown', value: 'markdown' }
      ],
      { placeHolder: 'Select executive view export format' }
    );

    selectedFormat = format?.value as 'markdown' | 'html' | undefined;
  }

  if (!selectedFormat) {
    return;
  }

  const savedPath = await reportGenerator.saveExecutiveView(scanResults, selectedFormat);

  if (savedPath) {
    await dashboardViewProvider.recordExportedReport(savedPath);
    vscode.window.showInformationMessage(`Executive view saved to ${savedPath}`, 'Open').then(selection => {
      if (selection === 'Open') {
        vscode.commands.executeCommand('vscode.open', vscode.Uri.file(savedPath));
      }
    });
  }
}

/**
 * Show individual extension security breakdown report
 */
async function showExtensionReport(extensionInput?: unknown): Promise<void> {
  const scanResult = await resolveScanResultForReport(
    extensionInput,
    'Select a scanned extension for the detailed breakdown report'
  );

  if (!scanResult) {
    return;
  }

  const trustAssessment = getTrustAssessment(scanResult.extensionInfo);
  const explanation = riskAnalyzer.explainRiskScore(scanResult);
  const actions = riskAnalyzer.getRecommendedActions(scanResult);
  const policyRecommendation = policyManager.getEnforcementRecommendation(scanResult.extensionInfo);
  const html = await reportGenerator.exportExtensionReportToHTML(scanResult, { trustAssessment, explanation, actions, policyRecommendation });
  const panelTitle = `Extension Breakdown: ${scanResult.extensionInfo.displayName}`;
  const extensionPanel = vscode.window.createWebviewPanel(
    'securityExtensionBreakdownView',
    panelTitle,
    vscode.ViewColumn.Active,
    {
      enableScripts: false,
      retainContextWhenHidden: true
    }
  );

  extensionPanel.webview.html = html;
}

/**
 * Export individual extension breakdown report
 */
async function exportExtensionReport(extensionInput?: unknown): Promise<void> {
  const scanResult = await resolveScanResultForReport(
    extensionInput,
    'Select a scanned extension to export a detailed breakdown report'
  );

  if (!scanResult) {
    return;
  }

  const trustAssessment = getTrustAssessment(scanResult.extensionInfo);
  const explanation = riskAnalyzer.explainRiskScore(scanResult);
  const actions = riskAnalyzer.getRecommendedActions(scanResult);
  const policyRecommendation = policyManager.getEnforcementRecommendation(scanResult.extensionInfo);
  const savedPath = await reportGenerator.saveExtensionReport(scanResult, 'html', { trustAssessment, explanation, actions, policyRecommendation });
  if (savedPath) {
    await dashboardViewProvider.recordExportedReport(savedPath);
    vscode.window.showInformationMessage(`Extension breakdown (HTML) saved to ${savedPath}`, 'Open').then(selection => {
      if (selection === 'Open') {
        vscode.commands.executeCommand('vscode.open', vscode.Uri.file(savedPath));
      }
    });
  }
}

/**
 * Download the technical detail report for an extension as an HTML file
 */
async function downloadExtensionDetails(extensionInput?: unknown): Promise<void> {
  const scanResult = await resolveScanResultForReport(
    extensionInput,
    'Select a scanned extension to download the technical detail report'
  );

  if (!scanResult) {
    return;
  }

  const extensionInfo = scanResult.extensionInfo;
  const explanation = riskAnalyzer.explainRiskScore(scanResult);
  const actions = riskAnalyzer.getRecommendedActions(scanResult);
  const policyRecommendation = policyManager.getEnforcementRecommendation(extensionInfo);
  const trustAssessment = getTrustAssessment(extensionInfo);
  const topFindingContributions = riskAnalyzer.getTopFindingContributions(scanResult.findings, 3);
  const displayName = extensionInfo.displayName || extensionInfo.id;

  const html = buildExtensionDetailDocument(
    extensionInfo,
    displayName,
    scanResult,
    explanation,
    actions,
    policyRecommendation,
    trustAssessment,
    topFindingContributions
  );

  const defaultName = `${extensionInfo.id.replace(/[^a-zA-Z0-9-_]/g, '_')}_technical_detail.html`;
  const saveUri = await vscode.window.showSaveDialog({
    defaultUri: vscode.Uri.file(defaultName),
    filters: { 'HTML Report': ['html'] },
    saveLabel: 'Save Technical Detail Report'
  });

  if (!saveUri) {
    return;
  }

  const fs = await import('fs/promises');
  await fs.writeFile(saveUri.fsPath, html, 'utf8');
  await dashboardViewProvider.recordExportedReport(saveUri.fsPath);
  vscode.window.showInformationMessage(`Technical detail report saved to ${saveUri.fsPath}`, 'Open').then(sel => {
    if (sel === 'Open') {
      vscode.commands.executeCommand('vscode.open', saveUri);
    }
  });
}

/**
 * Show detailed information about an extension
 */
async function showExtensionDetails(extensionInfo: ExtensionInfo, providedScanResult?: ScanResult): Promise<void> {
  if (!extensionInfo || typeof extensionInfo.id !== 'string' || extensionInfo.id.trim().length === 0) {
    vscode.window.showErrorMessage('Unable to view extension details: invalid extension selection.');
    return;
  }

  const extensionDisplayName =
    typeof extensionInfo.displayName === 'string' && extensionInfo.displayName.trim().length > 0
      ? extensionInfo.displayName
      : extensionInfo.id;

  let scanResult = providedScanResult || treeViewProvider.getScanResult(extensionInfo.id);

  if (!scanResult) {
    if (!tryAcquireScanLock('scanning extension details')) {
      return;
    }

    scannerService.startTelemetrySession();
    const config = vscode.workspace.getConfiguration('securityAuditor');
    const alertOnHighRisk = config.get<boolean>('alertOnHighRisk', true);
    const riskThreshold = parseRiskLevel(config.get<string>('riskThreshold', 'medium'));
    let alertEligibleCount = 0;
    let alertsShown = 0;
    let telemetryCompleted = false;

    try {
      scanResult = await vscode.window.withProgress(
        {
          location: vscode.ProgressLocation.Notification,
          title: `Scanning ${extensionDisplayName} for details...`
        },
        async () => {
          const previousResultsMap = new Map(treeViewProvider.getAllScanResults().map(result => [result.extensionInfo.id, result]));
          const findings = await scannerService.scanExtension(extensionInfo);
          const generatedScanResult = riskAnalyzer.generateScanResult(extensionInfo, findings);

          if (isHighOrCriticalRisk(generatedScanResult.riskLevel)) {
            alertEligibleCount++;
            if (alertOnHighRisk) {
              alertsShown++;
              void showHighRiskAlertWithActions(generatedScanResult);
            }
          }

          const currentResults = treeViewProvider.getAllScanResults();
          const otherResults = currentResults.filter(r => r.extensionInfo.id !== extensionInfo.id);
          const updatedResults = [...otherResults, generatedScanResult];
          treeViewProvider.updateScanResults(updatedResults);
          dashboardViewProvider.updateScanResults(updatedResults);
          persistScanResults(updatedResults);
          void enforcePolicyOnScanResults([generatedScanResult], 'scan').catch(error => {
            logError('Policy enforcement notification failed', error);
          });
          void alertOnAllowlistedRiskEscalation(updatedResults, previousResultsMap).catch(error => {
            logError('Allowlisted risk escalation alert failed', error);
          });
          lastScanTrend = await appendScanHistoryAndBuildTrend(updatedResults);
          return generatedScanResult;
        }
      );

      const scannerTelemetry = scannerService.completeTelemetrySession();
      telemetryCompleted = true;
      lastScanEvidence = {
        scanMode: 'single',
        scannedAt: new Date(),
        scannedExtensions: 1,
        riskThreshold,
        alertSeverityGate: 'high-or-critical',
        alertOnHighRisk,
        alertEligibleCount,
        alertsShown,
        scannerTelemetry
      };
    } catch (error) {
      if (!telemetryCompleted) {
        const scannerTelemetry = scannerService.completeTelemetrySession();
        lastScanEvidence = {
          scanMode: 'single',
          scannedAt: new Date(),
          scannedExtensions: scannerTelemetry.scannedExtensions,
          riskThreshold,
          alertSeverityGate: 'high-or-critical',
          alertOnHighRisk,
          alertEligibleCount,
          alertsShown,
          scannerTelemetry
        };
      }

      vscode.window.showErrorMessage(`Unable to scan ${extensionDisplayName}: ${error}`);
      logError('On-demand extension detail scan error', error);
      return;
    } finally {
      releaseScanLock();
    }
  }

  if (!scanResult) {
    vscode.window.showInformationMessage('Extension not scanned yet');
    return;
  }

  const explanation = riskAnalyzer.explainRiskScore(scanResult);
  const actions = riskAnalyzer.getRecommendedActions(scanResult);
  const policyRecommendation = policyManager.getEnforcementRecommendation(extensionInfo);
  const trustAssessment = getTrustAssessment(extensionInfo);
  const topFindingContributions = riskAnalyzer.getTopFindingContributions(scanResult.findings, 3);

  const panelTitle = 'Extension Details: ' + extensionDisplayName;
  const detailsPanel = vscode.window.createWebviewPanel(
    'securityExtensionDetailView',
    panelTitle,
    vscode.ViewColumn.Active,
    {
      enableScripts: false,
      retainContextWhenHidden: true
    }
  );

  detailsPanel.webview.html = buildExtensionDetailDocument(
    extensionInfo,
    extensionDisplayName,
    scanResult,
    explanation,
    actions,
    policyRecommendation,
    trustAssessment,
    topFindingContributions
  );
}

/**
 * Generate scan summary
 */
function generateScanSummary(results: ScanResult[], trend?: ScanTrendSummary): string {
  const critical = results.filter(r => r.riskLevel === RiskLevel.CRITICAL).length;
  const high = results.filter(r => r.riskLevel === RiskLevel.HIGH).length;
  const medium = results.filter(r => r.riskLevel === RiskLevel.MEDIUM).length;
  const driverTotals = results.reduce(
    (totals, result) => {
      const counts = countFindingsByType(result.findings);
      totals.cve += counts.cve;
      totals.overPrivileged += counts.overPrivileged;
      return totals;
    },
    { cve: 0, overPrivileged: 0 }
  );
  const severityTotals = results.reduce(
    (totals, result) => {
      totals.critical += result.summary.criticalFindings;
      totals.high += result.summary.highFindings;
      return totals;
    },
    { critical: 0, high: 0 }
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

  summary += ` • Drivers: CVE ${driverTotals.cve}, Over-Privileged ${driverTotals.overPrivileged}`;
  summary += ` • Findings: critical ${severityTotals.critical}, high ${severityTotals.high}`;

  if (trend?.hasBaseline) {
    summary += ` • Since last scan: higher ${trend.movedToHigherRisk}, lower ${trend.movedToLowerRisk}, critical delta ${trend.riskDistributionDelta.critical >= 0 ? '+' : ''}${trend.riskDistributionDelta.critical}`;
  }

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

function isHighOrCriticalRisk(level: RiskLevel): boolean {
  return level === RiskLevel.HIGH || level === RiskLevel.CRITICAL;
}

async function showHighRiskAlertWithActions(scanResult: ScanResult): Promise<void> {
  const extensionInfo = scanResult.extensionInfo;
  const selection = await vscode.window.showWarningMessage(
    `High-risk extension detected: ${extensionInfo.displayName} (Risk: ${scanResult.riskLevel.toUpperCase()})`,
    'View Details',
    'Block Extension',
    'Allow Extension'
  );

  if (selection === 'View Details') {
    await showExtensionDetails(extensionInfo, scanResult);
    return;
  }

  if (selection === 'Block Extension') {
    await policyManager.addToBlockList(extensionInfo.id, false);
    treeViewProvider.refresh();
    dashboardViewProvider.updateScanResults(treeViewProvider.getAllScanResults());
    vscode.window.showInformationMessage(`Extension "${extensionInfo.displayName}" has been blocked`);
    return;
  }

  if (selection === 'Allow Extension') {
    await policyManager.addToAllowList(extensionInfo.id);
    treeViewProvider.refresh();
    dashboardViewProvider.updateScanResults(treeViewProvider.getAllScanResults());
    vscode.window.showInformationMessage(`Extension "${extensionInfo.displayName}" has been allowlisted`);
  }
}

async function enforcePolicyOnScanResults(results: ScanResult[], source: 'scan' | 'install' | 'update'): Promise<void> {
  const blocked: ScanResult[] = [];
  const warned: ScanResult[] = [];

  for (const result of results) {
    const evaluation = policyManager.evaluateExtension(result.extensionInfo);
    if (evaluation.action === PolicyAction.BLOCK) {
      blocked.push(result);
    } else if (evaluation.action === PolicyAction.WARN) {
      warned.push(result);
    }
  }

  if (blocked.length === 0 && warned.length === 0) {
    return;
  }

  const message = `Policy enforcement (${source}): ${blocked.length} blocked, ${warned.length} warning. ${policyManager.getPolicyPrecedenceNote()}`;
  const selection = await vscode.window.showWarningMessage(
    message,
    'Open Security Settings'
  );

  if (selection === 'Open Security Settings') {
    await vscode.commands.executeCommand('vscode-security-auditor.openSettings');
  }
}

async function alertOnAllowlistedRiskEscalation(
  currentResults: ScanResult[],
  previousResults: Map<string, ScanResult>
): Promise<void> {
  const config = vscode.workspace.getConfiguration('securityAuditor');
  const enabled = config.get<boolean>('alertOnAllowlistedHighRisk', true);
  if (!enabled) {
    return;
  }

  const allowSet = new Set(config.get<string[]>('allowedExtensions') || []);
  const escalated = currentResults.filter(result => {
    if (!allowSet.has(result.extensionInfo.id) || !isHighOrCriticalRisk(result.riskLevel)) {
      return false;
    }

    const previous = previousResults.get(result.extensionInfo.id);
    return !previous || !isHighOrCriticalRisk(previous.riskLevel);
  });

  if (escalated.length === 0) {
    return;
  }

  const names = escalated.slice(0, 3).map(result => result.extensionInfo.displayName).join(', ');
  const suffix = escalated.length > 3 ? ` (+${escalated.length - 3} more)` : '';
  const message = escalated.length === 1
    ? `Allowlisted extension risk alert: ${names} is now ${escalated[0].riskLevel.toUpperCase()}.`
    : `Allowlisted extension risk alert: ${escalated.length} allowlisted extensions are now HIGH/CRITICAL (${names}${suffix}).`;

  const selection = await vscode.window.showWarningMessage(
    message,
    'View Report',
    'Open Security Settings'
  );

  if (selection === 'View Report') {
    await showSecurityReport();
  } else if (selection === 'Open Security Settings') {
    await vscode.commands.executeCommand('vscode-security-auditor.openSettings');
  }
}

function captureInstalledExtensionVersions(): Map<string, string> {
  const snapshot = new Map<string, string>();
  for (const extension of vscode.extensions.all) {
    const version = String(extension.packageJSON?.version || '0.0.0');
    snapshot.set(extension.id, version);
  }

  return snapshot;
}

async function enforcePolicyOnExtensionLifecycleChanges(): Promise<void> {
  const previousSnapshot = extensionVersionSnapshot;
  const currentSnapshot = captureInstalledExtensionVersions();
  extensionVersionSnapshot = currentSnapshot;

  if (previousSnapshot.size === 0) {
    return;
  }

  const changed: Array<{ extensionId: string; eventType: 'install' | 'update'; previousVersion?: string; currentVersion: string }> = [];

  for (const [extensionId, currentVersion] of currentSnapshot.entries()) {
    const previousVersion = previousSnapshot.get(extensionId);
    if (!previousVersion) {
      changed.push({ extensionId, eventType: 'install', currentVersion });
      continue;
    }

    if (previousVersion !== currentVersion) {
      changed.push({ extensionId, eventType: 'update', previousVersion, currentVersion });
    }
  }

  if (changed.length === 0) {
    return;
  }

  const source: 'install' | 'update' = changed.some(change => change.eventType === 'update') ? 'update' : 'install';
  const existingResults = treeViewProvider.getAllScanResults();
  const previousResultsMap = new Map(existingResults.map(result => [result.extensionInfo.id, result]));
  const lifecycleResults: ScanResult[] = [];

  scannerService.startTelemetrySession();

  for (const change of changed) {
    const extensionInfo = await discoveryService.getExtensionInfo(change.extensionId);
    if (!extensionInfo) {
      continue;
    }

    const findings = await scannerService.scanExtension(extensionInfo);
    const scanResult = riskAnalyzer.generateScanResult(extensionInfo, findings);
    lifecycleResults.push(scanResult);
  }

  scannerService.completeTelemetrySession();

  if (lifecycleResults.length === 0) {
    return;
  }

  const mergedById = new Map(existingResults.map(result => [result.extensionInfo.id, result]));
  for (const result of lifecycleResults) {
    mergedById.set(result.extensionInfo.id, result);
  }

  const mergedResults = Array.from(mergedById.values());
  treeViewProvider.updateScanResults(mergedResults);
  dashboardViewProvider.updateScanResults(mergedResults);
  persistScanResults(mergedResults);

  await enforcePolicyOnScanResults(lifecycleResults, source);
  await alertOnAllowlistedRiskEscalation(mergedResults, previousResultsMap);
  lastScanTrend = await appendScanHistoryAndBuildTrend(mergedResults);
}

interface PersistedScanResult {
  extensionInfo: ExtensionInfo;
  scanDate: string;
  riskScore: number;
  riskLevel: RiskLevel;
  findings: SecurityFinding[];
  summary: {
    totalFindings: number;
    criticalFindings: number;
    highFindings: number;
    mediumFindings: number;
    lowFindings: number;
    infoFindings: number;
  };
}

function persistScanResults(results: ScanResult[]): void {
  if (!extensionContextRef) {
    return;
  }
  const serializable: PersistedScanResult[] = results.map(r => ({
    extensionInfo: r.extensionInfo,
    scanDate: r.scanDate instanceof Date ? r.scanDate.toISOString() : String(r.scanDate),
    riskScore: r.riskScore,
    riskLevel: r.riskLevel,
    findings: r.findings,
    summary: {
      totalFindings: r.summary.totalFindings,
      criticalFindings: r.summary.criticalFindings,
      highFindings: r.summary.highFindings,
      mediumFindings: r.summary.mediumFindings,
      lowFindings: r.summary.lowFindings,
      infoFindings: r.summary.infoFindings
    }
  }));
  void extensionContextRef.globalState.update(SCAN_RESULTS_KEY, serializable);
}

function restoreScanResults(context: vscode.ExtensionContext): ScanResult[] {
  const raw = context.globalState.get<PersistedScanResult[]>(SCAN_RESULTS_KEY);
  if (!Array.isArray(raw) || raw.length === 0) {
    return [];
  }
  return raw
    .filter(r => r && typeof r === 'object' && typeof r.riskLevel === 'string')
    .map(r => ({
      extensionInfo: r.extensionInfo,
      scanDate: new Date(r.scanDate),
      riskScore: r.riskScore,
      riskLevel: parseRiskLevel(r.riskLevel),
      findings: Array.isArray(r.findings) ? r.findings : [],
      summary: {
        totalFindings: r.summary?.totalFindings ?? 0,
        criticalFindings: r.summary?.criticalFindings ?? 0,
        highFindings: r.summary?.highFindings ?? 0,
        mediumFindings: r.summary?.mediumFindings ?? 0,
        lowFindings: r.summary?.lowFindings ?? 0,
        infoFindings: r.summary?.infoFindings ?? 0,
        categoryCounts: new Map()
      }
    }));
}

async function appendScanHistoryAndBuildTrend(scanResults: ScanResult[]): Promise<ScanTrendSummary | undefined> {
  if (!extensionContextRef) {
    return undefined;
  }

  const history = loadScanHistoryFromState(extensionContextRef.globalState.get<unknown>(SCAN_HISTORY_KEY));
  const current = toStoredSnapshot(scanResults, new Date());
  const previous = history.length > 0 ? history[history.length - 1] : undefined;

  const trend = previous
    ? computeScanTrend(previous, current)
    : {
      hasBaseline: false,
      currentScannedAt: current.scannedAt,
      riskDistributionDelta: { critical: 0, high: 0, medium: 0, low: 0, safe: 0 },
      movedToHigherRisk: 0,
      movedToLowerRisk: 0,
      unchangedRisk: 0,
      newlyObserved: Object.keys(current.extensionRisk).length,
      noLongerObserved: 0
    };

  const nextHistory = [...history, current].slice(-MAX_SCAN_HISTORY);
  await extensionContextRef.globalState.update(SCAN_HISTORY_KEY, nextHistory);
  return trend;
}

async function showTrendView(): Promise<void> {
  if (!extensionContextRef) {
    return;
  }

  const history = loadScanHistoryFromState(extensionContextRef.globalState.get<unknown>(SCAN_HISTORY_KEY));
  if (history.length === 0) {
    vscode.window.showInformationMessage('No scan history available yet. Run a scan first.');
    return;
  }

  const latest = history[history.length - 1];
  const previous = history.length > 1 ? history[history.length - 2] : undefined;
  const trend = previous
    ? computeScanTrend(previous, latest)
    : {
      hasBaseline: false,
      currentScannedAt: latest.scannedAt,
      riskDistributionDelta: { critical: 0, high: 0, medium: 0, low: 0, safe: 0 },
      movedToHigherRisk: 0,
      movedToLowerRisk: 0,
      unchangedRisk: 0,
      newlyObserved: Object.keys(latest.extensionRisk).length,
      noLongerObserved: 0
    };

  const trendPanel = vscode.window.createWebviewPanel(
    'securityTrendView',
    'Security Risk Trend View',
    vscode.ViewColumn.Active,
    { enableScripts: false, retainContextWhenHidden: true }
  );

  trendPanel.webview.html = buildTrendViewHtml(history, trend, latest);
}

function buildTrendViewHtml(
  history: StoredScanSnapshot[],
  trend: ScanTrendSummary,
  latest: StoredScanSnapshot
): string {
  const esc = escapeHtml;
  const fmtDelta = (n: number): string => (n >= 0 ? '+' : '') + n;
  const fmtDate = (iso: string): string => new Date(iso).toLocaleString();
  const totalExts = latest.distribution.critical + latest.distribution.high + latest.distribution.medium + latest.distribution.low + latest.distribution.safe;

  // --- SVG Area Chart: risk distribution over time ---
  const chartW = 780;
  const chartH = 220;
  const padL = 38;
  const padR = 10;
  const padT = 10;
  const padB = 28;
  const plotW = chartW - padL - padR;
  const plotH = chartH - padT - padB;
  const snapshots = history.slice(-20);
  const n = snapshots.length;
  const maxTotal = Math.max(...snapshots.map(s => s.distribution.critical + s.distribution.high + s.distribution.medium + s.distribution.low + s.distribution.safe), 1);

  const levels: { key: keyof StoredScanSnapshot['distribution']; color: string; label: string }[] = [
    { key: 'safe', color: '#2f7f7f', label: 'Safe' },
    { key: 'low', color: '#3e8f4a', label: 'Low' },
    { key: 'medium', color: '#b7a120', label: 'Medium' },
    { key: 'high', color: '#d97a1a', label: 'High' },
    { key: 'critical', color: '#c93a3a', label: 'Critical' }
  ];

  // Build stacked paths (bottom-up)
  const stackedPaths: string[] = [];
  const cumulativeBottom: number[][] = snapshots.map(() => 0) as unknown as number[][];
  const cumBottom: number[] = new Array(n).fill(0);

  for (const level of levels) {
    const topY: number[] = [];
    for (let i = 0; i < n; i++) {
      const val = snapshots[i].distribution[level.key];
      cumBottom[i] += val;
      topY.push(padT + plotH - (cumBottom[i] / maxTotal) * plotH);
    }
    const bottomY: number[] = topY.map((_, i) => padT + plotH - ((cumBottom[i] - snapshots[i].distribution[level.key]) / maxTotal) * plotH);

    const xPoints = topY.map((_, i) => padL + (n === 1 ? plotW / 2 : (i / (n - 1)) * plotW));
    let d = 'M' + xPoints.map((x, i) => x + ',' + topY[i]).join(' L');
    d += ' L' + xPoints.slice().reverse().map((x, i) => x + ',' + bottomY[n - 1 - i]).join(' L');
    d += ' Z';
    stackedPaths.push('<path d="' + d + '" fill="' + level.color + '" opacity="0.75"/>');
  }

  // Y-axis grid lines
  const gridLines: string[] = [];
  const yTicks = 5;
  for (let i = 0; i <= yTicks; i++) {
    const y = padT + (i / yTicks) * plotH;
    const val = Math.round(maxTotal * (1 - i / yTicks));
    gridLines.push('<line x1="' + padL + '" y1="' + y + '" x2="' + (padL + plotW) + '" y2="' + y + '" stroke="#d8e0e8" stroke-width="1"/>');
    gridLines.push('<text x="' + (padL - 6) + '" y="' + (y + 4) + '" text-anchor="end" font-size="10" fill="#5c7386">' + val + '</text>');
  }

  // X-axis labels
  const xLabels: string[] = [];
  const labelStep = Math.max(1, Math.floor(n / 6));
  for (let i = 0; i < n; i += labelStep) {
    const x = padL + (n === 1 ? plotW / 2 : (i / (n - 1)) * plotW);
    const d = new Date(snapshots[i].scannedAt);
    const label = (d.getMonth() + 1) + '/' + d.getDate();
    xLabels.push('<text x="' + x + '" y="' + (chartH - 4) + '" text-anchor="middle" font-size="10" fill="#5c7386">' + label + '</text>');
  }
  // Always label the last point
  if (n > 1 && (n - 1) % labelStep !== 0) {
    const x = padL + plotW;
    const d = new Date(snapshots[n - 1].scannedAt);
    const label = (d.getMonth() + 1) + '/' + d.getDate();
    xLabels.push('<text x="' + x + '" y="' + (chartH - 4) + '" text-anchor="middle" font-size="10" fill="#5c7386">' + label + '</text>');
  }

  const areaChart = '<svg viewBox="0 0 ' + chartW + ' ' + chartH + '" style="width:100%;height:auto;display:block;">'
    + gridLines.join('')
    + stackedPaths.join('')
    + xLabels.join('')
    + '</svg>';

  // Legend
  const legendHtml = levels.slice().reverse().map(l =>
    '<span style="display:inline-flex;align-items:center;gap:5px;margin-right:14px;">'
    + '<span style="width:12px;height:12px;border-radius:3px;background:' + l.color + ';display:inline-block;"></span>'
    + '<span style="font-size:12px;color:#32495a;">' + l.label + '</span></span>'
  ).join('');

  // --- Delta Bar Chart ---
  const deltaKeys: { key: keyof ScanTrendSummary['riskDistributionDelta']; color: string; label: string }[] = [
    { key: 'critical', color: '#c93a3a', label: 'Critical' },
    { key: 'high', color: '#d97a1a', label: 'High' },
    { key: 'medium', color: '#b7a120', label: 'Medium' },
    { key: 'low', color: '#3e8f4a', label: 'Low' },
    { key: 'safe', color: '#2f7f7f', label: 'Safe' }
  ];
  const deltaMax = Math.max(1, ...deltaKeys.map(k => Math.abs(trend.riskDistributionDelta[k.key])));

  const deltaBars = deltaKeys.map(k => {
    const val = trend.riskDistributionDelta[k.key];
    const pct = Math.round((Math.abs(val) / deltaMax) * 100);
    const isPos = val >= 0;
    return '<div style="display:grid;grid-template-columns:80px 1fr 42px;align-items:center;gap:8px;height:28px;">'
      + '<span style="font-size:12px;color:#32495a;text-align:right;">' + k.label + '</span>'
      + '<div style="position:relative;height:18px;background:#edf4f7;border-radius:4px;overflow:hidden;">'
      + '<div style="position:absolute;' + (isPos ? 'left:50%' : 'right:50%') + ';width:' + (pct / 2) + '%;height:100%;background:' + k.color + ';opacity:0.75;border-radius:' + (isPos ? '0 4px 4px 0' : '4px 0 0 4px') + ';"></div>'
      + '<div style="position:absolute;left:50%;top:0;bottom:0;width:1px;background:#5c7386;"></div>'
      + '</div>'
      + '<span style="font-size:13px;font-weight:600;color:' + (val > 0 ? '#c93a3a' : val < 0 ? '#3e8f4a' : '#5c7386') + ';">' + fmtDelta(val) + '</span>'
      + '</div>';
  }).join('');

  // --- Current Distribution Donut ---
  const donutR = 60;
  const donutStroke = 20;
  const donutCirc = 2 * Math.PI * donutR;
  let donutOffset = 0;
  const donutSegments = levels.slice().reverse().map(l => {
    const val = latest.distribution[l.key];
    const pct = totalExts > 0 ? val / totalExts : 0;
    const dash = pct * donutCirc;
    const gap = donutCirc - dash;
    const seg = '<circle cx="80" cy="80" r="' + donutR + '" fill="none" stroke="' + l.color + '" stroke-width="' + donutStroke + '" '
      + 'stroke-dasharray="' + dash.toFixed(2) + ' ' + gap.toFixed(2) + '" '
      + 'stroke-dashoffset="' + (-donutOffset).toFixed(2) + '" opacity="0.85"/>';
    donutOffset += dash;
    return seg;
  }).join('');

  const donutSvg = '<svg viewBox="0 0 160 160" style="width:140px;height:140px;">'
    + donutSegments
    + '<text x="80" y="76" text-anchor="middle" font-size="28" font-weight="700" fill="#10222f">' + totalExts + '</text>'
    + '<text x="80" y="94" text-anchor="middle" font-size="11" fill="#5c7386">extensions</text>'
    + '</svg>';

  // --- Movement summary metrics ---
  const movementCards = [
    { label: 'Higher Risk', value: trend.movedToHigherRisk, color: '#c93a3a', icon: '&#9650;' },
    { label: 'Lower Risk', value: trend.movedToLowerRisk, color: '#3e8f4a', icon: '&#9660;' },
    { label: 'Unchanged', value: trend.unchangedRisk, color: '#5c7386', icon: '&#9644;' },
    { label: 'Newly Observed', value: trend.newlyObserved, color: '#1f83d6', icon: '&#43;' },
    { label: 'No Longer Seen', value: trend.noLongerObserved, color: '#8a6d3b', icon: '&#8722;' }
  ].map(m =>
    '<article style="background:#f4f8fc;border:1px solid #d8e0e8;border-radius:10px;padding:12px 14px;text-align:center;">'
    + '<div style="font-size:24px;font-weight:700;color:' + m.color + ';">' + m.icon + ' ' + m.value + '</div>'
    + '<div style="font-size:11px;color:#5c7386;margin-top:2px;">' + m.label + '</div>'
    + '</article>'
  ).join('');

  // --- Snapshot History Table ---
  const historySlice = [...history].slice(-20).reverse();
  const historyRows = historySlice.map((snap, idx) => {
    const total = snap.distribution.critical + snap.distribution.high + snap.distribution.medium + snap.distribution.low + snap.distribution.safe;
    const rowBg = idx % 2 === 0 ? '#ffffff' : '#f9fbfd';
    return '<tr style="background:' + rowBg + ';">'
      + '<td style="padding:7px 10px;font-size:12px;color:#32495a;white-space:nowrap;">' + esc(fmtDate(snap.scannedAt)) + '</td>'
      + '<td style="padding:7px 10px;text-align:center;">' + (snap.distribution.critical > 0 ? '<span style="background:#c93a3a;color:#fff;border-radius:4px;padding:1px 7px;font-size:11px;font-weight:600;">' + snap.distribution.critical + '</span>' : '<span style="color:#bcc8d3;">0</span>') + '</td>'
      + '<td style="padding:7px 10px;text-align:center;">' + (snap.distribution.high > 0 ? '<span style="background:#d97a1a;color:#fff;border-radius:4px;padding:1px 7px;font-size:11px;font-weight:600;">' + snap.distribution.high + '</span>' : '<span style="color:#bcc8d3;">0</span>') + '</td>'
      + '<td style="padding:7px 10px;text-align:center;">' + (snap.distribution.medium > 0 ? '<span style="background:#b7a120;color:#fff;border-radius:4px;padding:1px 7px;font-size:11px;font-weight:600;">' + snap.distribution.medium + '</span>' : '<span style="color:#bcc8d3;">0</span>') + '</td>'
      + '<td style="padding:7px 10px;text-align:center;">' + (snap.distribution.low > 0 ? '<span style="background:#3e8f4a;color:#fff;border-radius:4px;padding:1px 7px;font-size:11px;font-weight:600;">' + snap.distribution.low + '</span>' : '<span style="color:#bcc8d3;">0</span>') + '</td>'
      + '<td style="padding:7px 10px;text-align:center;">' + (snap.distribution.safe > 0 ? '<span style="background:#2f7f7f;color:#fff;border-radius:4px;padding:1px 7px;font-size:11px;font-weight:600;">' + snap.distribution.safe + '</span>' : '<span style="color:#bcc8d3;">0</span>') + '</td>'
      + '<td style="padding:7px 10px;text-align:center;font-size:12px;color:#32495a;font-weight:600;">' + total + '</td>'
      + '</tr>';
  }).join('');

  // --- Sparkline per risk level (mini line charts) ---
  const sparkW = 120;
  const sparkH = 32;
  const sparklines = levels.slice().reverse().map(l => {
    const vals = snapshots.map(s => s.distribution[l.key]);
    const sparkMax = Math.max(...vals, 1);
    const points = vals.map((v, i) => {
      const x = n === 1 ? sparkW / 2 : (i / (n - 1)) * sparkW;
      const y = sparkH - 2 - ((v / sparkMax) * (sparkH - 4));
      return x + ',' + y;
    }).join(' ');
    return '<div style="display:flex;align-items:center;gap:8px;">'
      + '<span style="width:60px;font-size:12px;color:#32495a;text-align:right;">' + l.label + '</span>'
      + '<svg viewBox="0 0 ' + sparkW + ' ' + sparkH + '" style="width:' + sparkW + 'px;height:' + sparkH + 'px;">'
      + '<polyline points="' + points + '" fill="none" stroke="' + l.color + '" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>'
      + '</svg>'
      + '<span style="font-size:13px;font-weight:600;color:' + l.color + ';">' + vals[vals.length - 1] + '</span>'
      + '</div>';
  }).join('');

  return '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="UTF-8">\n<meta name="viewport" content="width=device-width, initial-scale=1.0">\n<title>Security Risk Trend View</title>\n<style>\n'
    + ':root{--ink-900:#10222f;--ink-700:#32495a;--ink-500:#5c7386;--line:#d8e0e8;--card:#fff;--bg-a:#f4f8fc;--bg-b:#edf4f7;--shadow:0 10px 26px rgba(16,34,47,.12);--radius-lg:14px;--radius-md:10px;}\n'
    + '*{box-sizing:border-box;}\n'
    + 'body{margin:0;background:radial-gradient(120% 90% at -10% -20%,rgba(31,131,214,.20),transparent 65%),radial-gradient(120% 90% at 110% -10%,rgba(0,168,107,.16),transparent 60%),linear-gradient(170deg,var(--bg-a),var(--bg-b));color:var(--ink-900);font-family:"Segoe UI Variable Text","Trebuchet MS","Verdana",sans-serif;line-height:1.5;padding:18px;}\n'
    + '.shell{max-width:1080px;margin:0 auto;display:grid;gap:12px;}\n'
    + '.hero,.panel{border:1px solid var(--line);border-radius:var(--radius-lg);background:var(--card);box-shadow:var(--shadow);}\n'
    + '.hero{padding:18px;background:linear-gradient(130deg,rgba(31,131,214,.14),rgba(0,168,107,.08),#fff 66%);}\n'
    + '.eyebrow{margin:0;font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--ink-500);font-weight:700;}\n'
    + 'h1{margin:6px 0;font-size:28px;line-height:1.15;font-family:"Bahnschrift","Segoe UI Semibold",sans-serif;}\n'
    + '.hero-chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px;}\n'
    + '.chip{font-size:11px;padding:3px 10px;border-radius:20px;background:#edf4f7;color:var(--ink-700);border:1px solid var(--line);}\n'
    + '.panel{padding:16px;}\n'
    + '.panel-title{margin:0 0 10px;font-size:16px;font-family:"Bahnschrift","Segoe UI Semibold",sans-serif;color:var(--ink-900);}\n'
    + '.split{display:grid;grid-template-columns:1fr 1fr;gap:12px;}\n'
    + '.split-3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:12px;}\n'
    + '.movement-grid{display:grid;grid-template-columns:repeat(5,1fr);gap:8px;}\n'
    + 'table{width:100%;border-collapse:collapse;}\n'
    + 'th{padding:8px 10px;text-align:center;font-size:11px;color:var(--ink-500);font-weight:700;text-transform:uppercase;letter-spacing:.05em;border-bottom:2px solid var(--line);background:#f9fbfd;}\n'
    + 'th:first-child{text-align:left;}\n'
    + 'td{border-bottom:1px solid #eef2f6;}\n'
    + '@media(max-width:820px){.split,.split-3{grid-template-columns:1fr;}.movement-grid{grid-template-columns:repeat(3,1fr);}}\n'
    + '@media(max-width:520px){.movement-grid{grid-template-columns:repeat(2,1fr);}}\n'
    + '</style>\n</head>\n<body>\n<main class="shell">\n'

    // Hero
    + '<section class="hero">\n'
    + '<p class="eyebrow">BEYLIM VSC Scanner</p>\n'
    + '<h1>Risk Trend View</h1>\n'
    + '<div class="hero-chips">\n'
    + '<span class="chip">Latest scan: ' + esc(fmtDate(latest.scannedAt)) + '</span>\n'
    + '<span class="chip">Snapshots: ' + history.length + ' / ' + MAX_SCAN_HISTORY + '</span>\n'
    + '<span class="chip">Extensions: ' + totalExts + '</span>\n'
    + (trend.hasBaseline
      ? '<span class="chip">' + trend.movedToHigherRisk + ' moved higher | ' + trend.movedToLowerRisk + ' moved lower</span>\n'
      : '<span class="chip">First scan &mdash; no baseline yet</span>\n')
    + '</div>\n'
    + '</section>\n'

    // Movement Summary Cards
    + '<section class="panel">\n'
    + '<h2 class="panel-title">Risk Movement Since Last Scan</h2>\n'
    + (trend.hasBaseline
      ? '<div class="movement-grid">' + movementCards + '</div>'
      : '<p style="color:#5c7386;font-size:13px;">No prior baseline is available yet. Movement tracking begins after the second scan.</p>')
    + '\n</section>\n'

    // Area Chart + Donut side by side
    + '<div class="split">\n'
    + '<section class="panel">\n'
    + '<h2 class="panel-title">Risk Distribution Over Time</h2>\n'
    + '<div style="margin-bottom:8px;">' + legendHtml + '</div>\n'
    + areaChart
    + '\n</section>\n'
    + '<section class="panel">\n'
    + '<h2 class="panel-title">Current Distribution</h2>\n'
    + '<div style="display:flex;align-items:center;justify-content:center;gap:20px;flex-wrap:wrap;padding:10px 0;">\n'
    + donutSvg
    + '<div style="display:grid;gap:6px;">\n'
    + levels.slice().reverse().map(l =>
      '<div style="display:flex;align-items:center;gap:8px;">'
      + '<span style="width:12px;height:12px;border-radius:3px;background:' + l.color + ';display:inline-block;"></span>'
      + '<span style="font-size:13px;color:#32495a;width:60px;">' + l.label + '</span>'
      + '<span style="font-size:14px;font-weight:600;color:' + l.color + ';">' + latest.distribution[l.key] + '</span>'
      + '</div>').join('\n')
    + '\n</div>\n</div>\n'
    + '</section>\n'
    + '</div>\n'

    // Delta bars + Sparklines
    + '<div class="split">\n'
    + '<section class="panel">\n'
    + '<h2 class="panel-title">Change Since Last Scan</h2>\n'
    + (trend.hasBaseline
      ? '<div style="display:grid;gap:4px;">' + deltaBars + '</div>'
      : '<p style="color:#5c7386;font-size:13px;">Delta chart will appear after two or more scans.</p>')
    + '\n</section>\n'
    + '<section class="panel">\n'
    + '<h2 class="panel-title">Per-Level Sparklines</h2>\n'
    + '<div style="display:grid;gap:6px;padding:6px 0;">' + sparklines + '</div>\n'
    + '</section>\n'
    + '</div>\n'

    // History Table
    + '<section class="panel">\n'
    + '<h2 class="panel-title">Snapshot History (Last 20)</h2>\n'
    + '<div style="overflow-x:auto;">\n'
    + '<table>\n'
    + '<thead><tr><th>Scan Date</th><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Safe</th><th>Total</th></tr></thead>\n'
    + '<tbody>' + historyRows + '</tbody>\n'
    + '</table>\n'
    + '</div>\n'
    + '</section>\n'

    + '</main>\n</body>\n</html>';
}

async function suppressFindingWithExpiration(item?: unknown): Promise<void> {
  const scanResults = treeViewProvider.getAllScanResults();
  if (scanResults.length === 0) {
    vscode.window.showInformationMessage('No scan results available. Run a scan first.');
    return;
  }

  const preselectedExtension = toExtensionInfo(item);
  let preselectedResult: ScanResult | undefined;
  if (preselectedExtension) {
    preselectedResult = scanResults.find(result => result.extensionInfo.id === preselectedExtension.id);
  }

  const extensionSelection = preselectedResult
    ? {
      result: preselectedResult
    }
    : await vscode.window.showQuickPick(
      [...scanResults]
        .sort((left, right) => right.riskScore - left.riskScore)
        .map(result => ({
          label: result.extensionInfo.displayName,
          description: result.extensionInfo.id,
          detail: `Risk ${result.riskLevel.toUpperCase()} • Findings ${result.findings.length}`,
          result
        })),
      {
        placeHolder: 'Select an extension for finding suppression',
        matchOnDescription: true,
        matchOnDetail: true
      }
    );

  if (!extensionSelection?.result) {
    return;
  }

  const findingCandidates = Array.from(new Map(
    extensionSelection.result.findings.map(finding => [finding.id, finding])
  ).values());

  if (findingCandidates.length === 0) {
    vscode.window.showInformationMessage('Selected extension has no findings to suppress.');
    return;
  }

  const findingSelection = await vscode.window.showQuickPick(
    findingCandidates.map(finding => ({
      label: finding.id,
      description: finding.severity.toUpperCase(),
      detail: finding.title,
      finding
    })),
    {
      placeHolder: 'Select a finding ID to suppress'
    }
  );

  if (!findingSelection) {
    return;
  }

  const durationSelection = await vscode.window.showQuickPick(
    [
      { label: '7 days', value: 7 },
      { label: '30 days (recommended)', value: 30 },
      { label: '90 days', value: 90 }
    ],
    {
      placeHolder: 'Select suppression duration'
    }
  );

  if (!durationSelection) {
    return;
  }

  const reason = await vscode.window.showInputBox({
    prompt: 'Optional suppression reason',
    placeHolder: 'False positive due to known approved behavior'
  });

  const config = vscode.workspace.getConfiguration('securityAuditor');
  const parsed = parseSuppressionConfig(config.get<unknown>('suppressedFindings') || {});
  const cleaned = cleanupExpiredSuppressions(parsed);
  const updated = upsertSuppressionRule(
    cleaned.config,
    extensionSelection.result.extensionInfo.id,
    findingSelection.finding.id,
    durationSelection.value,
    reason
  );

  await config.update('suppressedFindings', updated, vscode.ConfigurationTarget.Global);

  vscode.window.showInformationMessage(
    `Suppressed ${findingSelection.finding.id} for ${extensionSelection.result.extensionInfo.id} (${durationSelection.label}).`,
    'Rescan Extension'
  ).then(selection => {
    if (selection === 'Rescan Extension') {
      void vscode.commands.executeCommand('vscode-security-auditor.scanExtension');
    }
  });
}

function loadScanHistoryFromState(rawValue: unknown): StoredScanSnapshot[] {
  if (!Array.isArray(rawValue)) {
    return [];
  }

  return rawValue
    .map(entry => normalizeStoredSnapshot(entry))
    .filter((entry): entry is StoredScanSnapshot => Boolean(entry));
}

function normalizeStoredSnapshot(rawEntry: unknown): StoredScanSnapshot | undefined {
  if (!rawEntry || typeof rawEntry !== 'object') {
    return undefined;
  }

  const candidate = rawEntry as Record<string, unknown>;
  const scannedAt = typeof candidate.scannedAt === 'string' ? candidate.scannedAt : '';
  if (!scannedAt) {
    return undefined;
  }

  const distributionCandidate = candidate.distribution as Record<string, unknown> | undefined;
  const extensionRiskCandidate = candidate.extensionRisk as Record<string, unknown> | undefined;

  if (!distributionCandidate || !extensionRiskCandidate) {
    return undefined;
  }

  const distribution = {
    critical: Number(distributionCandidate.critical || 0),
    high: Number(distributionCandidate.high || 0),
    medium: Number(distributionCandidate.medium || 0),
    low: Number(distributionCandidate.low || 0),
    safe: Number(distributionCandidate.safe || 0)
  };

  const extensionRisk: Record<string, { riskLevel: RiskLevel; riskScore: number }> = {};
  for (const [extensionId, rawRisk] of Object.entries(extensionRiskCandidate)) {
    if (!rawRisk || typeof rawRisk !== 'object') {
      continue;
    }

    const risk = rawRisk as Record<string, unknown>;
    const riskLevel = parseRiskLevel(typeof risk.riskLevel === 'string' ? risk.riskLevel : undefined);
    const riskScore = Number(risk.riskScore || 0);
    extensionRisk[extensionId] = { riskLevel, riskScore };
  }

  return {
    scannedAt,
    distribution,
    extensionRisk
  };
}

function toStoredSnapshot(scanResults: ScanResult[], scannedAt: Date): StoredScanSnapshot {
  const distribution = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    safe: 0
  };

  const extensionRisk: Record<string, { riskLevel: RiskLevel; riskScore: number }> = {};

  for (const result of scanResults) {
    switch (result.riskLevel) {
      case RiskLevel.CRITICAL:
        distribution.critical += 1;
        break;
      case RiskLevel.HIGH:
        distribution.high += 1;
        break;
      case RiskLevel.MEDIUM:
        distribution.medium += 1;
        break;
      case RiskLevel.LOW:
        distribution.low += 1;
        break;
      case RiskLevel.SAFE:
        distribution.safe += 1;
        break;
    }

    extensionRisk[result.extensionInfo.id] = {
      riskLevel: result.riskLevel,
      riskScore: result.riskScore
    };
  }

  return {
    scannedAt: scannedAt.toISOString(),
    distribution,
    extensionRisk
  };
}

function computeScanTrend(previous: StoredScanSnapshot, current: StoredScanSnapshot): ScanTrendSummary {
  let movedToHigherRisk = 0;
  let movedToLowerRisk = 0;
  let unchangedRisk = 0;
  let newlyObserved = 0;
  let noLongerObserved = 0;

  const previousIds = new Set(Object.keys(previous.extensionRisk));
  const currentIds = new Set(Object.keys(current.extensionRisk));

  for (const extensionId of currentIds) {
    const currentRisk = current.extensionRisk[extensionId];
    const previousRisk = previous.extensionRisk[extensionId];

    if (!previousRisk) {
      newlyObserved += 1;
      continue;
    }

    const previousRank = riskRank(previousRisk.riskLevel);
    const currentRank = riskRank(currentRisk.riskLevel);

    if (currentRank > previousRank) {
      movedToHigherRisk += 1;
    } else if (currentRank < previousRank) {
      movedToLowerRisk += 1;
    } else {
      unchangedRisk += 1;
    }
  }

  for (const extensionId of previousIds) {
    if (!currentIds.has(extensionId)) {
      noLongerObserved += 1;
    }
  }

  return {
    hasBaseline: true,
    previousScannedAt: previous.scannedAt,
    currentScannedAt: current.scannedAt,
    riskDistributionDelta: {
      critical: current.distribution.critical - previous.distribution.critical,
      high: current.distribution.high - previous.distribution.high,
      medium: current.distribution.medium - previous.distribution.medium,
      low: current.distribution.low - previous.distribution.low,
      safe: current.distribution.safe - previous.distribution.safe
    },
    movedToHigherRisk,
    movedToLowerRisk,
    unchangedRisk,
    newlyObserved,
    noLongerObserved
  };
}

function riskRank(level: RiskLevel): number {
  switch (level) {
    case RiskLevel.CRITICAL:
      return 4;
    case RiskLevel.HIGH:
      return 3;
    case RiskLevel.MEDIUM:
      return 2;
    case RiskLevel.LOW:
      return 1;
    case RiskLevel.SAFE:
    default:
      return 0;
  }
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
  const enableNvdCrossCheck = config.get<boolean>('enableNvdCrossCheck', true);
  const enableOnlineReputation = config.get<boolean>('enableOnlineReputation', true);
  const enableGitHubReputation = config.get<boolean>('enableGitHubReputation', true);
  const alertOnAllowlistedHighRisk = config.get<boolean>('alertOnAllowlistedHighRisk', true);
  const staleScanDays = Math.max(1, config.get<number>('staleScanDays', 3));
  const scanCacheMaxAgeMinutes = Math.max(0, config.get<number>('scanCacheMaxAgeMinutes', 120));
  const trustedVendorSensitivity = config.get<string>('trustedVendorSensitivity', 'normal');
  const allowList = config.get<string[]>('allowedExtensions') || [];
  const blockList = config.get<string[]>('blockedExtensions') || [];
  const suppressionConfig = parseSuppressionConfig(config.get<unknown>('suppressedFindings') || {});
  const activeSuppressions = cleanupExpiredSuppressions(suppressionConfig).config;
  const suppressionRuleCount = Object.values(activeSuppressions)
    .reduce((total, rules) => total + rules.length, 0);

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

  let content = '# BEYLIM VSC Scanner Settings Verification\n\n';
  content += `**Generated:** ${new Date().toLocaleString()}\n`;
  content += `**Scanned Extensions in Current View:** ${scanResults.length}\n\n`;

  content += '## Last Scan Evidence\n\n';
  if (!lastScanEvidence) {
    content += toLine('info', 'Scan Evidence', 'No recorded scan run yet in this session. Run Scan All Extensions first.');
  } else {
    content += toLine('pass', 'Last Scan Mode', `${lastScanEvidence.scanMode} (${lastScanEvidence.scannedExtensions} extension(s)) at ${lastScanEvidence.scannedAt.toLocaleString()}`);
    content += toLine('pass', 'Alert Popup Policy', `Gate=${lastScanEvidence.alertSeverityGate.toUpperCase()} with alertOnHighRisk=${lastScanEvidence.alertOnHighRisk} (configured riskThreshold=${lastScanEvidence.riskThreshold.toUpperCase()}).`);
    content += toLine('info', 'Telemetry', `Dependencies scanned: ${scannerTelemetry.dependencyExtensions}, OSV batch requests: ${scannerTelemetry.liveCveRequestCount}, NVD requests: ${scannerTelemetry.nvdRequestCount}, NVD corroborations: ${scannerTelemetry.nvdConfirmedFindings}, Marketplace lookups: ${scannerTelemetry.marketplaceLookupCount}, GitHub lookups: ${scannerTelemetry.githubLookupCount}, cache hits: ${scannerTelemetry.cacheHits}, cache misses: ${scannerTelemetry.cacheMisses}, suppressed findings: ${scannerTelemetry.suppressedFindings}`);
  }

  if (lastScanTrend?.hasBaseline) {
    content += toLine(
      'info',
      'Trend Delta',
      `Higher=${lastScanTrend.movedToHigherRisk}, Lower=${lastScanTrend.movedToLowerRisk}, Critical delta=${lastScanTrend.riskDistributionDelta.critical >= 0 ? '+' : ''}${lastScanTrend.riskDistributionDelta.critical}`
    );
  }

  content += '\n## Setting Behavior Checks\n\n';

  if (!lastScanEvidence) {
    content += toLine('info', 'enableLiveCveChecks', 'Run a scan to collect proof counters.');
  } else if (!enableLiveCveChecks) {
    const liveSourceRequests = scannerTelemetry.liveCveRequestCount + scannerTelemetry.nvdRequestCount;
    content += liveSourceRequests === 0
      ? toLine('pass', 'enableLiveCveChecks', 'Disabled and no live CVE source requests (NVD/OSV) were made in the last scan.')
      : toLine('fail', 'enableLiveCveChecks', `Disabled but ${scannerTelemetry.liveCveRequestCount} OSV request(s) and ${scannerTelemetry.nvdRequestCount} NVD request(s) were observed.`);
  } else if (scannerTelemetry.dependencyExtensions === 0) {
    content += toLine('info', 'enableLiveCveChecks', 'Enabled, but no extensions with dependencies were scanned.');
  } else {
    content += scannerTelemetry.liveCveRequestCount > 0
      ? toLine('pass', 'enableLiveCveChecks', `Enabled and ${scannerTelemetry.liveCveRequestCount} OSV request(s) were made with NVD-first corroboration mode active (${liveCveFindings} live CVE finding(s)).`)
      : toLine('warn', 'enableLiveCveChecks', 'Enabled, dependencies exist, but no OSV request was observed in the last scan.');
  }

  if (!enableLiveCveChecks) {
    content += toLine('info', 'enableNvdCrossCheck', 'Skipped because enableLiveCveChecks is disabled.');
  } else if (!lastScanEvidence) {
    content += toLine('info', 'enableNvdCrossCheck', 'Run a scan to collect proof counters.');
  } else if (!enableNvdCrossCheck) {
    content += scannerTelemetry.nvdRequestCount === 0
      ? toLine('pass', 'enableNvdCrossCheck', 'Disabled and no NVD requests were made in the last scan.')
      : toLine('fail', 'enableNvdCrossCheck', `Disabled but ${scannerTelemetry.nvdRequestCount} NVD request(s) were observed.`);
  } else if (liveCveFindings === 0) {
    content += toLine('info', 'enableNvdCrossCheck', 'Enabled, but no live CVE findings were available for NVD corroboration.');
  } else {
    content += scannerTelemetry.nvdRequestCount > 0
      ? toLine('pass', 'enableNvdCrossCheck', `Enabled and ${scannerTelemetry.nvdRequestCount} NVD request(s) were made (${scannerTelemetry.nvdConfirmedFindings} finding(s) corroborated by NVD).`)
      : toLine('warn', 'enableNvdCrossCheck', 'Enabled with live CVE findings, but no NVD requests were observed in the last scan.');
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
    content += toLine('info', 'High/Critical Popups + alertOnHighRisk', 'Run a scan to verify alert behavior.');
  } else if (!alertOnHighRisk) {
    content += lastScanEvidence.alertsShown === 0
      ? toLine('pass', 'High/Critical Popups + alertOnHighRisk', `Alerts disabled, 0 alerts shown (high/critical eligible count: ${lastScanEvidence.alertEligibleCount}).`)
      : toLine('fail', 'High/Critical Popups + alertOnHighRisk', `Alerts disabled, but ${lastScanEvidence.alertsShown} alert(s) were shown.`);
  } else {
    content += lastScanEvidence.alertsShown === lastScanEvidence.alertEligibleCount
      ? toLine('pass', 'High/Critical Popups + alertOnHighRisk', `High/Critical produced ${lastScanEvidence.alertEligibleCount} eligible result(s), ${lastScanEvidence.alertsShown} alert(s) shown.`)
      : toLine('warn', 'High/Critical Popups + alertOnHighRisk', `High/Critical eligible=${lastScanEvidence.alertEligibleCount}, alerts shown=${lastScanEvidence.alertsShown}.`);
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

  content += toLine('info', 'Policy Precedence', policyManager.getPolicyPrecedenceNote());
  content += toLine('info', 'alertOnAllowlistedHighRisk', `Current value: ${alertOnAllowlistedHighRisk}.`);
  content += toLine('info', 'staleScanDays', `Entries older than ${staleScanDays} day(s) are flagged as stale in the tree.`);
  content += toLine('info', 'scanCacheMaxAgeMinutes', `Incremental scan cache max age: ${scanCacheMaxAgeMinutes} minute(s).`);
  content += toLine('info', 'suppressedFindings', `Active timed suppression rules: ${suppressionRuleCount}.`);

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

  const panelTitle = 'BEYLIM VSC Scanner Settings Verification';
  const verificationPanel = vscode.window.createWebviewPanel(
    'securitySettingsVerificationView',
    panelTitle,
    vscode.ViewColumn.Active,
    {
      enableScripts: false,
      retainContextWhenHidden: true
    }
  );

  verificationPanel.webview.html = buildHtmlPanelDocument(
    panelTitle,
    'Runtime evidence showing how settings influence scanner behavior.',
    markdownToHtmlBlocks(content)
  );
}

async function showScanModelExplanation(): Promise<void> {
  const configuration = vscode.workspace.getConfiguration('securityAuditor');

  const recommendedWeights: Record<string, number> = {
    cve: 1.6,
    vulnerability: 1.2,
    overPrivileged: 0.75,
    reputation: 0.5,
    behavioral: 1.3
  };

  const configuredWeights = configuration.get<Record<string, number>>(
    'findingTypeWeights',
    recommendedWeights
  );

  const weightLabels: Record<string, string> = {
    cve: 'CVE',
    vulnerability: 'Vulnerability',
    overPrivileged: 'Over-Privileged',
    reputation: 'Reputation',
    behavioral: 'Behavioral'
  };

  const weightOrder = ['cve', 'vulnerability', 'behavioral', 'overPrivileged', 'reputation'];
  const activeWeightLines = weightOrder
    .map((key) => {
      const activeValue = typeof configuredWeights[key] === 'number'
        ? configuredWeights[key]
        : recommendedWeights[key];
      const recommendedValue = recommendedWeights[key];
      return `- **${weightLabels[key]}:** ${activeValue.toFixed(2)} (recommended ${recommendedValue.toFixed(2)})`;
    })
    .join('\n');

  const detailedTypeLabels: Record<string, string> = {
    cve: 'CVE',
    vulnerability: 'Vulnerability',
    'over-privileged': 'Over-Privileged',
    reputation: 'Reputation',
    behavioral: 'Behavioral'
  };

  const configuredDetailedTypes = configuration.get<string[]>(
    'reportDetailedFindingTypes',
    Object.keys(detailedTypeLabels)
  );

  const normalizedDetailedTypes = configuredDetailedTypes
    .map((type) => type.toLowerCase())
    .filter((type) => Object.prototype.hasOwnProperty.call(detailedTypeLabels, type));

  const detailedTypesSummary = normalizedDetailedTypes.length > 0
    ? normalizedDetailedTypes.map((type) => detailedTypeLabels[type]).join(', ')
    : 'None. Detailed finding tables are intentionally empty, while summary totals still include all findings.';

  const content = `# How BEYLIM VSC Scanner Works (Deep Dive)\n\n`
    + `This guide explains what is scanned, how findings are produced, why the approach works, and how scores and policies are applied.\n\n`
    + `## 1) Why Multi-Layer Scanning?\n`
    + `No single technique catches all security problems in VS Code extensions. Each layer covers blind spots the others miss:\n\n`
    + `- **Static pattern analysis alone** catches obfuscation, suspicious API usage, and dangerous manifest combinations — but it cannot tell you whether a dependency has a published CVE or how trusted the publisher community actually considers this extension.\n`
    + `- **CVE/dependency intelligence alone** gives precise, externally corroborated vulnerability evidence — but an extension can be dangerous without any known CVE: excessive permissions, credential access patterns, and obfuscated network calls are not captured in CVE databases.\n`
    + `- **Reputation/trust signals alone** tell you the extension is popular or from a known publisher — but popular and trusted extensions can still ship vulnerable dependencies or request unnecessary capabilities.\n`
    + `- **Binary pass/fail policies alone** are blunt: they either block everything suspicious (blocking workflow) or allow everything trusted (missing granular risk). A scored, continuous model lets teams prioritize and triage rationally.\n\n`
    + `Combining all four layers — static analysis, vulnerability intelligence, trust enrichment, and explainable scoring — gives the fullest picture of extension risk without overwhelming teams with noise.\n\n`
    + `## 2) What Each Scanner Layer Does\n\n`
    + `### Static and Manifest Analysis\n`
    + `The static scanner reads every installed extension\'s source code and manifest at rest. It looks for:\n`
    + `- **Obfuscation indicators:** base64 decoding at runtime, eval usage, hex-encoded payloads, and similar patterns commonly used to hide malicious logic from reviewers.\n`
    + `- **Dangerous API patterns:** network calls combined with credential access, file system writes combined with remote endpoints, debugger attachment capabilities, and terminal shell access.\n`
    + `- **Manifest over-privilege:** activation events that run on every startup regardless of workspace content, broad file system glob patterns, and telemetry capabilities declared without matching functionality.\n\n`
    + `Why this is the right approach: manifest and code scanning is the only way to detect intent-revealing patterns before an extension ever runs. It catches threats that purely runtime or reputation-based approaches miss entirely.\n\n`
    + `### Vulnerability Intelligence (CVE / OSV / NVD)\n`
    + `The vulnerability engine checks extension dependencies against the Open Source Vulnerability database (OSV). When enabled, it corroborates matches against the NIST National Vulnerability Database (NVD) for dual-source confidence.\n\n`
    + `- OSV is chosen because it covers the widest range of package ecosystems (npm, PyPI, Go, Maven) with structured, machine-readable advisories.\n`
    + `- NVD corroboration adds CVSS scores, CWE classification, and advisory metadata that increase confidence and reduce false positives.\n`
    + `- CVE findings carry the highest type weight (1.6×) in the scoring model because they represent externally verified, publicly documented exposure paths — not just scanner heuristics.\n\n`
    + `Why this is the right approach: extensions bundle third-party npm packages. A single outdated dependency with a critical CVE can expose every developer using that extension. Dependency scanning closes the gap between static code review and real-world vulnerability data.\n\n`
    + `### Behavioral Pattern Detection\n`
    + `Behavioral findings identify suspicious runtime-oriented patterns that are not themselves CVEs but indicate potential malicious intent or unsafe design:\n`
    + `- Credential scraping patterns (reading environment variables or secret stores during activation)\n`
    + `- Exfiltration indicators (data assembled in memory then sent to an external endpoint)\n`
    + `- Code injection surfaces (dynamic require, eval, or Function constructor usage in extension activation paths)\n`
    + `- Keylogger-adjacent patterns (input event listeners combined with network access)\n\n`
    + `Behavioral findings carry a 1.3× type weight — higher than non-CVE technical vulnerabilities — because suspicious intent patterns are strong indicators even without an externally published CVE.\n\n`
    + `Why this is the right approach: the most dangerous supply-chain attacks involve novel malware that has no CVE entry yet. Behavioral pattern matching catches these threats before they are catalogued.\n\n`
    + `### Trust and Reputation Enrichment\n`
    + `Reputation signals add ecosystem context that pure code analysis cannot provide:\n`
    + `- **Marketplace trust data:** install counts, rating distributions, and verified publisher badges.\n`
    + `- **GitHub repository health:** open issue counts, star counts, last commit freshness, and active maintenance signals.\n`
    + `- These signals influence the characteristics multiplier — they do not override hard evidence. A popular extension with a critical CVE still scores high.\n\n`
    + `Trusted publishers (Microsoft, GitHub, Red Hat, and similar) receive a risk-score multiplier reduction because their extensions undergo higher scrutiny and have a stronger accountability chain. However, even trusted publishers are scored on actual findings — the trust reduction only affects how aggressively lower-severity signals (over-privilege, reputation) push the score up. CVEs and high-severity behavioral findings bypass the trust discount entirely.\n\n`
    + `Why this is the right approach: treating all unknown publishers and Microsoft identically ignores real-world accountability differences and produces score inflation for low-risk tools. Calibrated trust avoids both false alarms and false confidence.\n\n`
    + `## 3) End-to-End Scan Pipeline\n`
    + `1. **Discovery and normalization** — Reads extension metadata (publisher, version, activation events, capabilities, package descriptor) and normalizes to a common model.\n`
    + `2. **Static and behavioral checks** — Scans code and manifest for risky patterns, producing deterministic findings tied to concrete evidence.\n`
    + `3. **Vulnerability intelligence** — Matches dependencies against OSV; optionally corroborates with NVD.\n`
    + `4. **Trust and reputation enrichment** — Adds Marketplace and optional GitHub context signals.\n`
    + `5. **Suppression and cache governance** — Timed suppressions hide approved false positives; cache max-age prevents stale data from being treated as current.\n`
    + `6. **Risk scoring and policy enforcement** — Calculates a normalized 0-100 score; applies allow/block policy deterministically (blocklist always wins conflicts).\n`
    + `7. **Presentation and reporting** — Produces dashboard views and exportable reports with transparent scope labels.\n\n`
    + `## 4) Why the Scoring Model Works This Way\n`
    + `The score is explainable, not a black box. Every contribution is traceable:\n\n`
    + `risk contribution ~= severity x confidence x finding-type-weight x trust-multiplier\n\n`
    + `**Severity** reflects impact. **Confidence** reflects how certain the scanner is about a finding. **Finding type weight** reflects how strong a class of evidence is (CVE > Behavioral > Vulnerability > Over-Privileged > Reputation). **Trust multiplier** applies a calibrated reduction for known trustworthy publishers without zeroing out their score on genuine findings.\n\n`
    + `The explainable model is better than a binary pass/fail for three reasons:\n`
    + `1. Teams can **prioritize** — a score of 85 demands immediate attention, a score of 32 can wait.\n`
    + `2. Teams can **justify decisions** — the score breakdown shows exactly which findings drove a high score.\n`
    + `3. Teams can **tune sensitivity** — finding type weights and trust sensitivity can be adjusted for different environments without rebuilding the scanner.\n\n`
    + `**Trusted vendor cap:** Trusted publishers without CVEs or HIGH/CRITICAL behavioral findings are capped at HIGH (79). This prevents reputation-only and over-privilege signals from pushing well-known tools into CRITICAL when the real risk does not warrant it. CVEs and high-severity behavioral findings always bypass the cap.\n`
    + `Toggle trusted vendor scoring with \`securityAuditor.enableTrustedVendorScoring\`.\n\n`
    + `## 5) Recommended Baseline Weights and Why\n`
    + `These defaults are tuned for balanced triage: prioritize externally corroborated and intent-heavy risk while keeping contextual signals useful but not dominant.\n\n`
    + `- **CVE 1.60:** highest emphasis — CVEs are externally tracked, exploit paths are documented, and severity is independently assessed by NIST.\n`
    + `- **Behavioral 1.30:** strong emphasis — suspicious runtime patterns are the earliest indicator of novel malware with no CVE entry yet.\n`
    + `- **Vulnerability 1.20:** important technical weakness signal that lacks the external validation of a CVE identifier.\n`
    + `- **Over-Privileged 0.75:** real least-privilege signal, but some extension classes legitimately require broad capabilities (debuggers, language servers).\n`
    + `- **Reputation 0.50:** useful triage context, kept lowest to avoid penalizing genuinely new or niche tools just because they are unpopular.\n\n`
    + `### Active Weights in Your Current Settings\n`
    + `${activeWeightLines}\n\n`
    + `## 6) Why Some Counts May Differ Across Sections\n`
    + `When numbers look different, the sections are reporting different scopes — not conflicting data:\n`
    + `- **Extension Risk Level counts:** number of extensions in each risk bucket.\n`
    + `- **Finding Severity counts:** number of individual findings by severity across all extensions.\n`
    + `- **Detailed Findings tables:** can be filtered by finding type, while summary totals remain unfiltered.\n\n`
    + `### Active Detailed Finding Type Filter\n`
    + `- ${detailedTypesSummary}\n\n`
    + `## 7) How to Tune Safely\n`
    + `- Change one weight or setting at a time, rescan, and observe impact before adjusting further.\n`
    + `- Keep CVE and Behavioral weights above 1.0 unless your environment has compensating controls that independently validate these risks.\n`
    + `- Keep Reputation lower than hard evidence categories to avoid popularity bias in scores.\n`
    + `- Use timed suppressions for known false positives rather than lowering weights globally.\n`
    + `- If detailed finding tables appear sparse, check \`reportDetailedFindingTypes\` first before lowering scanner sensitivity.\n\n`
    + `## 8) Accuracy and Trust Model\n`
    + `- **Deterministic:** same input state + same settings always produces the same output.\n`
    + `- **Evidence-backed:** every finding includes traceable evidence (CVE reference, matched pattern, permission analysis, or trust metadata).\n`
    + `- **Freshness-aware:** cache max-age and stale-scan controls prevent outdated intelligence from appearing authoritative.\n`
    + `- **Governance-friendly:** allowlist, blocklist, and timed suppressions are explicit, auditable, and enforced consistently.\n`
    + `- **Human-in-the-loop:** scanner output informs decisions; final acceptance always requires human business context.\n\n`
    + `## 9) Glossary\n`
    + `- **CVE:** Common Vulnerabilities and Exposures — a public identifier for a known, catalogued vulnerability.\n`
    + `- **OSV:** Open Source Vulnerability database — the primary source for dependency vulnerability matching.\n`
    + `- **NVD:** National Vulnerability Database — optional NIST source used for CVE corroboration and CVSS score enrichment.\n`
    + `- **Finding:** A single detected security concern with type, severity, confidence, and evidence.\n`
    + `- **Finding Type:** Classification of finding origin: CVE, Vulnerability, Over-Privileged, Behavioral, or Reputation.\n`
    + `- **Severity:** Impact level of a finding (Critical / High / Medium / Low / Info).\n`
    + `- **Confidence:** How strongly the scanner assesses a finding as valid based on available evidence.\n`
    + `- **Over-Privileged:** Extension requests capabilities beyond what its functionality requires.\n`
    + `- **Behavioral:** Suspicious runtime-oriented patterns indicative of unsafe or malicious design.\n`
    + `- **Reputation Signal:** Community and maintenance context (publisher trust, project activity, install counts).\n`
    + `- **Suppression:** A time-bounded override for a known false positive that expires automatically.\n`
    + `- **Risk Score:** Normalized 0–100 score representing the combined weighted security concern for an extension.\n`
    + `- **Risk Level:** Bucketed label derived from score: Safe (0–19), Low (20–39), Medium (40–59), High (60–79), Critical (80–100).\n`
    + `- **Policy Precedence:** Blocklist always overrides allowlist when both apply to the same extension.\n`
    + `- **Staleness:** Indicator that cached intelligence is past its max-age and should be refreshed.\n\n`
    + `## 10) Flow Summary\n`
    + `Discover → Normalize → Static Scan → Vulnerability Check → Reputation Enrich → Cache/Suppress → Score → Policy Enforce → Report\n`;

  const panelTitle = 'How BEYLIM VSC Scanner Works';
  const explainerPanel = vscode.window.createWebviewPanel(
    'securityScanModelExplanationView',
    panelTitle,
    vscode.ViewColumn.Active,
    {
      enableScripts: false,
      retainContextWhenHidden: true
    }
  );

  explainerPanel.webview.html = buildHtmlPanelDocument(
    panelTitle,
    'Scanning logic, accuracy controls, and trust model for BEYLIM VSC Scanner.',
    markdownToHtmlBlocks(content)
  );
}

function buildExtensionDetailDocument(
  extensionInfo: ExtensionInfo,
  displayName: string,
  scanResult: ScanResult,
  explanation: string,
  actions: string[],
  policyRecommendation: string,
  trustAssessment: { trusted: boolean; reason: string },
  topContributions: Array<{
    findingId: string;
    title: string;
    type: FindingType;
    severity: string;
    confidence: number;
    weightedValue: number;
  }>
): string {
  const e = escapeHtml;

  // Risk level color mapping
  const riskColorMap: Record<string, string> = {
    safe: '#00a86b',
    low: '#34b97b',
    medium: '#e0a030',
    high: '#e06030',
    critical: '#d42020'
  };
  const riskColor = riskColorMap[scanResult.riskLevel] || '#5c7386';
  const riskLabel = String(scanResult.riskLevel).toUpperCase();

  // Short recommendation sentence for risk banner
  const recommendation = actions.length > 0 ? actions[0] : '';

  // Build score analysis panel from structured data
  const rb = scanResult.riskBreakdown;
  let scoreAnalysisHtml = '';
  if (rb) {
    const typeRows = [
      { name: 'CVE', value: rb.typeContributions.cve },
      { name: 'Vulnerability', value: rb.typeContributions.vulnerability },
      { name: 'Over-Privileged', value: rb.typeContributions.overPrivileged },
      { name: 'Behavioral', value: rb.typeContributions.behavioral },
      { name: 'Reputation', value: rb.typeContributions.reputation }
    ].sort((a, b) => b.value - a.value);

    const maxContrib = typeRows[0]?.value || 1;

    let typeBarHtml = '';
    for (const row of typeRows) {
      const pct = maxContrib > 0 ? Math.round((row.value / maxContrib) * 100) : 0;
      typeBarHtml += '<div class="contrib-row">'
        + '<span class="contrib-name">' + e(row.name) + '</span>'
        + '<div class="contrib-track"><div class="contrib-fill" style="width:' + pct + '%;background:' + riskColor + '"></div></div>'
        + '<span class="contrib-val">' + row.value.toFixed(1) + '</span>'
        + '</div>';
    }

    scoreAnalysisHtml = '<section class="detail-panel">'
      + '<div class="panel-label">Score Analysis</div>'
      + '<div class="score-grid">'
      + '<div class="score-col">'
      + '<div class="panel-sub">Calculation</div>'
      + '<table class="mini-table">'
      + '<tr><td>Weighted findings sum</td><td><strong>' + rb.weightedFindingScore.toFixed(1) + '</strong></td></tr>'
      + '<tr><td>Characteristics multiplier</td><td>&times;' + rb.characteristicsMultiplier + '</td></tr>'
      + '<tr><td>Category bonus</td><td>+' + rb.categoryBonus + '</td></tr>'
      + '<tr><td>Raw score (before clamp)</td><td>' + rb.preNormalizationScore.toFixed(1) + '</td></tr>'
      + '<tr><td>Final score</td><td><strong>' + scanResult.riskScore + ' / 100</strong></td></tr>'
      + '</table>'
      + '</div>'
      + '<div class="score-col">'
      + '<div class="panel-sub">Type Contributions</div>'
      + typeBarHtml
      + '</div>'
      + '</div>';

    if (trustAssessment.trusted) {
      scoreAnalysisHtml += '<div class="trust-note">Trusted vendor factor applied &mdash; ' + e(trustAssessment.reason) + '</div>';
    }

    scoreAnalysisHtml += '</section>';
  }

  // Build community signals HTML
  const communitySignals = extensionInfo.communitySignals || (extensionInfo.communityReputation ? [extensionInfo.communityReputation] : []);
  let signalsHtml = '';
  for (const rep of communitySignals) {
    const isMarketplace = rep.source === 'vscode-marketplace';
    const sourceLabel = isMarketplace ? 'VS Code Marketplace' : 'GitHub';
    const sourceIcon = isMarketplace ? '&#9733;' : '&#128279;';
    let rows = '';

    if (isMarketplace) {
      rows += '<tr><td>Listed</td><td>' + (rep.marketplaceFound ? 'Yes' : 'No') + '</td></tr>';
      if (rep.installedVersion) {
        rows += '<tr><td>Installed</td><td>' + e(rep.installedVersion) + '</td></tr>';
      }
      if (rep.latestVersion) {
        rows += '<tr><td>Latest</td><td>' + e(rep.latestVersion) + '</td></tr>';
      }
      if (typeof rep.updateAvailable === 'boolean') {
        rows += '<tr><td>Update</td><td>' + (rep.updateAvailable ? '<span style="color:#e0a030">Available</span>' : 'Current') + '</td></tr>';
      }
      if (typeof rep.installs === 'number') {
        rows += '<tr><td>Installs</td><td>' + rep.installs.toLocaleString() + '</td></tr>';
      }
      if (typeof rep.averageRating === 'number') {
        rows += '<tr><td>Rating</td><td>' + rep.averageRating.toFixed(2) + (typeof rep.ratingCount === 'number' ? ' (' + rep.ratingCount + ' ratings)' : '') + '</td></tr>';
      }
    } else {
      rows += '<tr><td>Repo Found</td><td>' + (rep.repositoryFound ? 'Yes' : 'No') + '</td></tr>';
      if (rep.repositoryUrl) {
        rows += '<tr><td>URL</td><td><a href="' + e(rep.repositoryUrl) + '">' + e(rep.repositoryUrl) + '</a></td></tr>';
      }
      if (typeof rep.stars === 'number') {
        rows += '<tr><td>Stars</td><td>' + rep.stars.toLocaleString() + '</td></tr>';
      }
      if (typeof rep.openIssues === 'number') {
        rows += '<tr><td>Open Issues</td><td>' + rep.openIssues + '</td></tr>';
      }
      if (typeof rep.archived === 'boolean') {
        rows += '<tr><td>Archived</td><td>' + (rep.archived ? '<span style="color:#d42020">Yes</span>' : 'No') + '</td></tr>';
      }
    }

    const sentimentColor = rep.sentiment === 'positive' ? '#00a86b' : rep.sentiment === 'caution' ? '#e06030' : '#5c7386';
    rows += '<tr><td>Signal</td><td><span style="color:' + sentimentColor + ';font-weight:600">' + e(String(rep.sentiment)) + '</span></td></tr>';

    signalsHtml += '<div class="signal-card">'
      + '<div class="signal-header">' + sourceIcon + ' ' + e(sourceLabel) + '</div>'
      + '<table class="signal-table">' + rows + '</table>'
      + '<div class="signal-summary">' + e(rep.summary) + '</div>'
      + '</div>';
  }

  // Build actions HTML
  let actionsHtml = '';
  if (actions.length > 0) {
    actionsHtml = '<div class="actions-list">';
    for (const action of actions) {
      actionsHtml += '<div class="action-item">' + e(action) + '</div>';
    }
    actionsHtml += '</div>';
  }

  // Build top contributors table
  let contributorsHtml = '';
  if (topContributions.length > 0) {
    const isHighRisk = scanResult.riskLevel === RiskLevel.HIGH || scanResult.riskLevel === RiskLevel.CRITICAL;
    const heading = isHighRisk ? 'Primary Risk Drivers' : 'Top Score Contributors';
    let rows = '';
    for (let i = 0; i < topContributions.length; i++) {
      const c = topContributions[i];
      rows += '<tr>'
        + '<td>' + (i + 1) + '</td>'
        + '<td><code>' + e(c.findingId) + '</code></td>'
        + '<td>' + e(c.title) + '</td>'
        + '<td>' + e(toFindingTypeLabel(c.type)) + '</td>'
        + '<td><span class="sev-badge sev-' + e(c.severity.toLowerCase()) + '">' + e(c.severity.toUpperCase()) + '</span></td>'
        + '<td>' + Math.round(c.confidence * 100) + '%</td>'
        + '<td><strong>' + c.weightedValue.toFixed(2) + '</strong></td>'
        + '</tr>';
    }
    contributorsHtml = '<section class="detail-panel">'
      + '<div class="panel-label">' + e(heading) + '</div>'
      + '<div class="table-wrap"><table class="detail-table">'
      + '<thead><tr><th>#</th><th>ID</th><th>Finding</th><th>Type</th><th>Severity</th><th>Confidence</th><th>Weight</th></tr></thead>'
      + '<tbody>' + rows + '</tbody>'
      + '</table></div>'
      + '</section>';
  }

  // Build findings by type
  const findingTypeOrder: FindingType[] = [
    FindingType.CVE,
    FindingType.VULNERABILITY,
    FindingType.OVER_PRIVILEGED,
    FindingType.REPUTATION,
    FindingType.BEHAVIORAL
  ];
  const typeLabels: Record<FindingType, string> = {
    [FindingType.CVE]: 'Known CVEs',
    [FindingType.VULNERABILITY]: 'Vulnerabilities',
    [FindingType.OVER_PRIVILEGED]: 'Over-Privileged Capabilities',
    [FindingType.REPUTATION]: 'Community Reputation Signals',
    [FindingType.BEHAVIORAL]: 'Behavioral / Suspicious Patterns'
  };
  const typeIcons: Record<FindingType, string> = {
    [FindingType.CVE]: '&#128274;',
    [FindingType.VULNERABILITY]: '&#9888;',
    [FindingType.OVER_PRIVILEGED]: '&#128272;',
    [FindingType.REPUTATION]: '&#127760;',
    [FindingType.BEHAVIORAL]: '&#128065;'
  };

  let findingsHtml = '';
  for (const type of findingTypeOrder) {
    const typeFindings = scanResult.findings.filter(f => resolveFindingType(f) === type)
      .sort((a, b) => {
        const order: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
        return (order[String(a.severity).toLowerCase()] ?? 5) - (order[String(b.severity).toLowerCase()] ?? 5);
      });
    if (typeFindings.length === 0) { continue; }

    let cardsHtml = '';
    for (const finding of typeFindings) {
      let metaHtml = '';
      if (finding.cveId) {
        const advisoryUrl = finding.cveId.startsWith('CVE-')
          ? 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(finding.cveId)
          : 'https://osv.dev/vulnerability/' + encodeURIComponent(finding.cveId);
        const advisoryLabel = finding.cveId.startsWith('CVE-') ? 'NVD' : 'OSV';
        metaHtml += '<span class="finding-tag">' + e(finding.cveId) + '</span> '
          + '<a class="advisory-link" href="' + advisoryUrl + '">' + advisoryLabel + ' Advisory &#8599;</a> ';
      }
      if (finding.location) {
        let loc = finding.location.file;
        if (finding.location.line) { loc += ':' + finding.location.line; }
        metaHtml += '<span class="finding-tag loc-tag">' + e(loc) + '</span> ';
      }

      cardsHtml += '<div class="finding-card">'
        + '<div class="finding-header">'
        + '<span class="finding-title">' + e(finding.title) + '</span>'
        + '<span class="sev-badge sev-' + e(String(finding.severity).toLowerCase()) + '">' + e(String(finding.severity).toUpperCase()) + '</span>'
        + '</div>'
        + (metaHtml ? '<div class="finding-meta">' + metaHtml + '</div>' : '')
        + '<div class="finding-desc">' + e(finding.description) + '</div>'
        + '<div class="finding-row"><span class="finding-label">Evidence</span><span class="finding-value">' + e(finding.evidence) + '</span></div>'
        + '<div class="finding-row"><span class="finding-label">Recommendation</span><span class="finding-value">' + e(finding.recommendation) + '</span></div>'
        + '<div class="finding-row"><span class="finding-label">Confidence</span><span class="finding-value">' + Math.round(finding.confidence * 100) + '%</span></div>'
        + '<div class="finding-row"><span class="finding-label">Category</span><span class="finding-value">' + e(finding.category) + '</span></div>'
        + '</div>';
    }

    findingsHtml += '<section class="detail-panel finding-group">'
      + '<div class="panel-label">' + (typeIcons[type] || '') + ' ' + e(typeLabels[type]) + ' <span class="count-badge">' + typeFindings.length + '</span></div>'
      + cardsHtml
      + '</section>';
  }

  // Severity counts for the summary bar
  const sevCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of scanResult.findings) {
    const s = String(f.severity).toLowerCase();
    if (s in sevCounts) { (sevCounts as any)[s]++; }
  }

  return '<!DOCTYPE html>\n<html lang="en">\n<head>\n'
    + '<meta charset="UTF-8">\n'
    + '<meta name="viewport" content="width=device-width, initial-scale=1.0">\n'
    + '<title>' + e('Extension Details: ' + displayName) + '</title>\n'
    + '<style>\n'
    + ':root{'
    + '--ink-900:#10222f;--ink-700:#32495a;--ink-500:#5c7386;--ink-300:#a3b5c4;'
    + '--line:#d8e0e8;--card:#ffffff;--bg-a:#f4f8fc;--bg-b:#edf4f7;'
    + '--accent-a:#1f83d6;--accent-b:#00a86b;'
    + '--critical:#d42020;--high:#e06030;--medium:#e0a030;--low:#34b97b;--info:#1f83d6;'
    + '--shadow:0 10px 26px rgba(16,34,47,0.10);'
    + '--radius-lg:14px;--radius-md:10px;--radius-sm:8px;'
    + '}\n'
    + '*{box-sizing:border-box;}\n'
    + 'body{margin:0;background:radial-gradient(120% 90% at -10% -20%,rgba(31,131,214,0.18),transparent 65%),radial-gradient(120% 90% at 110% -10%,rgba(0,168,107,0.14),transparent 60%),linear-gradient(170deg,var(--bg-a),var(--bg-b));'
    + 'color:var(--ink-900);font-family:"Segoe UI Variable Text","Trebuchet MS","Verdana",sans-serif;line-height:1.5;padding:18px;}\n'
    + '.shell{max-width:1060px;margin:0 auto;display:grid;gap:14px;}\n'
    // Hero header
    + '.hero-detail{border:1px solid var(--line);border-radius:var(--radius-lg);background:linear-gradient(130deg,rgba(31,131,214,0.12),rgba(0,168,107,0.07),#fff 66%);box-shadow:var(--shadow);padding:22px 24px 18px;}\n'
    + '.hero-eyebrow{margin:0;font-size:11px;letter-spacing:0.1em;text-transform:uppercase;color:var(--ink-500);font-weight:700;}\n'
    + '.hero-title{margin:6px 0 4px;font-size:28px;line-height:1.15;font-family:"Bahnschrift","Segoe UI Semibold","Trebuchet MS",sans-serif;overflow-wrap:anywhere;}\n'
    + '.hero-subtitle{margin:0 0 14px;font-size:13px;color:var(--ink-700);}\n'
    // Meta grid in hero
    + '.meta-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:10px;}\n'
    + '.meta-item{display:flex;flex-direction:column;gap:1px;}\n'
    + '.meta-key{font-size:10px;text-transform:uppercase;letter-spacing:0.08em;color:var(--ink-500);font-weight:700;}\n'
    + '.meta-val{font-size:14px;color:var(--ink-900);font-weight:500;}\n'
    // Risk banner
    + '.risk-banner{display:flex;align-items:center;gap:14px;border:1px solid var(--line);border-radius:var(--radius-md);background:var(--card);box-shadow:var(--shadow);padding:16px 20px;}\n'
    + '.risk-ring{width:56px;height:56px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:20px;font-weight:800;color:#fff;flex-shrink:0;font-family:"Bahnschrift","Segoe UI Semibold",sans-serif;}\n'
    + '.risk-info{flex:1;}\n'
    + '.risk-label{font-size:18px;font-weight:700;font-family:"Bahnschrift","Segoe UI Semibold",sans-serif;}\n'
    + '.risk-explain{font-size:13px;color:var(--ink-700);margin-top:2px;}\n'
    // Severity bar
    + '.sev-bar{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px;}\n'
    + '.sev-chip{font-size:11px;font-weight:700;padding:3px 10px;border-radius:20px;color:#fff;}\n'
    + '.sev-chip-critical{background:var(--critical);}\n'
    + '.sev-chip-high{background:var(--high);}\n'
    + '.sev-chip-medium{background:var(--medium);}\n'
    + '.sev-chip-low{background:var(--low);}\n'
    + '.sev-chip-info{background:var(--info);}\n'
    // Panels
    + '.detail-panel{border:1px solid var(--line);border-radius:var(--radius-lg);background:var(--card);box-shadow:var(--shadow);padding:16px 20px;}\n'
    + '.panel-label{font-size:15px;font-weight:700;font-family:"Bahnschrift","Segoe UI Semibold","Trebuchet MS",sans-serif;margin-bottom:10px;color:var(--ink-900);}\n'
    // Signal cards
    + '.signals-row{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px;}\n'
    + '.signal-card{border:1px solid var(--line);border-radius:var(--radius-md);padding:14px;background:#fbfdff;}\n'
    + '.signal-header{font-weight:700;font-size:14px;margin-bottom:8px;color:var(--ink-900);}\n'
    + '.signal-table{width:100%;border-collapse:collapse;font-size:13px;}\n'
    + '.signal-table td{padding:3px 6px;border-bottom:1px solid var(--line);color:var(--ink-700);}\n'
    + '.signal-table td:first-child{font-weight:600;color:var(--ink-900);width:110px;}\n'
    + '.signal-table tr:last-child td{border-bottom:none;}\n'
    + '.signal-summary{font-size:12px;color:var(--ink-500);margin-top:8px;font-style:italic;}\n'
    // Policy + Actions
    + '.policy-badge{display:inline-block;font-size:12px;font-weight:700;padding:4px 14px;border-radius:20px;border:1.5px solid var(--accent-a);color:var(--accent-a);background:rgba(31,131,214,0.06);}\n'
    + '.actions-list{display:grid;gap:6px;}\n'
    + '.action-item{font-size:13px;color:var(--ink-700);padding:6px 10px;border-left:3px solid var(--accent-b);background:rgba(0,168,107,0.04);border-radius:0 var(--radius-sm) var(--radius-sm) 0;}\n'
    // Tables
    + '.table-wrap{width:100%;overflow-x:auto;border:1px solid var(--line);border-radius:var(--radius-sm);background:#fbfdff;}\n'
    + '.detail-table{width:100%;border-collapse:collapse;min-width:680px;}\n'
    + '.detail-table th,.detail-table td{padding:8px 10px;border-bottom:1px solid var(--line);text-align:left;font-size:12px;color:var(--ink-700);vertical-align:top;}\n'
    + '.detail-table th{background:#f1f6fb;color:var(--ink-900);font-weight:700;position:sticky;top:0;}\n'
    + '.detail-table tr:last-child td{border-bottom:none;}\n'
    // Severity badges
    + '.sev-badge{display:inline-block;font-size:10px;font-weight:700;padding:2px 8px;border-radius:12px;color:#fff;text-transform:uppercase;}\n'
    + '.sev-critical{background:var(--critical);}\n'
    + '.sev-high{background:var(--high);}\n'
    + '.sev-medium{background:var(--medium);}\n'
    + '.sev-low{background:var(--low);}\n'
    + '.sev-info{background:var(--info);}\n'
    // Score analysis panel
    + '.score-grid{display:grid;grid-template-columns:1fr 1fr;gap:18px;}\n'
    + '@media(max-width:640px){.score-grid{grid-template-columns:1fr;}}\n'
    + '.score-col{display:flex;flex-direction:column;gap:6px;}\n'
    + '.panel-sub{font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:0.06em;color:var(--ink-500);margin-bottom:2px;}\n'
    + '.mini-table{width:100%;border-collapse:collapse;font-size:13px;}\n'
    + '.mini-table td{padding:4px 6px;border-bottom:1px solid var(--line);color:var(--ink-700);}\n'
    + '.mini-table td:last-child{text-align:right;white-space:nowrap;}\n'
    + '.mini-table tr:last-child td{border-bottom:none;}\n'
    + '.contrib-row{display:flex;align-items:center;gap:8px;margin-bottom:4px;}\n'
    + '.contrib-name{font-size:12px;font-weight:600;color:var(--ink-900);min-width:100px;}\n'
    + '.contrib-track{flex:1;height:8px;background:var(--line);border-radius:4px;overflow:hidden;}\n'
    + '.contrib-fill{height:100%;border-radius:4px;transition:width 0.3s;}\n'
    + '.contrib-val{font-size:12px;font-weight:700;color:var(--ink-700);min-width:48px;text-align:right;}\n'
    + '.trust-note{font-size:12px;color:var(--ink-500);margin-top:10px;padding:6px 10px;border-left:3px solid var(--accent-a);background:rgba(31,131,214,0.04);border-radius:0 var(--radius-sm) var(--radius-sm) 0;}\n'
    // Finding cards
    + '.finding-group{display:grid;gap:10px;}\n'
    + '.finding-card{border:1px solid var(--line);border-radius:var(--radius-md);padding:14px 16px;background:#fbfdff;}\n'
    + '.finding-header{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:6px;}\n'
    + '.finding-title{font-size:14px;font-weight:700;color:var(--ink-900);}\n'
    + '.finding-meta{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:8px;}\n'
    + '.finding-tag{font-size:11px;font-weight:600;padding:2px 8px;border-radius:6px;border:1px solid var(--line);background:var(--bg-a);color:var(--ink-700);}\n'
    + '.loc-tag{font-family:"Cascadia Mono","Consolas","Courier New",monospace;font-size:10px;}\n'
    + '.advisory-link{font-size:11px;color:var(--accent-a);font-weight:600;text-decoration:none;}\n'
    + '.advisory-link:hover{text-decoration:underline;}\n'
    + '.finding-desc{font-size:13px;color:var(--ink-700);margin-bottom:8px;}\n'
    + '.finding-row{display:flex;gap:8px;font-size:12px;padding:3px 0;border-top:1px solid rgba(216,224,232,0.5);}\n'
    + '.finding-label{font-weight:700;color:var(--ink-900);min-width:110px;flex-shrink:0;}\n'
    + '.finding-value{color:var(--ink-700);overflow-wrap:anywhere;}\n'
    + '.count-badge{display:inline-block;font-size:11px;font-weight:700;padding:1px 8px;border-radius:10px;background:var(--accent-a);color:#fff;vertical-align:middle;margin-left:6px;}\n'
    + 'code{font-family:"Cascadia Mono","Consolas","Courier New",monospace;font-size:0.92em;border:1px solid var(--line);border-radius:6px;background:#f4f8fc;padding:1px 4px;}\n'
    + 'a{color:var(--accent-a);text-decoration:none;}\n'
    + 'a:hover{text-decoration:underline;}\n'
    + '</style>\n</head>\n<body>\n<main class="shell">\n'

    // ── Hero ──
    + '<section class="hero-detail">\n'
    + '<p class="hero-eyebrow">BEYLIM VSC Scanner &mdash; Extension Technical Breakdown</p>\n'
    + '<h1 class="hero-title">' + e(displayName) + '</h1>\n'
    + '<p class="hero-subtitle">Deep technical analysis and security evidence for this extension.</p>\n'
    + '<div class="meta-grid">\n'
    + '<div class="meta-item"><span class="meta-key">Publisher</span><span class="meta-val">' + e(extensionInfo.publisher) + '</span></div>\n'
    + '<div class="meta-item"><span class="meta-key">Version</span><span class="meta-val">' + e(extensionInfo.version) + '</span></div>\n'
    + '<div class="meta-item"><span class="meta-key">Extension ID</span><span class="meta-val">' + e(extensionInfo.id) + '</span></div>\n'
    + '<div class="meta-item"><span class="meta-key">Built-in</span><span class="meta-val">' + (extensionInfo.isBuiltin ? 'Yes' : 'No') + '</span></div>\n'
    + '<div class="meta-item"><span class="meta-key">Trusted Vendor</span><span class="meta-val">' + (trustAssessment.trusted ? 'Yes' : 'No') + '</span></div>\n'
    + '<div class="meta-item"><span class="meta-key">Classification</span><span class="meta-val">' + e(trustAssessment.reason) + '</span></div>\n'
    + '</div>\n'
    + '</section>\n'

    // ── Risk Banner ──
    + '<section class="risk-banner">\n'
    + '<div class="risk-ring" style="background:' + riskColor + '">' + scanResult.riskScore + '</div>\n'
    + '<div class="risk-info">\n'
    + '<div class="risk-label" style="color:' + riskColor + '">' + riskLabel + ' RISK</div>\n'
    + (recommendation ? '<div class="risk-explain">' + e(recommendation) + '</div>\n' : '')
    + '<div class="sev-bar">'
    + (sevCounts.critical > 0 ? '<span class="sev-chip sev-chip-critical">' + sevCounts.critical + ' Critical</span>' : '')
    + (sevCounts.high > 0 ? '<span class="sev-chip sev-chip-high">' + sevCounts.high + ' High</span>' : '')
    + (sevCounts.medium > 0 ? '<span class="sev-chip sev-chip-medium">' + sevCounts.medium + ' Medium</span>' : '')
    + (sevCounts.low > 0 ? '<span class="sev-chip sev-chip-low">' + sevCounts.low + ' Low</span>' : '')
    + (sevCounts.info > 0 ? '<span class="sev-chip sev-chip-info">' + sevCounts.info + ' Info</span>' : '')
    + '</div>\n'
    + '</div>\n'
    + '</section>\n'

    // ── Score Analysis ──
    + scoreAnalysisHtml

    // ── Policy & Actions ──
    + '<section class="detail-panel">\n'
    + '<div class="panel-label">Policy &amp; Recommended Actions</div>\n'
    + '<div style="margin-bottom:10px"><span class="policy-badge">' + e(policyRecommendation) + '</span></div>\n'
    + actionsHtml
    + '</section>\n'

    // ── Community Signals ──
    + (signalsHtml
      ? '<section class="detail-panel">\n'
        + '<div class="panel-label">Community Intelligence</div>\n'
        + '<div class="signals-row">' + signalsHtml + '</div>\n'
        + '</section>\n'
      : '')

    // ── Top Contributors ──
    + contributorsHtml

    // ── Findings ──
    + (findingsHtml
      ? findingsHtml
      : '<section class="detail-panel"><div class="panel-label">Findings</div><p style="color:var(--ink-500);font-size:13px;">No findings detected for this extension.</p></section>')

    + '</main>\n</body>\n</html>';
}

function buildHtmlPanelDocument(title: string, subtitle: string, bodyHtml: string): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${escapeHtml(title)}</title>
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
      --shadow: 0 10px 26px rgba(16, 34, 47, 0.12);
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
      line-height: 1.5;
      padding: 18px;
    }

    .shell {
      max-width: 1020px;
      margin: 0 auto;
      display: grid;
      gap: 12px;
    }

    .hero,
    .panel {
      border: 1px solid var(--line);
      border-radius: var(--radius-lg);
      background: var(--card);
      box-shadow: var(--shadow);
    }

    .hero {
      padding: 16px;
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
      font-size: 30px;
      line-height: 1.15;
      font-family: 'Bahnschrift', 'Segoe UI Semibold', 'Trebuchet MS', sans-serif;
      overflow-wrap: anywhere;
    }

    .subtitle {
      margin: 0;
      font-size: 14px;
      color: var(--ink-700);
      max-width: 72ch;
    }

    .panel {
      padding: 14px;
    }

    h2,
    h3,
    h4 {
      margin: 12px 0 6px;
      line-height: 1.25;
      overflow-wrap: anywhere;
      font-family: 'Bahnschrift', 'Segoe UI Semibold', 'Trebuchet MS', sans-serif;
    }

    h2 {
      font-size: 20px;
    }

    h3 {
      font-size: 16px;
    }

    h4 {
      font-size: 14px;
    }

    p {
      margin: 6px 0;
      color: var(--ink-700);
      overflow-wrap: anywhere;
    }

    ul {
      margin: 6px 0 10px;
      padding-left: 20px;
      display: grid;
      gap: 5px;
    }

    li {
      color: var(--ink-700);
      overflow-wrap: anywhere;
    }

    code {
      font-family: 'Cascadia Mono', 'Consolas', 'Courier New', monospace;
      font-size: 0.92em;
      border: 1px solid var(--line);
      border-radius: 6px;
      background: #f4f8fc;
      padding: 1px 4px;
    }

    a {
      color: var(--accent-a);
      text-decoration: none;
    }

    a:hover {
      text-decoration: underline;
    }

    strong {
      color: var(--ink-900);
    }

    .table-wrap {
      width: 100%;
      overflow-x: auto;
      margin: 8px 0;
      border: 1px solid var(--line);
      border-radius: var(--radius-sm);
      background: #fbfdff;
    }

    .score-driver-table {
      width: 100%;
      border-collapse: collapse;
      min-width: 720px;
    }

    .score-driver-table th,
    .score-driver-table td {
      padding: 8px;
      border-bottom: 1px solid var(--line);
      text-align: left;
      font-size: 12px;
      color: var(--ink-700);
      vertical-align: top;
    }

    .score-driver-table th {
      background: #f1f6fb;
      color: var(--ink-900);
      font-weight: 700;
      position: sticky;
      top: 0;
    }

    .score-driver-table tr:last-child td {
      border-bottom: none;
    }

    .table-note {
      font-size: 12px;
      color: var(--ink-500);
      margin-top: 4px;
    }
  </style>
</head>
<body>
  <main class="shell">
    <section class="hero">
      <p class="eyebrow">BEYLIM VSC Scanner</p>
      <h1>${escapeHtml(title)}</h1>
      <p class="subtitle">${escapeHtml(subtitle)}</p>
    </section>
    <section class="panel">
      ${bodyHtml}
    </section>
  </main>
</body>
</html>`;
}

function markdownToHtmlBlocks(markdown: string): string {
  const lines = markdown.replace(/\r\n/g, '\n').split('\n');
  const htmlParts: string[] = [];
  let inList = false;

  const closeList = (): void => {
    if (inList) {
      htmlParts.push('</ul>');
      inList = false;
    }
  };

  for (const rawLine of lines) {
    const line = rawLine.trim();

    if (!line) {
      closeList();
      continue;
    }

    if (line.startsWith('# ')) {
      closeList();
      htmlParts.push(`<h2>${formatInlineMarkdown(line.slice(2).trim())}</h2>`);
      continue;
    }

    if (line.startsWith('## ')) {
      closeList();
      htmlParts.push(`<h2>${formatInlineMarkdown(line.slice(3).trim())}</h2>`);
      continue;
    }

    if (line.startsWith('### ')) {
      closeList();
      htmlParts.push(`<h3>${formatInlineMarkdown(line.slice(4).trim())}</h3>`);
      continue;
    }

    if (line.startsWith('#### ')) {
      closeList();
      htmlParts.push(`<h4>${formatInlineMarkdown(line.slice(5).trim())}</h4>`);
      continue;
    }

    if (line.startsWith('- ')) {
      if (!inList) {
        htmlParts.push('<ul>');
        inList = true;
      }
      htmlParts.push(`<li>${formatInlineMarkdown(line.slice(2).trim())}</li>`);
      continue;
    }

    closeList();
    htmlParts.push(`<p>${formatInlineMarkdown(line)}</p>`);
  }

  closeList();
  return htmlParts.join('\n');
}

function renderTopFindingContributionsHtml(
  riskLevel: RiskLevel,
  contributions: Array<{
    findingId: string;
    title: string;
    type: FindingType;
    severity: string;
    confidence: number;
    weightedValue: number;
  }>
): string {
  if (contributions.length === 0) {
    return '';
  }

  const highOrCritical = riskLevel === RiskLevel.HIGH || riskLevel === RiskLevel.CRITICAL;
  const heading = highOrCritical
    ? 'Why This Is High/Critical Right Now'
    : 'Top Finding Contributions';

  const intro = highOrCritical
    ? 'Top weighted findings that are driving this extension into higher risk levels.'
    : 'Top weighted findings contributing to this extension risk score.';

  const rows = contributions
    .map((entry, index) => {
      const confidencePercent = `${Math.round(entry.confidence * 100)}%`;
      return `<tr>
  <td>${index + 1}</td>
  <td>${escapeHtml(entry.findingId)}</td>
  <td>${escapeHtml(entry.title)}</td>
  <td>${escapeHtml(toFindingTypeLabel(entry.type))}</td>
  <td>${escapeHtml(String(entry.severity).toUpperCase())}</td>
  <td>${escapeHtml(confidencePercent)}</td>
  <td>${entry.weightedValue.toFixed(2)}</td>
</tr>`;
    })
    .join('\n');

  return `<h3>${escapeHtml(heading)}</h3>
<p>${escapeHtml(intro)}</p>
<div class="table-wrap">
  <table class="score-driver-table">
    <thead>
      <tr>
        <th>#</th>
        <th>ID</th>
        <th>Finding</th>
        <th>Type</th>
        <th>Severity</th>
        <th>Confidence</th>
        <th>Weighted Value</th>
      </tr>
    </thead>
    <tbody>
${rows}
    </tbody>
  </table>
</div>
<p class="table-note">Weighted Value reflects internal finding weighting before extension-level adjustments.</p>`;
}

function toFindingTypeLabel(type: FindingType): string {
  switch (type) {
    case FindingType.CVE:
      return 'CVE';
    case FindingType.VULNERABILITY:
      return 'Vulnerability';
    case FindingType.OVER_PRIVILEGED:
      return 'Over-Privileged';
    case FindingType.REPUTATION:
      return 'Reputation';
    case FindingType.BEHAVIORAL:
    default:
      return 'Behavioral';
  }
}

function formatInlineMarkdown(text: string): string {
  let html = escapeHtml(text);
  html = html.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  html = html.replace(/`([^`]+)`/g, '<code>$1</code>');
  html = html.replace(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g, '<a href="$2">$1</a>');
  return html;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function deactivate() {
  logInfo('BEYLIM VSC Scanner extension deactivated');
  disposeLogger();
}

