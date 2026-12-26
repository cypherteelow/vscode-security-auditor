import * as vscode from 'vscode';
import * as fs from 'fs';
import * as path from 'path';
import { ExtensionDiscoveryService } from './services/extensionDiscovery';
import { StaticScannerService, ScannerTelemetrySnapshot } from './services/staticScanner';
import { RiskAnalyzerService } from './services/riskAnalyzer';
import { ReportGeneratorService, ExtensionReportContext, ReportFormat, ExecutiveFormat, ExtensionReportFormat, ReportOptions } from './services/reportGenerator';
import { PolicyManagerService } from './config/policyManager';
import { RuntimeMonitorService } from './services/runtimeMonitor';
import { IntelServices, NVD_API_KEY_SECRET, GITHUB_TOKEN_SECRET } from './services/intel';
import { ScanHistoryStore } from './services/scanHistory';
import { SecurityTreeViewProvider, GroupMode } from './ui/securityTreeView';
import { DashboardViewProvider } from './ui/dashboardView';
import { ExtensionDetailPanels } from './ui/detailView';
import { ScannerStatusBar } from './ui/statusBar';
import { showTrendView } from './ui/trendView';
import { showScanModelExplanation, showSettingsVerificationReport } from './ui/explainerView';
import { htmlDocument } from './ui/webviewTheme';
import { ExtensionInfo, RiskLevel, ScanResult, ScanTrendSummary, SecurityFinding, riskRank, severityRank } from './types';
import { getTrustAssessment } from './utils/trustProfiles';
import { parseSuppressionConfig, upsertSuppressionRule } from './utils/suppressions';
import { GitHubClient } from './services/intel/githubClient';
import { logInfo, logError, disposeLogger, logWarn } from './utils/logger';
import { toRiskLabel, toSeverityLabel } from './utils/format';

/** Legacy Memento key (0.3.x stored results here; they grew past 10 MB). Cleared on first run. */
const LEGACY_SCAN_RESULTS_KEY = 'securityAuditor.lastScanResults.v1';
const SCAN_RESULTS_FILE = 'scan-results.v2.json';
const TELEMETRY_KEY = 'securityAuditor.lastTelemetry.v1';
const SCAN_CONCURRENCY = 6;
const STARTUP_SCAN_DELAY_MS = 5000;

interface PersistedScanResult {
  extensionInfo: ExtensionInfo;
  scanDate: string;
  riskScore: number;
  riskLevel: RiskLevel;
  findings: SecurityFinding[];
  summary: Omit<ScanResult['summary'], 'categoryCounts'>;
  riskBreakdown?: ScanResult['riskBreakdown'];
}

interface ScanAlertEvidence {
  eligible: number;
  shown: number;
}

class SecurityAuditor {
  readonly version: string;
  readonly discovery = new ExtensionDiscoveryService();
  readonly intel: IntelServices;
  readonly scanner: StaticScannerService;
  readonly riskAnalyzer = new RiskAnalyzerService();
  readonly reportGenerator: ReportGeneratorService;
  readonly policy = new PolicyManagerService();
  readonly runtime = new RuntimeMonitorService();
  readonly history: ScanHistoryStore;
  readonly tree: SecurityTreeViewProvider;
  readonly dashboard: DashboardViewProvider;
  readonly details: ExtensionDetailPanels;
  readonly statusBar = new ScannerStatusBar();

  private results = new Map<string, ScanResult>();
  private lastTelemetry: ScannerTelemetrySnapshot | undefined;
  private lastTrend: ScanTrendSummary | undefined;
  private lastScanAt: Date | undefined;
  private lastAlert: ScanAlertEvidence | undefined;
  private scanning = false;
  private cancelSource: vscode.CancellationTokenSource | undefined;
  private intervalHandle: NodeJS.Timeout | undefined;
  private reportPanel: vscode.WebviewPanel | undefined;

  constructor(readonly context: vscode.ExtensionContext) {
    this.version = String((context.extension.packageJSON as { version?: string }).version || '0.4.0');
    this.intel = new IntelServices(context.globalState, context.secrets);
    this.scanner = new StaticScannerService(context.extension.id, this.intel, this.discovery);
    this.reportGenerator = new ReportGeneratorService(this.riskAnalyzer);
    this.history = new ScanHistoryStore(context.globalState);
    this.tree = new SecurityTreeViewProvider(this.policy, context.globalState);
    this.dashboard = new DashboardViewProvider(context);
    this.details = new ExtensionDetailPanels(this.reportGenerator, this.version);
  }

  // ───────────────────────────────────────────────────────────────────────────
  // Lifecycle
  // ───────────────────────────────────────────────────────────────────────────

  async activate(): Promise<void> {
    const { context } = this;
    logInfo(`BEYLIM VSC Scanner ${this.version} activating`);

    const treeView = vscode.window.createTreeView('securityAuditorView', { treeDataProvider: this.tree, showCollapseAll: true });
    context.subscriptions.push(
      treeView,
      vscode.window.registerWebviewViewProvider(DashboardViewProvider.viewType, this.dashboard, { webviewOptions: { retainContextWhenHidden: true } }),
      this.statusBar,
      { dispose: () => this.details.disposeAll() },
      { dispose: () => this.runtime.dispose() },
      { dispose: () => { if (this.intervalHandle) { clearInterval(this.intervalHandle); } } },
      { dispose: () => disposeLogger() }
    );

    this.runtime.initialize(context);
    this.registerCommands();
    try {
      this.restoreState();
    } catch (error) {
      logError('Could not restore the previous scan state; starting empty', error);
    }

    context.subscriptions.push(vscode.workspace.onDidChangeConfiguration(event => this.onConfigurationChanged(event)));
    context.subscriptions.push(vscode.extensions.onDidChange(() => {
      this.discovery.clearCache();
      this.tree.refresh();
    }));

    // Nothing below may block activation: the startup scan is scheduled first,
    // then secret flags and policy conflicts are resolved in the background.
    const config = vscode.workspace.getConfiguration('securityAuditor');
    if (config.get<boolean>('autoScanOnStartup', true)) {
      logInfo(`Startup scan scheduled in ${Math.round(STARTUP_SCAN_DELAY_MS / 1000)}s`);
      const timer = setTimeout(() => { void this.scanAll('startup'); }, STARTUP_SCAN_DELAY_MS);
      context.subscriptions.push({ dispose: () => clearTimeout(timer) });
      this.setupIntervalRescan();
    } else {
      logInfo('Startup scan disabled (securityAuditor.autoScanOnStartup = false)');
    }
    void this.refreshSecretFlags();
    void this.policy.resolveExistingConflictsWithPrompt();
    logInfo('Activation complete');
  }

  private setupIntervalRescan(): void {
    if (this.intervalHandle) {
      clearInterval(this.intervalHandle);
      this.intervalHandle = undefined;
    }
    const config = vscode.workspace.getConfiguration('securityAuditor');
    const interval = Math.max(0, config.get<number>('scanInterval', 3600000));
    if (config.get<boolean>('autoScanOnStartup', true) && interval >= 60000) {
      this.intervalHandle = setInterval(() => { void this.scanAll('interval'); }, interval);
    }
  }

  get autoRescanActive(): boolean {
    return Boolean(this.intervalHandle);
  }

  private async refreshSecretFlags(): Promise<void> {
    try {
      const [nvdKey, githubToken] = await Promise.all([this.intel.hasNvdApiKey(), this.intel.hasGitHubToken()]);
      this.dashboard.update({ nvdKey, githubToken });
    } catch (error) {
      logWarn(`Secret Storage is unavailable; continuing without API keys (${error instanceof Error ? error.message : String(error)})`);
    }
  }

  private onConfigurationChanged(event: vscode.ConfigurationChangeEvent): void {
    if (!event.affectsConfiguration('securityAuditor')) {
      return;
    }
    const scanAffecting = ['enableLiveCveChecks', 'enableNvdCrossCheck', 'enableOnlineReputation', 'enableGitHubReputation', 'enableAIMonitoring', 'scanDevDependencies', 'maxFilesPerExtension'];
    if (scanAffecting.some(key => event.affectsConfiguration(`securityAuditor.${key}`))) {
      this.scanner.clearCache();
    }
    const scoreAffecting = ['findingTypeWeights', 'enableTrustedVendorScoring', 'trustedVendorSensitivity'];
    if (scoreAffecting.some(key => event.affectsConfiguration(`securityAuditor.${key}`))) {
      this.rescoreAll();
    }
    if (event.affectsConfiguration('securityAuditor.scanInterval') || event.affectsConfiguration('securityAuditor.autoScanOnStartup')) {
      this.setupIntervalRescan();
    }
    if (event.affectsConfiguration('securityAuditor.allowedExtensions') || event.affectsConfiguration('securityAuditor.blockedExtensions') || event.affectsConfiguration('securityAuditor.staleScanDays')) {
      this.tree.refresh();
    }
    this.dashboard.refresh();
  }

  private rescoreAll(): void {
    for (const [id, result] of this.results) {
      const rescored = this.riskAnalyzer.generateScanResult(result.extensionInfo, result.findings);
      rescored.scanDate = result.scanDate;
      this.results.set(id, rescored);
    }
    this.publishResults(false);
  }

  // ───────────────────────────────────────────────────────────────────────────
  // State
  // ───────────────────────────────────────────────────────────────────────────

  private get scanResultsPath(): string {
    return path.join(this.context.globalStorageUri.fsPath, SCAN_RESULTS_FILE);
  }

  private readPersistedResults(): PersistedScanResult[] | undefined {
    try {
      if (fs.existsSync(this.scanResultsPath)) {
        const parsed = JSON.parse(fs.readFileSync(this.scanResultsPath, 'utf8')) as { results?: PersistedScanResult[] };
        return Array.isArray(parsed?.results) ? parsed.results : undefined;
      }
    } catch (error) {
      logWarn(`Could not read persisted scan results: ${error instanceof Error ? error.message : String(error)}`);
    }
    // One-time migration from the Memento store, then drop the oversized key.
    const legacy = this.context.globalState.get<PersistedScanResult[]>(LEGACY_SCAN_RESULTS_KEY);
    if (legacy !== undefined) {
      void this.context.globalState.update(LEGACY_SCAN_RESULTS_KEY, undefined);
    }
    return Array.isArray(legacy) ? legacy : undefined;
  }

  private restoreState(): void {
    const raw = this.readPersistedResults();
    if (Array.isArray(raw)) {
      for (const entry of raw) {
        if (!entry || typeof entry !== 'object' || !entry.extensionInfo?.id) {
          continue;
        }
        const result: ScanResult = {
          extensionInfo: entry.extensionInfo,
          scanDate: new Date(entry.scanDate),
          riskScore: Number(entry.riskScore) || 0,
          riskLevel: this.riskAnalyzer.getRiskLevel(Number(entry.riskScore) || 0),
          findings: Array.isArray(entry.findings) ? entry.findings : [],
          summary: { ...(entry.summary || { totalFindings: 0, criticalFindings: 0, highFindings: 0, mediumFindings: 0, lowFindings: 0, infoFindings: 0 }), categoryCounts: new Map() },
          riskBreakdown: entry.riskBreakdown && entry.riskBreakdown.model === 'beylim-v2' ? entry.riskBreakdown : undefined
        };
        if (!result.riskBreakdown) {
          // Results from the previous scoring model are rescored so the UI stays consistent.
          const rescored = this.riskAnalyzer.generateScanResult(result.extensionInfo, result.findings);
          rescored.scanDate = result.scanDate;
          this.results.set(result.extensionInfo.id, rescored);
        } else {
          this.results.set(result.extensionInfo.id, result);
        }
        if (!this.lastScanAt || result.scanDate > this.lastScanAt) {
          this.lastScanAt = result.scanDate;
        }
      }
    }

    const telemetry = this.context.globalState.get<ScannerTelemetrySnapshot>(TELEMETRY_KEY);
    if (telemetry && typeof telemetry === 'object' && telemetry.intel) {
      this.lastTelemetry = { ...telemetry, sessionStartedAt: new Date(telemetry.sessionStartedAt), sessionEndedAt: telemetry.sessionEndedAt ? new Date(telemetry.sessionEndedAt) : undefined };
    }
    this.lastTrend = this.history.getLatestTrend();
    this.publishResults(false);
  }

  private persistState(): void {
    const serialisable: PersistedScanResult[] = this.getResults().map(r => ({
      extensionInfo: r.extensionInfo,
      scanDate: r.scanDate.toISOString(),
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
      },
      riskBreakdown: r.riskBreakdown
    }));
    try {
      fs.mkdirSync(this.context.globalStorageUri.fsPath, { recursive: true });
      const tmp = `${this.scanResultsPath}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify({ version: 2, savedAt: new Date().toISOString(), results: serialisable }));
      fs.renameSync(tmp, this.scanResultsPath);
    } catch (error) {
      logWarn(`Could not persist scan results: ${error instanceof Error ? error.message : String(error)}`);
    }
    if (this.lastTelemetry) {
      void this.context.globalState.update(TELEMETRY_KEY, this.lastTelemetry);
    }
  }

  getResults(): ScanResult[] {
    return Array.from(this.results.values()).sort((a, b) => b.riskScore - a.riskScore || a.extensionInfo.displayName.localeCompare(b.extensionInfo.displayName));
  }

  private publishResults(persist: boolean): void {
    const results = this.getResults();
    this.tree.updateScanResults(results);
    this.dashboard.update({ results, telemetry: this.lastTelemetry, trend: this.lastTrend, lastScanAt: this.lastScanAt, scanning: undefined });
    if (results.length > 0) {
      this.statusBar.setResults(results, this.lastScanAt);
    } else {
      this.statusBar.setIdle();
    }
    for (const result of results) {
      if (this.details.has(result.extensionInfo.id)) {
        this.details.refresh(result, this.buildReportContext(result), this.detailOptions(result));
      }
    }
    if (persist) {
      this.persistState();
    }
  }

  // ───────────────────────────────────────────────────────────────────────────
  // Scanning
  // ───────────────────────────────────────────────────────────────────────────

  async scanAll(reason: 'manual' | 'startup' | 'interval'): Promise<void> {
    if (this.scanning) {
      if (reason === 'manual') {
        vscode.window.showInformationMessage('A scan is already running.');
      }
      return;
    }
    const extensions = await this.discovery.discoverExtensions();
    logInfo(`Scan started (${reason}): ${extensions.length} extensions`);
    await this.runScan(extensions, { full: true, reason });
  }

  async scanSubset(ids: string[]): Promise<void> {
    if (this.scanning) {
      vscode.window.showInformationMessage('A scan is already running. Try again when it finishes.');
      return;
    }
    const all = await this.discovery.discoverExtensions();
    const wanted = new Set(ids.map(id => id.toLowerCase()));
    const targets = all.filter(e => wanted.has(e.id.toLowerCase()));
    if (targets.length === 0) {
      vscode.window.showWarningMessage('None of the requested extensions are installed.');
      return;
    }
    for (const target of targets) {
      this.scanner['scanCache']?.delete?.(target.id);
    }
    await this.runScan(targets, { full: false, reason: 'manual' });
  }

  private async runScan(targets: ExtensionInfo[], options: { full: boolean; reason: 'manual' | 'startup' | 'interval' }): Promise<void> {
    this.scanning = true;
    this.cancelSource = new vscode.CancellationTokenSource();
    const token = this.cancelSource.token;
    void vscode.commands.executeCommand('setContext', 'securityAuditor.scanning', true);
    this.tree.setScanning(true);
    this.dashboard.setScanning({ done: 0, total: targets.length });
    this.statusBar.setScanning(0, targets.length);

    const scanned = new Map<string, ScanResult>();
    let completed = 0;
    let cancelled = false;

    try {
      await this.scanner.startTelemetrySession();
      const nvdKey = await this.intel.hasNvdApiKey();
      await vscode.window.withProgress(
        {
          location: options.reason === 'manual' ? vscode.ProgressLocation.Notification : vscode.ProgressLocation.Window,
          title: 'BEYLIM: scanning extensions',
          cancellable: true
        },
        async (progress, progressToken) => {
          progressToken.onCancellationRequested(() => this.cancelSource?.cancel());
          if (!nvdKey && options.reason === 'manual' && targets.length > 20) {
            progress.report({ message: 'NVD lookups are rate-limited without an API key; this may take a while.' });
          }
          const queue = [...targets].sort((a, b) => Number(a.isBuiltin) - Number(b.isBuiltin));
          const worker = async (): Promise<void> => {
            while (queue.length > 0 && !token.isCancellationRequested) {
              const info = queue.shift();
              if (!info) { break; }
              progress.report({ message: `${completed + 1}/${targets.length} · ${info.displayName}` });
              this.statusBar.setScanning(completed, targets.length, info.displayName);
              try {
                const findings = await this.scanner.scanExtension(info, token);
                scanned.set(info.id, this.riskAnalyzer.generateScanResult(info, findings));
              } catch (error) {
                logError(`Scan failed for ${info.id}`, error);
              }
              completed += 1;
              progress.report({ increment: 100 / Math.max(1, targets.length) });
              this.dashboard.setScanning({ done: completed, total: targets.length, label: info.displayName });
            }
          };
          await Promise.all(Array.from({ length: Math.min(SCAN_CONCURRENCY, targets.length) }, () => worker()));
          cancelled = token.isCancellationRequested;
        }
      );
    } catch (error) {
      logError('Scan run failed', error);
      vscode.window.showErrorMessage(`BEYLIM scan failed: ${(error as Error).message}`);
    } finally {
      this.lastTelemetry = this.scanner.completeTelemetrySession();
      this.scanning = false;
      this.cancelSource?.dispose();
      this.cancelSource = undefined;
      void vscode.commands.executeCommand('setContext', 'securityAuditor.scanning', false);
    }

    if (scanned.size > 0) {
      if (options.full && !cancelled) {
        this.results = scanned;
      } else {
        for (const [id, result] of scanned) {
          this.results.set(id, result);
        }
      }
      this.lastScanAt = new Date();
      if (options.full && !cancelled) {
        try {
          this.lastTrend = await this.history.append(this.getResults());
        } catch (error) {
          logError('Failed to record scan history', error);
        }
      }
    }

    this.publishResults(true);
    await this.refreshSecretFlags();

    if (cancelled) {
      vscode.window.setStatusBarMessage(`BEYLIM: scan cancelled after ${completed} of ${targets.length} extensions`, 6000);
      return;
    }

    if (options.full) {
      this.showScanSummary(options.reason);
    } else {
      const names = Array.from(scanned.values()).map(r => `${r.extensionInfo.displayName}: ${toRiskLabel(r.riskLevel)} ${r.riskScore}`);
      vscode.window.setStatusBarMessage(`BEYLIM: ${names.join(' · ')}`, 8000);
    }
  }

  private showScanSummary(reason: 'manual' | 'startup' | 'interval'): void {
    const config = vscode.workspace.getConfiguration('securityAuditor');
    const results = this.getResults();
    const alertOn = config.get<boolean>('alertOnHighRisk', true);
    const threshold = (config.get<string>('riskThreshold', 'medium') || 'medium').toLowerCase();
    const thresholdRank = riskRank(threshold);
    const allowList = new Set(this.policy.getAllowList());
    const allowAlert = config.get<boolean>('alertOnAllowlistedHighRisk', true);

    const eligible = results.filter(r => {
      if (riskRank(r.riskLevel) < thresholdRank) { return false; }
      if (allowList.has(r.extensionInfo.id)) {
        return allowAlert && riskRank(r.riskLevel) >= riskRank(RiskLevel.HIGH);
      }
      return true;
    });

    const critical = results.filter(r => r.riskLevel === RiskLevel.CRITICAL).length;
    const high = results.filter(r => r.riskLevel === RiskLevel.HIGH).length;
    const medium = results.filter(r => r.riskLevel === RiskLevel.MEDIUM).length;
    const summary = `${results.length} extensions scanned · ${critical} critical · ${high} high · ${medium} medium`;

    let shown = 0;
    if (alertOn && eligible.length > 0) {
      shown = 1;
      const worst = eligible[0];
      const message = `BEYLIM: ${eligible.length} extension${eligible.length === 1 ? '' : 's'} at or above ${threshold.toUpperCase()} risk. Worst: ${worst.extensionInfo.displayName} (${toRiskLabel(worst.riskLevel)} ${worst.riskScore}).`;
      const show = critical > 0 ? vscode.window.showErrorMessage : vscode.window.showWarningMessage;
      void show(message, 'View worst', 'Open sidebar', 'Full report').then(choice => {
        if (choice === 'View worst') { void this.viewExtensionDetails(worst.extensionInfo.id); }
        if (choice === 'Open sidebar') { void vscode.commands.executeCommand('securityAuditorView.focus'); }
        if (choice === 'Full report') { void this.showReport(); }
      });
    } else if (reason === 'manual') {
      vscode.window.setStatusBarMessage(`BEYLIM: ${summary}`, 8000);
    }
    this.lastAlert = { eligible: eligible.length, shown };
    logInfo(`Scan complete (${reason}): ${summary}; alert eligible=${eligible.length}, shown=${shown}`);
  }

  cancelScan(): void {
    this.cancelSource?.cancel();
  }

  // ───────────────────────────────────────────────────────────────────────────
  // Helpers
  // ───────────────────────────────────────────────────────────────────────────

  buildReportContext(result: ScanResult): ExtensionReportContext {
    return {
      trustAssessment: getTrustAssessment(result.extensionInfo),
      explanation: this.riskAnalyzer.explainRiskScore(result),
      actions: this.riskAnalyzer.getRecommendedActions(result),
      policyRecommendation: this.policy.getEnforcementRecommendation(result.extensionInfo)
    };
  }

  reportOptions(theme: 'webview' | 'standalone'): ReportOptions {
    return {
      telemetry: this.lastTelemetry,
      trend: this.lastTrend,
      allowList: this.policy.getAllowList(),
      blockList: this.policy.getBlockList(),
      toolVersion: this.version,
      theme
    };
  }

  private detailOptions(result: ScanResult): { isBlocked: boolean; isAllowed: boolean; repositoryUrl?: string } {
    const id = result.extensionInfo.id;
    return {
      isBlocked: this.policy.isInBlockList(id),
      isAllowed: this.policy.isInAllowList(id),
      repositoryUrl: this.repositoryUrl(result.extensionInfo)
    };
  }

  repositoryUrl(info: ExtensionInfo): string | undefined {
    const github = info.communitySignals?.find(s => s.source === 'github');
    if (github?.repositoryUrl) {
      return github.repositoryUrl;
    }
    const repo = info.packageJSON.repository;
    const raw = typeof repo === 'string' ? repo : repo?.url;
    if (!raw) {
      return undefined;
    }
    const parsed = GitHubClient.parseOwnerRepo(raw);
    if (parsed) {
      return `https://github.com/${parsed.owner}/${parsed.repo}`;
    }
    return /^https?:\/\//i.test(raw) ? raw : undefined;
  }

  /** Accepts a tree node, a webview argument (string id) or nothing (quick pick). */
  async resolveExtensionId(arg: unknown, placeholder = 'Select an extension'): Promise<string | undefined> {
    if (typeof arg === 'string' && arg.includes('.')) {
      return arg;
    }
    if (arg && typeof arg === 'object') {
      const node = arg as { extensionId?: string; policyExtensionId?: string; result?: ScanResult; scanResult?: ScanResult };
      if (typeof node.extensionId === 'string') { return node.extensionId; }
      if (typeof node.policyExtensionId === 'string') { return node.policyExtensionId; }
      if (node.result?.extensionInfo?.id) { return node.result.extensionInfo.id; }
      if (node.scanResult?.extensionInfo?.id) { return node.scanResult.extensionInfo.id; }
    }
    const results = this.getResults();
    const items: Array<vscode.QuickPickItem & { id: string }> = results.length > 0
      ? results.map(r => ({ id: r.extensionInfo.id, label: r.extensionInfo.displayName, description: `${toRiskLabel(r.riskLevel)} ${r.riskScore}`, detail: r.extensionInfo.id }))
      : (await this.discovery.discoverExtensions()).map(e => ({ id: e.id, label: e.displayName, description: e.version, detail: e.id }));
    const picked = await vscode.window.showQuickPick(items, { placeHolder: placeholder, matchOnDetail: true, matchOnDescription: true });
    return picked?.id;
  }

  async resolveScanResult(arg: unknown, placeholder?: string): Promise<ScanResult | undefined> {
    const id = await this.resolveExtensionId(arg, placeholder);
    if (!id) {
      return undefined;
    }
    let result = this.results.get(id) || Array.from(this.results.values()).find(r => r.extensionInfo.id.toLowerCase() === id.toLowerCase());
    if (!result) {
      await this.scanSubset([id]);
      result = this.results.get(id) || Array.from(this.results.values()).find(r => r.extensionInfo.id.toLowerCase() === id.toLowerCase());
    }
    if (!result) {
      vscode.window.showWarningMessage(`No scan result for ${id}.`);
    }
    return result;
  }

  // ───────────────────────────────────────────────────────────────────────────
  // Commands
  // ───────────────────────────────────────────────────────────────────────────

  private registerCommands(): void {
    const register = (id: string, handler: (...args: unknown[]) => unknown): void => {
      this.context.subscriptions.push(vscode.commands.registerCommand(`vscode-security-auditor.${id}`, async (...args: unknown[]) => {
        try {
          await handler(...args);
        } catch (error) {
          logError(`Command ${id} failed`, error);
          vscode.window.showErrorMessage(`BEYLIM: ${id} failed — ${(error as Error).message || String(error)}`);
        }
      }));
    };

    register('scanAllExtensions', () => this.scanAll('manual'));
    register('cancelScan', () => this.cancelScan());
    register('scanExtension', async () => {
      const extensions = await this.discovery.discoverExtensions();
      const picked = await vscode.window.showQuickPick(
        extensions.map(e => ({ label: e.displayName, description: `${e.publisher} · v${e.version}`, detail: e.id, id: e.id })),
        { placeHolder: 'Select an extension to scan', matchOnDetail: true, canPickMany: true }
      );
      if (picked && picked.length > 0) {
        await this.scanSubset(picked.map(p => p.id));
      }
    });
    register('rescanExtension', async (arg) => {
      const id = await this.resolveExtensionId(arg, 'Select an extension to rescan');
      if (id) {
        await this.scanSubset([id]);
        if (this.details.has(id)) {
          const result = this.results.get(id);
          if (result) {
            this.details.refresh(result, this.buildReportContext(result), this.detailOptions(result));
          }
        }
      }
    });
    register('refreshExtensions', async () => {
      this.discovery.clearCache();
      const extensions = await this.discovery.discoverExtensions();
      const unscanned = extensions.filter(e => !this.results.has(e.id));
      const removed = Array.from(this.results.keys()).filter(id => !extensions.some(e => e.id === id));
      for (const id of removed) {
        this.results.delete(id);
      }
      this.publishResults(removed.length > 0);
      vscode.window.setStatusBarMessage(`BEYLIM: ${extensions.length} installed · ${unscanned.length} not yet scanned${removed.length ? ` · ${removed.length} removed` : ''}`, 6000);
    });

    register('showReport', () => this.showReport());
    register('showExecutiveView', () => this.showExecutiveView());
    register('showExtensionReport', async (arg) => {
      const result = await this.resolveScanResult(arg);
      if (result) {
        this.showHtmlPanel('securityAuditor.extensionReport', `${result.extensionInfo.displayName} — Breakdown`, this.reportGenerator.exportExtensionReportToHTML(result, this.buildReportContext(result), this.reportOptions('webview')));
      }
    });
    register('viewExtensionDetails', (arg) => this.viewExtensionDetails(arg));

    register('exportReport', async (format) => {
      const chosen = await this.pickFormat(format, ['html', 'markdown', 'json', 'sarif', 'csv']);
      if (!chosen) { return; }
      await this.exportAudit(chosen as ReportFormat);
    });
    register('exportSarif', () => this.exportAudit('sarif'));
    register('exportCsv', () => this.exportAudit('csv'));
    register('exportExecutiveView', async (format) => {
      const chosen = await this.pickFormat(format, ['html', 'markdown']);
      if (!chosen) { return; }
      const report = this.auditReport();
      if (!report) { return; }
      const saved = await this.reportGenerator.saveExecutiveView(report, chosen as ExecutiveFormat, this.reportOptions('standalone'));
      await this.afterExport(saved);
    });
    register('exportExtensionReport', async (arg, format) => {
      const result = await this.resolveScanResult(arg);
      if (!result) { return; }
      const chosen = await this.pickFormat(format, ['html', 'markdown', 'json']);
      if (!chosen) { return; }
      const saved = await this.reportGenerator.saveExtensionReport(result, this.buildReportContext(result), chosen as ExtensionReportFormat, this.reportOptions('standalone'));
      await this.afterExport(saved);
    });
    register('downloadExtensionDetails', async (arg) => {
      const result = await this.resolveScanResult(arg);
      if (!result) { return; }
      const saved = await this.reportGenerator.saveExtensionReport(result, this.buildReportContext(result), 'html', this.reportOptions('standalone'));
      await this.afterExport(saved);
    });

    register('blockExtension', async (arg) => {
      const ids = await this.resolvePolicyTargets(arg, 'Select extensions to block');
      for (const id of ids) {
        await this.policy.addToBlockList(id, ids.length === 1);
      }
      if (ids.length > 1) {
        vscode.window.showInformationMessage(`${ids.length} extensions added to the blocklist. Disable them from the Extensions view.`);
      }
      this.publishResults(false);
    });
    register('unblockExtension', async (arg) => {
      const ids = arg ? [await this.resolveExtensionId(arg)].filter((id): id is string => Boolean(id)) : await this.pickFromList(this.policy.getBlockList(), 'Select extensions to unblock');
      for (const id of ids) {
        await this.policy.removeFromBlockList(id);
      }
      this.publishResults(false);
    });
    register('allowExtension', async (arg) => {
      const ids = await this.resolvePolicyTargets(arg, 'Select extensions to allow');
      for (const id of ids) {
        await this.policy.addToAllowList(id);
      }
      this.publishResults(false);
    });
    register('removeFromAllowList', async (arg) => {
      const ids = arg ? [await this.resolveExtensionId(arg)].filter((id): id is string => Boolean(id)) : await this.pickFromList(this.policy.getAllowList(), 'Select extensions to remove from the allowlist');
      for (const id of ids) {
        await this.policy.removeFromAllowList(id);
      }
      this.publishResults(false);
    });
    register('suppressFinding', (arg) => this.suppressFinding(arg));

    register('openMarketplacePage', async (arg) => {
      const id = await this.resolveExtensionId(arg);
      if (id) {
        await vscode.env.openExternal(vscode.Uri.parse(`https://marketplace.visualstudio.com/items?itemName=${encodeURIComponent(id)}`));
      }
    });
    register('openRepository', async (arg) => {
      const result = await this.resolveScanResult(arg);
      if (!result) { return; }
      const url = this.repositoryUrl(result.extensionInfo);
      if (url) {
        await vscode.env.openExternal(vscode.Uri.parse(url));
      } else {
        vscode.window.showInformationMessage(`${result.extensionInfo.displayName} does not declare a source repository.`);
      }
    });
    register('openExtensionFolder', async (arg) => {
      const result = await this.resolveScanResult(arg);
      if (result) {
        await vscode.commands.executeCommand('revealFileInOS', vscode.Uri.file(path.join(result.extensionInfo.installPath, 'package.json')));
      }
    });
    register('copyExtensionId', async (arg) => {
      const id = await this.resolveExtensionId(arg);
      if (id) {
        await vscode.env.clipboard.writeText(id);
        vscode.window.setStatusBarMessage(`Copied ${id}`, 3000);
      }
    });

    register('groupBy', async () => {
      const current = this.tree.getGroupMode();
      const picked = await vscode.window.showQuickPick(
        ([
          { label: 'Risk level', mode: 'risk', description: 'Critical → Safe, with allowlist and blocklist groups' },
          { label: 'Publisher', mode: 'publisher', description: 'Grouped by publisher, worst first' },
          { label: 'Trust tier', mode: 'trust', description: 'Built-in, trusted, verified, community, unlisted' },
          { label: 'Install source', mode: 'provenance', description: 'Marketplace, sideloaded VSIX, built-in' }
        ] as Array<vscode.QuickPickItem & { mode: GroupMode }>).map(item => ({ ...item, picked: item.mode === current })),
        { placeHolder: 'Group extensions by' }
      );
      if (picked) {
        this.tree.setGroupMode(picked.mode);
      }
    });
    register('filterAttention', () => this.tree.setFilterMode('attention'));
    register('filterAll', () => this.tree.setFilterMode('all'));

    register('openSettings', () => vscode.commands.executeCommand('workbench.action.openSettings', '@ext:security-tools.vscode-security-auditor'));
    register('openDashboard', () => vscode.commands.executeCommand('securityDashboardView.focus'));
    register('openAbout', async () => {
      const choice = await vscode.window.showInformationMessage(
        `BEYLIM VSC Scanner ${this.version} — explainable security scanning for VS Code extensions. Data from OSV.dev, NIST NVD, CISA KEV, the VS Code Marketplace and GitHub.`,
        'Website', 'GitHub', 'How scoring works'
      );
      if (choice === 'Website') { await vscode.env.openExternal(vscode.Uri.parse('https://beylim.ca/')); }
      if (choice === 'GitHub') { await vscode.env.openExternal(vscode.Uri.parse('https://github.com/cypherteelow/vscode-security-auditor')); }
      if (choice === 'How scoring works') { showScanModelExplanation(this.version); }
    });
    register('explainScanModel', () => showScanModelExplanation(this.version));
    register('verifySettings', async () => {
      showSettingsVerificationReport({
        telemetry: this.lastTelemetry,
        lastScanAt: this.lastScanAt,
        resultCount: this.results.size,
        alertsShownLastScan: this.lastAlert?.shown,
        alertEligibleLastScan: this.lastAlert?.eligible,
        autoRescanActive: this.autoRescanActive,
        nvdKey: await this.intel.hasNvdApiKey(),
        githubToken: await this.intel.hasGitHubToken(),
        cacheSize: this.intel.cache.size
      });
    });
    register('showTrendView', () => showTrendView(this.history.getSnapshots(), this.lastTrend));

    register('setNvdApiKey', () => this.setSecret(NVD_API_KEY_SECRET, 'NVD API key', 'Request a free key at https://nvd.nist.gov/developers/request-an-api-key. Leave empty to remove the stored key.'));
    register('setGitHubToken', () => this.setSecret(GITHUB_TOKEN_SECRET, 'GitHub personal access token', 'A token with no scopes is enough for public repositories. Leave empty to remove the stored token.'));
    register('clearIntelCache', () => {
      this.intel.cache.clear();
      this.scanner.clearCache();
      vscode.window.showInformationMessage('BEYLIM intelligence and scan caches cleared. The next scan will query all sources again.');
    });
  }

  private async pickFormat(preset: unknown, allowed: string[]): Promise<string | undefined> {
    if (typeof preset === 'string' && allowed.includes(preset.toLowerCase())) {
      return preset.toLowerCase();
    }
    const labels: Record<string, string> = { html: 'HTML — standalone, printable', markdown: 'Markdown', json: 'JSON — machine-readable (schema v2)', sarif: 'SARIF 2.1.0 — for code-scanning tools', csv: 'CSV — one row per finding' };
    const picked = await vscode.window.showQuickPick(allowed.map(f => ({ label: labels[f] || f, format: f })), { placeHolder: 'Export format' });
    return picked?.format;
  }

  private auditReport() {
    const results = this.getResults();
    if (results.length === 0) {
      void vscode.window.showInformationMessage('No scan results yet. Run "BEYLIM: Scan All Extensions" first.', 'Scan now').then(choice => {
        if (choice) { void this.scanAll('manual'); }
      });
      return undefined;
    }
    return this.reportGenerator.generateAuditReport(results, this.lastTrend);
  }

  private async exportAudit(format: ReportFormat): Promise<void> {
    const report = this.auditReport();
    if (!report) { return; }
    const saved = await this.reportGenerator.saveReport(report, format, this.reportOptions('standalone'));
    await this.afterExport(saved);
  }

  private async afterExport(saved: string | undefined): Promise<void> {
    if (!saved) { return; }
    await this.dashboard.recordExportedReport(saved);
    const choice = await vscode.window.showInformationMessage(`Report saved: ${path.basename(saved)}`, 'Open', 'Reveal');
    if (choice === 'Open') {
      if (/\.html?$/i.test(saved)) {
        await vscode.env.openExternal(vscode.Uri.file(saved));
      } else {
        await vscode.window.showTextDocument(vscode.Uri.file(saved));
      }
    } else if (choice === 'Reveal') {
      await vscode.commands.executeCommand('revealFileInOS', vscode.Uri.file(saved));
    }
  }

  private async resolvePolicyTargets(arg: unknown, placeholder: string): Promise<string[]> {
    if (arg) {
      const id = await this.resolveExtensionId(arg);
      return id ? [id] : [];
    }
    const results = this.getResults();
    const items = results.map(r => ({ label: r.extensionInfo.displayName, description: `${toRiskLabel(r.riskLevel)} ${r.riskScore}`, detail: r.extensionInfo.id, id: r.extensionInfo.id }));
    const picked = await vscode.window.showQuickPick(items, { placeHolder: placeholder, canPickMany: true, matchOnDetail: true });
    return (picked || []).map(p => p.id);
  }

  private async pickFromList(ids: string[], placeholder: string): Promise<string[]> {
    if (ids.length === 0) {
      vscode.window.showInformationMessage('The list is empty.');
      return [];
    }
    const picked = await vscode.window.showQuickPick(ids.map(id => ({ label: this.results.get(id)?.extensionInfo.displayName || id, detail: id, id })), { placeHolder: placeholder, canPickMany: true, matchOnDetail: true });
    return (picked || []).map(p => p.id);
  }

  private async setSecret(key: string, label: string, prompt: string): Promise<void> {
    const value = await vscode.window.showInputBox({ title: `BEYLIM: ${label}`, prompt, password: true, ignoreFocusOut: true, placeHolder: 'Paste the value (empty to remove)' });
    if (value === undefined) { return; }
    if (value.trim().length === 0) {
      await this.context.secrets.delete(key);
      vscode.window.showInformationMessage(`${label} removed.`);
    } else {
      await this.context.secrets.store(key, value.trim());
      vscode.window.showInformationMessage(`${label} stored securely. It will be used on the next scan.`);
    }
    this.scanner.clearCache();
    await this.refreshSecretFlags();
  }

  async viewExtensionDetails(arg: unknown): Promise<void> {
    const result = await this.resolveScanResult(arg, 'Select an extension to inspect');
    if (result) {
      this.details.show(result, this.buildReportContext(result), this.detailOptions(result));
    }
  }

  private async suppressFinding(arg: unknown): Promise<void> {
    let findingId: string | undefined;
    if (arg && typeof arg === 'object' && (arg as { finding?: SecurityFinding }).finding) {
      findingId = (arg as { finding: SecurityFinding }).finding.id;
    }
    const result = await this.resolveScanResult(arg, 'Select the extension with the finding to suppress');
    if (!result) { return; }
    if (!findingId) {
      const sorted = [...result.findings].sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
      if (sorted.length === 0) {
        vscode.window.showInformationMessage(`${result.extensionInfo.displayName} has no findings to suppress.`);
        return;
      }
      const picked = await vscode.window.showQuickPick(sorted.map(f => ({ label: `${toSeverityLabel(f.severity)} · ${f.title}`, description: f.id, detail: f.evidence.slice(0, 120), id: f.id })), { placeHolder: 'Finding to suppress', matchOnDescription: true });
      findingId = picked?.id;
    }
    if (!findingId) { return; }
    const duration = await vscode.window.showQuickPick([
      { label: '7 days', days: 7 }, { label: '30 days', days: 30 }, { label: '90 days', days: 90 }, { label: '365 days', days: 365 }
    ], { placeHolder: 'Suppress for how long? Expired suppressions are removed automatically.' });
    if (!duration) { return; }
    const reason = await vscode.window.showInputBox({ prompt: 'Reason (optional, recorded in settings)', placeHolder: 'e.g. reviewed: spawns git only' });
    const config = vscode.workspace.getConfiguration('securityAuditor');
    const current = parseSuppressionConfig(config.get<unknown>('suppressedFindings') || {});
    const next = upsertSuppressionRule(current, result.extensionInfo.id, findingId, duration.days, reason);
    await config.update('suppressedFindings', next, vscode.ConfigurationTarget.Global);
    this.scanner.clearCache();
    await this.scanSubset([result.extensionInfo.id]);
    vscode.window.showInformationMessage(`${findingId} suppressed for ${result.extensionInfo.displayName} for ${duration.label}.`);
  }

  // ───────────────────────────────────────────────────────────────────────────
  // Panels
  // ───────────────────────────────────────────────────────────────────────────

  private showReport(): void {
    const report = this.auditReport();
    if (!report) { return; }
    const html = this.reportGenerator.exportToHTML(report, this.reportOptions('webview'));
    this.showReportPanel('Security Report', html);
  }

  private showExecutiveView(): void {
    const report = this.auditReport();
    if (!report) { return; }
    const html = this.reportGenerator.exportExecutiveViewToHTML(report, this.reportOptions('webview'));
    this.showReportPanel('Executive Summary', html);
  }

  private showReportPanel(title: string, html: string): void {
    if (!this.reportPanel) {
      this.reportPanel = vscode.window.createWebviewPanel('securityAuditor.report', title, vscode.ViewColumn.Active, { enableScripts: true, retainContextWhenHidden: true });
      this.reportPanel.iconPath = new vscode.ThemeIcon('report');
      this.reportPanel.onDidDispose(() => { this.reportPanel = undefined; });
      this.reportPanel.webview.onDidReceiveMessage((message: { command?: string; args?: unknown[] }) => {
        if (message.command && message.command.startsWith('vscode-security-auditor.')) {
          void vscode.commands.executeCommand(message.command, ...(Array.isArray(message.args) ? message.args : []));
        }
      });
    } else {
      this.reportPanel.reveal();
    }
    this.reportPanel.title = title;
    const toolbar = `<div class="toolbar no-print" style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;padding:8px 28px 0;max-width:1180px;margin:0 auto">
      <button class="btn" data-command="vscode-security-auditor.scanAllExtensions">Rescan</button>
      <button class="btn secondary" data-command="vscode-security-auditor.exportReport" data-arg="html">Export HTML</button>
      <button class="btn secondary" data-command="vscode-security-auditor.exportReport" data-arg="markdown">Markdown</button>
      <button class="btn secondary" data-command="vscode-security-auditor.exportReport" data-arg="json">JSON</button>
      <button class="btn secondary" data-command="vscode-security-auditor.exportReport" data-arg="sarif">SARIF</button>
      <button class="btn secondary" data-command="vscode-security-auditor.exportReport" data-arg="csv">CSV</button>
      <span style="flex:1"></span>
      <button class="btn secondary" data-command="vscode-security-auditor.showExecutiveView">Executive</button>
      <button class="btn secondary" data-command="vscode-security-auditor.showReport">Full report</button>
      <button class="btn secondary" data-command="vscode-security-auditor.showTrendView">Trend</button>
    </div>`;
    const script = `(function(){const vscode=acquireVsCodeApi();document.addEventListener('click',function(e){const t=e.target.closest('[data-command]');if(!t){return;}vscode.postMessage({command:t.dataset.command,args:t.dataset.arg!==undefined?[t.dataset.arg]:[]});});})();`;
    // The generated document is complete; inject the toolbar and script into it.
    const withToolbar = html.replace('<body>', `<body>${toolbar}`).replace('</body>', `<script nonce="${this.extractNonce(html)}">${script}</script></body>`);
    this.reportPanel.webview.html = withToolbar;
  }

  private extractNonce(html: string): string {
    const match = html.match(/script-src 'nonce-([A-Za-z0-9]+)'/);
    return match ? match[1] : '';
  }

  private showHtmlPanel(viewType: string, title: string, html: string): void {
    const panel = vscode.window.createWebviewPanel(viewType, title, vscode.ViewColumn.Active, { enableScripts: false });
    panel.iconPath = new vscode.ThemeIcon('shield');
    panel.webview.html = html;
  }
}

let auditor: SecurityAuditor | undefined;

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  auditor = new SecurityAuditor(context);
  await auditor.activate();
}

export function deactivate(): void {
  auditor = undefined;
}

// Re-exported for tests and external tooling.
export { htmlDocument };
