import * as fs from 'fs';
import * as path from 'path';
import * as vscode from 'vscode';
import { RiskLevel, ScanResult } from '../types';

type ReportTypeKey = 'json' | 'markdown' | 'html' | 'executive' | 'extension' | 'other';

interface DashboardMessage {
  command?: string;
  args?: unknown[];
  action?: 'openReport' | 'revealReport' | 'openReportFolder' | 'archiveReport' | 'deleteReport' | 'refreshReports';
  path?: string;
}

interface ReportHistoryItem {
  fsPath: string;
  relativePath: string;
  fileName: string;
  typeLabel: string;
  typeKey: ReportTypeKey;
  sourceLabel: string;
  modifiedAt: number;
  modifiedLabel: string;
}

interface StoredExportHistoryEntry {
  path: string;
  exportedAt: number;
}

export class DashboardViewProvider implements vscode.WebviewViewProvider {
  public static readonly viewType = 'securityDashboardView';
  private static readonly exportHistoryStorageKey = 'securityAuditor.exportHistory';
  private static readonly maxStoredExports = 1000;

  private view?: vscode.WebviewView;
  private scanResults: ScanResult[] = [];

  constructor(private readonly context: vscode.ExtensionContext) {}

  public resolveWebviewView(webviewView: vscode.WebviewView): void {
    this.view = webviewView;

    webviewView.webview.options = {
      enableScripts: true,
      localResourceRoots: [vscode.Uri.joinPath(this.context.extensionUri, 'media')]
    };

    webviewView.webview.onDidReceiveMessage((message: DashboardMessage) => {
      void this.handleMessage(message);
    });

    void this.render();
  }

  public updateScanResults(results: ScanResult[]): void {
    this.scanResults = results;
    void this.render();
  }

  public refresh(): void {
    void this.render();
  }

  private async handleMessage(message: DashboardMessage): Promise<void> {
    if (message.action === 'refreshReports') {
      await this.render();
      return;
    }

    if (typeof message.path === 'string') {
      if (message.action === 'openReport') {
        await this.openReportFile(message.path, false);
        return;
      }

      if (message.action === 'revealReport') {
        await this.openReportFile(message.path, true);
        return;
      }

      if (message.action === 'openReportFolder') {
        await this.openContainingFolder(message.path);
        return;
      }

      if (message.action === 'archiveReport') {
        await this.archiveReportFile(message.path);
        return;
      }

      if (message.action === 'deleteReport') {
        await this.deleteReportFile(message.path);
        return;
      }
    }

    if (!message.command) {
      return;
    }

    const args = Array.isArray(message.args) ? message.args : [];
    await vscode.commands.executeCommand(message.command, ...args);
  }

  public async recordExportedReport(filePath: string): Promise<void> {
    const normalizedPath = path.normalize(filePath || '').trim();
    if (!normalizedPath) {
      return;
    }

    const currentHistory = this.getStoredExportHistoryEntries();
    const deduped = currentHistory.filter(entry => path.normalize(entry.path).toLowerCase() !== normalizedPath.toLowerCase());
    deduped.unshift({ path: normalizedPath, exportedAt: Date.now() });

    await this.context.globalState.update(
      DashboardViewProvider.exportHistoryStorageKey,
      deduped.slice(0, DashboardViewProvider.maxStoredExports)
    );

    await this.render();
  }

  private async openReportFile(filePath: string, revealInOS: boolean): Promise<void> {
    const uri = vscode.Uri.file(filePath);

    try {
      await vscode.workspace.fs.stat(uri);

      if (revealInOS) {
        await vscode.commands.executeCommand('revealFileInOS', uri);
      } else {
        await vscode.commands.executeCommand('vscode.open', uri);
      }
    } catch {
      vscode.window.showWarningMessage(`Report file is no longer available: ${filePath}`);
      await this.render();
    }
  }

  private async openContainingFolder(filePath: string): Promise<void> {
    const folderPath = path.dirname(filePath);
    const folderUri = vscode.Uri.file(folderPath);

    try {
      await vscode.workspace.fs.stat(folderUri);

      try {
        await vscode.commands.executeCommand('revealFileInOS', folderUri);
      } catch {
        await vscode.env.openExternal(folderUri);
      }
    } catch {
      vscode.window.showWarningMessage(`Containing folder is no longer available: ${folderPath}`);
      await this.render();
    }
  }

  private async archiveReportFile(filePath: string): Promise<void> {
    const sourceUri = vscode.Uri.file(filePath);
    const fileName = path.basename(filePath);

    try {
      await vscode.workspace.fs.stat(sourceUri);
    } catch {
      vscode.window.showWarningMessage(`Cannot archive missing report: ${filePath}`);
      await this.render();
      return;
    }

    const destinationPath = await this.getArchiveDestinationPath(filePath);
    const destinationUri = vscode.Uri.file(destinationPath);

    await vscode.workspace.fs.createDirectory(vscode.Uri.file(path.dirname(destinationPath)));
    await vscode.workspace.fs.rename(sourceUri, destinationUri, { overwrite: false });

    vscode.window.showInformationMessage(`Archived report "${fileName}"`, 'Open').then(selection => {
      if (selection === 'Open') {
        void vscode.commands.executeCommand('vscode.open', destinationUri);
      }
    });

    await this.render();
  }

  private async deleteReportFile(filePath: string): Promise<void> {
    const fileName = path.basename(filePath);

    const selection = await vscode.window.showWarningMessage(
      `Delete report "${fileName}"? This action permanently removes the file.`,
      { modal: true },
      'Delete'
    );

    if (selection !== 'Delete') {
      return;
    }

    try {
      await vscode.workspace.fs.delete(vscode.Uri.file(filePath), { recursive: false });
      vscode.window.showInformationMessage(`Deleted report "${fileName}".`);
    } catch (error) {
      vscode.window.showErrorMessage(`Failed to delete report "${fileName}": ${String(error)}`);
    }

    await this.render();
  }

  private async render(): Promise<void> {
    if (!this.view) {
      return;
    }

    const currentView = this.view;
    const webview = currentView.webview;
    const nonce = this.getNonce();

    const counts = this.getRiskCounts(this.scanResults);
    const total = this.scanResults.length;

    const config = vscode.workspace.getConfiguration('securityAuditor');
    const allowList = config.get<string[]>('allowedExtensions') || [];
    const blockList = config.get<string[]>('blockedExtensions') || [];

    const configuredHistoryFolders = this.getConfiguredHistoryFolders();
    const reportHistory = await this.getReportHistory(configuredHistoryFolders);

    if (!this.view || this.view !== currentView) {
      return;
    }

    const historyHtml = this.renderReportHistory(reportHistory);
    const lastScanLabel = this.getLastScanLabel();
    const logoUri = webview.asWebviewUri(vscode.Uri.joinPath(this.context.extensionUri, 'media', 'Beylim SVG logo.png'));
    webview.html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src ${webview.cspSource} 'unsafe-inline'; script-src 'nonce-${nonce}'; img-src ${webview.cspSource};">
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Security Dashboard</title>
  <style>
    :root {
      --bg-surface: var(--vscode-editorWidget-background);
      --bg-surface-soft: color-mix(in srgb, var(--vscode-editorWidget-background) 84%, var(--vscode-sideBar-background));
      --border: var(--vscode-panel-border);
      --text-main: var(--vscode-foreground);
      --text-subtle: var(--vscode-descriptionForeground, var(--vscode-foreground));
      --accent-a: #1f83d6;
      --accent-b: #00a86b;
      --critical: #c93a3a;
      --high: #d97a1a;
      --medium: #b7a120;
      --danger: #c74848;
      --shadow: 0 12px 26px rgba(0, 0, 0, 0.18);
      --radius-lg: 14px;
      --radius-md: 10px;
      --radius-sm: 8px;
    }

    * {
      box-sizing: border-box;
    }

    body {
      font-family: 'Segoe UI Variable Text', 'Trebuchet MS', 'Verdana', sans-serif;
      color: var(--text-main);
      background:
        radial-gradient(120% 90% at -15% -20%, rgba(31, 131, 214, 0.20), transparent 68%),
        radial-gradient(120% 90% at 110% -10%, rgba(0, 168, 107, 0.16), transparent 62%),
        linear-gradient(170deg, var(--vscode-sideBar-background), var(--vscode-editorWidget-background));
      padding: 10px;
      margin: 0;
    }

    .dashboard-shell {
      display: flex;
      flex-direction: column;
      gap: 12px;
    }

    .hidden {
      display: none !important;
    }

    .reveal {
      opacity: 0;
      transform: translateY(8px);
      animation: rise 420ms ease forwards;
      animation-delay: var(--delay, 0ms);
    }

    @keyframes rise {
      from {
        opacity: 0;
        transform: translateY(8px);
      }
      to {
        opacity: 1;
        transform: translateY(0);
      }
    }

    .hero,
    .panel {
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      background: linear-gradient(160deg, var(--bg-surface), var(--bg-surface-soft));
      box-shadow: var(--shadow);
      overflow: hidden;
    }

    .hero {
      padding: 14px;
      position: relative;
      text-align: center;
    }

    .hero-logo {
      display: block;
      width: 64px;
      height: 64px;
      margin: 0 auto 10px;
      border-radius: 14px;
      object-fit: contain;
    }

    .hero::after {
      content: '';
      position: absolute;
      inset: 0;
      background: linear-gradient(120deg, rgba(31, 131, 214, 0.18), rgba(0, 168, 107, 0.08) 55%, transparent 72%);
      pointer-events: none;
    }

    .hero > * {
      position: relative;
      z-index: 1;
    }

    .eyebrow {
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--text-subtle);
      margin-bottom: 6px;
      font-weight: 700;
    }

    h1 {
      margin: 0;
      line-height: 1.2;
      font-size: 20px;
      font-family: 'Bahnschrift', 'Segoe UI Semibold', 'Trebuchet MS', sans-serif;
      letter-spacing: 0.02em;
    }

    .hero-copy {
      margin-top: 8px;
      font-size: 12px;
      line-height: 1.5;
      color: var(--text-subtle);
      max-width: 62ch;
    }

    .hero-badges {
      margin-top: 10px;
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }

    .badge {
      border-radius: 999px;
      border: 1px solid color-mix(in srgb, var(--border) 70%, transparent);
      background: color-mix(in srgb, var(--bg-surface) 70%, var(--vscode-sideBar-background));
      font-size: 11px;
      padding: 4px 8px;
      color: var(--text-subtle);
      white-space: nowrap;
    }

    .panel {
      padding: 12px;
      position: relative;
      isolation: isolate;
    }

    .panel::before {
      content: '';
      position: absolute;
      left: 0;
      top: 0;
      width: 100%;
      height: 2px;
      background: linear-gradient(90deg, rgba(31, 131, 214, 0.75), rgba(0, 168, 107, 0.5), transparent 82%);
      pointer-events: none;
    }

    .panel-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      margin-bottom: 8px;
    }

    .panel-title {
      margin: 0;
      font-size: 13px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      font-family: 'Bahnschrift', 'Segoe UI Semibold', 'Trebuchet MS', sans-serif;
    }

    .section-title {
      margin: 10px 0 6px;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      color: var(--text-subtle);
    }

    .stats-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 8px;
    }

    .card {
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      padding: 10px;
      background: linear-gradient(160deg, color-mix(in srgb, var(--bg-surface) 88%, transparent), color-mix(in srgb, var(--bg-surface-soft) 84%, transparent));
      min-height: 76px;
      display: flex;
      flex-direction: column;
      justify-content: center;
    }

    .label {
      font-size: 11px;
      color: var(--text-subtle);
      text-transform: uppercase;
      letter-spacing: 0.05em;
      font-weight: 700;
    }

    .value {
      font-size: 24px;
      font-weight: 800;
      margin-top: 3px;
      line-height: 1.1;
      font-family: 'Bahnschrift', 'Segoe UI Semibold', 'Trebuchet MS', sans-serif;
    }

    .value-critical {
      color: var(--critical);
    }

    .value-high {
      color: var(--high);
    }

    .value-medium {
      color: var(--medium);
    }

    .actions {
      display: flex;
      flex-direction: column;
      gap: 6px;
    }

    .settings-note {
      margin-top: 8px;
      border: 1px dashed color-mix(in srgb, var(--border) 80%, transparent);
      border-radius: var(--radius-sm);
      padding: 7px 8px;
      font-size: 11px;
      color: var(--text-subtle);
      line-height: 1.35;
      background: color-mix(in srgb, var(--bg-surface) 92%, transparent);
    }

    .dropdown-row {
      display: flex;
      flex-direction: column;
      gap: 6px;
    }

    .report-panel-copy {
      margin-top: 2px;
      font-size: 12px;
      color: var(--text-subtle);
      line-height: 1.45;
    }

    .reports-studio {
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      background: linear-gradient(155deg, color-mix(in srgb, var(--bg-surface) 94%, transparent), color-mix(in srgb, var(--bg-surface-soft) 86%, transparent));
      padding: 10px;
      margin-top: 6px;
      display: flex;
      flex-direction: column;
      gap: 8px;
    }

    .report-type-grid {
      display: grid;
      grid-template-columns: 1fr;
      gap: 7px;
    }

    .report-type-card {
      display: block;
      cursor: pointer;
    }

    .report-type-input {
      position: absolute;
      opacity: 0;
      pointer-events: none;
    }

    .report-type-content {
      display: block;
      border: 1px solid color-mix(in srgb, var(--border) 82%, transparent);
      border-radius: var(--radius-sm);
      background: color-mix(in srgb, var(--bg-surface) 90%, transparent);
      padding: 8px;
      transition: border-color 120ms ease, background 120ms ease, transform 120ms ease;
    }

    .report-type-input:checked + .report-type-content {
      border-color: color-mix(in srgb, var(--accent-a) 72%, white 6%);
      background: linear-gradient(120deg, color-mix(in srgb, var(--accent-a) 14%, transparent), color-mix(in srgb, var(--accent-b) 12%, transparent));
    }

    .report-type-card:hover .report-type-content {
      transform: translateY(-1px);
      background: linear-gradient(120deg, color-mix(in srgb, var(--bg-surface-soft) 82%, transparent), color-mix(in srgb, var(--accent-a) 10%, transparent));
    }

    .report-type-title {
      display: block;
      font-size: 12px;
      font-weight: 700;
      line-height: 1.3;
      letter-spacing: 0.01em;
    }

    .report-type-copy {
      display: block;
      margin-top: 2px;
      font-size: 11px;
      line-height: 1.35;
      color: var(--text-subtle);
    }

    .report-export-hint {
      font-size: 11px;
      color: var(--text-subtle);
      line-height: 1.35;
      border: 1px dashed color-mix(in srgb, var(--border) 80%, transparent);
      border-radius: var(--radius-sm);
      padding: 6px 8px;
      background: color-mix(in srgb, var(--bg-surface) 92%, transparent);
    }

    .report-toolbar {
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      padding: 8px;
      background: linear-gradient(155deg, color-mix(in srgb, var(--bg-surface) 94%, transparent), color-mix(in srgb, var(--bg-surface-soft) 85%, transparent));
      margin-top: 8px;
      display: flex;
      flex-direction: column;
      gap: 6px;
    }

    .toolbar-selects {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 6px;
    }

    .search-input {
      width: 100%;
      border: 1px solid var(--vscode-input-border, transparent);
      background: var(--vscode-input-background);
      color: var(--vscode-input-foreground);
      border-radius: var(--radius-sm);
      padding: 8px;
      outline: none;
      font-family: 'Segoe UI Variable Text', 'Trebuchet MS', 'Verdana', sans-serif;
      font-size: 12px;
    }

    .search-input:focus {
      border-color: var(--vscode-focusBorder);
    }

    .history-list {
      display: flex;
      flex-direction: column;
      gap: 7px;
      margin-top: 8px;
    }

    .report-item {
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      background: linear-gradient(150deg, color-mix(in srgb, var(--bg-surface) 90%, var(--vscode-sideBar-background)), color-mix(in srgb, var(--bg-surface-soft) 86%, transparent));
      padding: 8px;
      display: flex;
      flex-direction: column;
      gap: 8px;
      box-shadow: 0 8px 16px rgba(0, 0, 0, 0.11);
    }

    .report-title {
      font-size: 12px;
      font-weight: 700;
      line-height: 1.3;
      overflow-wrap: anywhere;
    }

    .report-meta,
    .report-meta-row,
    .report-path,
    .report-filter-summary {
      font-size: 11px;
      color: var(--text-subtle);
      line-height: 1.35;
      overflow-wrap: anywhere;
    }

    .report-meta-row {
      margin-top: 5px;
      display: flex;
      flex-wrap: wrap;
      gap: 5px;
    }

    .meta-pill {
      display: inline-flex;
      align-items: center;
      border: 1px solid color-mix(in srgb, var(--border) 80%, transparent);
      border-radius: 999px;
      padding: 2px 7px;
      background: color-mix(in srgb, var(--bg-surface) 92%, transparent);
      white-space: nowrap;
    }

    .report-path {
      font-family: 'Cascadia Mono', 'Consolas', 'Courier New', monospace;
      opacity: 0.95;
    }

    .report-filter-summary {
      margin-top: 6px;
    }

    .report-actions {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }

    .empty-state {
      border: 1px dashed var(--border);
      border-radius: var(--radius-sm);
      padding: 10px;
      font-size: 12px;
      color: var(--text-subtle);
      background: color-mix(in srgb, var(--bg-surface-soft) 90%, transparent);
      line-height: 1.5;
      margin-top: 8px;
    }

    select {
      width: 100%;
      border: 1px solid var(--vscode-input-border, transparent);
      background: var(--vscode-dropdown-background);
      color: var(--vscode-dropdown-foreground);
      border-radius: var(--radius-sm);
      padding: 8px;
      outline: none;
      font-family: 'Segoe UI Variable Text', 'Trebuchet MS', 'Verdana', sans-serif;
      font-size: 12px;
    }

    select:focus {
      border-color: var(--vscode-focusBorder);
    }

    button {
      width: 100%;
      border: 1px solid var(--vscode-button-border, transparent);
      background: var(--vscode-button-secondaryBackground);
      color: var(--vscode-button-secondaryForeground);
      border-radius: var(--radius-sm);
      padding: 8px 9px;
      cursor: pointer;
      text-align: left;
      font-family: 'Segoe UI Variable Text', 'Trebuchet MS', 'Verdana', sans-serif;
      font-size: 12px;
      transition: transform 120ms ease, background 120ms ease;
    }

    button:active {
      transform: translateY(1px);
    }

    button.primary {
      border-color: transparent;
      color: #ffffff;
      background: linear-gradient(100deg, var(--accent-a), var(--accent-b));
    }

    button.mini {
      width: auto;
      min-width: 66px;
      padding: 5px 8px;
      font-size: 11px;
      text-align: center;
      background: var(--vscode-button-secondaryBackground);
      color: var(--vscode-button-secondaryForeground);
      border-color: var(--border);
    }

    button.mini.danger {
      color: #fff;
      border-color: transparent;
      background: linear-gradient(110deg, var(--danger), color-mix(in srgb, var(--danger) 78%, black));
    }

    button.mini.flat {
      background: color-mix(in srgb, var(--bg-surface) 60%, transparent);
    }

    button:hover {
      background: var(--vscode-button-secondaryHoverBackground);
    }

    button.primary:hover {
      background: linear-gradient(100deg, color-mix(in srgb, var(--accent-a) 85%, white), color-mix(in srgb, var(--accent-b) 85%, white));
    }

    button.mini.danger:hover {
      background: linear-gradient(110deg, color-mix(in srgb, var(--danger) 85%, white), color-mix(in srgb, var(--danger) 75%, black));
    }

    @media (max-width: 380px) {
      .stats-grid,
      .toolbar-selects {
        grid-template-columns: 1fr;
      }
      .report-actions {
        flex-direction: column;
      }
      button.mini {
        width: 100%;
      }
    }

    @media (min-width: 680px) {
      .report-type-grid {
        grid-template-columns: 1fr 1fr;
      }
    }
  </style>
</head>
<body>
  <div class="dashboard-shell">
    <section class="hero reveal" style="--delay: 0ms;">
      <img class="hero-logo" src="${logoUri}" alt="BEYLIM Logo" />
      <div class="eyebrow">Security Operations Console</div>
      <h1>BEYLIM VSC Scanner</h1>
      <div class="hero-copy">
        Audit extension risk, enforce policy, and produce evidence-ready reports without leaving the sidebar.
      </div>
      <div class="hero-badges">
        <span class="badge">Last scan: ${this.escapeHtml(lastScanLabel)}</span>
        <span class="badge">Saved reports: ${reportHistory.length}</span>
        <span class="badge">History folders: ${configuredHistoryFolders.length}</span>
      </div>
    </section>

    <section class="panel reveal" style="--delay: 40ms;">
      <div class="panel-header">
        <div class="panel-title">Risk Snapshot</div>
      </div>
      <div class="stats-grid">
        <div class="card"><div class="label">Scanned</div><div class="value">${total}</div></div>
        <div class="card"><div class="label">Critical Ext</div><div class="value value-critical">${counts.critical}</div></div>
        <div class="card"><div class="label">High Ext</div><div class="value value-high">${counts.high}</div></div>
        <div class="card"><div class="label">Medium Ext</div><div class="value value-medium">${counts.medium}</div></div>
        <div class="card"><div class="label">Allowlist</div><div class="value">${allowList.length}</div></div>
        <div class="card"><div class="label">Blocklist</div><div class="value">${blockList.length}</div></div>
      </div>
    </section>

    <section class="panel reveal" style="--delay: 80ms;">
      <div class="panel-header">
        <div class="panel-title">Dashboard Actions</div>
      </div>
      <div class="actions">
        <button id="toggleReportsPanelButton" class="primary">Reports</button>
        <button class="primary" data-command="vscode-security-auditor.scanAllExtensions">Scan All Extensions</button>
        <button data-command="vscode-security-auditor.scanExtension">Scan Specific Extension</button>
        <button data-command="vscode-security-auditor.showReport">View Report (All Extensions)</button>
        <button data-command="vscode-security-auditor.showExtensionReport">View Report (Specific Extension)</button>
        <button data-command="vscode-security-auditor.showTrendView">Show Trend View</button>
      </div>
    </section>

    <section id="reportsCenterPanel" class="panel reveal hidden" style="--delay: 120ms;">
      <div class="panel-header">
        <div class="panel-title">Reports Center</div>
        <button class="mini flat" data-action="refreshReports">Refresh History</button>
      </div>
      <div class="report-panel-copy">
        Choose your output type, generate polished exports, and manage past report files in one place.
      </div>

      <div class="section-title">Download Report Type</div>
      <div class="reports-studio">
        <div class="report-type-grid">
          <label class="report-type-card">
            <input class="report-type-input" type="radio" name="reportExportType" value="json" checked />
            <span class="report-type-content">
              <span class="report-type-title">Security Report (JSON)</span>
              <span class="report-type-copy">Best for automation pipelines, integrations, and scripting.</span>
            </span>
          </label>
          <label class="report-type-card">
            <input class="report-type-input" type="radio" name="reportExportType" value="markdown" />
            <span class="report-type-content">
              <span class="report-type-title">Security Report (Markdown)</span>
              <span class="report-type-copy">Readable format for tickets, wiki pages, and pull requests.</span>
            </span>
          </label>
          <label class="report-type-card">
            <input class="report-type-input" type="radio" name="reportExportType" value="html" />
            <span class="report-type-content">
              <span class="report-type-title">Security Report (HTML)</span>
              <span class="report-type-copy">Visual layout similar to the security report panel for sharing.</span>
            </span>
          </label>
          <label class="report-type-card">
            <input class="report-type-input" type="radio" name="reportExportType" value="executive" />
            <span class="report-type-content">
              <span class="report-type-title">Executive View (HTML)</span>
              <span class="report-type-copy">Simple one-page visual summary for leadership and quick readouts.</span>
            </span>
          </label>
          <label class="report-type-card">
            <input class="report-type-input" type="radio" name="reportExportType" value="executive-markdown" />
            <span class="report-type-content">
              <span class="report-type-title">Executive View (Markdown)</span>
              <span class="report-type-copy">Text-first format for wiki pages and pull-request discussions.</span>
            </span>
          </label>
          <label class="report-type-card">
            <input class="report-type-input" type="radio" name="reportExportType" value="extension-html" />
            <span class="report-type-content">
              <span class="report-type-title">Individual Extension Breakdown (HTML)</span>
              <span class="report-type-copy">Pick one extension and export a detailed, easy-to-read risk breakdown.</span>
            </span>
          </label>
        </div>
        <div id="reportExportHint" class="report-export-hint"></div>
        <button id="downloadSelectedReport" class="primary">Download Selected Report</button>
      </div>

      <div class="section-title">Past Reports</div>
      <div class="report-panel-copy">
        Additional external folders come from <code>securityAuditor.reportHistoryFolders</code> in Settings.
      </div>
      <div class="report-toolbar">
        <input id="reportSearch" class="search-input" type="text" placeholder="Search reports by name, date, folder, or format" />
        <div class="toolbar-selects">
          <select id="reportTypeFilter">
            <option value="all">All Formats</option>
            <option value="json">JSON</option>
            <option value="markdown">Markdown</option>
            <option value="html">HTML</option>
            <option value="executive">Executive View</option>
            <option value="extension">Extension Breakdown</option>
          </select>
          <select id="reportSort">
            <option value="newest">Sort: Newest First</option>
            <option value="oldest">Sort: Oldest First</option>
            <option value="name-asc">Sort: Name A-Z</option>
            <option value="name-desc">Sort: Name Z-A</option>
          </select>
        </div>
      </div>
      <div id="reportFilterSummary" class="report-filter-summary"></div>
      <div id="reportNoMatches" class="empty-state hidden">No reports match the current search and filters.</div>
      <div id="historyList" class="history-list">
        ${historyHtml}
      </div>
    </section>

    <section class="panel reveal" style="--delay: 160ms;">
      <div class="panel-header">
        <div class="panel-title">Security Settings</div>
      </div>
      <div class="actions">
        <button class="primary" data-command="vscode-security-auditor.openSettings">Open Security Settings</button>
        <button data-command="vscode-security-auditor.manageAllowList">Manage Allowlist</button>
        <button data-command="vscode-security-auditor.manageBlockList">Manage Blocklist</button>
        <button data-command="vscode-security-auditor.suppressFinding">Suppress Finding (Timed)</button>
        <button data-command="vscode-security-auditor.verifySettings">Verify Settings Effectiveness</button>
      </div>
      <div class="settings-note">
        Configure all security options in Open Security Settings (monitoring, scanning behavior, thresholds, trust sensitivity, policy lists, and report folders).
      </div>
    </section>

    <section class="panel reveal" style="--delay: 200ms;">
      <div class="panel-header">
        <div class="panel-title">All Dashboard Actions</div>
      </div>
      <div class="dropdown-row">
        <select id="dashboardActionSelect">
          <option value="">Select an action...</option>
          <option value="vscode-security-auditor.scanAllExtensions">Scan All Extensions</option>
          <option value="vscode-security-auditor.scanExtension">Scan Specific Extension</option>
          <option value="vscode-security-auditor.showReport">Show Security Report</option>
          <option value="vscode-security-auditor.showExecutiveView">Show Executive View (HTML)</option>
          <option value="vscode-security-auditor.showExtensionReport">Show Extension Breakdown (HTML)</option>
          <option value="vscode-security-auditor.exportReport">Export Report</option>
          <option value="vscode-security-auditor.exportExecutiveView">Export Executive View</option>
          <option value="vscode-security-auditor.exportExtensionReport">Export Extension Breakdown (HTML)</option>
          <option value="vscode-security-auditor.refreshExtensions">Refresh Extension List</option>
          <option value="vscode-security-auditor.viewExtensionDetails">View Extension Details</option>
          <option value="vscode-security-auditor.allowExtension">Allow Extension</option>
          <option value="vscode-security-auditor.blockExtension">Block Extension</option>
          <option value="vscode-security-auditor.manageAllowList">Manage Allowlist</option>
          <option value="vscode-security-auditor.manageBlockList">Manage Blocklist</option>
          <option value="vscode-security-auditor.suppressFinding">Suppress Finding (Timed)</option>
          <option value="vscode-security-auditor.showTrendView">Show Trend View</option>
          <option value="vscode-security-auditor.verifySettings">Verify Settings Effectiveness</option>
          <optgroup label="How It Works">
            <option value="vscode-security-auditor.explainScanModel">How Scanning Works (Logic + Accuracy)</option>
            <option value="vscode-security-auditor.openAbout">About BEYLIM</option>
          </optgroup>
        </select>
        <button id="runDashboardAction">Run Selected Action</button>
      </div>
    </section>

    <section class="panel reveal" style="--delay: 240ms;">
      <div class="panel-header">
        <div class="panel-title">How It Works</div>
      </div>
      <div class="report-panel-copy">
        Open the scanner logic explainer to see how findings are produced, why results are reproducible, and how you can independently verify CVE evidence.
      </div>
      <div class="actions">
        <button class="primary" data-command="vscode-security-auditor.explainScanModel">How Scanning Works</button>
        <button data-command="vscode-security-auditor.openAbout">About BEYLIM</button>
      </div>
    </section>
  </div>

  <script nonce="${nonce}">
    const vscodeApi = acquireVsCodeApi();

    document.querySelectorAll('button[data-command]').forEach((button) => {
      button.addEventListener('click', () => {
        const command = button.getAttribute('data-command');
        const argsRaw = button.getAttribute('data-args');
        let args = [];

        if (argsRaw) {
          try {
            const parsed = JSON.parse(argsRaw);
            if (Array.isArray(parsed)) {
              args = parsed;
            }
          } catch {
            args = [];
          }
        }

        vscodeApi.postMessage({ command, args });
      });
    });

    document.querySelectorAll('button[data-action]').forEach((button) => {
      button.addEventListener('click', () => {
        const action = button.getAttribute('data-action');
        const reportPath = button.getAttribute('data-path');

        if (action) {
          vscodeApi.postMessage({ action, path: reportPath || undefined });
        }
      });
    });

    const actionSelect = document.getElementById('dashboardActionSelect');
    const runActionButton = document.getElementById('runDashboardAction');

    if (runActionButton && actionSelect) {
      runActionButton.addEventListener('click', () => {
        const command = actionSelect.value;
        if (command) {
          vscodeApi.postMessage({ command });
        }
      });
    }

    const reportSearchInput = document.getElementById('reportSearch');
    const reportTypeFilter = document.getElementById('reportTypeFilter');
    const reportSort = document.getElementById('reportSort');
    const reportFilterSummary = document.getElementById('reportFilterSummary');
    const reportNoMatches = document.getElementById('reportNoMatches');
    const historyList = document.getElementById('historyList');
    const toggleReportsPanelButton = document.getElementById('toggleReportsPanelButton');
    const reportsCenterPanel = document.getElementById('reportsCenterPanel');
    const reportExportHint = document.getElementById('reportExportHint');
    const downloadSelectedReportButton = document.getElementById('downloadSelectedReport');
    const reportTypeInputs = Array.from(document.querySelectorAll('input[name="reportExportType"]'));

    const reportTypeLabels = {
      json: 'Security Report (JSON)',
      markdown: 'Security Report (Markdown)',
      html: 'Security Report (HTML)',
      executive: 'Executive View (HTML)',
      'executive-markdown': 'Executive View (Markdown)',
      'extension-html': 'Individual Extension Breakdown (HTML)'
    };

    const getSelectedReportType = () => {
      const selected = reportTypeInputs.find((input) => input.checked);
      return selected ? selected.value : 'json';
    };

    const updateReportExportHint = () => {
      if (!reportExportHint) {
        return;
      }

      const selectedType = getSelectedReportType();
      const selectedLabel = reportTypeLabels[selectedType] || reportTypeLabels.json;
      reportExportHint.textContent = 'Selected download: ' + selectedLabel;
    };

    if (downloadSelectedReportButton) {
      downloadSelectedReportButton.addEventListener('click', () => {
        const selectedType = getSelectedReportType();

        if (selectedType === 'executive') {
          vscodeApi.postMessage({ command: 'vscode-security-auditor.exportExecutiveView', args: ['html'] });
          return;
        }

        if (selectedType === 'executive-markdown') {
          vscodeApi.postMessage({ command: 'vscode-security-auditor.exportExecutiveView', args: ['markdown'] });
          return;
        }

        if (selectedType === 'extension-html') {
          vscodeApi.postMessage({ command: 'vscode-security-auditor.exportExtensionReport', args: ['html'] });
          return;
        }

        vscodeApi.postMessage({ command: 'vscode-security-auditor.exportReport', args: [selectedType] });
      });
    }

    reportTypeInputs.forEach((input) => {
      input.addEventListener('change', updateReportExportHint);
    });

    updateReportExportHint();

    if (toggleReportsPanelButton && reportsCenterPanel) {
      toggleReportsPanelButton.addEventListener('click', () => {
        const isHidden = reportsCenterPanel.classList.toggle('hidden');
        toggleReportsPanelButton.textContent = isHidden ? 'Reports' : 'Hide Reports';
        if (!isHidden) {
          applyReportFilters();
        }
      });
    }

    const toNumber = (raw) => {
      const parsed = Number(raw);
      return Number.isFinite(parsed) ? parsed : 0;
    };

    const applyReportFilters = () => {
      if (!historyList) {
        return;
      }

      const reportItems = Array.from(historyList.querySelectorAll('[data-report-item="true"]'));
      const searchTerm = (reportSearchInput?.value || '').trim().toLowerCase();
      const selectedType = reportTypeFilter?.value || 'all';
      const sortMode = reportSort?.value || 'newest';

      const visibleItems = [];

      reportItems.forEach((item) => {
        const itemName = (item.getAttribute('data-name') || '').toLowerCase();
        const itemPath = (item.getAttribute('data-path') || '').toLowerCase();
        const itemSource = (item.getAttribute('data-source') || '').toLowerCase();
        const itemTypeLabel = (item.getAttribute('data-type-label') || '').toLowerCase();
        const itemModifiedLabel = (item.getAttribute('data-modified-label') || '').toLowerCase();
        const itemType = item.getAttribute('data-type') || 'other';

        const matchesType = selectedType === 'all' || selectedType === itemType;
        const searchHaystack = itemName + ' ' + itemPath + ' ' + itemSource + ' ' + itemTypeLabel + ' ' + itemModifiedLabel;
        const matchesSearch = searchTerm.length === 0 || searchHaystack.includes(searchTerm);
        const shouldShow = matchesType && matchesSearch;

        item.classList.toggle('hidden', !shouldShow);
        if (shouldShow) {
          visibleItems.push(item);
        }
      });

      visibleItems.sort((left, right) => {
        const leftName = left.getAttribute('data-name') || '';
        const rightName = right.getAttribute('data-name') || '';
        const leftModified = toNumber(left.getAttribute('data-modified'));
        const rightModified = toNumber(right.getAttribute('data-modified'));

        if (sortMode === 'oldest') {
          return leftModified - rightModified;
        }

        if (sortMode === 'name-asc') {
          return leftName.localeCompare(rightName);
        }

        if (sortMode === 'name-desc') {
          return rightName.localeCompare(leftName);
        }

        return rightModified - leftModified;
      });

      visibleItems.forEach((item) => {
        historyList.appendChild(item);
      });

      if (reportFilterSummary) {
        if (reportItems.length === 0) {
          reportFilterSummary.textContent = 'No reports detected yet.';
        } else {
          reportFilterSummary.textContent = 'Showing ' + visibleItems.length + ' of ' + reportItems.length + ' reports';
        }
      }

      if (reportNoMatches) {
        reportNoMatches.classList.toggle('hidden', !(reportItems.length > 0 && visibleItems.length === 0));
      }
    };

    if (reportSearchInput) {
      reportSearchInput.addEventListener('input', applyReportFilters);
    }
    if (reportTypeFilter) {
      reportTypeFilter.addEventListener('change', applyReportFilters);
    }
    if (reportSort) {
      reportSort.addEventListener('change', applyReportFilters);
    }

    applyReportFilters();
  </script>
</body>
</html>`;
  }

  private async getReportHistory(configuredHistoryFolders: string[]): Promise<ReportHistoryItem[]> {
    const workspaceUris = await this.findWorkspaceReportFiles();
    const externalGroups = await Promise.all(
      configuredHistoryFolders.map(folder => this.collectReportFilesFromFolder(folder, 5, 250))
    );
    const storedExports = this.getStoredExportHistoryEntries();

    const reportPathMap = new Map<string, string>();
    const exportedAtMap = new Map<string, number>();
    const trackedExportSet = new Set<string>();

    for (const entry of storedExports) {
      const normalizedPath = path.normalize(entry.path);
      const key = normalizedPath.toLowerCase();
      reportPathMap.set(key, normalizedPath);
      exportedAtMap.set(key, entry.exportedAt);
      trackedExportSet.add(key);
    }

    for (const uri of workspaceUris) {
      reportPathMap.set(path.normalize(uri.fsPath).toLowerCase(), path.normalize(uri.fsPath));
    }

    for (const group of externalGroups) {
      for (const reportPath of group) {
        reportPathMap.set(path.normalize(reportPath).toLowerCase(), path.normalize(reportPath));
      }
    }

    const reports = await Promise.all(
      Array.from(reportPathMap.entries()).map(([reportKey, reportPath]) => this.toReportHistoryItem(
        reportPath,
        configuredHistoryFolders,
        trackedExportSet.has(reportKey),
        exportedAtMap.get(reportKey)
      ))
    );

    const availableReports = reports.filter((item): item is ReportHistoryItem => item !== undefined);
    availableReports.sort((a, b) => b.modifiedAt - a.modifiedAt);
    return availableReports;
  }

  private async findWorkspaceReportFiles(): Promise<vscode.Uri[]> {
    const reportPatterns = [
      '**/security-audit-report-*.json',
      '**/security-audit-report-*.md',
      '**/security-audit-report-*.html',
      '**/security-executive-view-*.md',
      '**/security-executive-view-*.html',
      '**/security-extension-report-*.md',
      '**/security-extension-report-*.html'
    ];

    const excludePattern = '**/{node_modules,.git,.vscode-test,out,dist}/**';
    const uriGroups = await Promise.all(
      reportPatterns.map(pattern => vscode.workspace.findFiles(pattern, excludePattern, 80))
    );

    return uriGroups.flat();
  }

  private async collectReportFilesFromFolder(rootFolder: string, maxDepth: number, maxFiles: number): Promise<string[]> {
    const reports: string[] = [];
    const queue: Array<{ dir: string; depth: number }> = [{ dir: rootFolder, depth: 0 }];

    while (queue.length > 0 && reports.length < maxFiles) {
      const current = queue.shift();
      if (!current) {
        break;
      }

      let entries: fs.Dirent[];
      try {
        entries = await fs.promises.readdir(current.dir, { withFileTypes: true });
      } catch {
        continue;
      }

      for (const entry of entries) {
        if (reports.length >= maxFiles) {
          break;
        }

        const fullPath = path.join(current.dir, entry.name);

        if (entry.isDirectory()) {
          if (current.depth < maxDepth && !this.shouldSkipDirectory(entry.name)) {
            queue.push({ dir: fullPath, depth: current.depth + 1 });
          }
          continue;
        }

        if (entry.isFile() && this.isReportFileName(entry.name)) {
          reports.push(path.normalize(fullPath));
        }
      }
    }

    return reports;
  }

  private shouldSkipDirectory(name: string): boolean {
    const normalized = name.toLowerCase();
    return normalized === 'node_modules'
      || normalized === '.git'
      || normalized === '.vscode-test'
      || normalized === '.vscode'
      || normalized === 'out'
      || normalized === 'dist';
  }

  private isReportFileName(fileName: string): boolean {
    const normalized = fileName.toLowerCase();
    return /^security-audit-report-.*\.(json|md|html)$/.test(normalized)
      || /^security-executive-view-.*\.(md|html)$/.test(normalized)
      || /^security-extension-report-.*\.(md|html)$/.test(normalized);
  }

  private async toReportHistoryItem(
    reportPath: string,
    configuredHistoryFolders: string[],
    includeTrackedExport: boolean,
    exportedAtOverride?: number
  ): Promise<ReportHistoryItem | undefined> {
    const fileName = path.basename(reportPath);
    if (!includeTrackedExport && !this.isReportFileName(fileName)) {
      return undefined;
    }

    const reportUri = vscode.Uri.file(reportPath);

    try {
      const stat = await vscode.workspace.fs.stat(reportUri);
      const typeInfo = this.getReportTypeInfo(fileName, includeTrackedExport);
      const workspaceFolder = vscode.workspace.getWorkspaceFolder(reportUri);
      const modifiedAt = stat.mtime > 0
        ? stat.mtime
        : (typeof exportedAtOverride === 'number' && Number.isFinite(exportedAtOverride) ? exportedAtOverride : Date.now());

      const relativePath = workspaceFolder
        ? vscode.workspace.asRelativePath(reportUri, false)
        : reportPath;

      return {
        fsPath: reportPath,
        relativePath,
        fileName,
        typeLabel: typeInfo.label,
        typeKey: typeInfo.key,
        sourceLabel: this.getSourceLabel(reportPath, configuredHistoryFolders, workspaceFolder),
        modifiedAt,
        modifiedLabel: new Date(modifiedAt).toLocaleString()
      };
    } catch {
      return undefined;
    }
  }

  private getSourceLabel(
    reportPath: string,
    configuredHistoryFolders: string[],
    workspaceFolder: vscode.WorkspaceFolder | undefined
  ): string {
    if (workspaceFolder) {
      return `Workspace (${workspaceFolder.name})`;
    }

    const normalizedPath = path.normalize(reportPath).toLowerCase();
    const matchingFolder = configuredHistoryFolders.find(folder => normalizedPath.startsWith(path.normalize(folder).toLowerCase()));

    if (!matchingFolder) {
      return 'External Folder';
    }

    const folderName = path.basename(matchingFolder) || matchingFolder;
    return `Configured Folder (${folderName})`;
  }

  private getReportTypeInfo(fileName: string, includeTrackedExport: boolean): { label: string; key: ReportTypeKey } {
    const normalizedFileName = fileName.toLowerCase();

    if (normalizedFileName.startsWith('security-executive-view-')) {
      const extension = path.extname(fileName).toLowerCase();
      if (extension === '.html') {
        return { label: 'Executive Summary (HTML)', key: 'executive' };
      }
      return { label: 'Executive Summary (Markdown)', key: 'executive' };
    }

    if (normalizedFileName.startsWith('security-extension-report-')) {
      const extension = path.extname(fileName).toLowerCase();
      if (extension === '.html') {
        return { label: 'Extension Breakdown (HTML)', key: 'extension' };
      }
      return { label: 'Extension Breakdown (Markdown)', key: 'extension' };
    }

    const extension = path.extname(fileName).toLowerCase();
    if (extension === '.json') {
      return { label: 'Security Report (JSON)', key: 'json' };
    }
    if (extension === '.md') {
      return { label: 'Security Report (Markdown)', key: 'markdown' };
    }
    if (extension === '.html') {
      return { label: 'Security Report (HTML)', key: 'html' };
    }

    if (includeTrackedExport) {
      return { label: 'Exported Report', key: 'other' };
    }

    return { label: 'Security Report', key: 'other' };
  }

  private renderReportHistory(reportHistory: ReportHistoryItem[]): string {
    if (reportHistory.length === 0) {
      return '<div class="empty-state">No exported reports were found yet. Export once from Reports Center and it will appear here automatically.</div>';
    }

    return reportHistory.map(report => {
      const safeFsPath = this.escapeHtmlAttribute(report.fsPath);
      const safeName = this.escapeHtml(report.fileName);
      const safeRelativePath = this.escapeHtml(report.relativePath);
      const safeTypeLabel = this.escapeHtml(report.typeLabel);
      const safeModifiedLabel = this.escapeHtml(report.modifiedLabel);
      const safeSourceLabel = this.escapeHtml(report.sourceLabel);

      return `
      <div
        class="report-item"
        data-report-item="true"
        data-name="${this.escapeHtmlAttribute(report.fileName)}"
        data-path="${safeFsPath}"
        data-source="${this.escapeHtmlAttribute(report.sourceLabel)}"
        data-type="${report.typeKey}"
        data-type-label="${this.escapeHtmlAttribute(report.typeLabel)}"
        data-modified="${report.modifiedAt}"
        data-modified-label="${this.escapeHtmlAttribute(report.modifiedLabel)}"
      >
        <div>
          <div class="report-title">${safeName}</div>
          <div class="report-meta-row">
            <span class="meta-pill">${safeTypeLabel}</span>
            <span class="meta-pill">${safeSourceLabel}</span>
            <span class="meta-pill">Updated ${safeModifiedLabel}</span>
          </div>
          <div class="report-path">${safeRelativePath}</div>
        </div>
        <div class="report-actions">
          <button class="mini" data-action="openReport" data-path="${safeFsPath}">Open</button>
          <button class="mini" data-action="revealReport" data-path="${safeFsPath}">Reveal</button>
          <button class="mini" data-action="openReportFolder" data-path="${safeFsPath}">Folder</button>
          <button class="mini" data-action="archiveReport" data-path="${safeFsPath}">Archive</button>
          <button class="mini danger" data-action="deleteReport" data-path="${safeFsPath}">Delete</button>
        </div>
      </div>`;
    }).join('');
  }

  private getStoredExportHistoryEntries(): StoredExportHistoryEntry[] {
    const rawEntries = this.context.globalState.get<unknown[]>(DashboardViewProvider.exportHistoryStorageKey, []);
    if (!Array.isArray(rawEntries)) {
      return [];
    }

    const parsedEntries: StoredExportHistoryEntry[] = [];

    for (const rawEntry of rawEntries) {
      if (typeof rawEntry === 'string') {
        const normalizedPath = path.normalize(rawEntry).trim();
        if (normalizedPath) {
          parsedEntries.push({ path: normalizedPath, exportedAt: 0 });
        }
        continue;
      }

      if (!rawEntry || typeof rawEntry !== 'object') {
        continue;
      }

      const candidatePath = (rawEntry as { path?: unknown }).path;
      const candidateExportedAt = (rawEntry as { exportedAt?: unknown }).exportedAt;

      if (typeof candidatePath !== 'string') {
        continue;
      }

      const normalizedPath = path.normalize(candidatePath).trim();
      if (!normalizedPath) {
        continue;
      }

      const exportedAt = typeof candidateExportedAt === 'number' && Number.isFinite(candidateExportedAt)
        ? candidateExportedAt
        : 0;

      parsedEntries.push({ path: normalizedPath, exportedAt });
    }

    parsedEntries.sort((left, right) => right.exportedAt - left.exportedAt);

    const deduped = new Map<string, StoredExportHistoryEntry>();
    for (const entry of parsedEntries) {
      const key = path.normalize(entry.path).toLowerCase();
      if (!deduped.has(key)) {
        deduped.set(key, entry);
      }
    }

    return Array.from(deduped.values()).slice(0, DashboardViewProvider.maxStoredExports);
  }

  private getConfiguredHistoryFolders(): string[] {
    const config = vscode.workspace.getConfiguration('securityAuditor');
    const configured = config.get<string[]>('reportHistoryFolders') || [];

    const deduped = new Map<string, string>();
    for (const rawFolder of configured) {
      const resolvedFolder = this.resolveConfiguredPath(rawFolder);
      if (!resolvedFolder) {
        continue;
      }

      deduped.set(path.normalize(resolvedFolder).toLowerCase(), path.normalize(resolvedFolder));
    }

    return Array.from(deduped.values());
  }

  private getConfiguredArchiveFolder(): string | undefined {
    const config = vscode.workspace.getConfiguration('securityAuditor');
    const configured = (config.get<string>('reportArchiveFolder') || '').trim();
    if (!configured) {
      return undefined;
    }

    return this.resolveConfiguredPath(configured);
  }

  private resolveConfiguredPath(rawPath: string): string | undefined {
    const trimmed = rawPath.trim();
    if (!trimmed) {
      return undefined;
    }

    let resolved = this.expandEnvironmentVariables(trimmed);

    if (resolved.startsWith('~')) {
      const homeDir = process.env.USERPROFILE || process.env.HOME;
      if (homeDir) {
        resolved = path.join(homeDir, resolved.slice(1));
      }
    }

    if (path.isAbsolute(resolved)) {
      return path.normalize(resolved);
    }

    const workspaceRoot = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
    if (!workspaceRoot) {
      return undefined;
    }

    return path.normalize(path.resolve(workspaceRoot, resolved));
  }

  private expandEnvironmentVariables(rawPath: string): string {
    return rawPath
      .replace(/%([^%]+)%/g, (fullMatch, variableName: string) => process.env[variableName] ?? fullMatch)
      .replace(/\$\{([^}]+)\}/g, (fullMatch, variableName: string) => process.env[variableName] ?? fullMatch)
      .replace(/\$([A-Za-z_][A-Za-z0-9_]*)/g, (fullMatch, variableName: string) => process.env[variableName] ?? fullMatch);
  }

  private async getArchiveDestinationPath(sourcePath: string): Promise<string> {
    const configuredArchiveFolder = this.getConfiguredArchiveFolder();
    const sourceUri = vscode.Uri.file(sourcePath);
    const sourceWorkspaceFolder = vscode.workspace.getWorkspaceFolder(sourceUri);

    const archiveBaseFolder = configuredArchiveFolder
      || (sourceWorkspaceFolder
        ? path.join(sourceWorkspaceFolder.uri.fsPath, 'security-report-archive')
        : path.join(path.dirname(sourcePath), 'archive'));

    const sourceFileName = path.basename(sourcePath);
    const sourceExtension = path.extname(sourceFileName);
    const sourceBaseName = path.basename(sourceFileName, sourceExtension);

    let candidate = path.join(archiveBaseFolder, sourceFileName);
    let suffix = 1;

    while (await this.pathExists(candidate)) {
      candidate = path.join(archiveBaseFolder, `${sourceBaseName}-${suffix}${sourceExtension}`);
      suffix += 1;
    }

    return candidate;
  }

  private async pathExists(targetPath: string): Promise<boolean> {
    try {
      await vscode.workspace.fs.stat(vscode.Uri.file(targetPath));
      return true;
    } catch {
      return false;
    }
  }

  private getLastScanLabel(): string {
    if (this.scanResults.length === 0) {
      return 'No scan results yet';
    }

    let latestScanTimestamp = 0;

    for (const result of this.scanResults) {
      const rawValue = result.extensionInfo.lastScanned;

      if (rawValue instanceof Date) {
        latestScanTimestamp = Math.max(latestScanTimestamp, rawValue.getTime());
      } else if (typeof rawValue === 'string' || typeof rawValue === 'number') {
        const parsedTimestamp = new Date(rawValue).getTime();
        if (Number.isFinite(parsedTimestamp)) {
          latestScanTimestamp = Math.max(latestScanTimestamp, parsedTimestamp);
        }
      }
    }

    if (latestScanTimestamp === 0) {
      return 'Scan completed (timestamp unavailable)';
    }

    return new Date(latestScanTimestamp).toLocaleString();
  }

  private escapeHtml(value: string): string {
    return value
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  private escapeHtmlAttribute(value: string): string {
    return this.escapeHtml(value);
  }

  private getRiskCounts(results: ScanResult[]): { critical: number; high: number; medium: number } {
    return {
      critical: results.filter(r => r.riskLevel === RiskLevel.CRITICAL).length,
      high: results.filter(r => r.riskLevel === RiskLevel.HIGH).length,
      medium: results.filter(r => r.riskLevel === RiskLevel.MEDIUM).length
    };
  }

  private getNonce(): string {
    let text = '';
    const possible = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    for (let i = 0; i < 32; i++) {
      text += possible.charAt(Math.floor(Math.random() * possible.length));
    }
    return text;
  }
}

