import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import * as vscode from 'vscode';
import { RiskLevel, ScanResult, ScanTrendSummary } from '../types';
import { ScannerTelemetrySnapshot } from '../services/staticScanner';
import { escapeHtml, formatRelative, toRiskLabel, toSeverityLabel } from '../utils/format';
import { htmlDocument, riskDonut } from './webviewTheme';

interface DashboardMessage {
  command?: string;
  args?: unknown[];
  action?: 'openReport' | 'revealReport' | 'openReportFolder' | 'archiveReport' | 'deleteReport' | 'refreshReports' | 'viewExtension' | 'exportReport';
  path?: string;
  extensionId?: string;
  format?: string;
}

interface ReportHistoryItem {
  fsPath: string;
  fileName: string;
  typeLabel: string;
  modifiedAt: number;
}

interface StoredExportHistoryEntry {
  path: string;
  exportedAt: number;
}

export interface DashboardState {
  results: ScanResult[];
  telemetry?: ScannerTelemetrySnapshot;
  trend?: ScanTrendSummary;
  lastScanAt?: Date;
  scanning?: { done: number; total: number; label?: string };
  nvdKey: boolean;
  githubToken: boolean;
}

/**
 * Sidebar overview webview: posture ring, counts, extensions needing attention, data-source status,
 * quick actions and past reports.
 */
export class DashboardViewProvider implements vscode.WebviewViewProvider {
  public static readonly viewType = 'securityDashboardView';
  private static readonly exportHistoryStorageKey = 'securityAuditor.exportHistory';
  private static readonly maxStoredExports = 500;

  private view?: vscode.WebviewView;
  private state: DashboardState = { results: [], nvdKey: false, githubToken: false };
  private renderTimer: NodeJS.Timeout | undefined;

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
    webviewView.onDidChangeVisibility(() => {
      if (webviewView.visible) {
        this.scheduleRender();
      }
    });
    this.scheduleRender();
  }

  public update(partial: Partial<DashboardState>): void {
    this.state = { ...this.state, ...partial };
    this.scheduleRender();
  }

  public updateScanResults(results: ScanResult[], telemetry?: ScannerTelemetrySnapshot, trend?: ScanTrendSummary): void {
    this.update({ results, telemetry: telemetry || this.state.telemetry, trend: trend || this.state.trend, lastScanAt: new Date(), scanning: undefined });
  }

  public setScanning(progress: { done: number; total: number; label?: string } | undefined): void {
    this.update({ scanning: progress });
  }

  public refresh(): void {
    this.scheduleRender();
  }

  public async recordExportedReport(filePath: string): Promise<void> {
    const entries = this.getStoredExportHistoryEntries().filter(e => path.normalize(e.path).toLowerCase() !== path.normalize(filePath).toLowerCase());
    entries.unshift({ path: path.normalize(filePath), exportedAt: Date.now() });
    await this.context.globalState.update(DashboardViewProvider.exportHistoryStorageKey, entries.slice(0, DashboardViewProvider.maxStoredExports));
    this.scheduleRender();
  }

  private scheduleRender(): void {
    if (!this.view) {
      return;
    }
    if (this.renderTimer) {
      clearTimeout(this.renderTimer);
    }
    this.renderTimer = setTimeout(() => {
      this.renderTimer = undefined;
      void this.render();
    }, 60);
  }

  // ───────────────────────────────────────────────────────────────────────────

  private async handleMessage(message: DashboardMessage): Promise<void> {
    if (message.command && message.command.startsWith('vscode-security-auditor.')) {
      await vscode.commands.executeCommand(message.command, ...(Array.isArray(message.args) ? message.args : []));
      return;
    }
    switch (message.action) {
      case 'refreshReports':
        await this.render();
        return;
      case 'viewExtension':
        if (message.extensionId) {
          await vscode.commands.executeCommand('vscode-security-auditor.viewExtensionDetails', message.extensionId);
        }
        return;
      case 'exportReport':
        await vscode.commands.executeCommand('vscode-security-auditor.exportReport', message.format);
        return;
      default:
        break;
    }
    if (typeof message.path !== 'string') {
      return;
    }
    switch (message.action) {
      case 'openReport': await this.openReportFile(message.path, false); break;
      case 'revealReport': await this.openReportFile(message.path, true); break;
      case 'openReportFolder': await vscode.commands.executeCommand('revealFileInOS', vscode.Uri.file(message.path)); break;
      case 'archiveReport': await this.archiveReportFile(message.path); break;
      case 'deleteReport': await this.deleteReportFile(message.path); break;
      default: break;
    }
  }

  private async openReportFile(filePath: string, revealInOS: boolean): Promise<void> {
    if (!fs.existsSync(filePath)) {
      vscode.window.showWarningMessage(`Report not found: ${filePath}`);
      await this.render();
      return;
    }
    const uri = vscode.Uri.file(filePath);
    if (revealInOS) {
      await vscode.commands.executeCommand('revealFileInOS', uri);
      return;
    }
    if (/\.html?$/i.test(filePath)) {
      await vscode.env.openExternal(uri);
      return;
    }
    await vscode.window.showTextDocument(uri, { preview: true });
  }

  private async archiveReportFile(filePath: string): Promise<void> {
    if (!fs.existsSync(filePath)) {
      vscode.window.showWarningMessage(`Cannot archive missing report: ${filePath}`);
      return;
    }
    const destination = this.getArchiveDestinationPath(filePath);
    try {
      fs.mkdirSync(path.dirname(destination), { recursive: true });
      fs.renameSync(filePath, destination);
      await this.recordExportedReport(destination);
      vscode.window.setStatusBarMessage(`Archived ${path.basename(filePath)}`, 4000);
    } catch (error) {
      vscode.window.showErrorMessage(`Failed to archive report: ${String(error)}`);
    }
    await this.render();
  }

  private async deleteReportFile(filePath: string): Promise<void> {
    const fileName = path.basename(filePath);
    const choice = await vscode.window.showWarningMessage(`Delete report "${fileName}"? This cannot be undone.`, { modal: true }, 'Delete');
    if (choice !== 'Delete') {
      return;
    }
    try {
      if (fs.existsSync(filePath)) {
        await vscode.workspace.fs.delete(vscode.Uri.file(filePath), { recursive: false, useTrash: true });
      }
      const remaining = this.getStoredExportHistoryEntries().filter(e => path.normalize(e.path).toLowerCase() !== path.normalize(filePath).toLowerCase());
      await this.context.globalState.update(DashboardViewProvider.exportHistoryStorageKey, remaining);
    } catch (error) {
      vscode.window.showErrorMessage(`Failed to delete report "${fileName}": ${String(error)}`);
    }
    await this.render();
  }

  private getArchiveDestinationPath(sourcePath: string): string {
    const configured = (vscode.workspace.getConfiguration('securityAuditor').get<string>('reportArchiveFolder') || 'security-report-archive').trim();
    const workspaceRoot = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
    const base = path.isAbsolute(configured) ? configured : path.join(workspaceRoot || path.dirname(sourcePath), configured);
    const ext = path.extname(sourcePath);
    const name = path.basename(sourcePath, ext);
    let candidate = path.join(base, `${name}${ext}`);
    let suffix = 1;
    while (fs.existsSync(candidate)) {
      candidate = path.join(base, `${name}-${suffix}${ext}`);
      suffix += 1;
    }
    return candidate;
  }

  // ───────────────────────────────────────────────────────────────────────────

  private getStoredExportHistoryEntries(): StoredExportHistoryEntry[] {
    const raw = this.context.globalState.get<unknown[]>(DashboardViewProvider.exportHistoryStorageKey, []);
    if (!Array.isArray(raw)) {
      return [];
    }
    const entries: StoredExportHistoryEntry[] = [];
    for (const item of raw) {
      if (typeof item === 'string') {
        entries.push({ path: path.normalize(item), exportedAt: 0 });
      } else if (item && typeof item === 'object' && typeof (item as { path?: unknown }).path === 'string') {
        const exportedAt = Number((item as { exportedAt?: unknown }).exportedAt);
        entries.push({ path: path.normalize((item as { path: string }).path), exportedAt: Number.isFinite(exportedAt) ? exportedAt : 0 });
      }
    }
    entries.sort((a, b) => b.exportedAt - a.exportedAt);
    const seen = new Set<string>();
    return entries.filter(e => {
      const key = e.path.toLowerCase();
      if (seen.has(key)) { return false; }
      seen.add(key);
      return true;
    });
  }

  private getReportHistory(): ReportHistoryItem[] {
    const items = new Map<string, ReportHistoryItem>();
    const consider = (fsPath: string): void => {
      const fileName = path.basename(fsPath);
      if (!/^security-(?:audit-report|executive-view|extension-report)-.*\.(?:json|md|html|sarif|csv)$/i.test(fileName)) {
        return;
      }
      try {
        const stat = fs.statSync(fsPath);
        if (!stat.isFile()) { return; }
        items.set(fsPath.toLowerCase(), { fsPath, fileName, typeLabel: this.reportTypeLabel(fileName), modifiedAt: stat.mtimeMs });
      } catch {
        // missing file
      }
    };

    for (const entry of this.getStoredExportHistoryEntries()) {
      consider(entry.path);
    }

    const folders: string[] = [];
    const workspaceRoot = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
    if (workspaceRoot) {
      folders.push(workspaceRoot);
    }
    for (const configured of vscode.workspace.getConfiguration('securityAuditor').get<string[]>('reportHistoryFolders') || []) {
      const expanded = configured.replace(/^~(?=$|[\\/])/, os.homedir()).replace(/%([^%]+)%/g, (_, name) => process.env[name] || '');
      folders.push(path.isAbsolute(expanded) ? expanded : path.join(workspaceRoot || os.homedir(), expanded));
    }
    for (const folder of folders) {
      this.walkReports(folder, 0, consider);
    }

    return Array.from(items.values()).sort((a, b) => b.modifiedAt - a.modifiedAt).slice(0, 40);
  }

  private walkReports(folder: string, depth: number, consider: (p: string) => void): void {
    if (depth > 2) { return; }
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(folder, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = path.join(folder, entry.name);
      if (entry.isDirectory()) {
        if (!/^(?:node_modules|\.git|out|dist|\.vscode-test|\.cache)$/.test(entry.name)) {
          this.walkReports(full, depth + 1, consider);
        }
      } else if (entry.isFile()) {
        consider(full);
      }
    }
  }

  private reportTypeLabel(fileName: string): string {
    const lower = fileName.toLowerCase();
    const ext = path.extname(lower).slice(1).toUpperCase();
    if (lower.startsWith('security-executive-view-')) { return `Executive ${ext}`; }
    if (lower.startsWith('security-extension-report-')) { return `Extension ${ext}`; }
    return `Audit ${ext}`;
  }

  // ───────────────────────────────────────────────────────────────────────────

  private async render(): Promise<void> {
    if (!this.view) {
      return;
    }
    const webview = this.view.webview;
    const logoUri = webview.asWebviewUri(vscode.Uri.joinPath(this.context.extensionUri, 'media', 'beylim-scanner-icon.png'));
    const body = this.renderBody(String(logoUri));
    webview.html = htmlDocument({
      title: 'BEYLIM Overview',
      body,
      mode: 'webview',
      cspSource: webview.cspSource,
      extraCss: DASHBOARD_CSS,
      script: DASHBOARD_SCRIPT
    });
  }

  private renderBody(logoUri: string): string {
    const { results, scanning } = this.state;
    const counts = { critical: 0, high: 0, medium: 0, low: 0, safe: 0 } as Record<RiskLevel, number>;
    for (const r of results) { counts[r.riskLevel] += 1; }
    const attention = [...results]
      .filter(r => r.riskLevel === RiskLevel.CRITICAL || r.riskLevel === RiskLevel.HIGH || r.riskLevel === RiskLevel.MEDIUM)
      .sort((a, b) => b.riskScore - a.riskScore)
      .slice(0, 8);

    const posture = counts.critical > 0 ? RiskLevel.CRITICAL : counts.high > 0 ? RiskLevel.HIGH : counts.medium > 0 ? RiskLevel.MEDIUM : counts.low > 0 ? RiskLevel.LOW : RiskLevel.SAFE;
    const headline = results.length === 0
      ? 'No scan yet'
      : counts.critical > 0 ? `${counts.critical} critical — act now`
        : counts.high > 0 ? `${counts.high} high-risk to review`
          : counts.medium > 0 ? `${counts.medium} worth a look`
            : 'Posture is healthy';

    return `
<div class="dash">
  <section class="hero-mini">
    <img src="${logoUri}" alt="" class="logo">
    <div>
      <div class="brand">BEYLIM VSC Scanner</div>
      <div class="muted small">${results.length ? `${results.length} extensions · scanned ${escapeHtml(formatRelative(this.state.lastScanAt))}` : 'Extension security overview'}</div>
    </div>
  </section>

  ${scanning ? `<section class="card tight scanning"><div class="row between"><span>$ Scanning ${scanning.done}/${scanning.total}</span><span class="muted small">${escapeHtml(scanning.label || '')}</span></div><div class="bar safe"><span style="width:${scanning.total ? Math.round((scanning.done / scanning.total) * 100) : 0}%"></span></div></section>` : ''}

  <section class="card posture">
    ${riskDonut(counts as unknown as Record<string, number>, 108)}
    <div class="stack" style="flex:1;min-width:0">
      <span class="badge ${posture}">${toRiskLabel(posture)}</span>
      <div class="headline">${escapeHtml(headline)}</div>
      <div class="legend small">
        <span><i class="dot critical"></i>${counts.critical}</span>
        <span><i class="dot high"></i>${counts.high}</span>
        <span><i class="dot medium"></i>${counts.medium}</span>
        <span><i class="dot low"></i>${counts.low}</span>
        <span><i class="dot safe"></i>${counts.safe}</span>
      </div>
    </div>
  </section>

  <section class="actions">
    <button class="btn" data-command="vscode-security-auditor.scanAllExtensions" ${scanning ? 'disabled' : ''}>${scanning ? 'Scanning…' : results.length ? 'Rescan all' : 'Scan all extensions'}</button>
    <button class="btn secondary" data-command="vscode-security-auditor.showReport" ${results.length ? '' : 'disabled'}>Full report</button>
    <button class="btn secondary" data-command="vscode-security-auditor.showExecutiveView" ${results.length ? '' : 'disabled'}>Executive</button>
    <button class="btn secondary" data-command="vscode-security-auditor.showTrendView">Trend</button>
    <button class="btn secondary" data-command="vscode-security-auditor.openSettings" title="Settings">⚙</button>
  </section>

  <section>
    <h4>Needs attention</h4>
    ${attention.length === 0
      ? `<div class="empty small">${results.length ? 'Nothing above LOW. No action needed.' : 'Run a scan to see which extensions need a look.'}</div>`
      : `<ul class="plain list">${attention.map(r => {
        const d = r.riskBreakdown?.topDriver;
        return `<li class="ext" data-extension="${escapeHtml(r.extensionInfo.id)}" title="${escapeHtml(r.extensionInfo.id)}">
          <span class="badge ${r.riskLevel}">${r.riskScore}</span>
          <span class="name">${escapeHtml(r.extensionInfo.displayName)}<span class="muted small driver">${d && d.impact > 0 ? `${toSeverityLabel(d.severity)} · ${escapeHtml(d.title)}` : ''}</span></span>
        </li>`;
      }).join('')}</ul>`}
  </section>

  ${this.renderTrendMini()}

  <section>
    <h4>Data sources</h4>
    ${this.renderSources()}
  </section>

  <section>
    <div class="row between"><h4 style="margin:0">Past reports</h4><button class="link" data-action="refreshReports">refresh</button></div>
    ${this.renderReports()}
    <div class="row small" style="margin-top:8px">
      <span class="muted">Export:</span>
      <button class="link" data-export="html">HTML</button>
      <button class="link" data-export="markdown">Markdown</button>
      <button class="link" data-export="json">JSON</button>
      <button class="link" data-export="sarif">SARIF</button>
      <button class="link" data-export="csv">CSV</button>
    </div>
  </section>

  <section class="footer-links small">
    <button class="link" data-command="vscode-security-auditor.explainScanModel">How scoring works</button> ·
    <button class="link" data-command="vscode-security-auditor.verifySettings">Verify settings</button> ·
    <button class="link" data-command="vscode-security-auditor.openAbout">About</button>
  </section>
</div>`;
  }

  private renderTrendMini(): string {
    const trend = this.state.trend;
    if (!trend || !trend.hasBaseline) {
      return '';
    }
    const d = trend.riskDistributionDelta;
    const fmt = (n: number): string => (n > 0 ? `+${n}` : String(n));
    const movers = (trend.movers || []).slice(0, 3);
    return `<section>
  <h4>Since last scan</h4>
  <div class="row small" style="gap:10px">
    <span class="tc-critical">${fmt(d.critical)} crit</span><span class="tc-high">${fmt(d.high)} high</span><span class="tc-medium">${fmt(d.medium)} med</span>
    <span class="muted">↑${trend.movedToHigherRisk} ↓${trend.movedToLowerRisk} · ${trend.newlyObserved} new</span>
  </div>
  ${movers.length ? `<ul class="plain small" style="margin-top:4px">${movers.map(m => `<li class="ext" data-extension="${escapeHtml(m.extensionId)}">${escapeHtml(m.displayName || m.extensionId)} <span class="muted">${toRiskLabel(m.from)} ${m.fromScore} → <span class="tc-${m.to}">${toRiskLabel(m.to)} ${m.toScore}</span></span></li>`).join('')}</ul>` : ''}
</section>`;
  }

  private renderSources(): string {
    const t = this.state.telemetry;
    const config = vscode.workspace.getConfiguration('securityAuditor');
    const rows: Array<{ name: string; on: boolean; state: 'ok' | 'warn' | 'off'; detail: string }> = [];
    const liveCve = config.get<boolean>('enableLiveCveChecks', true);
    const nvd = config.get<boolean>('enableNvdCrossCheck', true);
    const mkt = config.get<boolean>('enableOnlineReputation', true);
    const gh = config.get<boolean>('enableGitHubReputation', true);

    rows.push({ name: 'OSV.dev', on: liveCve, state: !liveCve ? 'off' : t && t.intel.osvErrors > 0 && t.intel.osvRequests === 0 ? 'warn' : 'ok', detail: !liveCve ? 'off' : t ? `${t.liveCveFindings} advisories · ${t.intel.osvRequests} req` : 'ready' });
    rows.push({ name: 'NIST NVD + KEV', on: nvd, state: !nvd ? 'off' : t && (t.intel.nvdRateLimited > 0 || t.intel.nvdSkipped > 0) ? 'warn' : 'ok', detail: !nvd ? 'off' : `${t ? `${t.nvdConfirmedFindings} confirmed · ` : ''}${this.state.nvdKey ? 'API key set' : 'no key (slow)'}` });
    rows.push({ name: 'Marketplace', on: mkt, state: !mkt ? 'off' : t && t.intel.marketplaceErrors > 0 && t.intel.marketplaceRequests === 0 ? 'warn' : 'ok', detail: !mkt ? 'off' : t ? `${t.intel.marketplaceRequests + t.intel.marketplaceCacheHits} lookups` : 'ready' });
    rows.push({ name: 'GitHub', on: mkt && gh, state: !(mkt && gh) ? 'off' : t && t.intel.githubRateLimited > 0 ? 'warn' : 'ok', detail: !(mkt && gh) ? 'off' : `${t ? `${t.intel.githubRequests + t.intel.githubCacheHits} lookups · ` : ''}${this.state.githubToken ? 'token set' : 'no token (60/h)'}` });

    return `<ul class="plain sources small">${rows.map(r => `<li><span class="src-${r.state}">${r.state === 'off' ? '○' : '●'}</span> <strong>${escapeHtml(r.name)}</strong> <span class="muted">${escapeHtml(r.detail)}</span></li>`).join('')}</ul>
    ${!this.state.nvdKey || !this.state.githubToken ? `<div class="small muted" style="margin-top:4px">${!this.state.nvdKey ? '<button class="link" data-command="vscode-security-auditor.setNvdApiKey">Add NVD key</button>' : ''}${!this.state.nvdKey && !this.state.githubToken ? ' · ' : ''}${!this.state.githubToken ? '<button class="link" data-command="vscode-security-auditor.setGitHubToken">Add GitHub token</button>' : ''} for faster, more complete lookups.</div>` : ''}`;
  }

  private renderReports(): string {
    const reports = this.getReportHistory();
    if (reports.length === 0) {
      return '<div class="empty small">No exported reports yet. Export one below and it appears here.</div>';
    }
    return `<ul class="plain reports small">${reports.slice(0, 12).map(r => `
      <li>
        <div class="row between" style="gap:6px">
          <span class="rname" title="${escapeHtml(r.fsPath)}"><span class="badge outline">${escapeHtml(r.typeLabel)}</span> ${escapeHtml(r.fileName)}</span>
        </div>
        <div class="row small muted" style="gap:8px">
          <span>${escapeHtml(formatRelative(r.modifiedAt))}</span>
          <button class="link" data-action="openReport" data-path="${escapeHtml(r.fsPath)}">open</button>
          <button class="link" data-action="revealReport" data-path="${escapeHtml(r.fsPath)}">reveal</button>
          <button class="link" data-action="archiveReport" data-path="${escapeHtml(r.fsPath)}">archive</button>
          <button class="link danger" data-action="deleteReport" data-path="${escapeHtml(r.fsPath)}">delete</button>
        </div>
      </li>`).join('')}</ul>`;
  }
}

const DASHBOARD_CSS = `
.dash { padding: 10px 12px 18px; display: flex; flex-direction: column; gap: 12px; }
.hero-mini { display: flex; gap: 10px; align-items: center; }
.hero-mini .logo { width: 34px; height: 34px; border-radius: 8px; object-fit: contain; }
.brand { font-weight: 700; letter-spacing: 0.02em; }
.posture { display: flex; gap: 12px; align-items: center; }
.posture .headline { font-weight: 600; font-size: 1.02em; }
.actions { display: flex; flex-wrap: wrap; gap: 6px; }
.actions .btn { flex: 1 1 auto; justify-content: center; }
.actions .btn[disabled] { opacity: 0.5; cursor: default; }
h4 { margin: 0 0 6px; }
.list li.ext { display: flex; gap: 8px; align-items: flex-start; padding: 5px 6px; border-radius: 6px; cursor: pointer; }
.list li.ext:hover { background: var(--row-alt); }
.list .name { display: flex; flex-direction: column; min-width: 0; }
.list .driver { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 100%; }
.sources li { padding: 2px 0; }
.reports li { padding: 6px 0; border-bottom: 1px solid var(--card-border); }
.reports li:last-child { border-bottom: 0; }
.rname { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
button.link { background: none; border: 0; padding: 0; color: var(--accent); cursor: pointer; font: inherit; font-size: inherit; }
button.link:hover { text-decoration: underline; }
button.link.danger { color: var(--critical); }
.scanning .bar { margin-top: 6px; }
.footer-links { color: var(--muted); }
.src-ok { color: var(--low); } .src-warn { color: var(--high); } .src-off { color: var(--muted); }
`;

const DASHBOARD_SCRIPT = `
(function () {
  const vscode = acquireVsCodeApi();
  document.addEventListener('click', function (event) {
    const target = event.target.closest('[data-command],[data-action],[data-extension],[data-export]');
    if (!target || target.hasAttribute('disabled')) { return; }
    if (target.dataset.command) {
      vscode.postMessage({ command: target.dataset.command });
    } else if (target.dataset.export) {
      vscode.postMessage({ action: 'exportReport', format: target.dataset.export });
    } else if (target.dataset.action) {
      vscode.postMessage({ action: target.dataset.action, path: target.dataset.path });
    } else if (target.dataset.extension) {
      vscode.postMessage({ action: 'viewExtension', extensionId: target.dataset.extension });
    }
  });
})();
`;
