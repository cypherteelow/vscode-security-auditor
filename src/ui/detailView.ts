import * as vscode from 'vscode';
import { ScanResult } from '../types';
import { ExtensionReportContext, ReportGeneratorService } from '../services/reportGenerator';
import { escapeHtml } from '../utils/format';
import { htmlDocument } from './webviewTheme';

interface DetailMessage {
  command?: string;
  args?: unknown[];
}

/**
 * Manages one detail panel per extension and renders the shared extension breakdown body in the
 * active VS Code theme with an action toolbar.
 */
export class ExtensionDetailPanels {
  private readonly panels = new Map<string, vscode.WebviewPanel>();

  constructor(private readonly reportGenerator: ReportGeneratorService, private readonly toolVersion: string) {}

  public show(scanResult: ScanResult, context: ExtensionReportContext, options: { isBlocked: boolean; isAllowed: boolean; repositoryUrl?: string }): void {
    const id = scanResult.extensionInfo.id;
    let panel = this.panels.get(id);
    if (!panel) {
      panel = vscode.window.createWebviewPanel(
        'securityAuditor.extensionDetail',
        scanResult.extensionInfo.displayName,
        { viewColumn: vscode.ViewColumn.Active, preserveFocus: false },
        { enableScripts: true, retainContextWhenHidden: true }
      );
      panel.iconPath = new vscode.ThemeIcon('shield');
      panel.onDidDispose(() => this.panels.delete(id));
      panel.webview.onDidReceiveMessage((message: DetailMessage) => {
        if (message.command && message.command.startsWith('vscode-security-auditor.')) {
          void vscode.commands.executeCommand(message.command, ...(Array.isArray(message.args) ? message.args : []));
        }
      });
      this.panels.set(id, panel);
    } else {
      panel.reveal(undefined, false);
    }

    panel.title = `${scanResult.extensionInfo.displayName} — ${scanResult.riskScore}`;
    panel.webview.html = this.render(panel.webview, scanResult, context, options);
  }

  public refresh(scanResult: ScanResult, context: ExtensionReportContext, options: { isBlocked: boolean; isAllowed: boolean; repositoryUrl?: string }): void {
    const panel = this.panels.get(scanResult.extensionInfo.id);
    if (panel) {
      panel.title = `${scanResult.extensionInfo.displayName} — ${scanResult.riskScore}`;
      panel.webview.html = this.render(panel.webview, scanResult, context, options);
    }
  }

  public has(extensionId: string): boolean {
    return this.panels.has(extensionId);
  }

  public disposeAll(): void {
    for (const panel of this.panels.values()) {
      panel.dispose();
    }
    this.panels.clear();
  }

  private render(webview: vscode.Webview, scanResult: ScanResult, context: ExtensionReportContext, options: { isBlocked: boolean; isAllowed: boolean; repositoryUrl?: string }): string {
    const id = scanResult.extensionInfo.id;
    const body = this.reportGenerator.renderExtensionDetailBody(scanResult, context);
    const toolbar = `
<div class="toolbar no-print">
  <button class="btn" data-command="vscode-security-auditor.rescanExtension" data-arg="${escapeHtml(id)}">$(sync) Rescan</button>
  ${options.isBlocked
    ? `<button class="btn secondary" data-command="vscode-security-auditor.unblockExtension" data-arg="${escapeHtml(id)}">Unblock</button>`
    : `<button class="btn secondary" data-command="vscode-security-auditor.blockExtension" data-arg="${escapeHtml(id)}">Block</button>`}
  ${options.isAllowed
    ? `<button class="btn secondary" data-command="vscode-security-auditor.removeFromAllowList" data-arg="${escapeHtml(id)}">Remove from allowlist</button>`
    : `<button class="btn secondary" data-command="vscode-security-auditor.allowExtension" data-arg="${escapeHtml(id)}">Allow</button>`}
  <button class="btn secondary" data-command="vscode-security-auditor.suppressFinding" data-arg="${escapeHtml(id)}">Suppress finding…</button>
  <span class="spacer"></span>
  <button class="btn secondary" data-command="vscode-security-auditor.openMarketplacePage" data-arg="${escapeHtml(id)}">Marketplace</button>
  ${options.repositoryUrl ? `<button class="btn secondary" data-command="vscode-security-auditor.openRepository" data-arg="${escapeHtml(id)}">Repository</button>` : ''}
  <button class="btn secondary" data-command="vscode-security-auditor.openExtensionFolder" data-arg="${escapeHtml(id)}">Folder</button>
  <select id="export" aria-label="Export">
    <option value="">Export…</option>
    <option value="html">HTML report</option>
    <option value="markdown">Markdown</option>
    <option value="json">JSON</option>
  </select>
</div>`;

    const script = `
(function () {
  const vscode = acquireVsCodeApi();
  document.addEventListener('click', function (event) {
    const target = event.target.closest('[data-command]');
    if (!target) { return; }
    const args = target.dataset.arg !== undefined ? [target.dataset.arg] : [];
    vscode.postMessage({ command: target.dataset.command, args: args });
  });
  const select = document.getElementById('export');
  if (select) {
    select.addEventListener('change', function () {
      if (!select.value) { return; }
      vscode.postMessage({ command: 'vscode-security-auditor.exportExtensionReport', args: [${JSON.stringify(id)}, select.value] });
      select.value = '';
    });
  }
})();`;

    return htmlDocument({
      title: `${scanResult.extensionInfo.displayName} — Security Breakdown`,
      body: `<div class="page">${toolbar}${body}</div>`,
      mode: 'webview',
      cspSource: webview.cspSource,
      script,
      extraCss: `
.toolbar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 14px; position: sticky; top: 0; background: var(--bg); padding: 8px 0; z-index: 2; }
.toolbar .spacer { flex: 1; }
.page { padding-top: 8px; }`
    });
  }
}
