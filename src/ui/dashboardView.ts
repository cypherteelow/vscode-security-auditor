import * as vscode from 'vscode';
import { RiskLevel, ScanResult } from '../types';

export class DashboardViewProvider implements vscode.WebviewViewProvider {
  public static readonly viewType = 'securityDashboardView';

  private view?: vscode.WebviewView;
  private scanResults: ScanResult[] = [];

  public resolveWebviewView(webviewView: vscode.WebviewView): void {
    this.view = webviewView;

    webviewView.webview.options = {
      enableScripts: true
    };

    webviewView.webview.onDidReceiveMessage((message: { command?: string }) => {
      if (!message.command) {
        return;
      }

      void vscode.commands.executeCommand(message.command);
    });

    this.render();
  }

  public updateScanResults(results: ScanResult[]): void {
    this.scanResults = results;
    this.render();
  }

  private render(): void {
    if (!this.view) {
      return;
    }

    const webview = this.view.webview;
    const nonce = this.getNonce();

    const counts = this.getRiskCounts(this.scanResults);
    const total = this.scanResults.length;

    const config = vscode.workspace.getConfiguration('securityAuditor');
    const allowList = config.get<string[]>('allowedExtensions') || [];
    const blockList = config.get<string[]>('blockedExtensions') || [];

    webview.html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src ${webview.cspSource} 'unsafe-inline'; script-src 'nonce-${nonce}';">
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Security Dashboard</title>
  <style>
    body {
      font-family: var(--vscode-font-family);
      color: var(--vscode-foreground);
      background: var(--vscode-sideBar-background);
      padding: 8px;
      margin: 0;
    }
    .grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 8px;
      margin-bottom: 10px;
    }
    .intro {
      border: 1px solid var(--vscode-panel-border);
      border-radius: 6px;
      padding: 8px;
      background: var(--vscode-editorWidget-background);
      margin-bottom: 10px;
      font-size: 12px;
      line-height: 1.4;
      opacity: 0.95;
    }
    .card {
      border: 1px solid var(--vscode-panel-border);
      border-radius: 6px;
      padding: 8px;
      background: var(--vscode-editorWidget-background);
    }
    .label {
      font-size: 11px;
      opacity: 0.9;
    }
    .value {
      font-size: 18px;
      font-weight: 600;
      margin-top: 2px;
    }
    .section-title {
      margin: 6px 0;
      font-size: 12px;
      font-weight: 600;
      opacity: 0.95;
    }
    .actions {
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .dropdown-row {
      display: flex;
      flex-direction: column;
      gap: 6px;
      margin-bottom: 8px;
    }
    select {
      width: 100%;
      border: 1px solid var(--vscode-input-border, transparent);
      background: var(--vscode-dropdown-background);
      color: var(--vscode-dropdown-foreground);
      border-radius: 4px;
      padding: 6px 8px;
      outline: none;
    }
    select:focus {
      border-color: var(--vscode-focusBorder);
    }
    button {
      width: 100%;
      border: 1px solid var(--vscode-button-border, transparent);
      background: var(--vscode-button-secondaryBackground);
      color: var(--vscode-button-secondaryForeground);
      border-radius: 4px;
      padding: 6px 8px;
      cursor: pointer;
      text-align: left;
    }
    button.primary {
      background: var(--vscode-button-background);
      color: var(--vscode-button-foreground);
    }
    button:hover {
      background: var(--vscode-button-secondaryHoverBackground);
    }
    button.primary:hover {
      background: var(--vscode-button-hoverBackground);
    }
  </style>
</head>
<body>
  <div class="intro">
    Security Auditor combines vulnerability intelligence, permission risk, and community trust signals to help security teams protect developer environments.
    High/Medium/Low risk levels are driven by finding types such as CVEs, over-privileged permissions, vulnerabilities, and behavioral signals.
  </div>

  <div class="grid">
    <div class="card"><div class="label">Scanned</div><div class="value">${total}</div></div>
    <div class="card"><div class="label">Critical</div><div class="value">${counts.critical}</div></div>
    <div class="card"><div class="label">High</div><div class="value">${counts.high}</div></div>
    <div class="card"><div class="label">Medium</div><div class="value">${counts.medium}</div></div>
    <div class="card"><div class="label">Allowlist</div><div class="value">${allowList.length}</div></div>
    <div class="card"><div class="label">Blocklist</div><div class="value">${blockList.length}</div></div>
  </div>

  <div class="section-title">Quick Actions</div>
  <div class="actions">
    <button class="primary" data-command="vscode-security-auditor.scanAllExtensions">Start Scan</button>
    <button data-command="vscode-security-auditor.showReport">View Report</button>
    <button data-command="vscode-security-auditor.showExecutiveView">View Executive Summary</button>
  </div>

  <div class="section-title">Settings</div>
  <div class="actions">
    <button class="primary" data-command="vscode-security-auditor.openSettings">Open Security Settings</button>
    <button class="primary" data-command="vscode-security-auditor.manageAllowList">Manage Allowlist</button>
    <button class="primary" data-command="vscode-security-auditor.manageBlockList">Manage Blocklist</button>
    <button class="primary" data-command="vscode-security-auditor.verifySettings">Verify Settings Effectiveness</button>
  </div>

  <div class="section-title">All Dashboard Actions</div>
  <div class="dropdown-row">
    <select id="dashboardActionSelect">
      <option value="">Select an action...</option>
      <option value="vscode-security-auditor.scanAllExtensions">Scan All Extensions</option>
      <option value="vscode-security-auditor.scanExtension">Scan Specific Extension</option>
      <option value="vscode-security-auditor.showReport">Show Security Report</option>
      <option value="vscode-security-auditor.showExecutiveView">Show Executive View</option>
      <option value="vscode-security-auditor.exportReport">Export Report</option>
      <option value="vscode-security-auditor.exportExecutiveView">Export Executive View</option>
      <option value="vscode-security-auditor.refreshExtensions">Refresh Extension List</option>
      <option value="vscode-security-auditor.viewExtensionDetails">View Extension Details</option>
      <option value="vscode-security-auditor.allowExtension">Allow Extension</option>
      <option value="vscode-security-auditor.blockExtension">Block Extension</option>
      <option value="vscode-security-auditor.manageAllowList">Manage Allowlist</option>
      <option value="vscode-security-auditor.manageBlockList">Manage Blocklist</option>
      <option value="vscode-security-auditor.explainScanModel">How Scanning Works</option>
      <option value="vscode-security-auditor.openSettings">Open Security Settings</option>
      <option value="vscode-security-auditor.verifySettings">Verify Settings Effectiveness</option>
    </select>
    <button id="runDashboardAction">Run Selected Action</button>
  </div>

  <script nonce="${nonce}">
    const vscodeApi = acquireVsCodeApi();
    document.querySelectorAll('button[data-command]').forEach((button) => {
      button.addEventListener('click', () => {
        const command = button.getAttribute('data-command');
        vscodeApi.postMessage({ command });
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
  </script>
</body>
</html>`;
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