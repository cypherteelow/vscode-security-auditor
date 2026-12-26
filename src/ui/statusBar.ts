import * as vscode from 'vscode';
import { RiskLevel, ScanResult } from '../types';

export class ScannerStatusBar implements vscode.Disposable {
  private readonly item: vscode.StatusBarItem;

  constructor() {
    this.item = vscode.window.createStatusBarItem('beylim.scanner', vscode.StatusBarAlignment.Left, 50);
    this.item.name = 'BEYLIM VSC Scanner';
    this.item.command = 'vscode-security-auditor.openDashboard';
    this.setIdle();
    this.item.show();
  }

  public setScanning(done: number, total: number, label?: string): void {
    this.item.text = `$(sync~spin) BEYLIM ${done}/${total}`;
    this.item.tooltip = label ? `Scanning ${label}` : 'Scanning extensions…';
    this.item.backgroundColor = undefined;
  }

  public setResults(results: ScanResult[], scannedAt?: Date): void {
    const critical = results.filter(r => r.riskLevel === RiskLevel.CRITICAL).length;
    const high = results.filter(r => r.riskLevel === RiskLevel.HIGH).length;
    const medium = results.filter(r => r.riskLevel === RiskLevel.MEDIUM).length;

    if (critical > 0) {
      this.item.text = `$(shield) BEYLIM: ${critical} critical`;
      this.item.backgroundColor = new vscode.ThemeColor('statusBarItem.errorBackground');
    } else if (high > 0) {
      this.item.text = `$(shield) BEYLIM: ${high} high`;
      this.item.backgroundColor = new vscode.ThemeColor('statusBarItem.warningBackground');
    } else if (medium > 0) {
      this.item.text = `$(shield) BEYLIM: ${medium} medium`;
      this.item.backgroundColor = undefined;
    } else {
      this.item.text = `$(shield) BEYLIM: ${results.length} clean`;
      this.item.backgroundColor = undefined;
    }

    const md = new vscode.MarkdownString();
    md.appendMarkdown(`**BEYLIM VSC Scanner**\n\n`);
    md.appendMarkdown(`${results.length} extensions · ${critical} critical · ${high} high · ${medium} medium\n\n`);
    if (scannedAt) {
      md.appendMarkdown(`Last scan ${scannedAt.toLocaleString()}\n\n`);
    }
    md.appendMarkdown('Click to open the dashboard.');
    this.item.tooltip = md;
  }

  public setIdle(): void {
    this.item.text = '$(shield) BEYLIM';
    this.item.tooltip = 'BEYLIM VSC Scanner — no scan yet. Click to open the dashboard.';
    this.item.backgroundColor = undefined;
  }

  public dispose(): void {
    this.item.dispose();
  }
}
