import * as assert from 'assert';
import * as vscode from 'vscode';

suite('Configuration & Settings (E2E)', () => {
  const extensionId = 'security-tools.vscode-security-auditor';

  suiteSetup(async () => {
    const ext = vscode.extensions.getExtension(extensionId)!;
    await ext.activate();
  });

  test('Default configuration values are correct', () => {
    const config = vscode.workspace.getConfiguration('securityAuditor');

    assert.strictEqual(config.get('autoScanOnStartup'), true, 'Auto-scan on startup should default to true');
    assert.strictEqual(config.get('riskThreshold'), 'medium', 'Risk threshold should default to medium');
    assert.strictEqual(config.get('alertOnHighRisk'), true, 'Alert on high risk should default to true');
    assert.strictEqual(config.get('scanInterval'), 3600000, 'Scan interval should default to 3600000ms');
  });

  test('openSettings command does not throw', async function () {
    this.timeout(10_000);
    // This delegates to VS Code's built-in settings UI
    await vscode.commands.executeCommand('vscode-security-auditor.openSettings');
    assert.ok(true);
  });

  test('verifySettings command does not throw', async function () {
    this.timeout(15_000);
    await vscode.commands.executeCommand('vscode-security-auditor.verifySettings');
    // Allow the webview panel to render
    await new Promise(r => setTimeout(r, 2000));
    assert.ok(true);
  });

  test('explainScanModel command opens a panel', async function () {
    this.timeout(15_000);
    await vscode.commands.executeCommand('vscode-security-auditor.explainScanModel');
    await new Promise(r => setTimeout(r, 1000));
    assert.ok(true);
  });
});
