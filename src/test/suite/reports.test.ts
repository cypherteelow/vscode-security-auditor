import * as assert from 'assert';
import * as vscode from 'vscode';

suite('Report & View Commands (E2E)', () => {
  const extensionId = 'security-tools.vscode-security-auditor';

  suiteSetup(async function () {
    this.timeout(120_000);
    const ext = vscode.extensions.getExtension(extensionId)!;
    await ext.activate();
    await new Promise(r => setTimeout(r, 2000));

    // Run a scan first so report commands have data to work with
    await vscode.commands.executeCommand('vscode-security-auditor.scanAllExtensions');
    await new Promise(r => setTimeout(r, 5000));
  });

  test('showReport command opens a webview panel', async function () {
    this.timeout(15_000);
    await vscode.commands.executeCommand('vscode-security-auditor.showReport');
    await new Promise(r => setTimeout(r, 1500));

    // Verify a tab/editor is open (webview panels appear as tabs)
    const tabs = vscode.window.tabGroups.all.flatMap(g => g.tabs);
    assert.ok(tabs.length > 0, 'At least one tab should be open after showReport');
  });

  test('showExecutiveView command opens without error', async function () {
    this.timeout(15_000);
    await vscode.commands.executeCommand('vscode-security-auditor.showExecutiveView');
    await new Promise(r => setTimeout(r, 1500));
    assert.ok(true);
  });

  test('showTrendView command opens without error', async function () {
    this.timeout(15_000);
    await vscode.commands.executeCommand('vscode-security-auditor.showTrendView');
    await new Promise(r => setTimeout(r, 1500));
    assert.ok(true);
  });

  test('refreshExtensions command completes', async function () {
    this.timeout(10_000);
    await vscode.commands.executeCommand('vscode-security-auditor.refreshExtensions');
    assert.ok(true);
  });

  suiteTeardown(async () => {
    // Close all webview panels opened during testing
    await vscode.commands.executeCommand('workbench.action.closeAllEditors');
  });
});
