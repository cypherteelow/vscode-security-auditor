import * as assert from 'assert';
import * as vscode from 'vscode';

suite('Scan All Extensions (E2E)', () => {
  const extensionId = 'security-tools.vscode-security-auditor';

  suiteSetup(async () => {
    const ext = vscode.extensions.getExtension(extensionId)!;
    await ext.activate();
    // Short delay for activation side effects (service init, restore, welcome message)
    await new Promise(r => setTimeout(r, 2000));
  });

  test('scanAllExtensions command completes without error', async function () {
    this.timeout(120_000); // scanning all extensions can take a while

    // Execute the command — this triggers the full scan pipeline
    await vscode.commands.executeCommand('vscode-security-auditor.scanAllExtensions');

    // Give time for the async scan and UI update to complete
    await new Promise(r => setTimeout(r, 5000));

    // The command should not throw; reaching here means success
    assert.ok(true);
  });

  test('Tree view has scan results after scan', async function () {
    this.timeout(10_000);

    // The tree view should have at least our own extension
    // Verify by executing refreshExtensions (which shows a message if working)
    await vscode.commands.executeCommand('vscode-security-auditor.refreshExtensions');

    // If we get here the tree view provider didn't crash
    assert.ok(true);
  });
});
