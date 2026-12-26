import * as assert from 'assert';
import * as vscode from 'vscode';

suite('Policy Management (E2E)', () => {
  const extensionId = 'security-tools.vscode-security-auditor';

  suiteSetup(async () => {
    const ext = vscode.extensions.getExtension(extensionId)!;
    await ext.activate();
    await new Promise(r => setTimeout(r, 1000));
  });

  test('blockedExtensions config setting adds and persists entries', async function () {
    this.timeout(15_000);

    const config = vscode.workspace.getConfiguration('securityAuditor');
    const current = config.get<string[]>('blockedExtensions') || [];
    await config.update('blockedExtensions', [...current, 'test-publisher.test-extension-block'], vscode.ConfigurationTarget.Global);

    // A WorkspaceConfiguration is a snapshot; re-read it after the update.
    const blocklist = vscode.workspace.getConfiguration('securityAuditor').get<string[]>('blockedExtensions') || [];
    assert.ok(
      blocklist.includes('test-publisher.test-extension-block'),
      'Extension should appear on the blocklist after adding via config'
    );
  });

  test('unblockExtension command removes from blocklist', async function () {
    this.timeout(15_000);

    const fakeItem = {
      policyExtensionId: 'test-publisher.test-extension-block'
    };

    await vscode.commands.executeCommand('vscode-security-auditor.unblockExtension', fakeItem);

    // Verify it's gone
    const config = vscode.workspace.getConfiguration('securityAuditor');
    const blocklist = config.get<string[]>('blockedExtensions') || [];
    assert.ok(
      !blocklist.includes('test-publisher.test-extension-block'),
      'Extension should be removed from the blocklist after unblocking'
    );
  });

  test('allowedExtensions config setting adds and persists entries', async function () {
    this.timeout(15_000);

    const config = vscode.workspace.getConfiguration('securityAuditor');
    const current = config.get<string[]>('allowedExtensions') || [];
    await config.update('allowedExtensions', [...current, 'test-publisher.test-extension-allow'], vscode.ConfigurationTarget.Global);

    const allowlist = vscode.workspace.getConfiguration('securityAuditor').get<string[]>('allowedExtensions') || [];
    assert.ok(
      allowlist.includes('test-publisher.test-extension-allow'),
      'Extension should appear on the allowlist after adding via config'
    );
  });

  suiteTeardown(async () => {
    // Clean up: remove test entries from allow/block lists
    const config = vscode.workspace.getConfiguration('securityAuditor');

    const blocklist = (config.get<string[]>('blockedExtensions') || [])
      .filter(id => !id.startsWith('test-publisher.'));
    const allowlist = (config.get<string[]>('allowedExtensions') || [])
      .filter(id => !id.startsWith('test-publisher.'));

    await config.update('blockedExtensions', blocklist, vscode.ConfigurationTarget.Global);
    await config.update('allowedExtensions', allowlist, vscode.ConfigurationTarget.Global);
  });
});
