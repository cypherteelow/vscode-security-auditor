import * as assert from 'assert';
import * as vscode from 'vscode';

suite('Extension Activation', () => {
  const extensionId = 'security-tools.vscode-security-auditor';

  test('Extension is present in installed extensions', () => {
    const ext = vscode.extensions.getExtension(extensionId);
    assert.ok(ext, `Extension ${extensionId} should be installed`);
  });

  test('Extension activates successfully', async () => {
    const ext = vscode.extensions.getExtension(extensionId)!;
    await ext.activate();
    assert.strictEqual(ext.isActive, true, 'Extension should be active after activation');
  });

  test('All expected commands are registered', async () => {
    const ext = vscode.extensions.getExtension(extensionId)!;
    await ext.activate();

    const allCommands = await vscode.commands.getCommands(true);

    const expectedCommands = [
      'vscode-security-auditor.scanAllExtensions',
      'vscode-security-auditor.scanExtension',
      'vscode-security-auditor.showReport',
      'vscode-security-auditor.showExecutiveView',
      'vscode-security-auditor.showExtensionReport',
      'vscode-security-auditor.exportReport',
      'vscode-security-auditor.exportExecutiveView',
      'vscode-security-auditor.exportExtensionReport',
      'vscode-security-auditor.refreshExtensions',
      'vscode-security-auditor.viewExtensionDetails',
      'vscode-security-auditor.blockExtension',
      'vscode-security-auditor.allowExtension',
      'vscode-security-auditor.unblockExtension',
      'vscode-security-auditor.openSettings',
      'vscode-security-auditor.openDashboard',
      'vscode-security-auditor.openAbout',
      'vscode-security-auditor.explainScanModel',
      'vscode-security-auditor.verifySettings',
      'vscode-security-auditor.showTrendView',
      'vscode-security-auditor.suppressFinding'
    ];

    for (const cmd of expectedCommands) {
      assert.ok(
        allCommands.includes(cmd),
        `Command "${cmd}" should be registered`
      );
    }
  });

  test('Tree view contribution is registered', () => {
    const ext = vscode.extensions.getExtension(extensionId)!;
    const pkg = ext.packageJSON;
    const views = pkg.contributes?.views;
    assert.ok(views, 'Extension should contribute views');

    // Flatten all view container view IDs
    const allViewIds: string[] = [];
    for (const container of Object.values(views)) {
      if (Array.isArray(container)) {
        for (const view of container) {
          allViewIds.push((view as { id: string }).id);
        }
      }
    }

    assert.ok(
      allViewIds.includes('securityAuditorView'),
      'Security Auditor tree view should be registered'
    );
  });

  test('Configuration settings are defined', () => {
    const ext = vscode.extensions.getExtension(extensionId)!;
    const config = ext.packageJSON.contributes?.configuration;
    assert.ok(config, 'Extension should contribute configuration');

    // Verify a handful of key settings exist
    const properties = Array.isArray(config)
      ? config.flatMap((c: { properties?: Record<string, unknown> }) => Object.keys(c.properties || {}))
      : Object.keys(config.properties || {});

    const expectedSettings = [
      'securityAuditor.autoScanOnStartup',
      'securityAuditor.riskThreshold',
      'securityAuditor.alertOnHighRisk',
      'securityAuditor.scanInterval'
    ];

    for (const setting of expectedSettings) {
      assert.ok(
        properties.includes(setting),
        `Setting "${setting}" should be defined`
      );
    }
  });
});
