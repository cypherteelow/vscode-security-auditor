import * as vscode from 'vscode';
import { PolicyConfig, PolicyAction, RiskLevel, ExtensionInfo } from '../types';

/**
 * Service for managing security policies and governance
 */
export class PolicyManagerService {
  private config: PolicyConfig;

  constructor() {
    this.config = this.loadConfiguration();
  }

  /**
   * Load configuration from VSCode settings
   */
  private loadConfiguration(): PolicyConfig {
    const config = vscode.workspace.getConfiguration('securityAuditor');

    return {
      enforcementMode: 'warn',
      allowList: config.get<string[]>('allowedExtensions') || [],
      blockList: config.get<string[]>('blockedExtensions') || [],
      riskThresholds: {
        [RiskLevel.CRITICAL]: PolicyAction.BLOCK,
        [RiskLevel.HIGH]: PolicyAction.WARN,
        [RiskLevel.MEDIUM]: PolicyAction.ALLOW,
        [RiskLevel.LOW]: PolicyAction.ALLOW,
        [RiskLevel.SAFE]: PolicyAction.ALLOW
      }
    };
  }

  private refreshConfiguration(): void {
    this.config = this.loadConfiguration();
  }

  private async setPolicyLists(allowList: string[], blockList: string[]): Promise<void> {
    const config = vscode.workspace.getConfiguration('securityAuditor');
    await config.update('allowedExtensions', allowList, vscode.ConfigurationTarget.Global);
    await config.update('blockedExtensions', blockList, vscode.ConfigurationTarget.Global);

    this.config.allowList = allowList;
    this.config.blockList = blockList;
  }

  public getPolicyPrecedenceNote(): string {
    return 'Blocklist takes precedence over allowlist.';
  }

  public async resolveExistingConflictsWithPrompt(): Promise<void> {
    this.refreshConfiguration();

    const overlap = this.config.allowList
      .filter(extensionId => this.config.blockList.includes(extensionId));

    if (overlap.length === 0) {
      return;
    }

    const selection = await vscode.window.showWarningMessage(
      `Policy conflict detected: ${overlap.length} extension(s) exist in both allowlist and blocklist. ${this.getPolicyPrecedenceNote()}`,
      { modal: true },
      'Keep Blocklist (recommended)',
      'Keep Allowlist',
      'Remove From Both'
    );

    const overlapSet = new Set(overlap);
    let nextAllow = [...this.config.allowList];
    let nextBlock = [...this.config.blockList];

    if (selection === 'Keep Allowlist') {
      nextBlock = nextBlock.filter(extensionId => !overlapSet.has(extensionId));
    } else if (selection === 'Remove From Both') {
      nextAllow = nextAllow.filter(extensionId => !overlapSet.has(extensionId));
      nextBlock = nextBlock.filter(extensionId => !overlapSet.has(extensionId));
    } else {
      // Default to the secure option when the prompt is dismissed.
      nextAllow = nextAllow.filter(extensionId => !overlapSet.has(extensionId));
    }

    await this.setPolicyLists(nextAllow, nextBlock);
  }

  private async resolveConflictOnAdd(extensionId: string, targetList: 'allow' | 'block'): Promise<boolean> {
    this.refreshConfiguration();

    const inAllow = this.config.allowList.includes(extensionId);
    const inBlock = this.config.blockList.includes(extensionId);

    if (!(inAllow && inBlock) && !(targetList === 'allow' && inBlock) && !(targetList === 'block' && inAllow)) {
      return true;
    }

    if (targetList === 'allow') {
      const selection = await vscode.window.showWarningMessage(
        `Policy conflict: ${extensionId} is currently blocklisted. ${this.getPolicyPrecedenceNote()}`,
        { modal: true },
        'Move To Allowlist',
        'Keep Blocklist (recommended)',
        'Cancel'
      );

      if (selection === 'Move To Allowlist') {
        await this.removeFromBlockList(extensionId);
        return true;
      }

      return false;
    }

    const selection = await vscode.window.showWarningMessage(
      `Policy conflict: ${extensionId} is currently allowlisted. ${this.getPolicyPrecedenceNote()}`,
      { modal: true },
      'Move To Blocklist (recommended)',
      'Keep Allowlist',
      'Cancel'
    );

    if (selection === 'Move To Blocklist (recommended)') {
      await this.removeFromAllowList(extensionId);
      return true;
    }

    return false;
  }

  /**
   * Evaluate if an extension should be allowed based on policy
   */
  public evaluateExtension(extensionInfo: ExtensionInfo): {
    allowed: boolean;
    action: PolicyAction;
    reason: string;
  } {
    this.refreshConfiguration();
    const extensionId = extensionInfo.id;
    const inBlockList = this.config.blockList.includes(extensionId);
    const inAllowList = this.config.allowList.includes(extensionId);

    if (inBlockList && inAllowList) {
      return {
        allowed: false,
        action: PolicyAction.BLOCK,
        reason: `Extension is in both policy lists. ${this.getPolicyPrecedenceNote()}`
      };
    }

    // Check blocklist first
    if (inBlockList) {
      return {
        allowed: false,
        action: PolicyAction.BLOCK,
        reason: `Extension is in blocklist. ${this.getPolicyPrecedenceNote()}`
      };
    }

    // Check allowlist
    if (inAllowList) {
      return {
        allowed: true,
        action: PolicyAction.ALLOW,
        reason: 'Extension is in allowlist and not blocklisted'
      };
    }

    // Evaluate based on risk level
    if (extensionInfo.riskLevel) {
      const action = this.config.riskThresholds[extensionInfo.riskLevel] || PolicyAction.ALLOW;
      
      return {
        allowed: action !== PolicyAction.BLOCK,
        action: action,
        reason: `Risk level: ${extensionInfo.riskLevel}`
      };
    }

    // Default to allow if not scanned yet
    return {
      allowed: true,
      action: PolicyAction.ALLOW,
      reason: 'Not yet scanned'
    };
  }

  /**
   * Add extension to allowlist
   */
  public async addToAllowList(extensionId: string): Promise<void> {
    if (!(await this.resolveConflictOnAdd(extensionId, 'allow'))) {
      return;
    }

    const config = vscode.workspace.getConfiguration('securityAuditor');
    const allowList = config.get<string[]>('allowedExtensions') || [];
    
    if (!allowList.includes(extensionId)) {
      allowList.push(extensionId);
      await config.update('allowedExtensions', allowList, vscode.ConfigurationTarget.Global);
      this.config.allowList = allowList;
    }
  }

  /**
   * Add extension to blocklist
   */
  public async addToBlockList(extensionId: string, showNotification: boolean = true): Promise<void> {
    if (!(await this.resolveConflictOnAdd(extensionId, 'block'))) {
      return;
    }

    const config = vscode.workspace.getConfiguration('securityAuditor');
    const blockList = config.get<string[]>('blockedExtensions') || [];
    
    if (!blockList.includes(extensionId)) {
      blockList.push(extensionId);
      await config.update('blockedExtensions', blockList, vscode.ConfigurationTarget.Global);
      this.config.blockList = blockList;

      if (showNotification) {
        const choice = await vscode.window.showInformationMessage(
          `${extensionId} added to the blocklist. VS Code does not let extensions disable each other, so disable it from the Extensions view.`,
          'Open in Extensions view'
        );
        if (choice) {
          await vscode.commands.executeCommand('workbench.extensions.search', `@id:${extensionId}`);
        }
      }
    }
  }

  /**
   * Remove extension from allowlist
   */
  public async removeFromAllowList(extensionId: string): Promise<void> {
    this.refreshConfiguration();
    const config = vscode.workspace.getConfiguration('securityAuditor');
    const allowList = config.get<string[]>('allowedExtensions') || [];
    const newList = allowList.filter(id => id !== extensionId);
    
    if (newList.length !== allowList.length) {
      await config.update('allowedExtensions', newList, vscode.ConfigurationTarget.Global);
      this.config.allowList = newList;
    }
  }

  /**
   * Remove extension from blocklist
   */
  public async removeFromBlockList(extensionId: string): Promise<void> {
    this.refreshConfiguration();
    const config = vscode.workspace.getConfiguration('securityAuditor');
    const blockList = config.get<string[]>('blockedExtensions') || [];
    const newList = blockList.filter(id => id !== extensionId);
    
    if (newList.length !== blockList.length) {
      await config.update('blockedExtensions', newList, vscode.ConfigurationTarget.Global);
      this.config.blockList = newList;
    }
  }

  /**
   * Check if extension is in allowlist
   */
  public isInAllowList(extensionId: string): boolean {
    this.refreshConfiguration();
    return this.config.allowList.includes(extensionId);
  }

  /**
   * Check if extension is in blocklist
   */
  public isInBlockList(extensionId: string): boolean {
    this.refreshConfiguration();
    return this.config.blockList.includes(extensionId);
  }

  /**
   * Get policy configuration
   */
  public getConfig(): PolicyConfig {
    this.refreshConfiguration();
    return { ...this.config };
  }

  /**
   * Set enforcement mode
   */
  public async setEnforcementMode(mode: 'monitor' | 'warn' | 'block'): Promise<void> {
    this.config.enforcementMode = mode;
  }

  public getAllowList(): string[] {
    this.refreshConfiguration();
    return [...this.config.allowList];
  }

  public getBlockList(): string[] {
    this.refreshConfiguration();
    return [...this.config.blockList];
  }

  /**
   * Get enforcement recommendation based on findings
   */
  public getEnforcementRecommendation(extensionInfo: ExtensionInfo): string {
    const evaluation = this.evaluateExtension(extensionInfo);
    
    if (evaluation.action === PolicyAction.BLOCK) {
      return `❌ BLOCK: ${evaluation.reason}`;
    } else if (evaluation.action === PolicyAction.WARN) {
      return `⚠️ WARN: ${evaluation.reason}`;
    } else {
      return `✅ ALLOW: ${evaluation.reason}`;
    }
  }

  /**
   * Apply policy enforcement
   */
  public async enforcePolicy(extensionInfo: ExtensionInfo): Promise<void> {
    const evaluation = this.evaluateExtension(extensionInfo);

    if (evaluation.action === PolicyAction.BLOCK) {
      await vscode.window.showErrorMessage(
        `Extension "${extensionInfo.displayName}" is blocked by security policy: ${evaluation.reason}`,
        'View Details'
      );
    } else if (evaluation.action === PolicyAction.WARN) {
      const result = await vscode.window.showWarningMessage(
        `Extension "${extensionInfo.displayName}" has security concerns: ${evaluation.reason}`,
        'View Details',
        'Allow',
        'Block'
      );

      if (result === 'Allow') {
        await this.addToAllowList(extensionInfo.id);
      } else if (result === 'Block') {
        await this.addToBlockList(extensionInfo.id);
      }
    }
  }

  /**
   * Bulk enforce policies on all extensions
   */
  public async bulkEnforcePolicy(extensions: ExtensionInfo[]): Promise<{
    blocked: number;
    warned: number;
    allowed: number;
  }> {
    let blocked = 0;
    let warned = 0;
    let allowed = 0;

    for (const ext of extensions) {
      const evaluation = this.evaluateExtension(ext);
      
      switch (evaluation.action) {
        case PolicyAction.BLOCK:
          blocked++;
          break;
        case PolicyAction.WARN:
          warned++;
          break;
        case PolicyAction.ALLOW:
          allowed++;
          break;
      }
    }

    return { blocked, warned, allowed };
  }

  /**
   * Export policy configuration
   */
  public exportPolicy(): string {
    return JSON.stringify(this.config, null, 2);
  }

  /**
   * Import policy configuration
   */
  public async importPolicy(policyJson: string): Promise<void> {
    try {
      const policy: PolicyConfig = JSON.parse(policyJson);
      
      const config = vscode.workspace.getConfiguration('securityAuditor');
      await config.update('allowedExtensions', policy.allowList, vscode.ConfigurationTarget.Global);
      await config.update('blockedExtensions', policy.blockList, vscode.ConfigurationTarget.Global);
      
      this.config = policy;
      
      vscode.window.showInformationMessage('Policy configuration imported successfully');
    } catch (error) {
      vscode.window.showErrorMessage(`Failed to import policy: ${error}`);
    }
  }
}
