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

  /**
   * Evaluate if an extension should be allowed based on policy
   */
  public evaluateExtension(extensionInfo: ExtensionInfo): {
    allowed: boolean;
    action: PolicyAction;
    reason: string;
  } {
    const extensionId = extensionInfo.id;

    // Check blocklist first
    if (this.config.blockList.includes(extensionId)) {
      return {
        allowed: false,
        action: PolicyAction.BLOCK,
        reason: 'Extension is in blocklist'
      };
    }

    // Check allowlist
    if (this.config.allowList.includes(extensionId)) {
      return {
        allowed: true,
        action: PolicyAction.ALLOW,
        reason: 'Extension is in allowlist'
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
    const config = vscode.workspace.getConfiguration('securityAuditor');
    const allowList = config.get<string[]>('allowedExtensions') || [];
    
    if (!allowList.includes(extensionId)) {
      allowList.push(extensionId);
      await config.update('allowedExtensions', allowList, vscode.ConfigurationTarget.Global);
      this.config.allowList = allowList;
      
      // Remove from blocklist if present
      await this.removeFromBlockList(extensionId);
    }
  }

  /**
   * Add extension to blocklist
   */
  public async addToBlockList(extensionId: string, showNotification: boolean = true): Promise<void> {
    const config = vscode.workspace.getConfiguration('securityAuditor');
    const blockList = config.get<string[]>('blockedExtensions') || [];
    
    if (!blockList.includes(extensionId)) {
      blockList.push(extensionId);
      await config.update('blockedExtensions', blockList, vscode.ConfigurationTarget.Global);
      this.config.blockList = blockList;
      
      // Remove from allowlist if present
      await this.removeFromAllowList(extensionId);

      if (showNotification) {
        vscode.window.showInformationMessage(
          `Extension ${extensionId} has been blocked. Please disable it manually.`
        );
      }
    }
  }

  /**
   * Remove extension from allowlist
   */
  public async removeFromAllowList(extensionId: string): Promise<void> {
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
    return this.config.allowList.includes(extensionId);
  }

  /**
   * Check if extension is in blocklist
   */
  public isInBlockList(extensionId: string): boolean {
    return this.config.blockList.includes(extensionId);
  }

  /**
   * Get policy configuration
   */
  public getConfig(): PolicyConfig {
    return { ...this.config };
  }

  /**
   * Set enforcement mode
   */
  public async setEnforcementMode(mode: 'monitor' | 'warn' | 'block'): Promise<void> {
    const config = vscode.workspace.getConfiguration('securityAuditor');
    this.config.enforcementMode = mode;
    // Store in configuration if needed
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
