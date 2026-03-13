import * as vscode from 'vscode';
import { CommunityReputation, ExtensionInfo, RiskLevel, ScanResult, SecurityFinding } from '../types';
import { countFindingsByType } from '../utils/findingType';
import { buildPolicyAwareGrouping } from './treeGrouping';

export class SecurityTreeItem extends vscode.TreeItem {
  constructor(
    public readonly label: string,
    public readonly collapsibleState: vscode.TreeItemCollapsibleState,
    public readonly extensionInfo?: ExtensionInfo,
    public readonly scanResult?: ScanResult,
    public readonly policyExtensionId?: string
  ) {
    super(label, collapsibleState);
    
    if (extensionInfo) {
      this.tooltip = this.generateTooltip();
      this.iconPath = this.getIconPath();
      this.contextValue = 'extension';
      
      // Make item clickable to show details
      this.command = {
        command: 'vscode-security-auditor.viewExtensionDetails',
        title: 'View Extension Details',
        arguments: [extensionInfo]
      };
    }
  }

  private generateTooltip(): string | vscode.MarkdownString {
    if (!this.extensionInfo) {
      return '';
    }

    const md = new vscode.MarkdownString();
    md.isTrusted = true;
    
    md.appendMarkdown(`**${this.extensionInfo.displayName}**\n\n`);
    md.appendMarkdown(`- **ID:** ${this.extensionInfo.id}\n`);
    md.appendMarkdown(`- **Publisher:** ${this.extensionInfo.publisher}\n`);
    md.appendMarkdown(`- **Version:** ${this.extensionInfo.version}\n`);
    
    if (this.extensionInfo.riskLevel) {
      md.appendMarkdown(`- **Risk Level:** ${this.extensionInfo.riskLevel.toUpperCase()}\n`);
      md.appendMarkdown(`- **Risk Score:** ${this.extensionInfo.riskScore}/100\n`);

      const drivers = this.getRiskDriverCounts(this.extensionInfo.findings || []);
      md.appendMarkdown(`- **Risk Drivers:** CVE ${drivers.cve} • Vuln ${drivers.vulnerability} • Over-Priv ${drivers.overPrivileged} • Behavioral ${drivers.behavioral} • Reputation ${drivers.reputation}\n`);

      if (this.scanResult?.riskBreakdown) {
        md.appendMarkdown(`- **Score Breakdown:** CVE ${this.scanResult.riskBreakdown.typeContributions.cve}, Vuln ${this.scanResult.riskBreakdown.typeContributions.vulnerability}, Over-Priv ${this.scanResult.riskBreakdown.typeContributions.overPrivileged}, Behavioral ${this.scanResult.riskBreakdown.typeContributions.behavioral}, Reputation ${this.scanResult.riskBreakdown.typeContributions.reputation}\n`);
      }
    }

    if (this.isAllowListed()) {
      md.appendMarkdown('- **Allowlisted:** Yes\n');
    }

    const marketplaceSignal = this.getMarketplaceSignal();
    if (marketplaceSignal) {
      if (marketplaceSignal.installedVersion) {
        md.appendMarkdown(`- **Installed Version:** ${marketplaceSignal.installedVersion}\n`);
      }
      if (marketplaceSignal.latestVersion) {
        md.appendMarkdown(`- **Latest Version:** ${marketplaceSignal.latestVersion}\n`);
      }
      if (typeof marketplaceSignal.updateAvailable === 'boolean') {
        md.appendMarkdown(`- **Update Available:** ${marketplaceSignal.updateAvailable ? 'Yes' : 'No'}\n`);
      }
    }
    
    if (this.extensionInfo.findings && this.extensionInfo.findings.length > 0) {
      md.appendMarkdown(`- **Findings:** ${this.extensionInfo.findings.length}\n`);
    }
    
    const scannedAt = this.scanResult?.scanDate || this.extensionInfo.lastScanned;
    if (scannedAt) {
      const ageMs = Date.now() - scannedAt.getTime();
      const ageDays = Math.floor(ageMs / (24 * 60 * 60 * 1000));
      md.appendMarkdown(`- **Last Scanned:** ${scannedAt.toLocaleString()} (${ageDays} day(s) ago)\n`);
    }

    return md;
  }

  private getIconPath(): vscode.ThemeIcon {
    if (!this.extensionInfo?.riskLevel) {
      return new vscode.ThemeIcon('extensions');
    }

    switch (this.extensionInfo.riskLevel) {
      case RiskLevel.CRITICAL:
        return new vscode.ThemeIcon('error', new vscode.ThemeColor('errorForeground'));
      case RiskLevel.HIGH:
        return new vscode.ThemeIcon('warning', new vscode.ThemeColor('editorWarning.foreground'));
      case RiskLevel.MEDIUM:
        return new vscode.ThemeIcon('info', new vscode.ThemeColor('editorInfo.foreground'));
      case RiskLevel.LOW:
        return new vscode.ThemeIcon('check', new vscode.ThemeColor('terminal.ansiGreen'));
      case RiskLevel.SAFE:
        return new vscode.ThemeIcon('shield', new vscode.ThemeColor('terminal.ansiGreen'));
      default:
        return new vscode.ThemeIcon('extensions');
    }
  }

  private getMarketplaceSignal(): CommunityReputation | undefined {
    if (!this.extensionInfo?.communitySignals) {
      return undefined;
    }

    return this.extensionInfo.communitySignals.find(signal => signal.source === 'vscode-marketplace');
  }

  private getRiskDriverCounts(findings: SecurityFinding[]): { cve: number; vulnerability: number; overPrivileged: number; behavioral: number; reputation: number } {
    const counts = countFindingsByType(findings);
    return {
      cve: counts.cve,
      vulnerability: counts.vulnerability,
      overPrivileged: counts.overPrivileged,
      behavioral: counts.behavioral,
      reputation: counts.reputation
    };
  }

  private isAllowListed(): boolean {
    if (!this.extensionInfo) {
      return false;
    }

    const allowList = vscode.workspace.getConfiguration('securityAuditor').get<string[]>('allowedExtensions') || [];
    return allowList.includes(this.extensionInfo.id);
  }
}

export class SecurityTreeViewProvider implements vscode.TreeDataProvider<SecurityTreeItem> {
  private _onDidChangeTreeData = new vscode.EventEmitter<SecurityTreeItem | undefined | null | void>();
  readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  private scanResults: Map<string, ScanResult> = new Map();
  private groupBy: 'risk' | 'publisher' | 'none' = 'risk';

  constructor() {}

  refresh(): void {
    this._onDidChangeTreeData.fire();
  }

  updateScanResults(results: ScanResult[]): void {
    this.scanResults.clear();
    for (const result of results) {
      this.scanResults.set(result.extensionInfo.id, result);
    }
    this.refresh();
  }

  setGroupBy(groupBy: 'risk' | 'publisher' | 'none'): void {
    this.groupBy = groupBy;
    this.refresh();
  }

  getTreeItem(element: SecurityTreeItem): vscode.TreeItem {
    return element;
  }

  getChildren(element?: SecurityTreeItem): Thenable<SecurityTreeItem[]> {
    if (!element) {
      // Root level
      return Promise.resolve(this.getRootItems());
    } else {
      // Child items
      return Promise.resolve(this.getChildItems(element));
    }
  }

  private getRootItems(): SecurityTreeItem[] {
    if (this.scanResults.size === 0) {
      return [];
    }

    if (this.groupBy === 'risk') {
      return this.getRiskRootItems();
    } else if (this.groupBy === 'publisher') {
      return this.groupByPublisher();
    } else {
      return this.getExtensionItems();
    }
  }

  private getRiskRootItems(): SecurityTreeItem[] {
    const items = this.groupByRiskLevel();
    const blocklistItem = this.createBlocklistGroupItem();
    return blocklistItem ? [blocklistItem, ...items] : items;
  }

  private getPolicyAwareGrouping() {
    const allowlistedIds = vscode.workspace.getConfiguration('securityAuditor').get<string[]>('allowedExtensions') || [];
    const blockedIds = vscode.workspace.getConfiguration('securityAuditor').get<string[]>('blockedExtensions') || [];
    return buildPolicyAwareGrouping(Array.from(this.scanResults.values()), allowlistedIds, blockedIds);
  }

  private groupByRiskLevel(): SecurityTreeItem[] {
    const grouping = this.getPolicyAwareGrouping();
    const groups = grouping.riskBuckets;
    const allowlistedResults = grouping.allowlistedResults;

    const items: SecurityTreeItem[] = [];
    const orderedLevels = [
      RiskLevel.CRITICAL,
      RiskLevel.HIGH,
      RiskLevel.MEDIUM,
      RiskLevel.LOW,
      RiskLevel.SAFE
    ];

    for (const level of orderedLevels) {
      const results = groups.get(level) || [];
      const drivers = this.getAggregateRiskDriverCounts(results);
      const staleCount = this.getStaleResultCount(results);

      const icon = this.getRiskIcon(level);
      const label = `${icon} ${level.toUpperCase()} (${results.length})`;
      const item = new SecurityTreeItem(
        label,
        results.length > 0
          ? vscode.TreeItemCollapsibleState.Collapsed
          : vscode.TreeItemCollapsibleState.None
      );
      item.contextValue = 'riskGroup';
      const policySuffix = level === RiskLevel.SAFE
        ? ` • Allowlist ${allowlistedResults.length}`
        : '';
      const staleSuffix = staleCount > 0 ? ` • Stale ${staleCount}` : '';
      item.description = `CVE ${drivers.cve} • Vuln ${drivers.vulnerability} • Over-Priv ${drivers.overPrivileged} • Behav ${drivers.behavioral} • Rep ${drivers.reputation}${policySuffix}${staleSuffix}`;
      item.tooltip = `${level.toUpperCase()} risk group\nExtensions: ${results.length}\nDriver totals: CVE ${drivers.cve}, Vulnerability ${drivers.vulnerability}, Over-Privileged ${drivers.overPrivileged}, Behavioral ${drivers.behavioral}, Reputation ${drivers.reputation}`
        + (level === RiskLevel.SAFE
          ? `\nAllowlist entries: ${allowlistedResults.length}`
          : '');
      items.push(item);
    }

    return items;
  }

  private groupByPublisher(): SecurityTreeItem[] {
    const groups = new Map<string, ScanResult[]>();
    
    for (const result of this.scanResults.values()) {
      const publisher = result.extensionInfo.publisher;
      if (!groups.has(publisher)) {
        groups.set(publisher, []);
      }
      groups.get(publisher)!.push(result);
    }

    const items: SecurityTreeItem[] = [];
    const sortedPublishers = Array.from(groups.keys()).sort();

    for (const publisher of sortedPublishers) {
      const results = groups.get(publisher)!;
      const label = `${publisher} (${results.length})`;
      const item = new SecurityTreeItem(
        label,
        vscode.TreeItemCollapsibleState.Collapsed
      );
      item.contextValue = 'publisherGroup';
      item.iconPath = new vscode.ThemeIcon('organization');
      items.push(item);
    }

    return items;
  }

  private getExtensionItems(): SecurityTreeItem[] {
    const items: SecurityTreeItem[] = [];
    const grouping = this.getPolicyAwareGrouping();
    const allowSet = new Set(grouping.allowlistedResults.map(result => result.extensionInfo.id));
    
    const sortedResults = Array.from(this.scanResults.values())
      .sort((a, b) => {
        // Sort by risk score descending
        return b.riskScore - a.riskScore;
      });

    for (const result of sortedResults) {
      const ext = result.extensionInfo;
      const riskIcon = this.getRiskIcon(result.riskLevel);
      const label = `${riskIcon} ${ext.displayName}`;
      
      const item = new SecurityTreeItem(
        label,
        vscode.TreeItemCollapsibleState.None,
        ext,
        result
      );
      item.description = this.getResultDescription(result, allowSet);
      items.push(item);
    }

    return items;
  }

  private getChildItems(element: SecurityTreeItem): SecurityTreeItem[] {
    const label = element.label;
    
    // Extract group info from label
    if (this.groupBy === 'risk') {
      if (this.isBlocklistGroupLabel(label)) {
        return this.getBlockedExtensionItems();
      }

      if (this.isAllowlistGroupLabel(label)) {
        return this.getAllowlistChildrenItems();
      }

      const riskLevel = this.extractRiskLevelFromLabel(label);
      if (riskLevel) {
        return this.getExtensionsForRiskLevel(riskLevel);
      }
    } else if (this.groupBy === 'publisher') {
      const publisher = label.split(' (')[0]; // Extract publisher name
      return this.getExtensionsForPublisher(publisher);
    }

    return [];
  }

  private isAllowlistGroupLabel(label: string): boolean {
    return label.startsWith('ALLOWLIST (');
  }

  private isBlocklistGroupLabel(label: string): boolean {
    return label.startsWith('BLOCKLIST (');
  }

  private extractRiskLevelFromLabel(label: string): RiskLevel | null {
    const lowerLabel = label.toLowerCase();
    if (lowerLabel.includes('critical')) return RiskLevel.CRITICAL;
    if (lowerLabel.includes('high')) return RiskLevel.HIGH;
    if (lowerLabel.includes('medium')) return RiskLevel.MEDIUM;
    if (lowerLabel.includes('low')) return RiskLevel.LOW;
    if (lowerLabel.includes('safe')) return RiskLevel.SAFE;
    return null;
  }

  private getExtensionsForRiskLevel(riskLevel: RiskLevel): SecurityTreeItem[] {
    const items: SecurityTreeItem[] = [];
    const grouping = this.getPolicyAwareGrouping();
    const allowSet = new Set(grouping.allowlistedResults.map(result => result.extensionInfo.id));

    if (riskLevel === RiskLevel.SAFE) {
      const allowlistItem = this.createAllowlistGroupItem();
      if (allowlistItem) {
        items.push(allowlistItem);
      }
    }
    
    const results = (grouping.riskBuckets.get(riskLevel) || [])
      .sort((a, b) => b.riskScore - a.riskScore);

    for (const result of results) {
      const ext = result.extensionInfo;
      const item = new SecurityTreeItem(
        ext.displayName,
        vscode.TreeItemCollapsibleState.None,
        ext,
        result
      );
      item.description = this.getResultDescription(result, allowSet);
      items.push(item);
    }

    return items;
  }

  private getExtensionsForPublisher(publisher: string): SecurityTreeItem[] {
    const items: SecurityTreeItem[] = [];
    const allowSet = this.getAllowlistSet();
    
    const results = Array.from(this.scanResults.values())
      .filter(r => r.extensionInfo.publisher === publisher)
      .sort((a, b) => b.riskScore - a.riskScore);

    for (const result of results) {
      const ext = result.extensionInfo;
      const riskIcon = this.getRiskIcon(result.riskLevel);
      const label = `${riskIcon} ${ext.displayName}`;
      
      const item = new SecurityTreeItem(
        label,
        vscode.TreeItemCollapsibleState.None,
        ext,
        result
      );
      item.description = this.getResultDescription(result, allowSet);
      items.push(item);
    }

    return items;
  }

  private getRiskIcon(riskLevel: RiskLevel): string {
    switch (riskLevel) {
      case RiskLevel.CRITICAL:
        return '🔴';
      case RiskLevel.HIGH:
        return '🟠';
      case RiskLevel.MEDIUM:
        return '🟡';
      case RiskLevel.LOW:
        return '🟢';
      case RiskLevel.SAFE:
        return '🛡️';
      default:
        return '⚪';
    }
  }

  private getResultDescription(result: ScanResult, allowSet?: Set<string>): string {
    const base = `${result.riskScore}/100`;
    const drivers = this.getRiskDriverCounts(result.findings || []);
    const driversLabel = ` • CVE:${drivers.cve} OP:${drivers.overPrivileged}`;
    const marketSignal = result.extensionInfo.communitySignals?.find(signal => signal.source === 'vscode-marketplace');
    const allowListed = (allowSet || this.getAllowlistSet()).has(result.extensionInfo.id);
    const allowLabel = allowListed ? ' • ALLOWLISTED' : '';
    const freshness = this.getScanFreshnessLabel(result);
    const freshnessLabel = freshness ? ` • ${freshness}` : '';

    if (marketSignal?.updateAvailable) {
      return `${base}${driversLabel}${allowLabel}${freshnessLabel} • update available`;
    }

    return `${base}${driversLabel}${allowLabel}${freshnessLabel}`;
  }

  private getScanFreshnessLabel(result: ScanResult): string | undefined {
    const staleThresholdDays = this.getScanStalenessThresholdDays();
    const scannedAt = result.scanDate || result.extensionInfo.lastScanned;
    if (!scannedAt) {
      return undefined;
    }

    const elapsedMs = Math.max(0, Date.now() - scannedAt.getTime());
    const elapsedDays = elapsedMs / (24 * 60 * 60 * 1000);
    const elapsedLabel = this.toElapsedLabel(elapsedMs);

    if (elapsedDays >= staleThresholdDays) {
      return `STALE (${elapsedLabel} ago)`;
    }

    return `last scanned ${elapsedLabel} ago`;
  }

  private getScanStalenessThresholdDays(): number {
    const configured = vscode.workspace.getConfiguration('securityAuditor').get<number>('staleScanDays', 3);
    return Math.max(1, configured);
  }

  private toElapsedLabel(elapsedMs: number): string {
    const totalHours = Math.floor(elapsedMs / (60 * 60 * 1000));
    if (totalHours < 24) {
      return `${Math.max(1, totalHours)} hour(s)`;
    }

    const totalDays = Math.floor(totalHours / 24);
    return `${totalDays} day(s)`;
  }

  private getRiskDriverCounts(findings: SecurityFinding[]): { cve: number; vulnerability: number; overPrivileged: number; behavioral: number; reputation: number } {
    const counts = countFindingsByType(findings);
    return {
      cve: counts.cve,
      vulnerability: counts.vulnerability,
      overPrivileged: counts.overPrivileged,
      behavioral: counts.behavioral,
      reputation: counts.reputation
    };
  }

  private getAggregateRiskDriverCounts(results: ScanResult[]): { cve: number; vulnerability: number; overPrivileged: number; behavioral: number; reputation: number } {
    return results.reduce(
      (totals, result) => {
        const counts = this.getRiskDriverCounts(result.findings || []);
        totals.cve += counts.cve;
        totals.vulnerability += counts.vulnerability;
        totals.overPrivileged += counts.overPrivileged;
        totals.behavioral += counts.behavioral;
        totals.reputation += counts.reputation;
        return totals;
      },
      { cve: 0, vulnerability: 0, overPrivileged: 0, behavioral: 0, reputation: 0 }
    );
  }

  private getRiskLevelCounts(results: ScanResult[]): { critical: number; high: number; medium: number; low: number; safe: number } {
    return results.reduce(
      (totals, result) => {
        switch (result.riskLevel) {
          case RiskLevel.CRITICAL:
            totals.critical += 1;
            break;
          case RiskLevel.HIGH:
            totals.high += 1;
            break;
          case RiskLevel.MEDIUM:
            totals.medium += 1;
            break;
          case RiskLevel.LOW:
            totals.low += 1;
            break;
          case RiskLevel.SAFE:
            totals.safe += 1;
            break;
          default:
            break;
        }

        return totals;
      },
      { critical: 0, high: 0, medium: 0, low: 0, safe: 0 }
    );
  }

  private getAllowlistSet(): Set<string> {
    const allowList = vscode.workspace.getConfiguration('securityAuditor').get<string[]>('allowedExtensions') || [];
    return new Set(allowList);
  }

  private getBlockedExtensionIds(): string[] {
    return this.getPolicyAwareGrouping().blocklistIds;
  }

  private getAllowlistedResults(): ScanResult[] {
    return this.getPolicyAwareGrouping().allowlistedResults;
  }

  private getNonAllowlistedResults(): ScanResult[] {
    return this.getPolicyAwareGrouping().nonAllowlistedResults;
  }

  private createAllowlistGroupItem(): SecurityTreeItem | undefined {
    const allowlistedResults = this.getAllowlistedResults();

    if (allowlistedResults.length === 0) {
      return undefined;
    }

    const drivers = this.getAggregateRiskDriverCounts(allowlistedResults);
    const riskCounts = this.getRiskLevelCounts(allowlistedResults);
    const staleCount = this.getStaleResultCount(allowlistedResults);
    const item = new SecurityTreeItem(
      `ALLOWLIST (${allowlistedResults.length})`,
      vscode.TreeItemCollapsibleState.Collapsed
    );

    item.contextValue = 'allowlistGroup';
    item.iconPath = new vscode.ThemeIcon('shield');
    item.description = `Risk C${riskCounts.critical} H${riskCounts.high} M${riskCounts.medium} L${riskCounts.low} S${riskCounts.safe}${staleCount > 0 ? ` • Stale ${staleCount}` : ''}`;
    item.tooltip = `Allowlisted scanned extensions: ${allowlistedResults.length}\n`
      + `Risk levels: Critical ${riskCounts.critical}, High ${riskCounts.high}, Medium ${riskCounts.medium}, Low ${riskCounts.low}, Safe ${riskCounts.safe}\n`
      + `Driver totals: CVE ${drivers.cve}, Over-Privileged ${drivers.overPrivileged}`;

    return item;
  }

  private createBlocklistGroupItem(): SecurityTreeItem | undefined {
    const blockedIds = this.getBlockedExtensionIds();
    if (blockedIds.length === 0) {
      return undefined;
    }

    const installedCount = blockedIds.filter(id => Boolean(vscode.extensions.getExtension(id))).length;
    const missingCount = blockedIds.length - installedCount;
    const scannedCount = blockedIds.filter(id => this.scanResults.has(id)).length;
    const unscannedCount = blockedIds.length - scannedCount;

    const item = new SecurityTreeItem(
      `BLOCKLIST (${blockedIds.length})`,
      vscode.TreeItemCollapsibleState.Collapsed
    );

    item.contextValue = 'blocklistGroup';
    item.iconPath = new vscode.ThemeIcon('circle-slash');
    item.description = `Installed ${installedCount} • Missing ${missingCount}`;
    item.tooltip = `Blocked extension IDs: ${blockedIds.length}\nInstalled: ${installedCount}\nNot installed: ${missingCount}\nScanned in current results: ${scannedCount}\nUnscanned in current results: ${unscannedCount}\nPolicy precedence: blocklist overrides allowlist.`;

    return item;
  }

  private getAllowlistChildrenItems(): SecurityTreeItem[] {
    return this.getAllowlistedExtensionItems();
  }

  private getBlockedExtensionItems(): SecurityTreeItem[] {
    const blockedIds = this.getBlockedExtensionIds();
    const items: SecurityTreeItem[] = [];

    for (const extensionId of blockedIds) {
      const result = this.scanResults.get(extensionId);
      const installedExtension = vscode.extensions.getExtension(extensionId);
      if (!result) {
        const installedLabel = installedExtension?.packageJSON?.displayName || installedExtension?.packageJSON?.name || extensionId;
        const item = new SecurityTreeItem(
          installedExtension ? `BLOCKED ${installedLabel}` : `BLOCKED ${extensionId}`,
          vscode.TreeItemCollapsibleState.None,
          undefined,
          undefined,
          extensionId
        );
        item.iconPath = new vscode.ThemeIcon('circle-slash');
        item.contextValue = installedExtension ? 'blockedExtensionInstalled' : 'blockedExtensionMissing';
        item.description = installedExtension
          ? `${extensionId} • INSTALLED • NOT SCANNED • BLOCKLISTED`
          : `${extensionId} • NOT INSTALLED • BLOCKLISTED`;
        item.tooltip = installedExtension
          ? `Blocked extension ID: ${extensionId}\nState: installed but not scanned in current results.\nUse Unblock to remove policy block.`
          : `Blocked extension ID: ${extensionId}\nState: not currently installed.\nUse Unblock to remove policy block.`;
        items.push(item);
        continue;
      }

      const ext = result.extensionInfo;
      const riskIcon = this.getRiskIcon(result.riskLevel);
      const item = new SecurityTreeItem(
        `${riskIcon} ${ext.displayName}`,
        vscode.TreeItemCollapsibleState.None,
        ext,
        result,
        ext.id
      );
      item.contextValue = 'blockedExtensionInstalled';
      const freshness = this.getScanFreshnessLabel(result);
      item.description = `${ext.id} • ${result.riskScore}/100 • ${result.riskLevel.toUpperCase()} • BLOCKLISTED${freshness ? ` • ${freshness}` : ''}`;
      items.push(item);
    }

    return items;
  }

  private getAllowlistedExtensionItems(): SecurityTreeItem[] {
    const allowSet = this.getAllowlistSet();
    const items: SecurityTreeItem[] = [];
    const results = this.getAllowlistedResults();

    for (const result of results) {
      const ext = result.extensionInfo;
      const riskIcon = this.getRiskIcon(result.riskLevel);
      const label = `${riskIcon} ${ext.displayName}`;

      const item = new SecurityTreeItem(
        label,
        vscode.TreeItemCollapsibleState.None,
        ext,
        result
      );
      item.description = this.getResultDescription(result, allowSet);
      items.push(item);
    }

    return items;
  }

  private getStaleResultCount(results: ScanResult[]): number {
    return results.filter(result => {
      const freshness = this.getScanFreshnessLabel(result);
      return freshness?.startsWith('STALE') || false;
    }).length;
  }

  getScanResult(extensionId: string): ScanResult | undefined {
    return this.scanResults.get(extensionId);
  }

  getAllScanResults(): ScanResult[] {
    return Array.from(this.scanResults.values());
  }
}
