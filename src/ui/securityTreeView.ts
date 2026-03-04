import * as vscode from 'vscode';
import { CommunityReputation, ExtensionInfo, FindingCategory, FindingType, RiskLevel, ScanResult, SecurityFinding } from '../types';

export class SecurityTreeItem extends vscode.TreeItem {
  constructor(
    public readonly label: string,
    public readonly collapsibleState: vscode.TreeItemCollapsibleState,
    public readonly extensionInfo?: ExtensionInfo,
    public readonly scanResult?: ScanResult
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
      if (drivers.cve > 0 || drivers.overPrivileged > 0 || drivers.vulnerability > 0) {
        md.appendMarkdown(`- **Risk Drivers:** CVE ${drivers.cve} • Over-Privileged ${drivers.overPrivileged} • Vulnerability ${drivers.vulnerability}\n`);
      }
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
    
    if (this.extensionInfo.lastScanned) {
      md.appendMarkdown(`- **Last Scanned:** ${this.extensionInfo.lastScanned.toLocaleString()}\n`);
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

  private getRiskDriverCounts(findings: SecurityFinding[]): { cve: number; overPrivileged: number; vulnerability: number } {
    const counts = {
      cve: 0,
      overPrivileged: 0,
      vulnerability: 0
    };

    for (const finding of findings) {
      const type = this.getFindingType(finding);
      if (type === FindingType.CVE) {
        counts.cve += 1;
      } else if (type === FindingType.OVER_PRIVILEGED) {
        counts.overPrivileged += 1;
      } else if (type === FindingType.VULNERABILITY) {
        counts.vulnerability += 1;
      }
    }

    return counts;
  }

  private getFindingType(finding: SecurityFinding): FindingType {
    if (finding.findingType) {
      return finding.findingType;
    }

    if (finding.cveId) {
      return FindingType.CVE;
    }

    if (finding.category === FindingCategory.PERMISSIONS) {
      return FindingType.OVER_PRIVILEGED;
    }

    if (finding.category === FindingCategory.UNSAFE_DEPENDENCY) {
      return FindingType.VULNERABILITY;
    }

    return FindingType.BEHAVIORAL;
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
      return this.groupByRiskLevel();
    } else if (this.groupBy === 'publisher') {
      return this.groupByPublisher();
    } else {
      return this.getExtensionItems();
    }
  }

  private groupByRiskLevel(): SecurityTreeItem[] {
    const groups = new Map<string, ScanResult[]>();
    
    for (const result of this.scanResults.values()) {
      const level = result.riskLevel;
      if (!groups.has(level)) {
        groups.set(level, []);
      }
      groups.get(level)!.push(result);
    }

    const items: SecurityTreeItem[] = [];
    const orderedLevels = [
      RiskLevel.CRITICAL,
      RiskLevel.HIGH,
      RiskLevel.MEDIUM,
      RiskLevel.LOW,
      RiskLevel.SAFE
    ];

    for (const level of orderedLevels) {
      const results = groups.get(level);
      if (results && results.length > 0) {
        let cveExtensions = 0;
        let overPrivilegedExtensions = 0;
        let vulnerabilityExtensions = 0;

        for (const result of results) {
          const drivers = this.getRiskDriverCounts(result.findings || []);
          if (drivers.cve > 0) {
            cveExtensions += 1;
          }
          if (drivers.overPrivileged > 0) {
            overPrivilegedExtensions += 1;
          }
          if (drivers.vulnerability > 0) {
            vulnerabilityExtensions += 1;
          }
        }

        const icon = this.getRiskIcon(level);
        const label = `${icon} ${level.toUpperCase()} (${results.length})`;
        const item = new SecurityTreeItem(
          label,
          vscode.TreeItemCollapsibleState.Collapsed
        );
        item.contextValue = 'riskGroup';
        item.description = `CVE ${cveExtensions} • Over-Priv ${overPrivilegedExtensions} • Vuln ${vulnerabilityExtensions}`;
        item.tooltip = `${level.toUpperCase()} risk group\nExtensions: ${results.length}\nDrivers across extensions: CVE ${cveExtensions}, Over-Privileged ${overPrivilegedExtensions}, Vulnerability ${vulnerabilityExtensions}`;
        items.push(item);
      }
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
      item.description = this.getResultDescription(result);
      items.push(item);
    }

    return items;
  }

  private getChildItems(element: SecurityTreeItem): SecurityTreeItem[] {
    const label = element.label;
    
    // Extract group info from label
    if (this.groupBy === 'risk') {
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
    
    const results = Array.from(this.scanResults.values())
      .filter(r => r.riskLevel === riskLevel)
      .sort((a, b) => b.riskScore - a.riskScore);

    for (const result of results) {
      const ext = result.extensionInfo;
      const item = new SecurityTreeItem(
        ext.displayName,
        vscode.TreeItemCollapsibleState.None,
        ext,
        result
      );
      item.description = this.getResultDescription(result);
      items.push(item);
    }

    return items;
  }

  private getExtensionsForPublisher(publisher: string): SecurityTreeItem[] {
    const items: SecurityTreeItem[] = [];
    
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
      item.description = this.getResultDescription(result);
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

  private getResultDescription(result: ScanResult): string {
    const base = `${result.riskScore}/100`;
    const drivers = this.getRiskDriverCounts(result.findings || []);
    const driversLabel = ` • CVE:${drivers.cve} OP:${drivers.overPrivileged} Vuln:${drivers.vulnerability}`;
    const marketSignal = result.extensionInfo.communitySignals?.find(signal => signal.source === 'vscode-marketplace');

    if (marketSignal?.updateAvailable) {
      return `${base}${driversLabel} • update available`;
    }

    return `${base}${driversLabel}`;
  }

  private getRiskDriverCounts(findings: SecurityFinding[]): { cve: number; overPrivileged: number; vulnerability: number } {
    const counts = {
      cve: 0,
      overPrivileged: 0,
      vulnerability: 0
    };

    for (const finding of findings) {
      const type = this.getFindingType(finding);
      if (type === FindingType.CVE) {
        counts.cve += 1;
      } else if (type === FindingType.OVER_PRIVILEGED) {
        counts.overPrivileged += 1;
      } else if (type === FindingType.VULNERABILITY) {
        counts.vulnerability += 1;
      }
    }

    return counts;
  }

  private getFindingType(finding: SecurityFinding): FindingType {
    if (finding.findingType) {
      return finding.findingType;
    }

    if (finding.cveId) {
      return FindingType.CVE;
    }

    if (finding.category === FindingCategory.PERMISSIONS) {
      return FindingType.OVER_PRIVILEGED;
    }

    if (finding.category === FindingCategory.UNSAFE_DEPENDENCY) {
      return FindingType.VULNERABILITY;
    }

    return FindingType.BEHAVIORAL;
  }

  getScanResult(extensionId: string): ScanResult | undefined {
    return this.scanResults.get(extensionId);
  }

  getAllScanResults(): ScanResult[] {
    return Array.from(this.scanResults.values());
  }
}
