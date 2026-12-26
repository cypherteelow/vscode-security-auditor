import * as vscode from 'vscode';
import * as path from 'path';
import { CodeLocation, FindingType, RiskLevel, RISK_LEVEL_ORDER, ScanResult, SecurityFinding, Severity, severityRank } from '../types';
import { PolicyManagerService } from '../config/policyManager';
import { countFindingsByType, resolveFindingType } from '../utils/findingType';
import { toFindingTypeLabel, toProvenanceLabel, toRiskLabel, toSeverityLabel, toTrustTierLabel, formatRelative } from '../utils/format';
import { buildPolicyAwareGrouping } from './treeGrouping';

export type GroupMode = 'risk' | 'publisher' | 'trust' | 'provenance';
export type FilterMode = 'all' | 'attention' | 'findings';

export type TreeNode = GroupNode | ExtensionNode | FindingNode | LocationNode | BlockedNode | MessageNode;

export interface GroupNode {
  kind: 'group';
  id: string;
  label: string;
  description?: string;
  tooltip?: string;
  icon: vscode.ThemeIcon;
  results: ScanResult[];
  expanded: boolean;
  blockedIds?: string[];
}

export interface ExtensionNode {
  kind: 'extension';
  result: ScanResult;
  extensionId: string;
  policyExtensionId: string;
  stale: boolean;
}

export interface FindingNode {
  kind: 'finding';
  result: ScanResult;
  finding: SecurityFinding;
  extensionId: string;
}

export interface LocationNode {
  kind: 'location';
  result: ScanResult;
  finding: SecurityFinding;
  location: CodeLocation;
}

export interface BlockedNode {
  kind: 'blocked';
  extensionId: string;
  policyExtensionId: string;
  installed: boolean;
  result?: ScanResult;
}

export interface MessageNode {
  kind: 'message';
  label: string;
  description?: string;
  icon?: vscode.ThemeIcon;
  command?: vscode.Command;
}

const RISK_ICONS: Record<RiskLevel, vscode.ThemeIcon> = {
  [RiskLevel.CRITICAL]: new vscode.ThemeIcon('error', new vscode.ThemeColor('errorForeground')),
  [RiskLevel.HIGH]: new vscode.ThemeIcon('warning', new vscode.ThemeColor('editorWarning.foreground')),
  [RiskLevel.MEDIUM]: new vscode.ThemeIcon('info', new vscode.ThemeColor('editorInfo.foreground')),
  [RiskLevel.LOW]: new vscode.ThemeIcon('pass', new vscode.ThemeColor('testing.iconPassed')),
  [RiskLevel.SAFE]: new vscode.ThemeIcon('shield', new vscode.ThemeColor('charts.blue'))
};

const SEVERITY_ICONS: Record<Severity, vscode.ThemeIcon> = {
  [Severity.CRITICAL]: new vscode.ThemeIcon('error', new vscode.ThemeColor('errorForeground')),
  [Severity.HIGH]: new vscode.ThemeIcon('warning', new vscode.ThemeColor('editorWarning.foreground')),
  [Severity.MEDIUM]: new vscode.ThemeIcon('circle-filled', new vscode.ThemeColor('editorInfo.foreground')),
  [Severity.LOW]: new vscode.ThemeIcon('circle-outline', new vscode.ThemeColor('testing.iconPassed')),
  [Severity.INFO]: new vscode.ThemeIcon('circle-small', new vscode.ThemeColor('descriptionForeground'))
};

export class SecurityTreeViewProvider implements vscode.TreeDataProvider<TreeNode> {
  private readonly changeEmitter = new vscode.EventEmitter<TreeNode | undefined | void>();
  public readonly onDidChangeTreeData = this.changeEmitter.event;

  private scanResults: ScanResult[] = [];
  private scanning = false;
  private groupMode: GroupMode;
  private filterMode: FilterMode = 'all';

  constructor(private readonly policyManager: PolicyManagerService, private readonly memento?: vscode.Memento) {
    const stored = memento?.get<string>('securityAuditor.treeGroupMode');
    this.groupMode = stored === 'publisher' || stored === 'trust' || stored === 'provenance' ? stored : 'risk';
    void vscode.commands.executeCommand('setContext', 'securityAuditor.groupMode', this.groupMode);
    void vscode.commands.executeCommand('setContext', 'securityAuditor.filterMode', this.filterMode);
  }

  public updateScanResults(results: ScanResult[]): void {
    this.scanResults = [...results];
    this.scanning = false;
    this.changeEmitter.fire();
  }

  public getScanResults(): ScanResult[] {
    return [...this.scanResults];
  }

  public setScanning(value: boolean): void {
    this.scanning = value;
    this.changeEmitter.fire();
  }

  public refresh(): void {
    this.changeEmitter.fire();
  }

  public getGroupMode(): GroupMode {
    return this.groupMode;
  }

  public setGroupMode(mode: GroupMode): void {
    this.groupMode = mode;
    void this.memento?.update('securityAuditor.treeGroupMode', mode);
    void vscode.commands.executeCommand('setContext', 'securityAuditor.groupMode', mode);
    this.changeEmitter.fire();
  }

  public getFilterMode(): FilterMode {
    return this.filterMode;
  }

  public setFilterMode(mode: FilterMode): void {
    this.filterMode = mode;
    void vscode.commands.executeCommand('setContext', 'securityAuditor.filterMode', mode);
    this.changeEmitter.fire();
  }

  // ───────────────────────────────────────────────────────────────────────────

  public getTreeItem(node: TreeNode): vscode.TreeItem {
    switch (node.kind) {
      case 'group': return this.groupItem(node);
      case 'extension': return this.extensionItem(node);
      case 'finding': return this.findingItem(node);
      case 'location': return this.locationItem(node);
      case 'blocked': return this.blockedItem(node);
      default: {
        const item = new vscode.TreeItem(node.label, vscode.TreeItemCollapsibleState.None);
        item.description = node.description;
        item.iconPath = node.icon;
        item.command = node.command;
        item.contextValue = 'message';
        return item;
      }
    }
  }

  public getChildren(node?: TreeNode): TreeNode[] {
    if (!node) {
      return this.rootNodes();
    }
    switch (node.kind) {
      case 'group':
        if (node.blockedIds) {
          return node.blockedIds.map(id => {
            const result = this.scanResults.find(r => r.extensionInfo.id === id);
            return { kind: 'blocked', extensionId: id, policyExtensionId: id, installed: Boolean(result), result } as BlockedNode;
          });
        }
        return node.results.map(result => this.toExtensionNode(result));
      case 'extension':
        return this.findingNodes(node.result);
      case 'blocked':
        return node.result ? this.findingNodes(node.result) : [];
      case 'finding': {
        const locations = node.finding.locations && node.finding.locations.length > 0 ? node.finding.locations : node.finding.location ? [node.finding.location] : [];
        return locations.map(location => ({ kind: 'location', result: node.result, finding: node.finding, location } as LocationNode));
      }
      default:
        return [];
    }
  }

  public getParent(): TreeNode | undefined {
    return undefined;
  }

  private rootNodes(): TreeNode[] {
    if (this.scanning && this.scanResults.length === 0) {
      return [{ kind: 'message', label: 'Scanning extensions…', icon: new vscode.ThemeIcon('sync~spin') }];
    }
    if (this.scanResults.length === 0) {
      return [
        { kind: 'message', label: 'No scan results yet', description: 'Run a scan to populate this view', icon: new vscode.ThemeIcon('info') },
        { kind: 'message', label: 'Scan all extensions', icon: new vscode.ThemeIcon('play'), command: { command: 'vscode-security-auditor.scanAllExtensions', title: 'Scan' } }
      ];
    }

    const filtered = this.applyFilter(this.scanResults);
    const groups: TreeNode[] = [];

    const blockList = this.policyManager.getBlockList();
    if (blockList.length > 0) {
      const installedBlocked = blockList.filter(id => this.scanResults.some(r => r.extensionInfo.id === id));
      groups.push({
        kind: 'group',
        id: 'blocklist',
        label: 'Blocklist',
        description: `${blockList.length} · ${installedBlocked.length} installed`,
        tooltip: 'Extensions you have blocked by policy. Blocklist takes precedence over allowlist.',
        icon: new vscode.ThemeIcon('circle-slash', new vscode.ThemeColor('errorForeground')),
        results: [],
        expanded: installedBlocked.length > 0,
        blockedIds: blockList
      });
    }

    switch (this.groupMode) {
      case 'publisher':
        groups.push(...this.groupBy(filtered, r => r.extensionInfo.publisherDisplayName || r.extensionInfo.publisher, 'organization'));
        break;
      case 'trust':
        groups.push(...this.groupBy(filtered, r => toTrustTierLabel(r.extensionInfo.trustTier), 'verified'));
        break;
      case 'provenance':
        groups.push(...this.groupBy(filtered, r => toProvenanceLabel(r.extensionInfo.provenance), 'package'));
        break;
      default:
        groups.push(...this.riskGroups(filtered));
        break;
    }

    if (this.scanning) {
      groups.unshift({ kind: 'message', label: 'Rescanning…', icon: new vscode.ThemeIcon('sync~spin') });
    }
    return groups;
  }

  private applyFilter(results: ScanResult[]): ScanResult[] {
    switch (this.filterMode) {
      case 'attention':
        return results.filter(r => r.riskLevel === RiskLevel.HIGH || r.riskLevel === RiskLevel.CRITICAL || r.riskLevel === RiskLevel.MEDIUM);
      case 'findings':
        return results.filter(r => r.findings.some(f => f.severity !== Severity.INFO));
      default:
        return results;
    }
  }

  private riskGroups(results: ScanResult[]): GroupNode[] {
    const grouping = buildPolicyAwareGrouping(results, this.policyManager.getAllowList(), this.policyManager.getBlockList());
    const groups: GroupNode[] = [];
    for (const level of RISK_LEVEL_ORDER) {
      const bucket = grouping.riskBuckets.get(level) || [];
      if (bucket.length === 0 && this.filterMode !== 'all') {
        continue;
      }
      groups.push({
        kind: 'group',
        id: `risk:${level}`,
        label: toRiskLabel(level),
        description: this.describeBucket(bucket),
        tooltip: this.bucketTooltip(level, bucket),
        icon: RISK_ICONS[level],
        results: bucket,
        expanded: level === RiskLevel.CRITICAL || level === RiskLevel.HIGH || level === RiskLevel.MEDIUM
      });
    }
    if (grouping.allowlistedResults.length > 0) {
      groups.push({
        kind: 'group',
        id: 'allowlist',
        label: 'Allowlist',
        description: `${grouping.allowlistedResults.length}` + (grouping.allowlistedResults.some(r => r.riskLevel === RiskLevel.HIGH || r.riskLevel === RiskLevel.CRITICAL) ? ' · contains HIGH/CRITICAL' : ''),
        tooltip: 'Extensions you have explicitly allowed. They are still scanned and shown here with their current score.',
        icon: new vscode.ThemeIcon('check-all', new vscode.ThemeColor('testing.iconPassed')),
        results: grouping.allowlistedResults,
        expanded: false
      });
    }
    return groups;
  }

  private groupBy(results: ScanResult[], keyFn: (r: ScanResult) => string, icon: string): GroupNode[] {
    const map = new Map<string, ScanResult[]>();
    for (const result of results) {
      const key = keyFn(result) || 'Unknown';
      const list = map.get(key) || [];
      list.push(result);
      map.set(key, list);
    }
    return Array.from(map.entries())
      .sort((a, b) => {
        const worstA = Math.max(...a[1].map(r => r.riskScore));
        const worstB = Math.max(...b[1].map(r => r.riskScore));
        return worstB - worstA || a[0].localeCompare(b[0]);
      })
      .map(([key, list]) => {
        list.sort((x, y) => y.riskScore - x.riskScore);
        const worst = list[0];
        return {
          kind: 'group',
          id: `${this.groupMode}:${key}`,
          label: key,
          description: this.describeBucket(list),
          tooltip: `${list.length} extension${list.length === 1 ? '' : 's'} · worst ${toRiskLabel(worst.riskLevel)} (${worst.riskScore})`,
          icon: worst.riskLevel === RiskLevel.SAFE || worst.riskLevel === RiskLevel.LOW ? new vscode.ThemeIcon(icon) : RISK_ICONS[worst.riskLevel],
          results: list,
          expanded: worst.riskLevel === RiskLevel.CRITICAL || worst.riskLevel === RiskLevel.HIGH
        } as GroupNode;
      });
  }

  private describeBucket(results: ScanResult[]): string {
    if (results.length === 0) {
      return '0';
    }
    const findings = results.flatMap(r => r.findings);
    const counts = countFindingsByType(findings);
    const parts: string[] = [`${results.length}`];
    if (counts.cve) { parts.push(`${counts.cve} CVE`); }
    if (counts.behavioral) { parts.push(`${counts.behavioral} behavioral`); }
    if (counts.overPrivileged) { parts.push(`${counts.overPrivileged} capability`); }
    return parts.join(' · ');
  }

  private bucketTooltip(level: RiskLevel, results: ScanResult[]): string {
    const ranges: Record<RiskLevel, string> = {
      [RiskLevel.CRITICAL]: '80–100 · verified malicious indicators or actively exploited vulnerabilities',
      [RiskLevel.HIGH]: '60–79 · serious advisories or hostile behaviour patterns',
      [RiskLevel.MEDIUM]: '40–59 · worth a look: moderate advisories or risky capability combinations',
      [RiskLevel.LOW]: '20–39 · routine developer-tool capabilities',
      [RiskLevel.SAFE]: '0–19 · no meaningful indicators'
    };
    return `${toRiskLabel(level)} ${ranges[level]}\n${results.length} extension${results.length === 1 ? '' : 's'}`;
  }

  // ───────────────────────────────────────────────────────────────────────────

  private toExtensionNode(result: ScanResult): ExtensionNode {
    const staleDays = Math.max(1, vscode.workspace.getConfiguration('securityAuditor').get<number>('staleScanDays', 3));
    const scanDate = result.scanDate instanceof Date ? result.scanDate : new Date(result.scanDate);
    const stale = Date.now() - scanDate.getTime() > staleDays * 24 * 60 * 60 * 1000;
    return { kind: 'extension', result, extensionId: result.extensionInfo.id, policyExtensionId: result.extensionInfo.id, stale };
  }

  private findingNodes(result: ScanResult): TreeNode[] {
    if (result.findings.length === 0) {
      return [{ kind: 'message', label: 'No findings', icon: new vscode.ThemeIcon('check') }];
    }
    const sorted = [...result.findings].sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || b.confidence - a.confidence);
    return sorted.map(finding => ({ kind: 'finding', result, finding, extensionId: result.extensionInfo.id } as FindingNode));
  }

  private groupItem(node: GroupNode): vscode.TreeItem {
    const hasChildren = node.blockedIds ? node.blockedIds.length > 0 : node.results.length > 0;
    const item = new vscode.TreeItem(node.label, hasChildren ? (node.expanded ? vscode.TreeItemCollapsibleState.Expanded : vscode.TreeItemCollapsibleState.Collapsed) : vscode.TreeItemCollapsibleState.None);
    item.id = `group:${node.id}`;
    item.description = node.description;
    item.tooltip = node.tooltip;
    item.iconPath = node.icon;
    item.contextValue = 'group';
    return item;
  }

  private extensionItem(node: ExtensionNode): vscode.TreeItem {
    const { result } = node;
    const info = result.extensionInfo;
    const item = new vscode.TreeItem(info.displayName, result.findings.length > 0 ? vscode.TreeItemCollapsibleState.Collapsed : vscode.TreeItemCollapsibleState.None);
    item.id = `ext:${info.id}:${this.groupMode}`;
    item.iconPath = RISK_ICONS[result.riskLevel];
    const topDriver = result.riskBreakdown?.topDriver;
    const descParts = [`${result.riskScore}`];
    if (topDriver && topDriver.impact > 0) {
      descParts.push(topDriver.title);
    } else if (result.findings.length === 0) {
      descParts.push('no findings');
    }
    if (node.stale) {
      descParts.push('stale');
    }
    item.description = descParts.join(' · ');
    item.contextValue = this.policyManager.isInBlockList(info.id) ? 'blockedExtensionInstalled' : 'extension';
    item.tooltip = this.extensionTooltip(result, node.stale);
    item.command = { command: 'vscode-security-auditor.viewExtensionDetails', title: 'View details', arguments: [node] };
    return item;
  }

  private extensionTooltip(result: ScanResult, stale: boolean): vscode.MarkdownString {
    const info = result.extensionInfo;
    const counts = countFindingsByType(result.findings);
    const md = new vscode.MarkdownString(undefined, true);
    md.isTrusted = true;
    md.appendMarkdown(`**${info.displayName}** \`${info.id}\` v${info.version}\n\n`);
    md.appendMarkdown(`$(shield) **${toRiskLabel(result.riskLevel)} ${result.riskScore}/100**${stale ? ' · _stale scan_' : ''}\n\n`);
    md.appendMarkdown(`${info.publisherDisplayName || info.publisher} · ${toTrustTierLabel(info.trustTier)} · ${toProvenanceLabel(info.provenance)}\n\n`);
    const b = result.riskBreakdown;
    if (b?.topDriver && b.topImpact > 0) {
      md.appendMarkdown(`**Top driver:** ${toSeverityLabel(b.topDriver.severity)} ${b.topDriver.title} (\`${b.topDriver.findingId}\`) → ${b.topImpact.toFixed(1)}\n\n`);
      if (b.additionalCount > 0) {
        md.appendMarkdown(`+${b.additionalImpact.toFixed(1)} from ${b.additionalCount} more finding${b.additionalCount === 1 ? '' : 's'}`);
      }
      if (b.combinationMultiplier !== 1) {
        md.appendMarkdown(` · ×${b.combinationMultiplier.toFixed(2)} combinations`);
      }
      if (b.contextMultiplier !== 1) {
        md.appendMarkdown(` · ×${b.contextMultiplier.toFixed(2)} context`);
      }
      if (b.floor) {
        md.appendMarkdown(` · floor ${b.floor.value}`);
      }
      md.appendMarkdown('\n\n');
    }
    md.appendMarkdown(`Findings: ${result.findings.length} · CVE ${counts.cve} · behavioral ${counts.behavioral} · capability ${counts.overPrivileged} · reputation ${counts.reputation}\n\n`);
    md.appendMarkdown(`Scanned ${formatRelative(result.scanDate)}`);
    return md;
  }

  private findingItem(node: FindingNode): vscode.TreeItem {
    const { finding } = node;
    const locations = finding.locations && finding.locations.length > 0 ? finding.locations : finding.location ? [finding.location] : [];
    const item = new vscode.TreeItem(finding.title, locations.length > 0 ? vscode.TreeItemCollapsibleState.Collapsed : vscode.TreeItemCollapsibleState.None);
    item.id = `finding:${node.extensionId}:${finding.id}:${finding.package?.name || ''}:${this.groupMode}`;
    item.iconPath = SEVERITY_ICONS[finding.severity];
    const type = resolveFindingType(finding);
    const parts = [toSeverityLabel(finding.severity), toFindingTypeLabel(type)];
    if (finding.cvss) { parts.push(`CVSS ${finding.cvss.score.toFixed(1)}`); }
    if (finding.kev) { parts.push('KEV'); }
    if (finding.occurrences && finding.occurrences > 1) { parts.push(`×${finding.occurrences}`); }
    item.description = parts.join(' · ');
    item.contextValue = type === FindingType.CVE ? 'findingCve' : 'finding';
    const md = new vscode.MarkdownString(undefined, true);
    md.appendMarkdown(`**${finding.title}** \`${finding.id}\`\n\n${finding.description}\n\n`);
    md.appendMarkdown(`**Evidence:** ${finding.evidence}\n\n**Recommendation:** ${finding.recommendation}\n\n`);
    md.appendMarkdown(`Confidence ${Math.round(finding.confidence * 100)}%${finding.source ? ` · source ${finding.source}` : ''}${finding.cwe ? ` · ${finding.cwe}` : ''}`);
    item.tooltip = md;
    if (locations.length === 0) {
      item.command = { command: 'vscode-security-auditor.viewExtensionDetails', title: 'View details', arguments: [{ kind: 'extension', extensionId: node.extensionId, result: node.result }] };
    }
    return item;
  }

  private locationItem(node: LocationNode): vscode.TreeItem {
    const { location } = node;
    const label = `${location.file}${location.line ? `:${location.line}` : ''}`;
    const item = new vscode.TreeItem(label, vscode.TreeItemCollapsibleState.None);
    item.iconPath = new vscode.ThemeIcon('go-to-file');
    item.description = location.snippet ? location.snippet.slice(0, 80) : undefined;
    item.tooltip = location.snippet || label;
    item.contextValue = 'location';
    const fullPath = path.join(node.result.extensionInfo.installPath, location.file);
    const uri = vscode.Uri.file(fullPath);
    const line = Math.max(0, (location.line || 1) - 1);
    const column = Math.max(0, (location.column || 1) - 1);
    item.resourceUri = uri;
    item.command = {
      command: 'vscode.open',
      title: 'Open location',
      arguments: [uri, { selection: new vscode.Range(line, column, line, column), preview: true } as vscode.TextDocumentShowOptions]
    };
    return item;
  }

  private blockedItem(node: BlockedNode): vscode.TreeItem {
    const label = node.result?.extensionInfo.displayName || node.extensionId;
    const item = new vscode.TreeItem(label, node.result && node.result.findings.length > 0 ? vscode.TreeItemCollapsibleState.Collapsed : vscode.TreeItemCollapsibleState.None);
    item.id = `blocked:${node.extensionId}`;
    item.description = node.installed ? `${node.result?.riskScore ?? '—'} · installed · disable from Extensions view` : 'not installed';
    item.iconPath = node.installed ? new vscode.ThemeIcon('circle-slash', new vscode.ThemeColor('errorForeground')) : new vscode.ThemeIcon('circle-slash', new vscode.ThemeColor('descriptionForeground'));
    item.contextValue = node.installed ? 'blockedExtensionInstalled' : 'blockedExtensionMissing';
    item.tooltip = node.installed
      ? `${node.extensionId} is blocklisted but still installed. VS Code does not allow extensions to disable each other; disable it from the Extensions view.`
      : `${node.extensionId} is blocklisted and not currently installed.`;
    if (node.result) {
      item.command = { command: 'vscode-security-auditor.viewExtensionDetails', title: 'View details', arguments: [{ kind: 'extension', extensionId: node.extensionId, result: node.result }] };
    }
    return item;
  }
}
