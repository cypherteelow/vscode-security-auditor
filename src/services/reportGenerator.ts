import * as vscode from 'vscode';
import * as os from 'os';
import * as path from 'path';
import {
  AuditReport,
  CommunityReputation,
  ExtensionInfo,
  FindingCategory,
  FindingType,
  RiskLevel,
  RiskScoreBreakdown,
  RISK_LEVEL_ORDER,
  ScanResult,
  ScanTrendSummary,
  SecurityFinding,
  Severity,
  severityRank
} from '../types';
import { RiskAnalyzerService, RISK_THRESHOLDS } from './riskAnalyzer';
import { ScannerTelemetrySnapshot } from './staticScanner';
import { TrustAssessment, getTrustAssessment } from '../utils/trustProfiles';
import { countFindingsByType, FindingTypeCounts, resolveFindingType } from '../utils/findingType';
import {
  escapeHtml,
  escapeMarkdownCell,
  formatCompact,
  formatDate,
  formatDateOnly,
  formatNumber,
  sanitizeForFileName,
  toFindingTypeLabel,
  toProvenanceLabel,
  toRiskLabel,
  toSeverityLabel,
  toTrustTierLabel
} from '../utils/format';
import { htmlDocument, riskDonut, scoreRing, ThemeMode } from '../ui/webviewTheme';

export interface ExtensionReportContext {
  trustAssessment: TrustAssessment;
  explanation: string;
  actions: string[];
  policyRecommendation: string;
}

export interface ReportOptions {
  telemetry?: ScannerTelemetrySnapshot;
  trend?: ScanTrendSummary;
  allowList?: string[];
  blockList?: string[];
  toolVersion?: string;
  /** Webview mode uses VS Code theme colours; standalone is for exported files. */
  theme?: ThemeMode;
}

export type ReportFormat = 'html' | 'markdown' | 'json' | 'sarif' | 'csv';
export type ExecutiveFormat = 'html' | 'markdown';
export type ExtensionReportFormat = 'html' | 'markdown' | 'json';

interface SourceStatus {
  name: string;
  enabled: boolean;
  state: 'ok' | 'degraded' | 'off';
  detail: string;
  url: string;
}

interface ExtensionRow {
  result: ScanResult;
  info: ExtensionInfo;
  breakdown: RiskScoreBreakdown;
  trust: TrustAssessment;
  marketplace?: CommunityReputation;
  github?: CommunityReputation;
  policy: 'allow' | 'block' | 'none';
  counts: FindingTypeCounts;
}

interface CveRow {
  extensionId: string;
  displayName: string;
  finding: SecurityFinding;
}

interface ReportModel {
  generatedAt: Date;
  toolVersion: string;
  theme: ThemeMode;
  rows: ExtensionRow[];
  attention: ExtensionRow[];
  byRisk: Record<RiskLevel, number>;
  bySeverity: Record<Severity, number>;
  byType: FindingTypeCounts;
  totalFindings: number;
  totalExtensions: number;
  builtinCount: number;
  sideloadedCount: number;
  trustedCount: number;
  posture: { level: RiskLevel; headline: string; detail: string };
  cves: CveRow[];
  kevCount: number;
  maliciousCount: number;
  capabilities: Array<{ row: ExtensionRow; findings: SecurityFinding[] }>;
  behavioral: Array<{ row: ExtensionRow; findings: SecurityFinding[] }>;
  reputation: Array<{ row: ExtensionRow; findings: SecurityFinding[] }>;
  ai: Array<{ row: ExtensionRow; findings: SecurityFinding[] }>;
  updates: Array<{ row: ExtensionRow; installed: string; latest: string }>;
  policy: { allow: string[]; block: string[]; blockedInstalled: ExtensionRow[]; allowlistedHighRisk: ExtensionRow[]; conflicts: string[] };
  sources: SourceStatus[];
  recommendations: string[];
  trend?: ScanTrendSummary;
  detailedTypes: Set<FindingType>;
  telemetry?: ScannerTelemetrySnapshot;
}

const TOOL_NAME = 'BEYLIM VSC Scanner';
const TOOL_URL = 'https://github.com/cypherteelow/vscode-security-auditor';

/**
 * Builds every report format from a single normalised model so the numbers agree across the
 * dashboard, HTML, Markdown, JSON, SARIF and CSV outputs.
 */
export class ReportGeneratorService {
  constructor(private readonly riskAnalyzer: RiskAnalyzerService = new RiskAnalyzerService()) {}

  // ───────────────────────────────────────────────────────────────────────────
  // Audit report (data)
  // ───────────────────────────────────────────────────────────────────────────

  public generateAuditReport(scanResults: ScanResult[], trend?: ScanTrendSummary): AuditReport {
    const riskDistribution = new Map<RiskLevel, number>();
    for (const level of RISK_LEVEL_ORDER) {
      riskDistribution.set(level, 0);
    }
    for (const result of scanResults) {
      riskDistribution.set(result.riskLevel, (riskDistribution.get(result.riskLevel) || 0) + 1);
    }

    const sorted = [...scanResults].sort((a, b) => b.riskScore - a.riskScore);
    const topRisks = sorted.slice(0, 10).map(result => ({ ...result.extensionInfo, riskScore: result.riskScore, riskLevel: result.riskLevel }));
    const findings = scanResults.flatMap(result => result.findings);

    return {
      generatedAt: new Date(),
      totalExtensions: scanResults.length,
      scannedExtensions: scanResults.length,
      riskDistribution,
      topRisks,
      findings,
      recommendations: this.buildRecommendations(scanResults, riskDistribution),
      scanResults: [...scanResults],
      trend
    };
  }

  private buildRecommendations(scanResults: ScanResult[], distribution: Map<RiskLevel, number>): string[] {
    const recommendations: string[] = [];
    const critical = distribution.get(RiskLevel.CRITICAL) || 0;
    const high = distribution.get(RiskLevel.HIGH) || 0;
    const medium = distribution.get(RiskLevel.MEDIUM) || 0;

    if (critical > 0) {
      recommendations.push(`${critical} critical-risk extension${critical === 1 ? '' : 's'}: disable now and review the top driver for each before re-enabling.`);
    }
    if (high > 0) {
      recommendations.push(`${high} high-risk extension${high === 1 ? '' : 's'}: review within the week and consider adding to the blocklist until the publisher ships a fix.`);
    }
    if (medium > 0) {
      recommendations.push(`${medium} medium-risk extension${medium === 1 ? '' : 's'}: confirm the flagged capabilities match the extension's documented purpose.`);
    }

    const allFindings = scanResults.flatMap(r => r.findings);
    const kev = allFindings.filter(f => f.kev).length;
    if (kev > 0) {
      recommendations.push(`${kev} finding${kev === 1 ? '' : 's'} reference CISA Known Exploited Vulnerabilities; these are being exploited in the wild and take priority over every other item.`);
    }
    const malicious = allFindings.filter(f => f.id.startsWith('OSV_MAL-')).length;
    if (malicious > 0) {
      recommendations.push(`${malicious} dependency ${malicious === 1 ? 'is' : 'are'} listed as malicious by OSV. Uninstall the affected extension and rotate credentials available to VS Code.`);
    }
    const fixable = allFindings.filter(f => resolveFindingType(f) === FindingType.CVE && f.package?.fixedVersion).length;
    if (fixable > 0) {
      recommendations.push(`${fixable} advisor${fixable === 1 ? 'y has' : 'ies have'} a fixed dependency version; check for extension updates first, then contact publishers who have not shipped one.`);
    }
    const sideloaded = scanResults.filter(r => r.extensionInfo.provenance === 'vsix' && r.riskLevel !== RiskLevel.SAFE).length;
    if (sideloaded > 0) {
      recommendations.push(`${sideloaded} sideloaded VSIX extension${sideloaded === 1 ? '' : 's'} carr${sideloaded === 1 ? 'ies' : 'y'} findings; prefer Marketplace installs so signature checks and updates apply.`);
    }
    if (recommendations.length === 0) {
      recommendations.push('No action required. Keep automatic scanning enabled so new advisories are caught as they are published.');
    }
    return recommendations;
  }

  // ───────────────────────────────────────────────────────────────────────────
  // Model
  // ───────────────────────────────────────────────────────────────────────────

  public buildModel(report: AuditReport, options: ReportOptions = {}): ReportModel {
    const results = report.scanResults || [];
    const allow = new Set((options.allowList || []).map(id => id.trim()).filter(Boolean));
    const block = new Set((options.blockList || []).map(id => id.trim()).filter(Boolean));
    const detailedTypes = this.getDetailedFindingTypes();

    const rows: ExtensionRow[] = results
      .map(result => {
        const info = result.extensionInfo;
        const breakdown = result.riskBreakdown || this.riskAnalyzer.getRiskScoreBreakdown(info, result.findings);
        const signals = info.communitySignals || (info.communityReputation ? [info.communityReputation] : []);
        return {
          result,
          info,
          breakdown,
          trust: getTrustAssessment(info),
          marketplace: signals.find(s => s.source === 'vscode-marketplace'),
          github: signals.find(s => s.source === 'github'),
          policy: block.has(info.id) ? 'block' : allow.has(info.id) ? 'allow' : 'none',
          counts: countFindingsByType(result.findings)
        } as ExtensionRow;
      })
      .sort((a, b) => b.result.riskScore - a.result.riskScore || a.info.displayName.localeCompare(b.info.displayName));

    const byRisk: Record<RiskLevel, number> = { critical: 0, high: 0, medium: 0, low: 0, safe: 0 } as Record<RiskLevel, number>;
    const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 } as Record<Severity, number>;
    const allFindings: SecurityFinding[] = [];
    for (const row of rows) {
      byRisk[row.result.riskLevel] += 1;
      for (const finding of row.result.findings) {
        bySeverity[finding.severity] += 1;
        allFindings.push(finding);
      }
    }

    const cves: CveRow[] = [];
    const capabilities: ReportModel['capabilities'] = [];
    const behavioral: ReportModel['behavioral'] = [];
    const reputation: ReportModel['reputation'] = [];
    const ai: ReportModel['ai'] = [];
    const updates: ReportModel['updates'] = [];

    for (const row of rows) {
      const findings = row.result.findings;
      for (const finding of findings) {
        if (resolveFindingType(finding) === FindingType.CVE) {
          cves.push({ extensionId: row.info.id, displayName: row.info.displayName, finding });
        }
      }
      const cap = findings.filter(f => resolveFindingType(f) === FindingType.OVER_PRIVILEGED);
      if (cap.length) { capabilities.push({ row, findings: cap }); }
      const beh = findings.filter(f => resolveFindingType(f) === FindingType.BEHAVIORAL && f.category !== FindingCategory.AI_INTEGRATION);
      if (beh.length) { behavioral.push({ row, findings: beh }); }
      const rep = findings.filter(f => resolveFindingType(f) === FindingType.REPUTATION);
      if (rep.length) { reputation.push({ row, findings: rep }); }
      const aiFindings = findings.filter(f => f.category === FindingCategory.AI_INTEGRATION);
      if (aiFindings.length) { ai.push({ row, findings: aiFindings }); }
      if (row.marketplace?.updateAvailable && row.marketplace.latestVersion) {
        updates.push({ row, installed: row.info.version, latest: row.marketplace.latestVersion });
      }
    }

    cves.sort((a, b) => severityRank(a.finding.severity) - severityRank(b.finding.severity) || (b.finding.cvss?.score || 0) - (a.finding.cvss?.score || 0));

    const attention = rows.filter(r => r.result.riskLevel === RiskLevel.CRITICAL || r.result.riskLevel === RiskLevel.HIGH);
    const posture = this.computePosture(rows, byRisk, allFindings);
    const conflicts = Array.from(allow).filter(id => block.has(id));

    return {
      generatedAt: report.generatedAt,
      toolVersion: options.toolVersion || '0.4.1',
      theme: options.theme || 'standalone',
      rows,
      attention,
      byRisk,
      bySeverity,
      byType: countFindingsByType(allFindings),
      totalFindings: allFindings.length,
      totalExtensions: rows.length,
      builtinCount: rows.filter(r => r.info.isBuiltin).length,
      sideloadedCount: rows.filter(r => r.info.provenance === 'vsix').length,
      trustedCount: rows.filter(r => r.trust.trusted).length,
      posture,
      cves,
      kevCount: allFindings.filter(f => f.kev).length,
      maliciousCount: allFindings.filter(f => f.id.startsWith('OSV_MAL-')).length,
      capabilities,
      behavioral,
      reputation,
      ai,
      updates,
      policy: {
        allow: Array.from(allow).sort(),
        block: Array.from(block).sort(),
        blockedInstalled: rows.filter(r => r.policy === 'block'),
        allowlistedHighRisk: rows.filter(r => r.policy === 'allow' && (r.result.riskLevel === RiskLevel.HIGH || r.result.riskLevel === RiskLevel.CRITICAL)),
        conflicts
      },
      sources: this.buildSourceStatus(options.telemetry),
      recommendations: report.recommendations,
      trend: options.trend || report.trend,
      detailedTypes,
      telemetry: options.telemetry
    };
  }

  private computePosture(rows: ExtensionRow[], byRisk: Record<RiskLevel, number>, findings: SecurityFinding[]): ReportModel['posture'] {
    if (rows.length === 0) {
      return { level: RiskLevel.SAFE, headline: 'No scan data', detail: 'Run a scan to evaluate installed extensions.' };
    }
    const kev = findings.some(f => f.kev);
    const malicious = findings.some(f => f.id.startsWith('OSV_MAL-'));
    if (byRisk.critical > 0 || kev || malicious) {
      return {
        level: RiskLevel.CRITICAL,
        headline: `${byRisk.critical} extension${byRisk.critical === 1 ? '' : 's'} need immediate action`,
        detail: kev || malicious
          ? 'Known-exploited or malicious components are present. Disable the affected extensions before continuing work.'
          : 'Critical-risk extensions are installed. Review the top driver for each and disable until resolved.'
      };
    }
    if (byRisk.high > 0) {
      return {
        level: RiskLevel.HIGH,
        headline: `${byRisk.high} high-risk extension${byRisk.high === 1 ? '' : 's'} to review`,
        detail: 'No verified exploitation, but serious advisories or hostile behaviour patterns were found.'
      };
    }
    if (byRisk.medium > 0) {
      return {
        level: RiskLevel.MEDIUM,
        headline: `${byRisk.medium} extension${byRisk.medium === 1 ? '' : 's'} worth a look`,
        detail: 'Medium findings are typically capability combinations or moderate advisories. Review when convenient.'
      };
    }
    if (byRisk.low > 0) {
      return {
        level: RiskLevel.LOW,
        headline: 'Posture is healthy',
        detail: 'Only routine capabilities were detected. No action required.'
      };
    }
    return { level: RiskLevel.SAFE, headline: 'Posture is clean', detail: 'No meaningful risk indicators across installed extensions.' };
  }

  private buildSourceStatus(telemetry?: ScannerTelemetrySnapshot): SourceStatus[] {
    if (!telemetry) {
      return [
        { name: 'OSV.dev (Google / OpenSSF)', enabled: true, state: 'off', detail: 'No scan telemetry available yet.', url: 'https://osv.dev' },
        { name: 'NIST NVD 2.0', enabled: true, state: 'off', detail: 'No scan telemetry available yet.', url: 'https://nvd.nist.gov' },
        { name: 'CISA KEV (via NVD)', enabled: true, state: 'off', detail: 'No scan telemetry available yet.', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog' },
        { name: 'VS Code Marketplace', enabled: true, state: 'off', detail: 'No scan telemetry available yet.', url: 'https://marketplace.visualstudio.com' },
        { name: 'GitHub repositories', enabled: true, state: 'off', detail: 'No scan telemetry available yet.', url: 'https://docs.github.com/rest' }
      ];
    }
    const intel = telemetry.intel;
    const osvState: SourceStatus['state'] = !telemetry.liveCveEnabled ? 'off' : intel.osvErrors > 0 && intel.osvRequests === 0 ? 'degraded' : 'ok';
    const nvdState: SourceStatus['state'] = !telemetry.nvdCrossCheckEnabled ? 'off' : intel.nvdRateLimited > 0 || intel.nvdSkipped > 0 ? 'degraded' : 'ok';
    const mktState: SourceStatus['state'] = !telemetry.onlineReputationEnabled ? 'off' : intel.marketplaceErrors > 0 && intel.marketplaceRequests === 0 ? 'degraded' : 'ok';
    const ghState: SourceStatus['state'] = !telemetry.githubReputationEnabled || !telemetry.onlineReputationEnabled ? 'off' : intel.githubRateLimited > 0 ? 'degraded' : 'ok';
    return [
      {
        name: 'OSV.dev (Google / OpenSSF)',
        enabled: telemetry.liveCveEnabled,
        state: osvState,
        detail: telemetry.liveCveEnabled
          ? `${telemetry.liveCveQueries} package versions queried · ${intel.osvRequests} requests · ${intel.osvCacheHits} cache hits · ${telemetry.liveCveFindings} advisories${intel.osvErrors ? ` · ${intel.osvErrors} errors` : ''}`
          : 'Disabled in settings (enableLiveCveChecks).',
        url: 'https://osv.dev'
      },
      {
        name: 'NIST NVD 2.0',
        enabled: telemetry.nvdCrossCheckEnabled,
        state: nvdState,
        detail: telemetry.nvdCrossCheckEnabled
          ? `${intel.nvdRequests} requests · ${intel.nvdCacheHits} cache hits · ${telemetry.nvdConfirmedFindings} CVEs corroborated${intel.nvdRateLimited ? ` · rate limited ${intel.nvdRateLimited}×` : ''}${intel.nvdSkipped ? ` · ${intel.nvdSkipped} skipped (budget)` : ''} · API key ${telemetry.nvdApiKeyConfigured ? 'configured' : 'not set (5 req/30s)'}`
          : 'Disabled in settings (enableNvdCrossCheck).',
        url: 'https://nvd.nist.gov/developers/vulnerabilities'
      },
      {
        name: 'CISA Known Exploited Vulnerabilities',
        enabled: telemetry.nvdCrossCheckEnabled,
        state: nvdState,
        detail: telemetry.nvdCrossCheckEnabled ? `${telemetry.kevFindings} KEV-listed finding${telemetry.kevFindings === 1 ? '' : 's'} (flag read from NVD records)` : 'Requires NVD cross-check.',
        url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'
      },
      {
        name: 'VS Code Marketplace',
        enabled: telemetry.onlineReputationEnabled,
        state: mktState,
        detail: telemetry.onlineReputationEnabled
          ? `${intel.marketplaceRequests} requests · ${intel.marketplaceCacheHits} cache hits${intel.marketplaceErrors ? ` · ${intel.marketplaceErrors} errors` : ''}`
          : 'Disabled in settings (enableOnlineReputation).',
        url: 'https://marketplace.visualstudio.com/vscode'
      },
      {
        name: 'GitHub repositories',
        enabled: telemetry.githubReputationEnabled && telemetry.onlineReputationEnabled,
        state: ghState,
        detail: telemetry.githubReputationEnabled && telemetry.onlineReputationEnabled
          ? `${intel.githubRequests} requests · ${intel.githubCacheHits} cache hits${intel.githubRateLimited ? ' · rate limit reached' : ''} · token ${telemetry.githubTokenConfigured ? 'configured' : 'not set (60 req/h)'}`
          : 'Disabled in settings (enableGitHubReputation).',
        url: 'https://docs.github.com/rest/repos/repos'
      }
    ];
  }

  private getDetailedFindingTypes(): Set<FindingType> {
    const configured = vscode.workspace.getConfiguration('securityAuditor').get<string[]>('reportDetailedFindingTypes');
    const all = new Set<FindingType>([FindingType.CVE, FindingType.VULNERABILITY, FindingType.OVER_PRIVILEGED, FindingType.REPUTATION, FindingType.BEHAVIORAL]);
    if (!Array.isArray(configured) || configured.length === 0) {
      return all;
    }
    const result = new Set<FindingType>();
    for (const value of configured) {
      if ((Object.values(FindingType) as string[]).includes(value)) {
        result.add(value as FindingType);
      }
    }
    return result.size > 0 ? result : all;
  }

  // ───────────────────────────────────────────────────────────────────────────
  // JSON / SARIF / CSV
  // ───────────────────────────────────────────────────────────────────────────

  public exportToJSON(report: AuditReport, options: ReportOptions = {}): string {
    const model = this.buildModel(report, options);
    const payload = {
      schema: 'beylim-vsc-scanner/audit-report',
      schemaVersion: 2,
      generatedAt: model.generatedAt.toISOString(),
      tool: { name: TOOL_NAME, version: model.toolVersion, url: TOOL_URL, riskModel: 'beylim-v2' },
      summary: {
        totalExtensions: model.totalExtensions,
        builtinExtensions: model.builtinCount,
        sideloadedExtensions: model.sideloadedCount,
        trustedPublisherExtensions: model.trustedCount,
        totalFindings: model.totalFindings,
        riskDistribution: model.byRisk,
        severityDistribution: model.bySeverity,
        findingTypes: model.byType,
        kevFindings: model.kevCount,
        maliciousPackages: model.maliciousCount,
        posture: model.posture
      },
      dataSources: model.sources,
      trend: model.trend,
      policy: {
        allowList: model.policy.allow,
        blockList: model.policy.block,
        conflicts: model.policy.conflicts,
        blockedButInstalled: model.policy.blockedInstalled.map(r => r.info.id),
        allowlistedHighRisk: model.policy.allowlistedHighRisk.map(r => r.info.id)
      },
      recommendations: model.recommendations,
      cveRegister: model.cves.map(c => this.serializeCve(c)),
      extensions: model.rows.map(row => this.serializeExtension(row)),
      scoringModel: this.describeScoringModel()
    };
    return JSON.stringify(payload, null, 2);
  }

  private serializeCve(row: CveRow): Record<string, unknown> {
    const f = row.finding;
    return {
      extensionId: row.extensionId,
      displayName: row.displayName,
      id: f.cveId || f.id,
      severity: f.severity,
      cvss: f.cvss,
      kev: Boolean(f.kev),
      package: f.package,
      source: f.source,
      title: f.title,
      references: f.references
    };
  }

  private serializeExtension(row: ExtensionRow): Record<string, unknown> {
    const { info, result, breakdown } = row;
    return {
      id: info.id,
      displayName: info.displayName,
      version: info.version,
      publisher: info.publisher,
      publisherDisplayName: info.publisherDisplayName,
      isBuiltin: info.isBuiltin,
      provenance: info.provenance,
      installedAt: info.installedAt ? new Date(info.installedAt).toISOString() : undefined,
      isPreRelease: info.isPreRelease,
      trustTier: info.trustTier,
      trust: { trusted: row.trust.trusted, source: row.trust.source, reason: row.trust.reason },
      policy: row.policy,
      scanDate: result.scanDate instanceof Date ? result.scanDate.toISOString() : result.scanDate,
      riskScore: result.riskScore,
      riskLevel: result.riskLevel,
      breakdown,
      summary: {
        totalFindings: result.summary.totalFindings,
        critical: result.summary.criticalFindings,
        high: result.summary.highFindings,
        medium: result.summary.mediumFindings,
        low: result.summary.lowFindings,
        info: result.summary.infoFindings,
        byType: row.counts
      },
      marketplace: row.marketplace,
      github: row.github,
      bundle: info.bundle,
      findings: result.findings.map(f => ({
        id: f.id,
        type: resolveFindingType(f),
        severity: f.severity,
        category: f.category,
        title: f.title,
        description: f.description,
        evidence: f.evidence,
        recommendation: f.recommendation,
        confidence: f.confidence,
        occurrences: f.occurrences,
        locations: f.locations || (f.location ? [f.location] : undefined),
        cweId: f.cwe,
        cveId: f.cveId,
        cvss: f.cvss,
        kev: f.kev,
        package: f.package,
        source: f.source,
        references: f.references,
        hard: f.hard
      }))
    };
  }

  public exportToSarif(report: AuditReport, options: ReportOptions = {}): string {
    const model = this.buildModel(report, options);
    const rules = new Map<string, Record<string, unknown>>();
    const results: Array<Record<string, unknown>> = [];

    for (const row of model.rows) {
      for (const finding of row.result.findings) {
        const ruleId = finding.id.replace(/[^A-Za-z0-9_.-]/g, '_');
        if (!rules.has(ruleId)) {
          rules.set(ruleId, {
            id: ruleId,
            name: finding.title,
            shortDescription: { text: finding.title },
            fullDescription: { text: finding.description },
            help: { text: finding.recommendation },
            helpUri: finding.references?.[0]?.url,
            properties: {
              category: finding.category,
              findingType: resolveFindingType(finding),
              ...(finding.cwe ? { cwe: finding.cwe } : {}),
              ...(finding.cveId ? { cve: finding.cveId } : {})
            }
          });
        }
        const locations = (finding.locations && finding.locations.length > 0 ? finding.locations : finding.location ? [finding.location] : [{ file: 'package.json' }])
          .map(loc => ({
            physicalLocation: {
              artifactLocation: { uri: loc.file.replace(/\\/g, '/'), uriBaseId: 'EXTENSION_ROOT' },
              ...(loc.line ? { region: { startLine: loc.line, ...(loc.column ? { startColumn: loc.column } : {}), ...(loc.snippet ? { snippet: { text: loc.snippet } } : {}) } } : {})
            }
          }));
        results.push({
          ruleId,
          level: this.sarifLevel(finding.severity),
          message: { text: `${finding.title} — ${finding.description}` },
          locations,
          partialFingerprints: { extensionId: row.info.id, findingId: finding.id, package: finding.package?.name || '' },
          properties: {
            extensionId: row.info.id,
            extensionVersion: row.info.version,
            publisher: row.info.publisher,
            riskScore: row.result.riskScore,
            riskLevel: row.result.riskLevel,
            severity: finding.severity,
            confidence: finding.confidence,
            evidence: finding.evidence,
            source: finding.source,
            ...(finding.cvss ? { cvss: finding.cvss } : {}),
            ...(finding.kev ? { kev: true } : {})
          }
        });
      }
    }

    const sarif = {
      $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
      version: '2.1.0',
      runs: [{
        tool: {
          driver: {
            name: TOOL_NAME,
            version: model.toolVersion,
            informationUri: TOOL_URL,
            rules: Array.from(rules.values())
          }
        },
        originalUriBaseIds: {
          EXTENSION_ROOT: { description: { text: 'Root folder of the scanned extension; see result properties.extensionId.' } }
        },
        invocations: [{ executionSuccessful: true, endTimeUtc: model.generatedAt.toISOString() }],
        results,
        properties: { riskDistribution: model.byRisk, posture: model.posture }
      }]
    };
    return JSON.stringify(sarif, null, 2);
  }

  private sarifLevel(severity: Severity): 'error' | 'warning' | 'note' | 'none' {
    switch (severity) {
      case Severity.CRITICAL:
      case Severity.HIGH: return 'error';
      case Severity.MEDIUM: return 'warning';
      case Severity.LOW: return 'note';
      default: return 'none';
    }
  }

  public exportToCSV(report: AuditReport, options: ReportOptions = {}): string {
    const model = this.buildModel(report, options);
    const header = ['extension_id', 'display_name', 'version', 'publisher', 'provenance', 'trust_tier', 'risk_score', 'risk_level', 'finding_id', 'finding_type', 'severity', 'category', 'title', 'cve_id', 'cvss_score', 'kev', 'package', 'package_version', 'fixed_version', 'file', 'line', 'occurrences', 'confidence', 'source', 'recommendation'];
    const lines = [header.join(',')];
    for (const row of model.rows) {
      if (row.result.findings.length === 0) {
        lines.push([row.info.id, row.info.displayName, row.info.version, row.info.publisher, row.info.provenance || '', row.info.trustTier || '', row.result.riskScore, row.result.riskLevel, '', '', '', '', 'No findings', '', '', '', '', '', '', '', '', '', '', '', ''].map(csvCell).join(','));
        continue;
      }
      for (const f of row.result.findings) {
        const loc = f.location || f.locations?.[0];
        lines.push([
          row.info.id, row.info.displayName, row.info.version, row.info.publisher, row.info.provenance || '', row.info.trustTier || '',
          row.result.riskScore, row.result.riskLevel,
          f.id, resolveFindingType(f), f.severity, f.category, f.title, f.cveId || '', f.cvss?.score ?? '', f.kev ? 'yes' : '',
          f.package?.name || '', f.package?.version || '', f.package?.fixedVersion || '',
          loc?.file || '', loc?.line ?? '', f.occurrences ?? '', f.confidence, f.source || '', f.recommendation
        ].map(csvCell).join(','));
      }
    }
    return lines.join('\r\n');
  }

  // ───────────────────────────────────────────────────────────────────────────
  // Markdown (full audit)
  // ───────────────────────────────────────────────────────────────────────────

  public exportToMarkdown(report: AuditReport, options: ReportOptions = {}): string {
    const m = this.buildModel(report, options);
    const lines: string[] = [];
    lines.push(`# ${TOOL_NAME} — Security Audit Report`);
    lines.push('');
    lines.push(`Generated ${formatDate(m.generatedAt)} · ${TOOL_NAME} ${m.toolVersion} · Risk model v2`);
    lines.push('');
    lines.push(`## Posture: ${toRiskLabel(m.posture.level)} — ${m.posture.headline}`);
    lines.push('');
    lines.push(m.posture.detail);
    lines.push('');
    lines.push('| Metric | Value |');
    lines.push('|---|---|');
    lines.push(`| Extensions scanned | ${m.totalExtensions} (${m.builtinCount} built-in, ${m.sideloadedCount} sideloaded) |`);
    lines.push(`| Critical / High / Medium / Low / Safe | ${m.byRisk.critical} / ${m.byRisk.high} / ${m.byRisk.medium} / ${m.byRisk.low} / ${m.byRisk.safe} |`);
    lines.push(`| Findings | ${m.totalFindings} (CVE ${m.byType.cve}, capability ${m.byType.overPrivileged}, behavioral ${m.byType.behavioral}, reputation ${m.byType.reputation}) |`);
    lines.push(`| Known-exploited (KEV) / malicious packages | ${m.kevCount} / ${m.maliciousCount} |`);
    lines.push('');

    lines.push('## Recommendations');
    lines.push('');
    for (const rec of m.recommendations) { lines.push(`- ${rec}`); }
    lines.push('');

    if (m.trend) {
      lines.push('## Since Last Scan');
      lines.push('');
      lines.push(...this.trendMarkdown(m.trend));
      lines.push('');
    }

    lines.push('## Needs Attention');
    lines.push('');
    if (m.attention.length === 0) {
      lines.push('_No HIGH or CRITICAL extensions._');
    } else {
      lines.push('| Extension | Score | Level | Top driver | Trust |');
      lines.push('|---|---:|---|---|---|');
      for (const row of m.attention) {
        const d = row.breakdown.topDriver;
        lines.push(`| ${escapeMarkdownCell(row.info.displayName)} (\`${row.info.id}\`) | ${row.result.riskScore} | ${toRiskLabel(row.result.riskLevel)} | ${d ? `${escapeMarkdownCell(d.title)} [${d.findingId}]` : '—'} | ${escapeMarkdownCell(toTrustTierLabel(row.info.trustTier))} |`);
      }
    }
    lines.push('');

    lines.push('## All Extensions');
    lines.push('');
    lines.push('| Extension | Version | Publisher | Source | Score | Level | Findings | Policy |');
    lines.push('|---|---|---|---|---:|---|---:|---|');
    for (const row of m.rows) {
      lines.push(`| ${escapeMarkdownCell(row.info.displayName)} | ${row.info.version} | ${escapeMarkdownCell(row.info.publisher)} | ${toProvenanceLabel(row.info.provenance)} | ${row.result.riskScore} | ${toRiskLabel(row.result.riskLevel)} | ${row.result.findings.length} | ${row.policy === 'none' ? '—' : row.policy} |`);
    }
    lines.push('');

    if (m.detailedTypes.has(FindingType.CVE)) {
      lines.push('## CVE and Advisory Register');
      lines.push('');
      if (m.cves.length === 0) {
        lines.push('_No dependency advisories found._');
      } else {
        lines.push('| Extension | Advisory | Severity | CVSS | Package | Fixed in | KEV | Links |');
        lines.push('|---|---|---|---:|---|---|---|---|');
        for (const c of m.cves) {
          const f = c.finding;
          const links = (f.references || []).map(r => `[${r.label}](${r.url})`).join(' · ');
          lines.push(`| ${escapeMarkdownCell(c.displayName)} | ${f.cveId || f.id} | ${toSeverityLabel(f.severity)} | ${f.cvss ? f.cvss.score.toFixed(1) : '—'} | ${f.package ? `${f.package.name}@${f.package.version}` : '—'} | ${f.package?.fixedVersion || '—'} | ${f.kev ? 'YES' : ''} | ${links} |`);
        }
      }
      lines.push('');
    }

    const registers: Array<[FindingType, string, ReportModel['capabilities']]> = [
      [FindingType.OVER_PRIVILEGED, 'Capability Register', m.capabilities],
      [FindingType.BEHAVIORAL, 'Behavioral Findings', m.behavioral],
      [FindingType.REPUTATION, 'Provenance and Reputation Findings', m.reputation]
    ];
    for (const [type, title, entries] of registers) {
      if (!m.detailedTypes.has(type)) { continue; }
      lines.push(`## ${title}`);
      lines.push('');
      if (entries.length === 0) {
        lines.push('_None._');
      } else {
        for (const entry of entries) {
          lines.push(`### ${entry.row.info.displayName} (\`${entry.row.info.id}\`)`);
          lines.push('');
          for (const f of entry.findings) {
            lines.push(`- **${toSeverityLabel(f.severity)}** ${f.title} \`${f.id}\` — ${f.description}${f.occurrences && f.occurrences > 1 ? ` (${f.occurrences} occurrences)` : ''}`);
            lines.push(`  - Evidence: ${f.evidence}`);
            lines.push(`  - Recommendation: ${f.recommendation}`);
          }
          lines.push('');
        }
      }
    }

    lines.push('## AI Service Usage');
    lines.push('');
    if (m.ai.length === 0) {
      lines.push('_No AI provider integrations detected._');
    } else {
      for (const entry of m.ai) {
        lines.push(`- **${entry.row.info.displayName}**: ${entry.findings.map(f => f.title).join('; ')}`);
      }
    }
    lines.push('');

    lines.push('## Update Gaps');
    lines.push('');
    if (m.updates.length === 0) {
      lines.push('_All Marketplace extensions are on the latest version._');
    } else {
      lines.push('| Extension | Installed | Latest |');
      lines.push('|---|---|---|');
      for (const u of m.updates) {
        lines.push(`| ${escapeMarkdownCell(u.row.info.displayName)} | ${u.installed} | ${u.latest} |`);
      }
    }
    lines.push('');

    lines.push('## Policy Posture');
    lines.push('');
    lines.push(`- Allowlist: ${m.policy.allow.length} · Blocklist: ${m.policy.block.length} · Blocklisted but installed: ${m.policy.blockedInstalled.length} · Allowlisted HIGH/CRITICAL: ${m.policy.allowlistedHighRisk.length}`);
    if (m.policy.conflicts.length > 0) {
      lines.push(`- Conflicts (in both lists; blocklist wins): ${m.policy.conflicts.join(', ')}`);
    }
    lines.push('');

    lines.push('## Data Sources');
    lines.push('');
    lines.push('| Source | Status | Detail |');
    lines.push('|---|---|---|');
    for (const s of m.sources) {
      lines.push(`| [${s.name}](${s.url}) | ${s.state === 'ok' ? 'OK' : s.state === 'degraded' ? 'Degraded' : 'Off'} | ${escapeMarkdownCell(s.detail)} |`);
    }
    lines.push('');
    lines.push(...this.scoringMethodologyMarkdown());
    return lines.join('\n');
  }

  private trendMarkdown(trend: ScanTrendSummary): string[] {
    if (!trend.hasBaseline) {
      return ['_First scan — no baseline to compare against yet._'];
    }
    const d = trend.riskDistributionDelta;
    const fmt = (n: number): string => (n > 0 ? `+${n}` : String(n));
    const lines = [
      `Compared with the scan at ${formatDate(trend.previousScannedAt)}:`,
      '',
      `- Critical ${fmt(d.critical)} · High ${fmt(d.high)} · Medium ${fmt(d.medium)} · Low ${fmt(d.low)} · Safe ${fmt(d.safe)}`,
      `- Moved to higher risk: ${trend.movedToHigherRisk} · moved to lower risk: ${trend.movedToLowerRisk} · unchanged: ${trend.unchangedRisk}`,
      `- Newly observed extensions: ${trend.newlyObserved} · no longer installed: ${trend.noLongerObserved}`
    ];
    if (trend.movers && trend.movers.length > 0) {
      lines.push('');
      lines.push('| Extension | From | To |');
      lines.push('|---|---|---|');
      for (const mover of trend.movers.slice(0, 15)) {
        lines.push(`| ${escapeMarkdownCell(mover.displayName || mover.extensionId)} | ${toRiskLabel(mover.from)} (${mover.fromScore}) | ${toRiskLabel(mover.to)} (${mover.toScore}) |`);
      }
    }
    return lines;
  }

  private scoringMethodologyMarkdown(): string[] {
    return [
      '## Scoring Methodology (Risk Model v2)',
      '',
      '1. **Per-finding impact** = base(severity) × (0.55 + 0.45 × confidence) × type weight × occurrence factor. Base: CRITICAL 85, HIGH 70, MEDIUM 45, LOW 22, INFO 0. Type weights: CVE 1.0, behavioral 1.0, vulnerability 0.85, capability 0.6, reputation 0.6.',
      '2. **Aggregate** = top impact + Σ(other impacts × 0.35 × 0.65^(k−1)), capped at +50% of the top impact. The most serious finding drives the score; volume alone cannot.',
      '3. **Capability combinations** multiply the aggregate (network + secrets ×1.15, network + exec ×1.10, obfuscation + network/exec ×1.15, exfiltration channel + secrets ×1.20, persistence + exec ×1.10; max ×1.35).',
      '4. **Context** applies only when no verified evidence (HIGH+ CVE, KEV, malicious indicator) is present: trusted publisher ×0.75 (strict 0.9 / lenient 0.6), Marketplace-verified publisher with 100K+ installs ×0.85, sideloaded VSIX ×1.10, look-alike of a well-known extension ×1.10.',
      '5. **Floors**: CISA KEV → 90, OSV malicious package → 90, malicious-code indicator → 85, installed dependency with CRITICAL advisory → 80. Reputation-only findings are capped at 39 (LOW).',
      `6. **Levels**: SAFE 0–${RISK_THRESHOLDS.low - 1} · LOW ${RISK_THRESHOLDS.low}–${RISK_THRESHOLDS.medium - 1} · MEDIUM ${RISK_THRESHOLDS.medium}–${RISK_THRESHOLDS.high - 1} · HIGH ${RISK_THRESHOLDS.high}–${RISK_THRESHOLDS.critical - 1} · CRITICAL ${RISK_THRESHOLDS.critical}–100.`,
      ''
    ];
  }

  private describeScoringModel(): Record<string, unknown> {
    return {
      name: 'beylim-v2',
      baseImpact: { critical: 85, high: 70, medium: 45, low: 22, info: 0 },
      confidenceFactor: '0.55 + 0.45 × confidence',
      typeWeights: { cve: 1.0, behavioral: 1.0, vulnerability: 0.85, overPrivileged: 0.6, reputation: 0.6 },
      occurrenceFactor: '1 + min(0.15, 0.05 × log2(occurrences))',
      aggregation: 'top + min(0.5 × top, Σ others × 0.35 × 0.65^(k-1))',
      combinationMultipliers: { 'network+secrets': 1.15, 'network+exec': 1.1, 'obfuscation+network|exec': 1.15, 'exfil+secrets': 1.2, 'persistence+exec': 1.1, max: 1.35 },
      contextMultipliers: { trustedPublisher: { strict: 0.9, normal: 0.75, lenient: 0.6 }, verifiedEstablished: 0.85, sideloadedVsix: 1.1, impersonation: 1.1, skippedWhen: 'hard evidence present' },
      floors: { kev: 90, maliciousPackage: 90, maliciousIndicator: 85, installedCriticalCve: 80 },
      reputationOnlyCap: 39,
      thresholds: RISK_THRESHOLDS
    };
  }

  // ───────────────────────────────────────────────────────────────────────────
  // HTML (full audit)
  // ───────────────────────────────────────────────────────────────────────────

  public exportToHTML(report: AuditReport, options: ReportOptions = {}): string {
    const m = this.buildModel(report, options);
    const body = `
<div class="page">
  ${this.renderHeader(m, 'Security Audit Report')}
  <nav class="toc no-print">
    <a href="#posture">Posture</a><a href="#attention">Needs attention</a><a href="#extensions">All extensions</a><a href="#cves">CVE register</a><a href="#capabilities">Capabilities</a><a href="#behavioral">Behavioral</a><a href="#reputation">Reputation</a><a href="#ai">AI usage</a><a href="#updates">Updates</a><a href="#policy">Policy</a><a href="#sources">Data sources</a><a href="#method">Methodology</a>
  </nav>
  ${this.renderPostureSection(m)}
  ${this.renderRecommendations(m)}
  ${m.trend ? this.renderTrend(m.trend) : ''}
  ${this.renderAttention(m)}
  ${this.renderExtensionTable(m)}
  ${m.detailedTypes.has(FindingType.CVE) ? this.renderCveRegister(m) : ''}
  ${m.detailedTypes.has(FindingType.OVER_PRIVILEGED) ? this.renderFindingRegister('capabilities', 'Capability Register', 'What each extension is able to do. Capabilities are not vulnerabilities; they define the blast radius if the extension or one of its dependencies is compromised.', m.capabilities) : ''}
  ${m.detailedTypes.has(FindingType.BEHAVIORAL) ? this.renderFindingRegister('behavioral', 'Behavioral Findings', 'Code patterns observed in the shipped JavaScript. Locations point into the installed extension folder.', m.behavioral) : ''}
  ${m.detailedTypes.has(FindingType.REPUTATION) ? this.renderFindingRegister('reputation', 'Provenance and Reputation', 'Where each extension came from and how much community review it has had.', m.reputation) : ''}
  ${this.renderAiUsage(m)}
  ${this.renderUpdates(m)}
  ${this.renderPolicy(m)}
  ${this.renderSources(m)}
  ${this.renderMethodology()}
  <div class="footer">Generated by ${TOOL_NAME} ${escapeHtml(m.toolVersion)} on ${escapeHtml(formatDate(m.generatedAt))}. Data: OSV.dev, NIST NVD, CISA KEV, Visual Studio Marketplace, GitHub. <a href="${TOOL_URL}">${TOOL_URL}</a></div>
</div>`;
    return htmlDocument({ title: `${TOOL_NAME} — Security Audit Report`, body, mode: m.theme, description: 'Security audit of installed VS Code extensions' });
  }

  private renderHeader(m: ReportModel, title: string): string {
    return `
<header class="hero card">
  <div class="title">
    <div class="muted small">${TOOL_NAME} · Risk model v2 · v${escapeHtml(m.toolVersion)}</div>
    <h1>${escapeHtml(title)}</h1>
    <div class="subtitle">Generated ${escapeHtml(formatDate(m.generatedAt))} · ${m.totalExtensions} extensions · ${m.totalFindings} findings</div>
  </div>
  <div class="row">
    ${this.metric(String(m.byRisk.critical), 'Critical', 'critical')}
    ${this.metric(String(m.byRisk.high), 'High', 'high')}
    ${this.metric(String(m.byRisk.medium), 'Medium', 'medium')}
    ${this.metric(String(m.byRisk.low), 'Low', 'low')}
    ${this.metric(String(m.byRisk.safe), 'Safe', 'safe')}
  </div>
</header>`;
  }

  private metric(value: string, label: string, cls?: string, hint?: string): string {
    return `<div class="metric"><span class="value ${cls ? `tc-${cls}` : ''}">${escapeHtml(value)}</span><span class="label">${escapeHtml(label)}</span>${hint ? `<span class="hint">${escapeHtml(hint)}</span>` : ''}</div>`;
  }

  private renderPostureSection(m: ReportModel): string {
    return `
<section id="posture">
  <h2>Posture</h2>
  <div class="grid grid-2">
    <div class="card hero">
      ${riskDonut(m.byRisk as unknown as Record<string, number>)}
      <div class="stack" style="flex:1">
        <span class="badge ${m.posture.level}">${toRiskLabel(m.posture.level)}</span>
        <h3>${escapeHtml(m.posture.headline)}</h3>
        <p class="muted">${escapeHtml(m.posture.detail)}</p>
        <div class="legend">
          <span><i class="dot critical"></i>Critical ${m.byRisk.critical}</span>
          <span><i class="dot high"></i>High ${m.byRisk.high}</span>
          <span><i class="dot medium"></i>Medium ${m.byRisk.medium}</span>
          <span><i class="dot low"></i>Low ${m.byRisk.low}</span>
          <span><i class="dot safe"></i>Safe ${m.byRisk.safe}</span>
        </div>
      </div>
    </div>
    <div class="card">
      <h3>Inventory</h3>
      <div class="grid grid-3">
        ${this.metric(String(m.totalExtensions), 'Extensions')}
        ${this.metric(String(m.builtinCount), 'Built-in')}
        ${this.metric(String(m.sideloadedCount), 'Sideloaded (VSIX)')}
        ${this.metric(String(m.trustedCount), 'Trusted publishers')}
        ${this.metric(String(m.byType.cve), 'CVE findings', m.byType.cve ? 'high' : undefined)}
        ${this.metric(String(m.kevCount), 'Known exploited', m.kevCount ? 'critical' : undefined)}
      </div>
      <h4 style="margin-top:14px">Findings by severity</h4>
      ${this.severityBars(m.bySeverity)}
    </div>
  </div>
</section>`;
  }

  private severityBars(bySeverity: Record<Severity, number>): string {
    const total = Object.values(bySeverity).reduce((a, b) => a + b, 0) || 1;
    return `<div class="stack">${(['critical', 'high', 'medium', 'low', 'info'] as Severity[]).map(sev => `
      <div class="row between small"><span style="width:70px">${toSeverityLabel(sev)}</span><div class="bar ${sev === 'info' ? 'safe' : sev}" style="flex:1"><span style="width:${Math.round((bySeverity[sev] / total) * 100)}%"></span></div><span class="mono" style="width:36px;text-align:right">${bySeverity[sev]}</span></div>`).join('')}</div>`;
  }

  private renderRecommendations(m: ReportModel): string {
    return `
<section id="recommendations" class="card" style="margin-top:14px">
  <h3>Recommendations</h3>
  <ol style="margin:0;padding-left:20px">${m.recommendations.map(r => `<li>${escapeHtml(r)}</li>`).join('')}</ol>
</section>`;
  }

  private renderTrend(trend: ScanTrendSummary): string {
    if (!trend.hasBaseline) {
      return `<section id="trend"><h2>Since Last Scan</h2><div class="empty">First scan — no baseline to compare against yet.</div></section>`;
    }
    const d = trend.riskDistributionDelta;
    const delta = (n: number, cls: string): string => `<span class="metric"><span class="value tc-${cls}">${n > 0 ? '+' : ''}${n}</span><span class="label">${cls}</span></span>`;
    const movers = (trend.movers || []).slice(0, 15);
    return `
<section id="trend">
  <h2>Since Last Scan</h2>
  <div class="card">
    <p class="muted small">Compared with the scan at ${escapeHtml(formatDate(trend.previousScannedAt))}.</p>
    <div class="row" style="gap:24px">${delta(d.critical, 'critical')}${delta(d.high, 'high')}${delta(d.medium, 'medium')}${delta(d.low, 'low')}${delta(d.safe, 'safe')}
      ${this.metric(String(trend.movedToHigherRisk), 'Moved up')}${this.metric(String(trend.movedToLowerRisk), 'Moved down')}${this.metric(String(trend.newlyObserved), 'New')}${this.metric(String(trend.noLongerObserved), 'Removed')}
    </div>
    ${movers.length ? `<div class="table-wrap" style="margin-top:12px"><table><thead><tr><th>Extension</th><th>From</th><th>To</th></tr></thead><tbody>${movers.map(mv => `<tr><td>${escapeHtml(mv.displayName || mv.extensionId)}<div class="muted small mono">${escapeHtml(mv.extensionId)}</div></td><td><span class="badge ${mv.from}">${toRiskLabel(mv.from)}</span> ${mv.fromScore}</td><td><span class="badge ${mv.to}">${toRiskLabel(mv.to)}</span> ${mv.toScore}</td></tr>`).join('')}</tbody></table></div>` : ''}
  </div>
</section>`;
  }

  private renderAttention(m: ReportModel): string {
    if (m.attention.length === 0) {
      return `<section id="attention"><h2>Needs Attention</h2><div class="empty">No HIGH or CRITICAL extensions. Nothing requires immediate action.</div></section>`;
    }
    return `
<section id="attention">
  <h2>Needs Attention</h2>
  <div class="grid grid-2">
  ${m.attention.map(row => {
    const d = row.breakdown.topDriver;
    return `
    <div class="card hero">
      ${scoreRing(row.result.riskScore, row.result.riskLevel, row.result.riskLevel, 96)}
      <div class="stack" style="flex:1;min-width:0">
        <div><strong>${escapeHtml(row.info.displayName)}</strong> <span class="muted small">v${escapeHtml(row.info.version)}</span><div class="muted small mono">${escapeHtml(row.info.id)}</div></div>
        <div class="row small"><span class="badge outline">${escapeHtml(toTrustTierLabel(row.info.trustTier))}</span><span class="badge outline">${escapeHtml(toProvenanceLabel(row.info.provenance))}</span>${row.policy !== 'none' ? `<span class="badge outline">${row.policy}listed</span>` : ''}</div>
        ${d ? `<div class="small"><span class="muted">Top driver:</span> <span class="badge ${d.severity}">${toSeverityLabel(d.severity)}</span> ${escapeHtml(d.title)} <code>${escapeHtml(d.findingId)}</code></div>` : ''}
        ${row.breakdown.floor ? `<div class="small tc-critical">Floor: ${escapeHtml(row.breakdown.floor.reason)}</div>` : ''}
        <div class="small muted">${row.result.findings.length} findings · CVE ${row.counts.cve} · behavioral ${row.counts.behavioral} · capability ${row.counts.overPrivileged}</div>
      </div>
    </div>`;
  }).join('')}
  </div>
</section>`;
  }

  private renderExtensionTable(m: ReportModel): string {
    return `
<section id="extensions">
  <h2>All Extensions</h2>
  <div class="card table-wrap">
    <table>
      <thead><tr><th>Extension</th><th>Publisher</th><th>Source</th><th>Trust</th><th class="num">Score</th><th>Level</th><th class="num">Findings</th><th>Top driver</th><th>Policy</th></tr></thead>
      <tbody>
      ${m.rows.map(row => {
        const d = row.breakdown.topDriver;
        return `<tr>
          <td><strong>${escapeHtml(row.info.displayName)}</strong> <span class="muted small">v${escapeHtml(row.info.version)}</span><div class="muted small mono">${escapeHtml(row.info.id)}</div></td>
          <td>${escapeHtml(row.info.publisherDisplayName || row.info.publisher)}</td>
          <td class="small">${escapeHtml(toProvenanceLabel(row.info.provenance))}</td>
          <td class="small">${escapeHtml(toTrustTierLabel(row.info.trustTier))}</td>
          <td class="num"><span class="score">${row.result.riskScore}<small>/100</small></span></td>
          <td><span class="badge ${row.result.riskLevel}">${toRiskLabel(row.result.riskLevel)}</span></td>
          <td class="num">${row.result.findings.length}</td>
          <td class="small">${d && d.impact > 0 ? `${escapeHtml(d.title)} <code>${escapeHtml(d.findingId)}</code>` : '<span class="muted">—</span>'}</td>
          <td class="small">${row.policy === 'none' ? '<span class="muted">—</span>' : row.policy === 'block' ? '<span class="badge critical">BLOCKED</span>' : '<span class="badge low">ALLOWED</span>'}</td>
        </tr>`;
      }).join('')}
      </tbody>
    </table>
  </div>
</section>`;
  }

  private renderCveRegister(m: ReportModel): string {
    return `
<section id="cves">
  <h2>CVE and Advisory Register</h2>
  <p class="muted small">Dependency advisories from OSV.dev, corroborated against NIST NVD where possible. KEV marks entries in CISA's Known Exploited Vulnerabilities catalog.</p>
  ${m.cves.length === 0 ? '<div class="empty">No dependency advisories found.</div>' : `
  <div class="card table-wrap"><table>
    <thead><tr><th>Extension</th><th>Advisory</th><th>Severity</th><th class="num">CVSS</th><th>Package</th><th>Fixed in</th><th>Source</th><th>Links</th></tr></thead>
    <tbody>${m.cves.map(c => {
      const f = c.finding;
      return `<tr>
        <td>${escapeHtml(c.displayName)}<div class="muted small mono">${escapeHtml(c.extensionId)}</div></td>
        <td><strong>${escapeHtml(f.cveId || f.id)}</strong>${f.kev ? ' <span class="badge critical">KEV</span>' : ''}<div class="small muted">${escapeHtml(f.title)}</div></td>
        <td><span class="badge ${f.severity}">${toSeverityLabel(f.severity)}</span></td>
        <td class="num">${f.cvss ? f.cvss.score.toFixed(1) : '—'}</td>
        <td class="mono small">${f.package ? `${escapeHtml(f.package.name)}@${escapeHtml(f.package.version)}${f.package.installed ? '' : ' <span class="muted">(declared)</span>'}` : '—'}</td>
        <td class="mono small">${escapeHtml(f.package?.fixedVersion || '—')}</td>
        <td class="small">${escapeHtml(f.source || '')}</td>
        <td class="small">${(f.references || []).map(r => `<a href="${escapeHtml(r.url)}">${escapeHtml(r.label)}</a>`).join(' · ')}</td>
      </tr>`;
    }).join('')}</tbody>
  </table></div>`}
</section>`;
  }

  private renderFindingRegister(id: string, title: string, intro: string, entries: Array<{ row: ExtensionRow; findings: SecurityFinding[] }>): string {
    return `
<section id="${id}">
  <h2>${escapeHtml(title)}</h2>
  <p class="muted small">${escapeHtml(intro)}</p>
  ${entries.length === 0 ? '<div class="empty">None.</div>' : entries.map(entry => `
  <details ${entry.row.result.riskLevel === RiskLevel.CRITICAL || entry.row.result.riskLevel === RiskLevel.HIGH ? 'open' : ''}>
    <summary><span class="badge ${entry.row.result.riskLevel}">${toRiskLabel(entry.row.result.riskLevel)}</span> ${escapeHtml(entry.row.info.displayName)} <span class="muted small mono">${escapeHtml(entry.row.info.id)}</span> <span class="muted small" style="margin-left:auto">${entry.findings.length} finding${entry.findings.length === 1 ? '' : 's'}</span></summary>
    <div class="body">${entry.findings.map(f => this.renderFinding(f)).join('')}</div>
  </details>`).join('')}
</section>`;
  }

  public renderFinding(f: SecurityFinding, options: { showLocations?: boolean } = {}): string {
    const type = resolveFindingType(f);
    const locations = f.locations && f.locations.length > 0 ? f.locations : f.location ? [f.location] : [];
    return `
<article class="finding ${f.severity}">
  <div class="head">
    <span class="badge ${f.severity}">${toSeverityLabel(f.severity)}</span>
    <span class="title">${escapeHtml(f.title)}${f.kev ? ' <span class="badge critical">KEV</span>' : ''}</span>
    <code>${escapeHtml(f.id)}</code>
  </div>
  <div class="meta">
    <span>${escapeHtml(toFindingTypeLabel(type))}</span>
    <span>${escapeHtml(f.category)}</span>
    <span>confidence ${Math.round(f.confidence * 100)}%</span>
    ${f.occurrences && f.occurrences > 1 ? `<span>${f.occurrences} occurrences</span>` : ''}
    ${f.cvss ? `<span>CVSS ${f.cvss.score.toFixed(1)}${f.cvss.version ? ` (v${escapeHtml(f.cvss.version)})` : ''}</span>` : ''}
    ${f.cwe ? `<span><a href="https://cwe.mitre.org/data/definitions/${escapeHtml(f.cwe.replace(/^CWE-/, ''))}.html">${escapeHtml(f.cwe)}</a></span>` : ''}
    ${f.source ? `<span>source: ${escapeHtml(f.source)}</span>` : ''}
  </div>
  <p style="margin-top:8px">${escapeHtml(f.description)}</p>
  <div class="evidence"><div class="muted small">Evidence</div><pre>${escapeHtml(f.evidence)}</pre></div>
  ${options.showLocations !== false && locations.length > 0 ? `<div class="small"><div class="muted">Locations</div><ul class="plain mono small">${locations.map(l => `<li>${escapeHtml(l.file)}${l.line ? `:${l.line}` : ''}${l.snippet ? ` <span class="muted">— ${escapeHtml(l.snippet.slice(0, 160))}</span>` : ''}</li>`).join('')}</ul></div>` : ''}
  <div class="small" style="margin-top:6px"><span class="muted">Recommendation:</span> ${escapeHtml(f.recommendation)}</div>
  ${f.references && f.references.length ? `<div class="small" style="margin-top:4px">${f.references.map(r => `<a href="${escapeHtml(r.url)}">${escapeHtml(r.label)}</a>`).join(' · ')}</div>` : ''}
</article>`;
  }

  private renderAiUsage(m: ReportModel): string {
    return `
<section id="ai">
  <h2>AI Service Usage</h2>
  <p class="muted small">Extensions that talk to AI providers may transmit code, prompts or file contents to those providers. This is informational unless combined with other findings.</p>
  ${m.ai.length === 0 ? '<div class="empty">No AI provider integrations detected.</div>' : `<div class="card table-wrap"><table><thead><tr><th>Extension</th><th>Providers / patterns</th></tr></thead><tbody>${m.ai.map(e => `<tr><td>${escapeHtml(e.row.info.displayName)}<div class="muted small mono">${escapeHtml(e.row.info.id)}</div></td><td class="small">${e.findings.map(f => escapeHtml(f.title)).join('<br>')}</td></tr>`).join('')}</tbody></table></div>`}
</section>`;
  }

  private renderUpdates(m: ReportModel): string {
    return `
<section id="updates">
  <h2>Update Gaps</h2>
  ${m.updates.length === 0 ? '<div class="empty">All Marketplace extensions are on their latest version.</div>' : `<div class="card table-wrap"><table><thead><tr><th>Extension</th><th>Installed</th><th>Latest</th><th>Level</th></tr></thead><tbody>${m.updates.map(u => `<tr><td>${escapeHtml(u.row.info.displayName)}<div class="muted small mono">${escapeHtml(u.row.info.id)}</div></td><td class="mono">${escapeHtml(u.installed)}</td><td class="mono">${escapeHtml(u.latest)}</td><td><span class="badge ${u.row.result.riskLevel}">${toRiskLabel(u.row.result.riskLevel)}</span></td></tr>`).join('')}</tbody></table></div>`}
</section>`;
  }

  private renderPolicy(m: ReportModel): string {
    return `
<section id="policy">
  <h2>Policy Posture</h2>
  <div class="grid grid-4">
    <div class="card tight">${this.metric(String(m.policy.allow.length), 'Allowlisted')}</div>
    <div class="card tight">${this.metric(String(m.policy.block.length), 'Blocklisted')}</div>
    <div class="card tight">${this.metric(String(m.policy.blockedInstalled.length), 'Blocked but installed', m.policy.blockedInstalled.length ? 'critical' : undefined)}</div>
    <div class="card tight">${this.metric(String(m.policy.allowlistedHighRisk.length), 'Allowlisted HIGH/CRITICAL', m.policy.allowlistedHighRisk.length ? 'high' : undefined)}</div>
  </div>
  ${m.policy.conflicts.length ? `<p class="small tc-high" style="margin-top:10px">Conflicts (in both lists; blocklist wins): ${m.policy.conflicts.map(escapeHtml).join(', ')}</p>` : ''}
  ${m.policy.blockedInstalled.length ? `<p class="small" style="margin-top:10px">Blocked but still installed: ${m.policy.blockedInstalled.map(r => `<code>${escapeHtml(r.info.id)}</code>`).join(' ')}. VS Code does not let extensions disable each other; disable these from the Extensions view.</p>` : ''}
</section>`;
  }

  private renderSources(m: ReportModel): string {
    const icon = (s: SourceStatus): string => s.state === 'ok' ? '<span class="src-ok">●</span>' : s.state === 'degraded' ? '<span class="src-warn">●</span>' : '<span class="src-off">○</span>';
    return `
<section id="sources">
  <h2>Data Sources</h2>
  <div class="card table-wrap"><table>
    <thead><tr><th>Source</th><th>Status</th><th>This scan</th></tr></thead>
    <tbody>${m.sources.map(s => `<tr><td>${icon(s)} <a href="${escapeHtml(s.url)}">${escapeHtml(s.name)}</a></td><td class="small">${s.state === 'ok' ? 'OK' : s.state === 'degraded' ? 'Degraded' : 'Off'}</td><td class="small">${escapeHtml(s.detail)}</td></tr>`).join('')}</tbody>
  </table></div>
  ${m.telemetry ? `<p class="muted small" style="margin-top:8px">Scan session: ${m.telemetry.scannedExtensions} extensions · ${formatNumber(m.telemetry.filesScanned)} files · ${m.telemetry.dependenciesChecked} dependencies checked across ${m.telemetry.dependencyExtensions} extensions · cache ${m.telemetry.cacheHits} hits / ${m.telemetry.cacheMisses} misses · ${m.telemetry.suppressedFindings} suppressed · ${m.telemetry.scanErrors} errors.</p>` : ''}
</section>`;
  }

  private renderMethodology(): string {
    return `
<section id="method">
  <h2>Scoring Methodology (Risk Model v2)</h2>
  <div class="card">
    <ol class="steps">
      <li><span>Per-finding impact = base(severity) × (0.55 + 0.45 × confidence) × type weight × occurrence factor. Base: CRITICAL 85 · HIGH 70 · MEDIUM 45 · LOW 22 · INFO 0. Type weights: CVE 1.0 · behavioral 1.0 · vulnerability 0.85 · capability 0.6 · reputation 0.6.</span><span class="val">impact</span></li>
      <li><span>Aggregate = top impact + Σ(other impacts × 0.35 × 0.65<sup>k−1</sup>), capped at +50% of the top impact. The most serious finding drives the score; volume alone cannot push a LOW extension to HIGH.</span><span class="val">aggregate</span></li>
      <li><span>Capability combinations multiply: network + secrets ×1.15 · network + exec ×1.10 · obfuscation + network/exec ×1.15 · exfiltration channel + secrets ×1.20 · persistence + exec ×1.10 (max ×1.35).</span><span class="val">×combo</span></li>
      <li><span>Context applies only when no verified evidence (HIGH+ CVE, KEV, malicious indicator) is present: trusted publisher ×0.75 (strict 0.9 / lenient 0.6) · Marketplace-verified publisher with 100K+ installs ×0.85 · sideloaded VSIX ×1.10 · look-alike of a well-known extension ×1.10.</span><span class="val">×context</span></li>
      <li><span>Floors: CISA KEV → 90 · OSV malicious package → 90 · malicious-code indicator → 85 · installed dependency with CRITICAL advisory → 80. Reputation-only findings are capped at 39.</span><span class="val">floor</span></li>
      <li class="total"><span>Levels: SAFE 0–${RISK_THRESHOLDS.low - 1} · LOW ${RISK_THRESHOLDS.low}–${RISK_THRESHOLDS.medium - 1} · MEDIUM ${RISK_THRESHOLDS.medium}–${RISK_THRESHOLDS.high - 1} · HIGH ${RISK_THRESHOLDS.high}–${RISK_THRESHOLDS.critical - 1} · CRITICAL ${RISK_THRESHOLDS.critical}–100</span><span class="val">0–100</span></li>
    </ol>
  </div>
</section>`;
  }

  // ───────────────────────────────────────────────────────────────────────────
  // Executive view
  // ───────────────────────────────────────────────────────────────────────────

  public generateExecutiveViewMarkdown(report: AuditReport, options: ReportOptions = {}): string {
    const m = this.buildModel(report, options);
    const lines: string[] = [];
    lines.push(`# Extension Security — Executive Summary`);
    lines.push('');
    lines.push(`${formatDateOnly(m.generatedAt)} · ${m.totalExtensions} extensions scanned · ${TOOL_NAME} ${m.toolVersion}`);
    lines.push('');
    lines.push(`## ${toRiskLabel(m.posture.level)}: ${m.posture.headline}`);
    lines.push('');
    lines.push(m.posture.detail);
    lines.push('');
    lines.push(`| Critical | High | Medium | Low | Safe |`);
    lines.push(`|---:|---:|---:|---:|---:|`);
    lines.push(`| ${m.byRisk.critical} | ${m.byRisk.high} | ${m.byRisk.medium} | ${m.byRisk.low} | ${m.byRisk.safe} |`);
    lines.push('');
    lines.push('## What to do');
    lines.push('');
    for (const rec of m.recommendations) { lines.push(`- ${rec}`); }
    lines.push('');
    if (m.attention.length > 0) {
      lines.push('## Extensions needing action');
      lines.push('');
      lines.push('| Extension | Score | Why |');
      lines.push('|---|---:|---|');
      for (const row of m.attention.slice(0, 10)) {
        const d = row.breakdown.topDriver;
        lines.push(`| ${escapeMarkdownCell(row.info.displayName)} | ${row.result.riskScore} ${toRiskLabel(row.result.riskLevel)} | ${d ? escapeMarkdownCell(d.title) : '—'}${row.breakdown.floor ? ` (${escapeMarkdownCell(row.breakdown.floor.reason)})` : ''} |`);
      }
      lines.push('');
    }
    if (m.cves.length > 0) {
      lines.push('## Known vulnerabilities');
      lines.push('');
      lines.push(`${m.cves.length} dependency advisories across ${new Set(m.cves.map(c => c.extensionId)).size} extensions; ${m.kevCount} known-exploited; ${m.cves.filter(c => c.finding.package?.fixedVersion).length} with a published fix.`);
      lines.push('');
    }
    if (m.trend?.hasBaseline) {
      lines.push('## Since last scan');
      lines.push('');
      lines.push(...this.trendMarkdown(m.trend));
      lines.push('');
    }
    lines.push('## Governance');
    lines.push('');
    lines.push(`Allowlist ${m.policy.allow.length} · Blocklist ${m.policy.block.length} · Blocked-but-installed ${m.policy.blockedInstalled.length} · Allowlisted HIGH/CRITICAL ${m.policy.allowlistedHighRisk.length} · Sideloaded ${m.sideloadedCount}`);
    lines.push('');
    lines.push('## Data sources');
    lines.push('');
    for (const s of m.sources) {
      lines.push(`- ${s.name}: ${s.state === 'ok' ? 'OK' : s.state === 'degraded' ? 'degraded' : 'off'}`);
    }
    lines.push('');
    lines.push(`_Scores follow BEYLIM Risk Model v2: the most serious verified finding drives the score; publisher trust never discounts a published CVE or known-exploited vulnerability._`);
    return lines.join('\n');
  }

  public exportExecutiveViewToHTML(report: AuditReport, options: ReportOptions = {}): string {
    const m = this.buildModel(report, options);
    const body = `
<div class="page" style="max-width:960px">
  ${this.renderHeader(m, 'Executive Summary — Extension Security')}
  <div class="grid grid-2" style="margin-top:14px">
    <div class="card hero">
      ${riskDonut(m.byRisk as unknown as Record<string, number>, 128)}
      <div class="stack" style="flex:1">
        <span class="badge ${m.posture.level}">${toRiskLabel(m.posture.level)}</span>
        <h3>${escapeHtml(m.posture.headline)}</h3>
        <p class="muted">${escapeHtml(m.posture.detail)}</p>
      </div>
    </div>
    <div class="card">
      <h3>What to do</h3>
      <ol style="margin:0;padding-left:20px">${m.recommendations.map(r => `<li>${escapeHtml(r)}</li>`).join('')}</ol>
    </div>
  </div>
  <h2>Extensions needing action</h2>
  ${m.attention.length === 0 ? '<div class="empty">None. No extension is HIGH or CRITICAL.</div>' : `<div class="card table-wrap"><table><thead><tr><th>Extension</th><th class="num">Score</th><th>Why</th><th>Trust</th></tr></thead><tbody>${m.attention.slice(0, 12).map(row => {
    const d = row.breakdown.topDriver;
    return `<tr><td><strong>${escapeHtml(row.info.displayName)}</strong><div class="muted small mono">${escapeHtml(row.info.id)}</div></td><td class="num"><span class="badge ${row.result.riskLevel}">${row.result.riskScore}</span></td><td class="small">${d ? escapeHtml(d.title) : '—'}${row.breakdown.floor ? `<div class="tc-critical">${escapeHtml(row.breakdown.floor.reason)}</div>` : ''}</td><td class="small">${escapeHtml(toTrustTierLabel(row.info.trustTier))}</td></tr>`;
  }).join('')}</tbody></table></div>`}
  <div class="grid grid-3" style="margin-top:20px">
    <div class="card">${this.metric(String(m.cves.length), 'Dependency advisories', m.cves.length ? 'high' : undefined, `${m.kevCount} known-exploited · ${m.cves.filter(c => c.finding.package?.fixedVersion).length} with a fix`)}</div>
    <div class="card">${this.metric(String(m.sideloadedCount), 'Sideloaded extensions', undefined, 'Installed from VSIX, outside Marketplace checks')}</div>
    <div class="card">${this.metric(String(m.policy.blockedInstalled.length), 'Blocked but installed', m.policy.blockedInstalled.length ? 'critical' : undefined, `${m.policy.allow.length} allowlisted · ${m.policy.block.length} blocklisted`)}</div>
  </div>
  ${m.trend ? this.renderTrend(m.trend) : ''}
  ${this.renderSources(m)}
  <div class="footer">Scores follow BEYLIM Risk Model v2: the most serious verified finding drives the score, and publisher trust never discounts a published CVE or known-exploited vulnerability. Generated ${escapeHtml(formatDate(m.generatedAt))} by ${TOOL_NAME} ${escapeHtml(m.toolVersion)}.</div>
</div>`;
    return htmlDocument({ title: 'Executive Summary — Extension Security', body, mode: m.theme });
  }

  // ───────────────────────────────────────────────────────────────────────────
  // Per-extension report
  // ───────────────────────────────────────────────────────────────────────────

  public generateExtensionReportMarkdown(scanResult: ScanResult, context: ExtensionReportContext): string {
    const info = scanResult.extensionInfo;
    const b = scanResult.riskBreakdown || this.riskAnalyzer.getRiskScoreBreakdown(info, scanResult.findings);
    const signals = info.communitySignals || [];
    const marketplace = signals.find(s => s.source === 'vscode-marketplace');
    const github = signals.find(s => s.source === 'github');
    const lines: string[] = [];
    lines.push(`# ${info.displayName} — Security Breakdown`);
    lines.push('');
    lines.push(`\`${info.id}\` v${info.version} · ${info.publisherDisplayName || info.publisher} · ${toProvenanceLabel(info.provenance)} · ${toTrustTierLabel(info.trustTier)} · scanned ${formatDate(scanResult.scanDate)}`);
    lines.push('');
    lines.push(`## Risk ${scanResult.riskScore}/100 — ${toRiskLabel(scanResult.riskLevel)}`);
    lines.push('');
    lines.push(this.riskAnalyzer.getLevelSentence(scanResult.riskLevel));
    lines.push('');
    lines.push('### How the score was built');
    lines.push('');
    lines.push('```');
    lines.push(context.explanation);
    lines.push('```');
    lines.push('');
    lines.push('### Recommended actions');
    lines.push('');
    for (const action of context.actions) { lines.push(`- ${action}`); }
    lines.push('');
    lines.push(`**Policy:** ${context.policyRecommendation}`);
    lines.push('');
    lines.push('## Trust and provenance');
    lines.push('');
    lines.push(`- Assessment: ${context.trustAssessment.reason}`);
    if (marketplace) { lines.push(`- Marketplace: ${marketplace.summary}`); }
    if (github) { lines.push(`- Repository: ${github.summary}${github.repositoryUrl ? ` (${github.repositoryUrl})` : ''}`); }
    if (info.installedAt) { lines.push(`- Installed: ${formatDate(info.installedAt)}`); }
    if (info.bundle) { lines.push(`- Bundle: ${info.bundle.totalFiles} files · ${info.bundle.scannedFiles} scanned · ${info.bundle.nativeBinaries.length} native add-ons · ${info.bundle.executables.length} executables${info.bundle.bundlerDetected ? ' · bundler output detected' : ''}`); }
    lines.push('');
    lines.push('## Findings');
    lines.push('');
    if (scanResult.findings.length === 0) {
      lines.push('_No findings._');
    } else {
      const sorted = [...scanResult.findings].sort((x, y) => severityRank(x.severity) - severityRank(y.severity));
      const impactById = new Map(b.findingImpacts.map(i => [i.findingId, i.impact]));
      lines.push('| Severity | Finding | Type | Impact | Confidence | Occurrences |');
      lines.push('|---|---|---|---:|---:|---:|');
      for (const f of sorted) {
        lines.push(`| ${toSeverityLabel(f.severity)} | ${escapeMarkdownCell(f.title)} \`${f.id}\` | ${toFindingTypeLabel(resolveFindingType(f))} | ${(impactById.get(f.id) || 0).toFixed(1)} | ${Math.round(f.confidence * 100)}% | ${f.occurrences || 1} |`);
      }
      lines.push('');
      for (const f of sorted) {
        lines.push(`### ${toSeverityLabel(f.severity)} — ${f.title} (\`${f.id}\`)`);
        lines.push('');
        lines.push(f.description);
        lines.push('');
        lines.push(`- Evidence: ${f.evidence}`);
        lines.push(`- Recommendation: ${f.recommendation}`);
        if (f.cveId) { lines.push(`- Advisory: ${f.cveId}${f.cvss ? ` · CVSS ${f.cvss.score.toFixed(1)}` : ''}${f.kev ? ' · CISA KEV' : ''}`); }
        if (f.package) { lines.push(`- Package: ${f.package.name}@${f.package.version}${f.package.fixedVersion ? ` → fixed in ${f.package.fixedVersion}` : ''}${f.package.installed ? '' : ' (declared range, not installed copy)'}`); }
        const locations = f.locations && f.locations.length ? f.locations : f.location ? [f.location] : [];
        if (locations.length) { lines.push(`- Locations: ${locations.map(l => `${l.file}${l.line ? ':' + l.line : ''}`).join(', ')}`); }
        if (f.references && f.references.length) { lines.push(`- Links: ${f.references.map(r => `[${r.label}](${r.url})`).join(' · ')}`); }
        lines.push('');
      }
    }
    lines.push(...this.scoringMethodologyMarkdown());
    return lines.join('\n');
  }

  public exportExtensionReportToHTML(scanResult: ScanResult, context: ExtensionReportContext, options: ReportOptions = {}): string {
    const info = scanResult.extensionInfo;
    const mode = options.theme || 'standalone';
    const body = `<div class="page">${this.renderExtensionDetailBody(scanResult, context)}
  <div class="footer">Generated ${escapeHtml(formatDate(new Date()))} by ${TOOL_NAME} ${escapeHtml(options.toolVersion || '0.4.1')} · Risk model v2 · <a href="${TOOL_URL}">${TOOL_URL}</a></div>
</div>`;
    return htmlDocument({ title: `${info.displayName} — Security Breakdown`, body, mode });
  }

  /** Body shared by the exported extension report and the in-editor detail panel. */
  public renderExtensionDetailBody(scanResult: ScanResult, context: ExtensionReportContext): string {
    const info = scanResult.extensionInfo;
    const b = scanResult.riskBreakdown || this.riskAnalyzer.getRiskScoreBreakdown(info, scanResult.findings);
    const signals = info.communitySignals || (info.communityReputation ? [info.communityReputation] : []);
    const marketplace = signals.find(s => s.source === 'vscode-marketplace');
    const github = signals.find(s => s.source === 'github');
    const sorted = [...scanResult.findings].sort((x, y) => severityRank(x.severity) - severityRank(y.severity));
    const impactById = new Map(b.findingImpacts.map(i => [i.findingId, i]));
    const counts = countFindingsByType(scanResult.findings);
    const bySev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 } as Record<Severity, number>;
    for (const f of scanResult.findings) { bySev[f.severity] += 1; }
    const groups: Array<[string, FindingType, SecurityFinding[]]> = [
      ['Known CVEs and advisories', FindingType.CVE, sorted.filter(f => resolveFindingType(f) === FindingType.CVE)],
      ['Behavioral indicators', FindingType.BEHAVIORAL, sorted.filter(f => resolveFindingType(f) === FindingType.BEHAVIORAL)],
      ['Dependency and code weaknesses', FindingType.VULNERABILITY, sorted.filter(f => resolveFindingType(f) === FindingType.VULNERABILITY)],
      ['Capabilities and attack surface', FindingType.OVER_PRIVILEGED, sorted.filter(f => resolveFindingType(f) === FindingType.OVER_PRIVILEGED)],
      ['Provenance and reputation', FindingType.REPUTATION, sorted.filter(f => resolveFindingType(f) === FindingType.REPUTATION)]
    ];
    const detailed = this.getDetailedFindingTypes();

    const steps: string[] = [];
    if (b.topDriver && b.topImpact > 0) {
      steps.push(`<li><span>Top driver: <strong>${escapeHtml(b.topDriver.title)}</strong> <code>${escapeHtml(b.topDriver.findingId)}</code> — ${toSeverityLabel(b.topDriver.severity)} ${escapeHtml(toFindingTypeLabel(b.topDriver.type))}, ${Math.round(b.topDriver.confidence * 100)}% confidence${b.topDriver.occurrences > 1 ? `, ${b.topDriver.occurrences} occurrences` : ''}</span><span class="val">${b.topImpact.toFixed(1)}</span></li>`);
      steps.push(`<li><span>${b.additionalCount} additional finding${b.additionalCount === 1 ? '' : 's'} with diminishing returns (cap +${b.additionalCap.toFixed(1)})</span><span class="val">+${b.additionalImpact.toFixed(1)}</span></li>`);
    } else {
      steps.push('<li><span>No finding above INFO severity</span><span class="val">0.0</span></li>');
    }
    steps.push(`<li><span>Capability combinations${b.combinationReasons.length ? ': ' + escapeHtml(b.combinationReasons.join('; ')) : ' — none'}</span><span class="val">×${b.combinationMultiplier.toFixed(2)}</span></li>`);
    steps.push(`<li><span>${b.contextSkippedReason ? escapeHtml(b.contextSkippedReason) : b.contextReasons.length ? 'Context: ' + escapeHtml(b.contextReasons.join('; ')) : 'No trust or provenance adjustment'}</span><span class="val">×${b.contextMultiplier.toFixed(2)}</span></li>`);
    if (b.floor) {
      steps.push(`<li><span class="tc-critical">Floor: ${escapeHtml(b.floor.reason)}</span><span class="val">≥ ${b.floor.value}</span></li>`);
    }
    steps.push(`<li class="total"><span>Final score (${b.preClampScore.toFixed(1)} rounded, clamped 0–100)</span><span class="val">${b.finalScore}</span></li>`);

    return `
<header class="hero card">
  ${scoreRing(scanResult.riskScore, scanResult.riskLevel, scanResult.riskLevel, 120)}
  <div class="title">
    <div class="row small">
      <span class="badge ${scanResult.riskLevel}">${toRiskLabel(scanResult.riskLevel)}</span>
      <span class="badge outline">${escapeHtml(toTrustTierLabel(info.trustTier))}</span>
      <span class="badge outline">${escapeHtml(toProvenanceLabel(info.provenance))}</span>
      ${info.isPreRelease ? '<span class="badge outline">pre-release</span>' : ''}
    </div>
    <h1 style="margin-top:6px">${escapeHtml(info.displayName)}</h1>
    <div class="subtitle"><span class="mono">${escapeHtml(info.id)}</span> · v${escapeHtml(info.version)} · ${escapeHtml(info.publisherDisplayName || info.publisher)} · scanned ${escapeHtml(formatDate(scanResult.scanDate))}</div>
    <p style="margin-top:8px">${escapeHtml(this.riskAnalyzer.getLevelSentence(scanResult.riskLevel))}</p>
  </div>
  <div class="row">
    ${this.metric(String(bySev.critical), 'Critical', 'critical')}
    ${this.metric(String(bySev.high), 'High', 'high')}
    ${this.metric(String(bySev.medium), 'Medium', 'medium')}
    ${this.metric(String(bySev.low), 'Low', 'low')}
    ${this.metric(String(bySev.info), 'Info', 'safe')}
  </div>
</header>

<div class="grid grid-2" style="margin-top:14px">
  <section class="card">
    <h3>How the score was built</h3>
    <ol class="steps">${steps.join('')}</ol>
  </section>
  <section class="card">
    <h3>What to do</h3>
    <ol style="margin:0 0 10px;padding-left:20px">${context.actions.map(a => `<li>${escapeHtml(a)}</li>`).join('')}</ol>
    <div class="small"><span class="muted">Policy:</span> ${escapeHtml(context.policyRecommendation)}</div>
    <h4 style="margin-top:14px">Findings by type</h4>
    <div class="row small">
      <span class="badge outline">CVE ${counts.cve}</span><span class="badge outline">Behavioral ${counts.behavioral}</span><span class="badge outline">Vulnerability ${counts.vulnerability}</span><span class="badge outline">Capability ${counts.overPrivileged}</span><span class="badge outline">Reputation ${counts.reputation}</span>
    </div>
  </section>
</div>

<div class="grid grid-3" style="margin-top:14px">
  <section class="card">
    <h3>Trust and provenance</h3>
    <dl class="kv">
      <dt>Assessment</dt><dd>${escapeHtml(context.trustAssessment.reason)}</dd>
      <dt>Install source</dt><dd>${escapeHtml(toProvenanceLabel(info.provenance))}${info.installedAt ? ` · ${escapeHtml(formatDateOnly(info.installedAt))}` : ''}</dd>
      <dt>Publisher</dt><dd>${escapeHtml(info.publisher)}${marketplace?.publisherVerified ? ` · verified${marketplace.publisherDomain ? ` (${escapeHtml(marketplace.publisherDomain)})` : ''}` : marketplace?.marketplaceFound ? ' · not domain-verified' : ''}</dd>
      <dt>Entry point</dt><dd class="mono small">${escapeHtml(info.mainEntry || info.packageJSON.main || '—')}</dd>
    </dl>
  </section>
  <section class="card">
    <h3>Marketplace</h3>
    ${marketplace?.marketplaceFound ? `<dl class="kv">
      <dt>Installs</dt><dd>${escapeHtml(formatCompact(marketplace.installs))}</dd>
      <dt>Rating</dt><dd>${marketplace.averageRating ? `${marketplace.averageRating.toFixed(1)} (${formatNumber(marketplace.ratingCount)})` : '—'}</dd>
      <dt>Latest</dt><dd>${escapeHtml(marketplace.latestVersion || '—')}${marketplace.updateAvailable ? ' <span class="badge medium">update available</span>' : ''}</dd>
      <dt>Updated</dt><dd>${escapeHtml(formatDateOnly(marketplace.lastUpdated))}</dd>
      <dt>Listed since</dt><dd>${escapeHtml(formatDateOnly(marketplace.releaseDate))}</dd>
    </dl><div class="small" style="margin-top:6px"><a href="https://marketplace.visualstudio.com/items?itemName=${encodeURIComponent(info.id)}">Open listing</a></div>` : `<p class="muted small">${escapeHtml(marketplace?.summary || 'No Marketplace data (lookup disabled or unavailable).')}</p>`}
  </section>
  <section class="card">
    <h3>Source repository</h3>
    ${github?.repositoryFound ? `<dl class="kv">
      <dt>Repository</dt><dd><a href="${escapeHtml(github.repositoryUrl || '#')}">${escapeHtml((github.repositoryUrl || '').replace(/^https?:\/\/(www\.)?/, ''))}</a></dd>
      <dt>Stars</dt><dd>${escapeHtml(formatCompact(github.stars))}</dd>
      <dt>Open issues</dt><dd>${escapeHtml(formatNumber(github.openIssues))}</dd>
      <dt>Last push</dt><dd>${escapeHtml(formatDateOnly(github.pushedAt))}${github.archived ? ' <span class="badge high">archived</span>' : ''}</dd>
      <dt>License</dt><dd>${escapeHtml(github.license || '—')}</dd>
    </dl>` : `<p class="muted small">${escapeHtml(github?.summary || 'No repository data.')}</p>`}
    ${info.bundle ? `<h4 style="margin-top:12px">Bundle</h4><div class="small muted">${info.bundle.totalFiles} files · ${info.bundle.scannedFiles} scanned · ${info.bundle.nativeBinaries.length} native · ${info.bundle.executables.length} executables${info.bundle.bundlerDetected ? ' · bundler output' : ''}${info.bundle.hasNodeModules ? ' · node_modules present' : ''}</div>` : ''}
  </section>
</div>

<h2>Findings <span class="muted small" style="font-weight:400">(${scanResult.findings.length})</span></h2>
${scanResult.findings.length === 0 ? '<div class="empty">No findings. The extension manifest, bundle, source and dependencies were checked.</div>' : groups.map(([title, type, findings]) => {
  if (findings.length === 0 || !detailed.has(type)) { return ''; }
  return `<details ${findings.some(f => f.severity !== Severity.INFO && f.severity !== Severity.LOW) ? 'open' : ''}>
    <summary>${escapeHtml(title)} <span class="muted small" style="margin-left:auto">${findings.length}</span></summary>
    <div class="body">${findings.map(f => {
      const impact = impactById.get(f.id);
      return this.renderFinding(f).replace('<div class="meta">', `<div class="meta"><span><strong>impact ${impact ? impact.impact.toFixed(1) : '0.0'}</strong></span>`);
    }).join('')}</div>
  </details>`;
}).join('')}
`;
  }

  // ───────────────────────────────────────────────────────────────────────────
  // Saving
  // ───────────────────────────────────────────────────────────────────────────

  public async saveReport(report: AuditReport, format: ReportFormat, options: ReportOptions = {}): Promise<string | undefined> {
    const stamp = this.timestamp();
    const ext = format === 'markdown' ? 'md' : format;
    const content = format === 'json' ? this.exportToJSON(report, options)
      : format === 'markdown' ? this.exportToMarkdown(report, options)
        : format === 'sarif' ? this.exportToSarif(report, options)
          : format === 'csv' ? this.exportToCSV(report, options)
            : this.exportToHTML(report, { ...options, theme: 'standalone' });
    return this.saveWithDialog(`security-audit-report-${stamp}.${ext}`, content, format);
  }

  public async saveExecutiveView(report: AuditReport, format: ExecutiveFormat, options: ReportOptions = {}): Promise<string | undefined> {
    const stamp = this.timestamp();
    const content = format === 'html' ? this.exportExecutiveViewToHTML(report, { ...options, theme: 'standalone' }) : this.generateExecutiveViewMarkdown(report, options);
    return this.saveWithDialog(`security-executive-view-${stamp}.${format === 'html' ? 'html' : 'md'}`, content, format);
  }

  public async saveExtensionReport(scanResult: ScanResult, context: ExtensionReportContext, format: ExtensionReportFormat, options: ReportOptions = {}): Promise<string | undefined> {
    const stamp = this.timestamp();
    const slug = sanitizeForFileName(scanResult.extensionInfo.id);
    const content = format === 'html'
      ? this.exportExtensionReportToHTML(scanResult, context, { ...options, theme: 'standalone' })
      : format === 'json'
        ? JSON.stringify({ schema: 'beylim-vsc-scanner/extension-report', schemaVersion: 2, generatedAt: new Date().toISOString(), context: { trust: context.trustAssessment, actions: context.actions, policy: context.policyRecommendation, explanation: context.explanation }, extension: this.serializeExtension(this.buildModel(this.generateAuditReport([scanResult]), options).rows[0]) }, null, 2)
        : this.generateExtensionReportMarkdown(scanResult, context);
    return this.saveWithDialog(`security-extension-report-${slug}-${stamp}.${format === 'markdown' ? 'md' : format}`, content, format);
  }

  private async saveWithDialog(fileName: string, content: string, format: string): Promise<string | undefined> {
    const folder = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath || os.homedir();
    const filters: Record<string, string[]> = format === 'json' ? { JSON: ['json'] }
      : format === 'markdown' ? { Markdown: ['md'] }
        : format === 'sarif' ? { SARIF: ['sarif', 'json'] }
          : format === 'csv' ? { CSV: ['csv'] }
            : { HTML: ['html'] };
    const uri = await vscode.window.showSaveDialog({
      defaultUri: vscode.Uri.file(path.join(folder, fileName)),
      filters,
      title: `Save ${format.toUpperCase()} report`
    });
    if (!uri) {
      return undefined;
    }
    await vscode.workspace.fs.writeFile(uri, Buffer.from(content, 'utf8'));
    return uri.fsPath;
  }

  private timestamp(): string {
    return new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
  }
}

function csvCell(value: unknown): string {
  const text = String(value ?? '');
  if (/[",\r\n]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}
