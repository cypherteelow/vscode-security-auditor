import * as vscode from 'vscode';
import {
  ExtensionInfo,
  FindingCategory,
  FindingImpact,
  FindingType,
  RiskLevel,
  RiskScoreBreakdown,
  RiskTypeContributions,
  ScanResult,
  ScanSummary,
  SecurityFinding,
  Severity
} from '../types';
import { resolveFindingType } from '../utils/findingType';
import { getTrustAssessment } from '../utils/trustProfiles';
import { toFindingTypeLabel } from '../utils/format';

/**
 * BEYLIM Risk Model v2.
 *
 * The score is driven by the single most serious finding (the "top driver"), with additional
 * findings adding diminishing amounts that can never exceed half of the top driver. Capability
 * combinations that enable a real attack chain (for example network access together with
 * credential-file access) multiply the result, and publisher trust applies a bounded discount
 * that is skipped whenever verified evidence (a published CVE of HIGH or above, a CISA KEV entry
 * or a malicious-code indicator) is present. Floors guarantee that such evidence always lands in
 * HIGH or CRITICAL regardless of anything else.
 */

export const BASE_IMPACT: Record<Severity, number> = {
  [Severity.CRITICAL]: 85,
  [Severity.HIGH]: 70,
  [Severity.MEDIUM]: 45,
  [Severity.LOW]: 22,
  [Severity.INFO]: 0
};

export const DEFAULT_TYPE_WEIGHTS: Record<FindingType, number> = {
  [FindingType.CVE]: 1.0,
  [FindingType.BEHAVIORAL]: 1.0,
  [FindingType.VULNERABILITY]: 0.85,
  [FindingType.OVER_PRIVILEGED]: 0.6,
  [FindingType.REPUTATION]: 0.6
};

export const ADDITIONAL_FACTOR = 0.35;
export const ADDITIONAL_DECAY = 0.65;
export const ADDITIONAL_CAP_RATIO = 0.5;
export const MAX_COMBINATION_MULTIPLIER = 1.35;
export const REPUTATION_ONLY_CAP = 39;

export const RISK_THRESHOLDS = {
  critical: 80,
  high: 60,
  medium: 40,
  low: 20
};

type Capability = 'network' | 'exec' | 'credentials' | 'sensitive-files' | 'obfuscation' | 'persistence' | 'exfil-channel';

/** Static rules whose match is treated as verified malicious evidence (skips trust, applies a floor). */
const MALICIOUS_INDICATOR_IDS = new Set(['OBFUS_003', 'FILE_002', 'FILE_003', 'MAL_001', 'MAL_002', 'MAL_003', 'MAL_004']);

export class RiskAnalyzerService {
  public calculateRiskScore(extensionInfo: ExtensionInfo, findings: SecurityFinding[]): number {
    return this.buildRiskScoreBreakdown(extensionInfo, findings).finalScore;
  }

  public getRiskScoreBreakdown(extensionInfo: ExtensionInfo, findings: SecurityFinding[]): RiskScoreBreakdown {
    return this.buildRiskScoreBreakdown(extensionInfo, findings);
  }

  public getRiskLevel(score: number): RiskLevel {
    if (score >= RISK_THRESHOLDS.critical) { return RiskLevel.CRITICAL; }
    if (score >= RISK_THRESHOLDS.high) { return RiskLevel.HIGH; }
    if (score >= RISK_THRESHOLDS.medium) { return RiskLevel.MEDIUM; }
    if (score >= RISK_THRESHOLDS.low) { return RiskLevel.LOW; }
    return RiskLevel.SAFE;
  }

  public getTopFindingContributions(findings: SecurityFinding[], limit: number = 3): FindingImpact[] {
    const weights = this.getConfiguredFindingTypeWeights();
    return findings
      .map(finding => this.computeImpact(finding, weights))
      .sort((a, b) => b.impact - a.impact)
      .slice(0, Math.max(1, Math.floor(limit)));
  }

  public computeImpact(finding: SecurityFinding, weights: Record<FindingType, number> = this.getConfiguredFindingTypeWeights()): FindingImpact {
    const type = resolveFindingType(finding);
    const base = BASE_IMPACT[finding.severity] ?? 0;
    const confidence = Number.isFinite(finding.confidence) ? clamp(finding.confidence, 0, 1) : 0;
    const confidenceFactor = 0.55 + 0.45 * confidence;
    const occurrences = Math.max(1, Math.floor(finding.occurrences || 1));
    const occurrenceFactor = 1 + Math.min(0.15, 0.05 * Math.log2(occurrences));
    const impact = Math.min(100, base * confidenceFactor * weights[type] * occurrenceFactor);

    return {
      findingId: finding.id,
      title: finding.title,
      type,
      severity: finding.severity,
      confidence,
      occurrences,
      hard: Boolean(finding.hard || finding.kev),
      impact: round2(impact)
    };
  }

  public generateScanResult(extensionInfo: ExtensionInfo, findings: SecurityFinding[]): ScanResult {
    const riskBreakdown = this.buildRiskScoreBreakdown(extensionInfo, findings);
    const riskScore = riskBreakdown.finalScore;
    const riskLevel = this.getRiskLevel(riskScore);

    extensionInfo.riskScore = riskScore;
    extensionInfo.riskLevel = riskLevel;
    extensionInfo.findings = findings;
    extensionInfo.lastScanned = new Date();

    return {
      extensionInfo,
      scanDate: new Date(),
      riskScore,
      riskLevel,
      findings,
      summary: this.generateSummary(findings),
      riskBreakdown
    };
  }

  // ───────────────────────────────────────────────────────────────────────────
  // Core model
  // ───────────────────────────────────────────────────────────────────────────

  private buildRiskScoreBreakdown(extensionInfo: ExtensionInfo, findings: SecurityFinding[]): RiskScoreBreakdown {
    const weights = this.getConfiguredFindingTypeWeights();
    const impacts = findings
      .map(finding => this.computeImpact(finding, weights))
      .sort((a, b) => b.impact - a.impact);

    const typeContributions: RiskTypeContributions = { cve: 0, vulnerability: 0, overPrivileged: 0, behavioral: 0, reputation: 0 };
    for (const impact of impacts) {
      switch (impact.type) {
        case FindingType.CVE: typeContributions.cve += impact.impact; break;
        case FindingType.VULNERABILITY: typeContributions.vulnerability += impact.impact; break;
        case FindingType.OVER_PRIVILEGED: typeContributions.overPrivileged += impact.impact; break;
        case FindingType.REPUTATION: typeContributions.reputation += impact.impact; break;
        default: typeContributions.behavioral += impact.impact; break;
      }
    }

    const top = impacts[0];
    const topImpact = top ? top.impact : 0;
    let additionalRaw = 0;
    let additionalCount = 0;
    for (let k = 1; k < impacts.length; k++) {
      if (impacts[k].impact <= 0) { continue; }
      additionalRaw += impacts[k].impact * ADDITIONAL_FACTOR * Math.pow(ADDITIONAL_DECAY, k - 1);
      additionalCount += 1;
    }
    const additionalCap = round2(topImpact * ADDITIONAL_CAP_RATIO);
    const additionalImpact = round2(Math.min(additionalRaw, additionalCap));
    const aggregate = round2(topImpact + additionalImpact);

    const { multiplier: combinationMultiplier, reasons: combinationReasons } = this.getCombinationMultiplier(findings);

    const hardEvidence = findings.find(f => this.isHardEvidence(f));
    const { multiplier: contextMultiplier, reasons: contextReasons, skipped } = this.getContextMultiplier(extensionInfo, findings, hardEvidence);

    let preClampScore = aggregate * combinationMultiplier * contextMultiplier;

    const floor = this.getFloor(findings);
    if (floor && preClampScore < floor.value) {
      preClampScore = floor.value;
    }

    const nonInfo = findings.filter(f => f.severity !== Severity.INFO);
    const reputationOnly = nonInfo.length > 0 && nonInfo.every(f => resolveFindingType(f) === FindingType.REPUTATION);
    if (reputationOnly && preClampScore > REPUTATION_ONLY_CAP && !floor) {
      preClampScore = REPUTATION_ONLY_CAP;
      contextReasons.push(`Reputation-only findings are capped at LOW (${REPUTATION_ONLY_CAP})`);
    }

    const finalScore = Math.round(clamp(preClampScore, 0, 100));

    return {
      model: 'beylim-v2',
      topDriver: top,
      topImpact: round2(topImpact),
      additionalImpact,
      additionalCount,
      additionalCap,
      aggregate,
      combinationMultiplier: round2(combinationMultiplier),
      combinationReasons,
      contextMultiplier: round2(contextMultiplier),
      contextReasons,
      contextSkippedReason: skipped,
      floor,
      preClampScore: round2(preClampScore),
      finalScore,
      typeContributions: {
        cve: round2(typeContributions.cve),
        vulnerability: round2(typeContributions.vulnerability),
        overPrivileged: round2(typeContributions.overPrivileged),
        behavioral: round2(typeContributions.behavioral),
        reputation: round2(typeContributions.reputation)
      },
      findingImpacts: impacts
    };
  }

  private isHardEvidence(finding: SecurityFinding): boolean {
    if (finding.kev) { return true; }
    if (finding.hard) { return true; }
    const type = resolveFindingType(finding);
    if (type === FindingType.CVE && (finding.severity === Severity.CRITICAL || finding.severity === Severity.HIGH) && finding.confidence >= 0.9) {
      return true;
    }
    if (MALICIOUS_INDICATOR_IDS.has(finding.id) && finding.confidence >= 0.85) {
      return true;
    }
    return false;
  }

  private getFloor(findings: SecurityFinding[]): RiskScoreBreakdown['floor'] | undefined {
    let floor: RiskScoreBreakdown['floor'] | undefined;
    const consider = (value: number, reason: string): void => {
      if (!floor || value > floor.value) {
        floor = { value, reason };
      }
    };

    for (const finding of findings) {
      if (finding.kev) {
        consider(90, `${finding.cveId || finding.id} is in the CISA Known Exploited Vulnerabilities catalog`);
      }
      if (finding.id.startsWith('OSV_MAL-')) {
        consider(90, `${finding.package?.name || 'a dependency'} is a known malicious package`);
      }
      if (MALICIOUS_INDICATOR_IDS.has(finding.id) && finding.confidence >= 0.85 && finding.severity === Severity.CRITICAL) {
        consider(85, `Malicious-code indicator ${finding.id} (${finding.title})`);
      }
      if (resolveFindingType(finding) === FindingType.CVE && finding.severity === Severity.CRITICAL && finding.package?.installed && finding.confidence >= 0.9) {
        consider(80, `Installed dependency carries a CRITICAL advisory (${finding.cveId || finding.id})`);
      }
    }

    return floor;
  }

  private getCapabilities(findings: SecurityFinding[]): Set<Capability> {
    const capabilities = new Set<Capability>();
    for (const finding of findings) {
      const atLeastLow = finding.severity !== Severity.INFO;
      const atLeastMedium = finding.severity === Severity.MEDIUM || finding.severity === Severity.HIGH || finding.severity === Severity.CRITICAL;
      switch (finding.category) {
        case FindingCategory.NETWORK_ACTIVITY:
          // Generic HTTP-client usage (INFO) is universal; only notable network findings count.
          if (atLeastLow) { capabilities.add('network'); }
          break;
        case FindingCategory.DATA_EXFILTRATION:
          capabilities.add('network');
          capabilities.add('exfil-channel');
          break;
        case FindingCategory.CODE_EXECUTION:
          if (atLeastLow) { capabilities.add('exec'); }
          break;
        case FindingCategory.CREDENTIAL_ACCESS:
          if (atLeastLow) {
            capabilities.add('credentials');
            if (/^FILE_/.test(finding.id)) { capabilities.add('sensitive-files'); }
          }
          break;
        case FindingCategory.FILE_ACCESS:
          if (atLeastLow) { capabilities.add('sensitive-files'); }
          break;
        case FindingCategory.OBFUSCATION:
          if (atLeastMedium) { capabilities.add('obfuscation'); }
          break;
        case FindingCategory.PERSISTENCE:
          if (atLeastMedium) { capabilities.add('persistence'); }
          break;
        case FindingCategory.MALICIOUS_PATTERN:
          if (/^(?:MAL_002|MAL_005|EXEC_004)$/.test(finding.id)) { capabilities.add('exec'); }
          break;
        default:
          break;
      }
    }
    return capabilities;
  }

  private getCombinationMultiplier(findings: SecurityFinding[]): { multiplier: number; reasons: string[] } {
    const caps = this.getCapabilities(findings);
    let multiplier = 1;
    const reasons: string[] = [];
    const apply = (factor: number, reason: string): void => {
      multiplier *= factor;
      reasons.push(`×${factor.toFixed(2)} ${reason}`);
    };

    if (caps.has('network') && (caps.has('credentials') || caps.has('sensitive-files'))) {
      apply(1.15, 'network access combined with credential or sensitive-file access');
    }
    if (caps.has('network') && caps.has('exec')) {
      apply(1.10, 'network access combined with process execution');
    }
    if (caps.has('obfuscation') && (caps.has('network') || caps.has('exec'))) {
      apply(1.15, 'obfuscation combined with network or execution capability');
    }
    if (caps.has('exfil-channel') && (caps.has('credentials') || caps.has('sensitive-files'))) {
      apply(1.20, 'exfiltration channel combined with secret access');
    }
    if (caps.has('persistence') && caps.has('exec')) {
      apply(1.10, 'persistence mechanism combined with process execution');
    }

    if (multiplier > MAX_COMBINATION_MULTIPLIER) {
      reasons.push(`capped at ×${MAX_COMBINATION_MULTIPLIER.toFixed(2)}`);
      multiplier = MAX_COMBINATION_MULTIPLIER;
    }

    return { multiplier, reasons };
  }

  private getContextMultiplier(
    extensionInfo: ExtensionInfo,
    findings: SecurityFinding[],
    hardEvidence: SecurityFinding | undefined
  ): { multiplier: number; reasons: string[]; skipped?: string } {
    const reasons: string[] = [];
    let multiplier = 1;

    if (hardEvidence) {
      return {
        multiplier,
        reasons,
        skipped: `Trust adjustments skipped: verified evidence present (${hardEvidence.cveId || hardEvidence.id})`
      };
    }

    const trustScoringEnabled = this.isTrustedVendorScoringEnabled();
    const assessment = getTrustAssessment(extensionInfo);
    const sensitivity = this.getTrustedVendorSensitivity();

    if (trustScoringEnabled && (assessment.source === 'builtin' || assessment.source === 'trusted-publisher')) {
      const factor = sensitivity === 'strict' ? 0.9 : sensitivity === 'lenient' ? 0.6 : 0.75;
      multiplier *= factor;
      reasons.push(`×${factor.toFixed(2)} ${assessment.reason} (sensitivity: ${sensitivity})`);
    } else if (trustScoringEnabled && assessment.source === 'verified-publisher') {
      multiplier *= 0.85;
      reasons.push(`×0.85 ${assessment.reason}`);
    } else if (!trustScoringEnabled && assessment.trusted) {
      reasons.push('Trusted vendor scoring disabled; no publisher discount applied');
    }

    if (extensionInfo.provenance === 'vsix' && !assessment.trusted) {
      multiplier *= 1.1;
      reasons.push('×1.10 sideloaded from a VSIX outside the Marketplace');
    }

    const impersonation = findings.find(f => f.id === 'IMP_001');
    if (impersonation) {
      multiplier *= 1.1;
      reasons.push('×1.10 resembles a well-known extension from another publisher');
    }

    return { multiplier, reasons };
  }

  // ───────────────────────────────────────────────────────────────────────────
  // Configuration
  // ───────────────────────────────────────────────────────────────────────────

  private isTrustedVendorScoringEnabled(): boolean {
    return vscode.workspace.getConfiguration('securityAuditor').get<boolean>('enableTrustedVendorScoring', true);
  }

  private getTrustedVendorSensitivity(): 'strict' | 'normal' | 'lenient' {
    const value = vscode.workspace.getConfiguration('securityAuditor').get<string>('trustedVendorSensitivity', 'normal');
    return value === 'strict' || value === 'lenient' ? value : 'normal';
  }

  public getConfiguredFindingTypeWeights(): Record<FindingType, number> {
    const configured = vscode.workspace.getConfiguration('securityAuditor').get<Record<string, unknown>>('findingTypeWeights', {}) || {};
    const normalize = (value: unknown, fallback: number): number => {
      if (typeof value !== 'number' || !Number.isFinite(value)) {
        return fallback;
      }
      return Number(Math.min(1.5, Math.max(0, value)).toFixed(2));
    };
    return {
      [FindingType.CVE]: normalize(configured.cve, DEFAULT_TYPE_WEIGHTS[FindingType.CVE]),
      [FindingType.VULNERABILITY]: normalize(configured.vulnerability, DEFAULT_TYPE_WEIGHTS[FindingType.VULNERABILITY]),
      [FindingType.OVER_PRIVILEGED]: normalize(configured.overPrivileged ?? configured['over-privileged'], DEFAULT_TYPE_WEIGHTS[FindingType.OVER_PRIVILEGED]),
      [FindingType.REPUTATION]: normalize(configured.reputation, DEFAULT_TYPE_WEIGHTS[FindingType.REPUTATION]),
      [FindingType.BEHAVIORAL]: normalize(configured.behavioral, DEFAULT_TYPE_WEIGHTS[FindingType.BEHAVIORAL])
    };
  }

  // ───────────────────────────────────────────────────────────────────────────
  // Summaries and explanations
  // ───────────────────────────────────────────────────────────────────────────

  private generateSummary(findings: SecurityFinding[]): ScanSummary {
    const summary: ScanSummary = {
      totalFindings: findings.length,
      criticalFindings: 0,
      highFindings: 0,
      mediumFindings: 0,
      lowFindings: 0,
      infoFindings: 0,
      categoryCounts: new Map()
    };

    for (const finding of findings) {
      switch (finding.severity) {
        case Severity.CRITICAL: summary.criticalFindings++; break;
        case Severity.HIGH: summary.highFindings++; break;
        case Severity.MEDIUM: summary.mediumFindings++; break;
        case Severity.LOW: summary.lowFindings++; break;
        case Severity.INFO: summary.infoFindings++; break;
      }
      summary.categoryCounts.set(finding.category, (summary.categoryCounts.get(finding.category) || 0) + 1);
    }

    return summary;
  }

  public compareScans(previous: ScanResult, current: ScanResult): {
    newFindings: SecurityFinding[];
    resolvedFindings: SecurityFinding[];
    riskScoreChange: number;
  } {
    const key = (f: SecurityFinding): string => `${f.id}|${f.package?.name || ''}`;
    const previousKeys = new Set(previous.findings.map(key));
    const currentKeys = new Set(current.findings.map(key));
    return {
      newFindings: current.findings.filter(f => !previousKeys.has(key(f))),
      resolvedFindings: previous.findings.filter(f => !currentKeys.has(key(f))),
      riskScoreChange: current.riskScore - previous.riskScore
    };
  }

  /** Human-readable, step-by-step explanation of how the score was produced. */
  public explainRiskScore(scanResult: ScanResult): string {
    const { riskScore, riskLevel, findings } = scanResult;
    const breakdown = scanResult.riskBreakdown || this.buildRiskScoreBreakdown(scanResult.extensionInfo, findings);
    const lines: string[] = [];

    lines.push(`Risk ${riskLevel.toUpperCase()} — score ${riskScore}/100`);
    lines.push('');
    lines.push(this.getLevelSentence(riskLevel));
    lines.push('');
    lines.push('How the score was built:');

    if (!breakdown.topDriver || breakdown.topImpact === 0) {
      lines.push('  1. No finding with a severity above INFO was detected, so the score starts at 0.');
    } else {
      const d = breakdown.topDriver;
      lines.push(`  1. Top driver: ${d.title} [${d.findingId}] — ${d.severity.toUpperCase()} ${toFindingTypeLabel(d.type)} at ${Math.round(d.confidence * 100)}% confidence → impact ${d.impact.toFixed(1)}`);
      if (breakdown.additionalCount > 0) {
        lines.push(`  2. ${breakdown.additionalCount} additional finding${breakdown.additionalCount === 1 ? '' : 's'} add +${breakdown.additionalImpact.toFixed(1)} with diminishing returns (cap ${breakdown.additionalCap.toFixed(1)}) → ${breakdown.aggregate.toFixed(1)}`);
      } else {
        lines.push('  2. No additional findings contribute.');
      }
    }

    if (breakdown.combinationReasons.length > 0) {
      lines.push(`  3. Capability combinations: ${breakdown.combinationReasons.join('; ')} → ×${breakdown.combinationMultiplier.toFixed(2)}`);
    } else {
      lines.push('  3. No risky capability combinations detected (×1.00).');
    }

    if (breakdown.contextSkippedReason) {
      lines.push(`  4. ${breakdown.contextSkippedReason}.`);
    } else if (breakdown.contextReasons.length > 0) {
      lines.push(`  4. Context: ${breakdown.contextReasons.join('; ')} → ×${breakdown.contextMultiplier.toFixed(2)}`);
    } else {
      lines.push('  4. No publisher-trust or provenance adjustment applies (×1.00).');
    }

    if (breakdown.floor) {
      lines.push(`  5. Floor applied: ${breakdown.floor.reason} → minimum ${breakdown.floor.value}`);
    }

    lines.push(`  → ${breakdown.preClampScore.toFixed(1)} clamped and rounded to ${breakdown.finalScore}`);
    lines.push('');
    lines.push(`Thresholds: SAFE 0–${RISK_THRESHOLDS.low - 1} · LOW ${RISK_THRESHOLDS.low}–${RISK_THRESHOLDS.medium - 1} · MEDIUM ${RISK_THRESHOLDS.medium}–${RISK_THRESHOLDS.high - 1} · HIGH ${RISK_THRESHOLDS.high}–${RISK_THRESHOLDS.critical - 1} · CRITICAL ${RISK_THRESHOLDS.critical}–100`);

    return lines.join('\n');
  }

  public getLevelSentence(level: RiskLevel): string {
    switch (level) {
      case RiskLevel.CRITICAL:
        return 'Verified malicious indicators or actively exploited vulnerabilities are present. Disable the extension now.';
      case RiskLevel.HIGH:
        return 'Serious findings such as a HIGH-severity CVE in a shipped dependency or hostile behaviour patterns. Review before continuing to use.';
      case RiskLevel.MEDIUM:
        return 'Notable findings that warrant a look: medium-severity advisories, obfuscation, or suspicious capability combinations.';
      case RiskLevel.LOW:
        return 'Routine capabilities (process execution, network, home-directory access) or minor reputation gaps. Normal for most developer tools.';
      default:
        return 'No meaningful risk indicators were found.';
    }
  }

  public getRecommendedActions(scanResult: ScanResult): string[] {
    const actions: string[] = [];
    const { riskLevel, findings } = scanResult;
    const hasKev = findings.some(f => f.kev);
    const hasMalicious = findings.some(f => MALICIOUS_INDICATOR_IDS.has(f.id) || f.id.startsWith('OSV_MAL-'));
    const hasImpersonation = findings.some(f => f.id === 'IMP_001');
    const cveFindings = findings.filter(f => resolveFindingType(f) === FindingType.CVE && f.severity !== Severity.INFO);

    if (hasMalicious) {
      actions.push('Disable and uninstall this extension now; treat credentials available to VS Code as exposed.');
    } else if (hasKev) {
      actions.push('A dependency is on the CISA Known Exploited Vulnerabilities list. Disable the extension until the publisher ships a fix.');
    } else if (riskLevel === RiskLevel.CRITICAL) {
      actions.push('Disable this extension immediately and review the findings below.');
    } else if (riskLevel === RiskLevel.HIGH) {
      actions.push('Review the top driver before continuing to use this extension; consider blocking it in policy.');
    } else if (riskLevel === RiskLevel.MEDIUM) {
      actions.push('Review the findings and decide whether the capabilities match what the extension is for.');
    } else if (riskLevel === RiskLevel.LOW) {
      actions.push('No immediate action. Capabilities look routine for a developer tool.');
    } else {
      actions.push('No action needed.');
    }

    if (hasImpersonation) {
      actions.push('Confirm this is the publisher you intended; it resembles a well-known extension from someone else.');
    }

    if (cveFindings.length > 0) {
      const fixable = cveFindings.filter(f => f.package?.fixedVersion);
      actions.push(fixable.length > 0
        ? `Check for an extension update: ${fixable.length} of ${cveFindings.length} advisories have a fixed dependency version.`
        : `${cveFindings.length} dependency advisor${cveFindings.length === 1 ? 'y has' : 'ies have'} no published fix yet; monitor the publisher's releases.`);
    }

    const categories = new Set(findings.filter(f => f.severity !== Severity.INFO).map(f => f.category));
    if (categories.has(FindingCategory.CREDENTIAL_ACCESS)) {
      actions.push('Verify why credential or secret access is needed and where the data goes.');
    }
    if (categories.has(FindingCategory.OBFUSCATION)) {
      actions.push('Compare the shipped code with the public repository; obfuscation is not normal for Marketplace builds.');
    }
    if (categories.has(FindingCategory.PERSISTENCE)) {
      actions.push('Inspect autostart locations and shell profiles for changes made by this extension.');
    }
    if (findings.some(f => f.category === FindingCategory.AI_INTEGRATION)) {
      actions.push('Confirm the AI provider\'s data-handling terms are acceptable for your code.');
    }

    return actions;
  }
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}

function round2(value: number): number {
  return Number(value.toFixed(2));
}
