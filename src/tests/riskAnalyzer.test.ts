import { describe, test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { RiskAnalyzerService, BASE_IMPACT, RISK_THRESHOLDS } from '../services/riskAnalyzer';
import { ExtensionInfo, FindingCategory, FindingType, RiskLevel, SecurityFinding, Severity } from '../types';

// eslint-disable-next-line @typescript-eslint/no-var-requires
const vscodeMock = require('vscode') as { setConfigOverride(key: string, value: unknown): void; resetConfig(): void };

function makeExtension(overrides: Partial<ExtensionInfo> = {}): ExtensionInfo {
  return {
    id: 'acme.widget',
    displayName: 'Widget',
    version: '1.2.3',
    publisher: 'acme',
    description: '',
    installPath: '/tmp/acme.widget',
    isBuiltin: false,
    packageJSON: { publisher: 'acme', name: 'widget' },
    provenance: 'gallery',
    ...overrides
  };
}

function makeFinding(overrides: Partial<SecurityFinding> = {}): SecurityFinding {
  return {
    id: 'EXEC_001',
    severity: Severity.LOW,
    category: FindingCategory.CODE_EXECUTION,
    findingType: FindingType.BEHAVIORAL,
    title: 'Spawns system processes',
    description: '',
    evidence: '',
    recommendation: '',
    confidence: 0.85,
    ...overrides
  };
}

const analyzer = new RiskAnalyzerService();

afterEach(() => vscodeMock.resetConfig());

describe('getRiskLevel', () => {
  for (const [score, expected] of [
    [0, RiskLevel.SAFE], [19, RiskLevel.SAFE], [20, RiskLevel.LOW], [39, RiskLevel.LOW],
    [40, RiskLevel.MEDIUM], [59, RiskLevel.MEDIUM], [60, RiskLevel.HIGH], [79, RiskLevel.HIGH],
    [80, RiskLevel.CRITICAL], [100, RiskLevel.CRITICAL]
  ] as Array<[number, RiskLevel]>) {
    test(`score ${score} → ${expected}`, () => {
      assert.equal(analyzer.getRiskLevel(score), expected);
    });
  }
  test('thresholds are exported', () => {
    assert.deepEqual(RISK_THRESHOLDS, { critical: 80, high: 60, medium: 40, low: 20 });
  });
});

describe('per-finding impact', () => {
  test('impact = base × confidence factor × type weight × occurrence factor', () => {
    const impact = analyzer.computeImpact(makeFinding({ severity: Severity.HIGH, confidence: 1, findingType: FindingType.CVE, occurrences: 1 }));
    assert.equal(impact.impact, BASE_IMPACT[Severity.HIGH]);
  });

  test('confidence 0 keeps 55% of the base impact', () => {
    const impact = analyzer.computeImpact(makeFinding({ severity: Severity.MEDIUM, confidence: 0, findingType: FindingType.BEHAVIORAL }));
    assert.equal(impact.impact, Number((45 * 0.55).toFixed(2)));
  });

  test('NaN confidence is treated as 0, not as a crash', () => {
    const impact = analyzer.computeImpact(makeFinding({ severity: Severity.MEDIUM, confidence: Number.NaN }));
    assert.equal(impact.confidence, 0);
    assert.ok(Number.isFinite(impact.impact));
  });

  test('capability findings weigh 0.6 of behavioral findings', () => {
    const behavioral = analyzer.computeImpact(makeFinding({ severity: Severity.MEDIUM, confidence: 1, findingType: FindingType.BEHAVIORAL }));
    const capability = analyzer.computeImpact(makeFinding({ severity: Severity.MEDIUM, confidence: 1, findingType: FindingType.OVER_PRIVILEGED, category: FindingCategory.PERMISSIONS }));
    assert.equal(capability.impact, Number((behavioral.impact * 0.6).toFixed(2)));
  });

  test('occurrence factor is capped at +15%', () => {
    const one = analyzer.computeImpact(makeFinding({ confidence: 1, occurrences: 1 }));
    const sixteen = analyzer.computeImpact(makeFinding({ confidence: 1, occurrences: 16 }));
    const thousand = analyzer.computeImpact(makeFinding({ confidence: 1, occurrences: 1000 }));
    assert.equal(sixteen.impact, Number((one.impact * 1.15).toFixed(2)));
    assert.equal(thousand.impact, sixteen.impact);
  });

  test('INFO findings contribute nothing', () => {
    const impact = analyzer.computeImpact(makeFinding({ severity: Severity.INFO, confidence: 1 }));
    assert.equal(impact.impact, 0);
  });
});

describe('generateScanResult', () => {
  test('zero findings → SAFE with score 0', () => {
    const result = analyzer.generateScanResult(makeExtension(), []);
    assert.equal(result.riskScore, 0);
    assert.equal(result.riskLevel, RiskLevel.SAFE);
    assert.equal(result.riskBreakdown?.topDriver, undefined);
  });

  test('one routine LOW finding lands in LOW for a community publisher', () => {
    const result = analyzer.generateScanResult(makeExtension(), [makeFinding()]);
    // 22 × (0.55 + 0.45 × 0.85) = 20.515 → 21
    assert.equal(result.riskScore, 21);
    assert.equal(result.riskLevel, RiskLevel.LOW);
  });

  test('the same routine finding is discounted to SAFE for a trusted publisher', () => {
    const result = analyzer.generateScanResult(makeExtension({ id: 'ms-python.python', publisher: 'ms-python' }), [makeFinding()]);
    assert.equal(result.riskBreakdown?.contextMultiplier, 0.75);
    assert.equal(result.riskScore, 15);
    assert.equal(result.riskLevel, RiskLevel.SAFE);
  });

  test('trusted-vendor sensitivity changes the discount', () => {
    vscodeMock.setConfigOverride('securityAuditor.trustedVendorSensitivity', 'strict');
    const strict = analyzer.generateScanResult(makeExtension({ publisher: 'github' }), [makeFinding()]);
    assert.equal(strict.riskBreakdown?.contextMultiplier, 0.9);
    vscodeMock.setConfigOverride('securityAuditor.trustedVendorSensitivity', 'lenient');
    const lenient = analyzer.generateScanResult(makeExtension({ publisher: 'github' }), [makeFinding()]);
    assert.equal(lenient.riskBreakdown?.contextMultiplier, 0.6);
  });

  test('disabling trusted vendor scoring removes the discount', () => {
    vscodeMock.setConfigOverride('securityAuditor.enableTrustedVendorScoring', false);
    const result = analyzer.generateScanResult(makeExtension({ publisher: 'microsoft' }), [makeFinding()]);
    assert.equal(result.riskBreakdown?.contextMultiplier, 1);
    assert.equal(result.riskScore, 21);
  });

  test('look-alike publishers do not inherit trust (exact match only)', () => {
    const result = analyzer.generateScanResult(makeExtension({ publisher: 'microsoft-tools' }), [makeFinding()]);
    assert.equal(result.riskBreakdown?.contextMultiplier, 1);
  });

  test('a HIGH CVE in an installed dependency is HIGH and ignores publisher trust', () => {
    const cve = makeFinding({
      id: 'OSV_GHSA-xxxx_lodash',
      severity: Severity.HIGH,
      category: FindingCategory.UNSAFE_DEPENDENCY,
      findingType: FindingType.CVE,
      cveId: 'CVE-2021-23337',
      confidence: 0.95,
      package: { name: 'lodash', version: '4.17.15', installed: true, fixedVersion: '4.17.21' },
      hard: true
    });
    const community = analyzer.generateScanResult(makeExtension(), [cve]);
    const trusted = analyzer.generateScanResult(makeExtension({ publisher: 'microsoft' }), [cve]);
    // 70 × (0.55 + 0.45 × 0.95) = 68.425 → 68
    assert.equal(community.riskScore, 68);
    assert.equal(community.riskLevel, RiskLevel.HIGH);
    assert.equal(trusted.riskScore, 68);
    assert.ok(trusted.riskBreakdown?.contextSkippedReason?.includes('CVE-2021-23337'));
  });

  test('a CISA KEV entry floors the score at 90 (CRITICAL)', () => {
    const kev = makeFinding({
      id: 'OSV_GHSA-kev_pkg',
      severity: Severity.MEDIUM,
      category: FindingCategory.UNSAFE_DEPENDENCY,
      findingType: FindingType.CVE,
      cveId: 'CVE-2024-0001',
      confidence: 0.9,
      kev: true,
      package: { name: 'pkg', version: '1.0.0', installed: true }
    });
    const result = analyzer.generateScanResult(makeExtension({ publisher: 'microsoft' }), [kev]);
    assert.equal(result.riskScore, 90);
    assert.equal(result.riskLevel, RiskLevel.CRITICAL);
    assert.equal(result.riskBreakdown?.floor?.value, 90);
  });

  test('a known malicious package floors the score at 90', () => {
    const mal = makeFinding({
      id: 'OSV_MAL-2024-1234_evil',
      severity: Severity.CRITICAL,
      category: FindingCategory.UNSAFE_DEPENDENCY,
      findingType: FindingType.CVE,
      cveId: 'MAL-2024-1234',
      confidence: 0.98,
      package: { name: 'evil', version: '1.0.0', installed: true }
    });
    const result = analyzer.generateScanResult(makeExtension(), [mal]);
    assert.ok(result.riskScore >= 90);
    assert.equal(result.riskLevel, RiskLevel.CRITICAL);
  });

  test('ten LOW findings stay LOW — volume alone cannot escalate', () => {
    const findings = Array.from({ length: 10 }, (_, i) => makeFinding({ id: `LOW_${i}`, confidence: 1 }));
    const result = analyzer.generateScanResult(makeExtension(), findings);
    assert.equal(result.riskBreakdown?.topImpact, 22);
    assert.equal(result.riskBreakdown?.additionalCap, 11);
    assert.ok((result.riskBreakdown?.additionalImpact || 0) <= 11);
    assert.equal(result.riskLevel, RiskLevel.LOW);
  });

  test('additional findings are capped at half of the top driver', () => {
    const findings = [
      makeFinding({ id: 'TOP', severity: Severity.HIGH, confidence: 1 }),
      ...Array.from({ length: 12 }, (_, i) => makeFinding({ id: `MED_${i}`, severity: Severity.MEDIUM, confidence: 1 }))
    ];
    const result = analyzer.generateScanResult(makeExtension(), findings);
    assert.equal(result.riskBreakdown?.topImpact, 70);
    assert.equal(result.riskBreakdown?.additionalImpact, 35);
    assert.equal(result.riskBreakdown?.additionalCount, 12);
  });

  test('network + credential access applies the ×1.15 combination multiplier', () => {
    const findings = [
      makeFinding({ id: 'NET_004', severity: Severity.MEDIUM, category: FindingCategory.NETWORK_ACTIVITY, confidence: 0.8 }),
      makeFinding({ id: 'CRED_002', severity: Severity.MEDIUM, category: FindingCategory.CREDENTIAL_ACCESS, confidence: 0.8 })
    ];
    const result = analyzer.generateScanResult(makeExtension(), findings);
    assert.equal(result.riskBreakdown?.combinationMultiplier, 1.15);
    assert.ok(result.riskBreakdown?.combinationReasons.some(r => r.includes('credential')));
  });

  test('combination multipliers are capped at ×1.35', () => {
    const findings = [
      makeFinding({ id: 'NET_003', severity: Severity.HIGH, category: FindingCategory.DATA_EXFILTRATION, confidence: 0.9 }),
      makeFinding({ id: 'FILE_001', severity: Severity.HIGH, category: FindingCategory.CREDENTIAL_ACCESS, confidence: 0.9 }),
      makeFinding({ id: 'EXEC_001', severity: Severity.LOW, category: FindingCategory.CODE_EXECUTION, confidence: 0.9 }),
      makeFinding({ id: 'OBFUS_002', severity: Severity.HIGH, category: FindingCategory.OBFUSCATION, confidence: 0.9 })
    ];
    const result = analyzer.generateScanResult(makeExtension(), findings);
    assert.equal(result.riskBreakdown?.combinationMultiplier, 1.35);
    assert.equal(result.riskScore, 100);
  });

  test('reputation-only findings are capped at LOW', () => {
    const rep = makeFinding({ id: 'REP_002', severity: Severity.CRITICAL, category: FindingCategory.REPUTATION, findingType: FindingType.REPUTATION, confidence: 0.95 });
    const result = analyzer.generateScanResult(makeExtension(), [rep]);
    assert.equal(result.riskScore, 39);
    assert.equal(result.riskLevel, RiskLevel.LOW);
  });

  test('sideloaded VSIX from an untrusted publisher gets ×1.10 context', () => {
    const result = analyzer.generateScanResult(makeExtension({ provenance: 'vsix' }), [makeFinding({ severity: Severity.MEDIUM, confidence: 1 })]);
    assert.equal(result.riskBreakdown?.contextMultiplier, 1.1);
    assert.equal(result.riskScore, Math.round(45 * 1.1));
  });

  test('impersonation finding adds ×1.10 context', () => {
    const findings = [
      makeFinding({ severity: Severity.MEDIUM, confidence: 1 }),
      makeFinding({ id: 'IMP_001', severity: Severity.HIGH, category: FindingCategory.IMPERSONATION, confidence: 0.8 })
    ];
    const result = analyzer.generateScanResult(makeExtension(), findings);
    assert.equal(result.riskBreakdown?.contextMultiplier, 1.1);
  });

  test('score is always within 0–100 and an integer', () => {
    const findings = Array.from({ length: 30 }, (_, i) => makeFinding({ id: `F_${i}`, severity: Severity.CRITICAL, confidence: 1, category: FindingCategory.MALICIOUS_PATTERN }));
    const result = analyzer.generateScanResult(makeExtension(), findings);
    assert.equal(result.riskScore, 100);
    assert.ok(Number.isInteger(result.riskScore));
  });

  test('summary counts match finding severities', () => {
    const result = analyzer.generateScanResult(makeExtension(), [
      makeFinding({ id: 'a', severity: Severity.CRITICAL }), makeFinding({ id: 'b', severity: Severity.HIGH }),
      makeFinding({ id: 'c', severity: Severity.MEDIUM }), makeFinding({ id: 'd', severity: Severity.LOW }), makeFinding({ id: 'e', severity: Severity.INFO })
    ]);
    assert.equal(result.summary.totalFindings, 5);
    assert.equal(result.summary.criticalFindings, 1);
    assert.equal(result.summary.highFindings, 1);
    assert.equal(result.summary.mediumFindings, 1);
    assert.equal(result.summary.lowFindings, 1);
    assert.equal(result.summary.infoFindings, 1);
  });

  test('mutates extensionInfo with score, level and findings (design contract)', () => {
    const info = makeExtension();
    const result = analyzer.generateScanResult(info, [makeFinding()]);
    assert.equal(info.riskScore, result.riskScore);
    assert.equal(info.riskLevel, result.riskLevel);
    assert.equal(info.findings?.length, 1);
  });
});

describe('finding type weights', () => {
  test('custom CVE weight scales the impact', () => {
    vscodeMock.setConfigOverride('securityAuditor.findingTypeWeights', { cve: 0.5 });
    const cve = makeFinding({ severity: Severity.HIGH, confidence: 1, findingType: FindingType.CVE, category: FindingCategory.UNSAFE_DEPENDENCY, cveId: 'CVE-1', package: { name: 'x', version: '1', installed: false } });
    const result = analyzer.generateScanResult(makeExtension(), [cve]);
    assert.equal(result.riskBreakdown?.topImpact, 35);
  });

  test('weights are bounded to [0, 1.5]', () => {
    vscodeMock.setConfigOverride('securityAuditor.findingTypeWeights', { behavioral: 9, reputation: -2 });
    const weights = analyzer.getConfiguredFindingTypeWeights();
    assert.equal(weights[FindingType.BEHAVIORAL], 1.5);
    assert.equal(weights[FindingType.REPUTATION], 0);
  });

  test('non-numeric weights fall back to defaults', () => {
    vscodeMock.setConfigOverride('securityAuditor.findingTypeWeights', { cve: 'high' });
    assert.equal(analyzer.getConfiguredFindingTypeWeights()[FindingType.CVE], 1);
  });
});

describe('breakdown and explanation', () => {
  test('type contributions sum the impacts by type', () => {
    const findings = [
      makeFinding({ id: 'a', severity: Severity.MEDIUM, confidence: 1 }),
      makeFinding({ id: 'b', severity: Severity.MEDIUM, confidence: 1, findingType: FindingType.OVER_PRIVILEGED, category: FindingCategory.PERMISSIONS })
    ];
    const breakdown = analyzer.getRiskScoreBreakdown(makeExtension(), findings);
    assert.equal(breakdown.model, 'beylim-v2');
    assert.equal(breakdown.typeContributions.behavioral, 45);
    assert.equal(breakdown.typeContributions.overPrivileged, 27);
    assert.equal(breakdown.findingImpacts.length, 2);
    assert.equal(breakdown.topDriver?.findingId, 'a');
  });

  test('explanation names the top driver and the final score', () => {
    const result = analyzer.generateScanResult(makeExtension(), [makeFinding({ title: 'Spawns system processes' })]);
    const text = analyzer.explainRiskScore(result);
    assert.ok(text.includes('Top driver: Spawns system processes'));
    assert.ok(text.includes(`→ ${result.riskScore}`) || text.includes(`to ${result.riskScore}`));
  });

  test('getTopFindingContributions sorts by impact descending', () => {
    const findings = [
      makeFinding({ id: 'low', severity: Severity.LOW, confidence: 1 }),
      makeFinding({ id: 'high', severity: Severity.HIGH, confidence: 1 }),
      makeFinding({ id: 'med', severity: Severity.MEDIUM, confidence: 1 })
    ];
    const top = analyzer.getTopFindingContributions(findings, 2);
    assert.deepEqual(top.map(t => t.findingId), ['high', 'med']);
  });
});

describe('compareScans', () => {
  const base = analyzer.generateScanResult(makeExtension(), [makeFinding({ id: 'A' }), makeFinding({ id: 'B' })]);

  test('detects new and resolved findings by id', () => {
    const next = analyzer.generateScanResult(makeExtension(), [makeFinding({ id: 'B' }), makeFinding({ id: 'C' })]);
    const diff = analyzer.compareScans(base, next);
    assert.deepEqual(diff.newFindings.map(f => f.id), ['C']);
    assert.deepEqual(diff.resolvedFindings.map(f => f.id), ['A']);
  });

  test('risk score change is current minus previous', () => {
    const next = analyzer.generateScanResult(makeExtension(), []);
    assert.equal(analyzer.compareScans(base, next).riskScoreChange, next.riskScore - base.riskScore);
  });

  test('same rule on a different package counts as a different finding', () => {
    const p1 = makeFinding({ id: 'CVE_X', package: { name: 'a', version: '1', installed: true } });
    const p2 = makeFinding({ id: 'CVE_X', package: { name: 'b', version: '1', installed: true } });
    const diff = analyzer.compareScans(analyzer.generateScanResult(makeExtension(), [p1]), analyzer.generateScanResult(makeExtension(), [p2]));
    assert.equal(diff.newFindings.length, 1);
    assert.equal(diff.resolvedFindings.length, 1);
  });
});

describe('getRecommendedActions', () => {
  test('malicious indicators demand uninstall', () => {
    const result = analyzer.generateScanResult(makeExtension(), [makeFinding({ id: 'MAL_002', severity: Severity.CRITICAL, category: FindingCategory.MALICIOUS_PATTERN, confidence: 0.9 })]);
    assert.ok(analyzer.getRecommendedActions(result)[0].toLowerCase().includes('uninstall'));
  });

  test('clean result says no action', () => {
    const result = analyzer.generateScanResult(makeExtension(), []);
    assert.equal(analyzer.getRecommendedActions(result)[0], 'No action needed.');
  });
});
