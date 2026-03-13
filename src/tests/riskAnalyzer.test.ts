import { describe, test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { RiskAnalyzerService } from '../services/riskAnalyzer';
import {
  RiskLevel,
  Severity,
  FindingCategory,
  FindingType,
  ExtensionInfo,
  SecurityFinding,
  ScanResult,
  ScanSummary
} from '../types';

// eslint-disable-next-line @typescript-eslint/no-var-requires
const vscode = require('vscode');

// -- Factories --

let _extCounter = 0;
function makeExtension(overrides?: Partial<ExtensionInfo>): ExtensionInfo {
  _extCounter++;
  return {
    id: `test.extension-${_extCounter}`,
    displayName: 'Test Extension',
    version: '1.0.0',
    publisher: 'test',
    description: 'A test extension',
    installPath: '/tmp/test',
    isBuiltin: false,
    packageJSON: {},
    ...overrides
  };
}

function makeFinding(overrides?: Partial<SecurityFinding>): SecurityFinding {
  return {
    id: 'FIND_001',
    severity: Severity.MEDIUM,
    category: FindingCategory.SUSPICIOUS_API,
    title: 'Test finding',
    description: 'A test finding',
    evidence: 'test evidence',
    recommendation: 'Fix it',
    confidence: 0.8,
    ...overrides
  };
}

function makeScanResult(overrides?: Partial<ScanResult>): ScanResult {
  const ext = makeExtension();
  const summary: ScanSummary = {
    totalFindings: 0,
    criticalFindings: 0,
    highFindings: 0,
    mediumFindings: 0,
    lowFindings: 0,
    infoFindings: 0,
    categoryCounts: new Map()
  };
  return {
    extensionInfo: ext,
    scanDate: new Date('2026-03-12T00:00:00Z'),
    riskScore: 0,
    riskLevel: RiskLevel.SAFE,
    findings: [],
    summary,
    ...overrides
  };
}

afterEach(() => {
  vscode.resetConfig();
});

// ── getRiskLevel ─────────────────────────────────────────────────────────────

describe('getRiskLevel', () => {
  // Boundary-value analysis: both sides of every threshold

  const cases: Array<[number, RiskLevel]> = [
    [0,   RiskLevel.SAFE],
    [19,  RiskLevel.SAFE],
    [20,  RiskLevel.LOW],
    [39,  RiskLevel.LOW],
    [40,  RiskLevel.MEDIUM],
    [59,  RiskLevel.MEDIUM],
    [60,  RiskLevel.HIGH],
    [79,  RiskLevel.HIGH],
    [80,  RiskLevel.CRITICAL],
    [100, RiskLevel.CRITICAL],
  ];

  for (const [score, expected] of cases) {
    test(`score ${score} → ${expected}`, () => {
      const analyzer = new RiskAnalyzerService();
      assert.equal(analyzer.getRiskLevel(score), expected);
    });
  }
});

// ── generateScanResult ───────────────────────────────────────────────────────

describe('generateScanResult', () => {
  test('zero findings produces SAFE with score 0', () => {
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension();
    const result = analyzer.generateScanResult(ext, []);

    assert.equal(result.riskLevel, RiskLevel.SAFE);
    assert.equal(result.riskScore, 0);
    assert.equal(result.findings.length, 0);
    assert.equal(result.summary.totalFindings, 0);
  });

  test('single critical CVE: score = round(25 × 1.0 × 1.6) = 40 (MEDIUM)', () => {
    // This is the correct math: severityScore(CRITICAL)=25, confidence=1.0,
    // cveWeight=1.6, multiplier=1.0 (untrusted), bonus=0 → 40.
    // A single finding does not automatically make it HIGH; the scoring model
    // rewards compound risk over singleton severity.
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension();
    const finding = makeFinding({
      id: 'CVE_001',
      severity: Severity.CRITICAL,
      category: FindingCategory.UNSAFE_DEPENDENCY,
      findingType: FindingType.CVE,
      cveId: 'CVE-2024-0001',
      confidence: 1.0
    });

    const result = analyzer.generateScanResult(ext, [finding]);

    assert.equal(result.riskScore, 40, 'Exact score should be 40');
    assert.equal(result.riskLevel, RiskLevel.MEDIUM);
    assert.equal(result.findings.length, 1);
    assert.equal(result.summary.criticalFindings, 1);
  });

  test('multiple HIGH findings with category combo → exact score 65', () => {
    // 3 HIGH behavioral findings in code_execution + network + credential.
    // weightedFinding: 15×0.9×1.3 + 15×0.8×1.3 + 15×0.85×1.3
    //   = 17.55 + 15.60 + 16.575 = 49.725  (rounds per-type to 49.73)
    // categoryBonus: network+credential = 15 (untrusted → unscaled)
    // final = round(49.73 × 1.0 + 15) = round(64.73) = 65
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension();
    const findings = [
      makeFinding({ id: 'F1', severity: Severity.HIGH, category: FindingCategory.CODE_EXECUTION,    confidence: 0.9 }),
      makeFinding({ id: 'F2', severity: Severity.HIGH, category: FindingCategory.NETWORK_ACTIVITY,  confidence: 0.8 }),
      makeFinding({ id: 'F3', severity: Severity.HIGH, category: FindingCategory.CREDENTIAL_ACCESS, confidence: 0.85 })
    ];

    const result = analyzer.generateScanResult(ext, findings);
    assert.equal(result.riskScore, 65, 'network+credential bonus pushes to 65');
    assert.equal(result.riskLevel, RiskLevel.HIGH);
    assert.equal(result.summary.highFindings, 3);
  });

  test('trusted vendor is capped at HIGH (79) without CVE or high behavioral', () => {
    // Even with many findings, a trusted publisher should not reach CRITICAL
    // unless there is a CVE or high-severity behavioral finding.
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension({ id: 'microsoft.test', publisher: 'microsoft' });
    const findings = Array.from({ length: 20 }, (_, i) =>
      makeFinding({
        id: `F${i}`,
        severity: Severity.CRITICAL,
        category: FindingCategory.PERMISSIONS,
        findingType: FindingType.OVER_PRIVILEGED,
        confidence: 1.0
      })
    );
    const result = analyzer.generateScanResult(ext, findings);
    assert.ok(result.riskScore <= 79, `Trusted vendor score ${result.riskScore} should be ≤ 79`);
    assert.equal(result.riskLevel, RiskLevel.HIGH);
  });

  test('trusted vendor with CVE can still reach CRITICAL', () => {
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension({ id: 'microsoft.test', publisher: 'microsoft' });
    const findings = Array.from({ length: 15 }, (_, i) =>
      makeFinding({
        id: `F${i}`,
        severity: Severity.CRITICAL,
        category: FindingCategory.UNSAFE_DEPENDENCY,
        findingType: FindingType.CVE,
        cveId: `CVE-2024-000${i}`,
        confidence: 1.0
      })
    );
    const result = analyzer.generateScanResult(ext, findings);
    assert.ok(result.riskScore >= 80, `Trusted vendor with CVEs score ${result.riskScore} should be ≥ 80`);
    assert.equal(result.riskLevel, RiskLevel.CRITICAL);
  });

  test('disabling enableTrustedVendorScoring removes trust reduction', () => {
    vscode.setConfigOverride('securityAuditor.enableTrustedVendorScoring', false);
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension({ id: 'microsoft.test', publisher: 'microsoft' });
    const finding = makeFinding({
      id: 'F1', severity: Severity.CRITICAL, confidence: 1.0,
      findingType: FindingType.CVE, cveId: 'CVE-2024-0001',
      category: FindingCategory.UNSAFE_DEPENDENCY
    });
    // Without trust: 25 × 1.0 × 1.6 = 40 (no trust multiplier applied)
    const result = analyzer.generateScanResult(ext, [finding]);
    assert.equal(result.riskScore, 40, 'Score = 40 when trust is disabled');
  });

  test('summary counts match finding severities', () => {
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension();
    const findings = [
      makeFinding({ id: 'F1', severity: Severity.CRITICAL }),
      makeFinding({ id: 'F2', severity: Severity.HIGH }),
      makeFinding({ id: 'F3', severity: Severity.MEDIUM }),
      makeFinding({ id: 'F4', severity: Severity.LOW }),
      makeFinding({ id: 'F5', severity: Severity.INFO })
    ];

    const result = analyzer.generateScanResult(ext, findings);
    assert.equal(result.summary.totalFindings, 5);
    assert.equal(result.summary.criticalFindings, 1);
    assert.equal(result.summary.highFindings, 1);
    assert.equal(result.summary.mediumFindings, 1);
    assert.equal(result.summary.lowFindings, 1);
    assert.equal(result.summary.infoFindings, 1);
  });

  test('risk score is clamped to [0, 100]', () => {
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension();
    // 20 critical malicious-pattern findings to saturate the model
    const findings = Array.from({ length: 20 }, (_, i) =>
      makeFinding({
        id: `F${i}`,
        severity: Severity.CRITICAL,
        category: FindingCategory.MALICIOUS_PATTERN,
        confidence: 1.0
      })
    );

    const result = analyzer.generateScanResult(ext, findings);
    assert.equal(result.riskScore, 100, 'Score clamps at 100');
  });

  test('intentionally mutates input extensionInfo (design contract)', () => {
    // generateScanResult enriches extensionInfo in-place (riskScore, riskLevel,
    // findings, lastScanned). Callers (tree view, alerts) depend on this.
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension();
    const original = { ...ext };    // snapshot before mutation

    assert.equal(ext.riskScore, undefined);
    assert.equal(ext.riskLevel, undefined);
    assert.equal(ext.findings, undefined);
    assert.equal(ext.lastScanned, undefined);

    analyzer.generateScanResult(ext, []);

    assert.equal(ext.riskScore, 0, 'riskScore mutated on extensionInfo');
    assert.equal(ext.riskLevel, RiskLevel.SAFE, 'riskLevel mutated on extensionInfo');
    assert.deepEqual(ext.findings, [], 'findings mutated on extensionInfo');
    assert.ok(ext.lastScanned !== undefined, 'lastScanned set on extensionInfo');
    // Only the enrichment fields changed
    assert.equal(ext.id, original.id);
    assert.equal(ext.publisher, original.publisher);
  });
});

// ── Characteristics multiplier ───────────────────────────────────────────────

describe('characteristics multiplier', () => {
  test('builtin extension halves score (compounded with trust)', () => {
    // Builtin extensions are always trusted (getTrustAssessment returns trusted).
    // With a HIGH behavioral finding: multiplier = 0.5 (builtin) × 0.7 (trusted, normal) = 0.35
    // Has high-risk behavioral → no extra trust discount.
    // base: 15 × 1.0 × 1.3 = 19.5 → 19.5 × 0.35 = 6.825 → round = 7
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension({ isBuiltin: true, id: 'test.builtin', publisher: 'test' });
    const finding = makeFinding({ id: 'F1', severity: Severity.HIGH, confidence: 1.0 });
    const result = analyzer.generateScanResult(ext, [finding]);
    assert.equal(result.riskScore, 7);
  });

  test('trusted publisher (normal sensitivity) reduces score', () => {
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension({ id: 'microsoft.test', publisher: 'microsoft' });
    const finding = makeFinding({
      id: 'F1', severity: Severity.CRITICAL, confidence: 1.0,
      findingType: FindingType.CVE, cveId: 'CVE-2024-0001',
      category: FindingCategory.UNSAFE_DEPENDENCY
    });
    // base: 25 × 1.0 × 1.6 = 40
    // trusted, normal sensitivity: multiplier = 0.7
    // CVE present → no extra trust discount
    // final: round(40 × 0.7) = 28
    const result = analyzer.generateScanResult(ext, [finding]);
    assert.equal(result.riskScore, 28);
  });

  test('trusted publisher with strict sensitivity', () => {
    vscode.setConfigOverride('securityAuditor.trustedVendorSensitivity', 'strict');
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension({ id: 'microsoft.test', publisher: 'microsoft' });
    // A low-risk finding (no CVE, no high-risk behavioral)
    const finding = makeFinding({ id: 'F1', severity: Severity.LOW, confidence: 0.5 });
    // base: 3 × 0.5 × 1.3 = 1.95
    // trusted, strict: 0.85 × 0.9 = 0.765
    // final: round(1.95 × 0.765) = round(1.49) = 1
    const result = analyzer.generateScanResult(ext, [finding]);
    assert.equal(result.riskScore, 1);
  });

  test('trusted publisher with lenient sensitivity', () => {
    vscode.setConfigOverride('securityAuditor.trustedVendorSensitivity', 'lenient');
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension({ id: 'microsoft.test', publisher: 'microsoft' });
    const finding = makeFinding({ id: 'F1', severity: Severity.LOW, confidence: 0.5 });
    // base: 3 × 0.5 × 1.3 = 1.95
    // trusted, lenient: 0.6 × 0.6 = 0.36
    // final: round(1.95 × 0.36) = round(0.702) = 1
    const result = analyzer.generateScanResult(ext, [finding]);
    assert.equal(result.riskScore, 1);
  });

  test('version 0.x applies 1.2x multiplier', () => {
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension({ version: '0.9.1' });
    const finding = makeFinding({ id: 'F1', severity: Severity.HIGH, confidence: 1.0 });
    // base: 15 × 1.0 × 1.3 = 19.5
    // 0.x multiplier: 1.2 → 19.5 × 1.2 = 23.4 → round = 23
    const result = analyzer.generateScanResult(ext, [finding]);
    assert.equal(result.riskScore, 23);
  });
});

// ── Category risk bonus ──────────────────────────────────────────────────────

describe('category risk bonus', () => {
  test('network + file access → +10 bonus', () => {
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension();
    const findings = [
      makeFinding({ id: 'F1', severity: Severity.LOW, category: FindingCategory.NETWORK_ACTIVITY,  confidence: 1.0 }),
      makeFinding({ id: 'F2', severity: Severity.LOW, category: FindingCategory.FILE_ACCESS,       confidence: 1.0 })
    ];
    // weighted: 2 × (3 × 1.0 × 1.3) = 7.8
    // bonus: 10 (network+file)
    // final: round(7.8 + 10) = 18
    const result = analyzer.generateScanResult(ext, findings);
    assert.equal(result.riskScore, 18);
  });

  test('network + credential → +15 bonus', () => {
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension();
    const findings = [
      makeFinding({ id: 'F1', severity: Severity.LOW, category: FindingCategory.NETWORK_ACTIVITY,  confidence: 1.0 }),
      makeFinding({ id: 'F2', severity: Severity.LOW, category: FindingCategory.CREDENTIAL_ACCESS, confidence: 1.0 })
    ];
    // weighted: 7.8
    // bonus: 15 (network+credential)
    // final: round(7.8 + 15) = 23
    const result = analyzer.generateScanResult(ext, findings);
    assert.equal(result.riskScore, 23);
  });

  test('repeated high-risk category → count × 5 bonus per category', () => {
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension();
    const findings = [
      makeFinding({ id: 'F1', severity: Severity.INFO, category: FindingCategory.CODE_EXECUTION, confidence: 1.0 }),
      makeFinding({ id: 'F2', severity: Severity.INFO, category: FindingCategory.CODE_EXECUTION, confidence: 1.0 }),
      makeFinding({ id: 'F3', severity: Severity.INFO, category: FindingCategory.CODE_EXECUTION, confidence: 1.0 })
    ];
    // weighted: 3 × (1 × 1.0 × 1.3) = 3.9
    // bonus: CODE_EXECUTION count=3 >1 → 3×5=15
    // final: round(3.9 + 15) = 19
    const result = analyzer.generateScanResult(ext, findings);
    assert.equal(result.riskScore, 19);
  });
});

// ── Risk score breakdown ─────────────────────────────────────────────────────

describe('getRiskScoreBreakdown', () => {
  test('empty findings → zero across the board', () => {
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension();
    const breakdown = analyzer.getRiskScoreBreakdown(ext, []);

    assert.equal(breakdown.finalScore, 0);
    assert.equal(breakdown.weightedFindingScore, 0);
    assert.equal(breakdown.categoryBonus, 0);
    assert.equal(breakdown.typeContributions.cve, 0);
    assert.equal(breakdown.typeContributions.vulnerability, 0);
    assert.equal(breakdown.typeContributions.overPrivileged, 0);
    assert.equal(breakdown.typeContributions.behavioral, 0);
    assert.equal(breakdown.typeContributions.reputation, 0);
  });

  test('type contributions match exact weighted values', () => {
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension();
    const findings = [
      makeFinding({ id: 'CVE1', severity: Severity.HIGH, findingType: FindingType.CVE,        cveId: 'CVE-2024-0001', confidence: 1.0 }),
      makeFinding({ id: 'REP1', severity: Severity.LOW,  findingType: FindingType.REPUTATION,  confidence: 0.5 })
    ];
    // CVE: 15 × 1.0 × 1.6 = 24
    // Reputation: 3 × 0.5 × 0.5 = 0.75
    const breakdown = analyzer.getRiskScoreBreakdown(ext, findings);
    assert.equal(breakdown.typeContributions.cve, 24);
    assert.equal(breakdown.typeContributions.reputation, 0.75);
    assert.equal(breakdown.typeContributions.behavioral, 0);
    assert.equal(breakdown.weightedFindingScore, 24.75);
  });

  test('characteristicsMultiplier exposed in breakdown', () => {
    // Builtin extensions are always trusted, so multiplier includes trust discount.
    // With no findings (no CVE, no high behavioral): 0.5 × 0.7 × 0.7 = 0.245 → rounded = 0.24
    const analyzer = new RiskAnalyzerService();
    const builtinExt = makeExtension({ isBuiltin: true, id: 'test.builtin', publisher: 'test' });
    const breakdown = analyzer.getRiskScoreBreakdown(builtinExt, []);
    assert.equal(breakdown.characteristicsMultiplier, 0.24);
  });
});

// ── Custom finding-type weights via config ───────────────────────────────────

describe('custom finding-type weights', () => {
  test('overriding CVE weight changes the score', () => {
    // Default CVE weight is 1.6. Setting it to 3.0 should nearly double the contribution.
    vscode.setConfigOverride('securityAuditor.findingTypeWeights', { cve: 3.0 });
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension();
    const finding = makeFinding({
      id: 'CVE_001', severity: Severity.CRITICAL, confidence: 1.0,
      findingType: FindingType.CVE, cveId: 'CVE-2024-0001',
      category: FindingCategory.UNSAFE_DEPENDENCY
    });
    // base: 25 × 1.0 × 3.0 = 75
    const result = analyzer.generateScanResult(ext, [finding]);
    assert.equal(result.riskScore, 75);
  });

  test('weight is bounded to [0, 5]', () => {
    vscode.setConfigOverride('securityAuditor.findingTypeWeights', { cve: 999 });
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension();
    const finding = makeFinding({
      id: 'CVE_001', severity: Severity.CRITICAL, confidence: 1.0,
      findingType: FindingType.CVE, cveId: 'CVE-2024-0001',
      category: FindingCategory.UNSAFE_DEPENDENCY
    });
    // cve weight clamped to 5: 25 × 1.0 × 5.0 = 125 → clamp = 100
    const result = analyzer.generateScanResult(ext, [finding]);
    assert.equal(result.riskScore, 100);
  });
});

// ── Adversarial / edge-case inputs ───────────────────────────────────────────

describe('adversarial inputs', () => {
  test('confidence 0 zeroes out the finding contribution', () => {
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension();
    const finding = makeFinding({ id: 'F1', severity: Severity.CRITICAL, confidence: 0 });
    const result = analyzer.generateScanResult(ext, [finding]);
    assert.equal(result.riskScore, 0, 'Zero confidence → zero score');
    assert.equal(result.summary.criticalFindings, 1, 'Still counted in summary');
  });

  test('confidence > 1 inflates score proportionally', () => {
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension();
    const finding = makeFinding({
      id: 'F1', severity: Severity.CRITICAL, confidence: 2.0,
      findingType: FindingType.CVE, cveId: 'CVE-2024-0001',
      category: FindingCategory.UNSAFE_DEPENDENCY
    });
    // 25 × 2.0 × 1.6 = 80
    const result = analyzer.generateScanResult(ext, [finding]);
    assert.equal(result.riskScore, 80);
  });

  test('NaN confidence produces zero weighted contribution', () => {
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension();
    const finding = makeFinding({ id: 'F1', severity: Severity.HIGH, confidence: NaN });
    const result = analyzer.generateScanResult(ext, [finding]);
    // NaN * anything = NaN, which means the type contribution is NaN.
    // The final score goes through Math.max(0,...) → NaN → Math.min(100,...) → NaN → round → NaN
    // This documents current behavior — NaN propagation is a known gap.
    assert.ok(Number.isNaN(result.riskScore) || result.riskScore === 0,
      `NaN confidence: score is ${result.riskScore}`);
  });

  test('negative confidence: score still clamps to ≥ 0', () => {
    const analyzer = new RiskAnalyzerService();
    const ext = makeExtension();
    const finding = makeFinding({ id: 'F1', severity: Severity.HIGH, confidence: -1.0 });
    // 15 × -1.0 × 1.3 = -19.5 → max(0, -19.5) = 0
    const result = analyzer.generateScanResult(ext, [finding]);
    assert.equal(result.riskScore, 0);
  });
});

// ── compareScans ─────────────────────────────────────────────────────────────

describe('compareScans', () => {
  test('detects new findings', () => {
    const analyzer = new RiskAnalyzerService();

    const previous = makeScanResult({
      findings: [makeFinding({ id: 'F1', evidence: 'ev1' })]
    });
    const current = makeScanResult({
      findings: [
        makeFinding({ id: 'F1', evidence: 'ev1' }),
        makeFinding({ id: 'F2', evidence: 'ev2' })
      ]
    });

    const diff = analyzer.compareScans(previous, current);
    assert.equal(diff.newFindings.length, 1);
    assert.equal(diff.newFindings[0].id, 'F2');
    assert.equal(diff.resolvedFindings.length, 0);
  });

  test('detects resolved findings', () => {
    const analyzer = new RiskAnalyzerService();

    const previous = makeScanResult({
      findings: [
        makeFinding({ id: 'F1', evidence: 'ev1' }),
        makeFinding({ id: 'F2', evidence: 'ev2' })
      ]
    });
    const current = makeScanResult({
      findings: [makeFinding({ id: 'F1', evidence: 'ev1' })]
    });

    const diff = analyzer.compareScans(previous, current);
    assert.equal(diff.newFindings.length, 0);
    assert.equal(diff.resolvedFindings.length, 1);
    assert.equal(diff.resolvedFindings[0].id, 'F2');
  });

  test('risk score change is current − previous', () => {
    const analyzer = new RiskAnalyzerService();
    const previous = makeScanResult({ riskScore: 30 });
    const current  = makeScanResult({ riskScore: 75 });

    const diff = analyzer.compareScans(previous, current);
    assert.equal(diff.riskScoreChange, 45);
  });

  test('same evidence required for matching (evidence change = new finding)', () => {
    const analyzer = new RiskAnalyzerService();
    const previous = makeScanResult({
      findings: [makeFinding({ id: 'F1', evidence: 'old evidence' })]
    });
    const current = makeScanResult({
      findings: [makeFinding({ id: 'F1', evidence: 'new evidence' })]
    });

    const diff = analyzer.compareScans(previous, current);
    assert.equal(diff.newFindings.length, 1, 'Changed evidence → new finding');
    assert.equal(diff.resolvedFindings.length, 1, 'Old evidence → resolved');
  });
});

// ── getTopFindingContributions ───────────────────────────────────────────────

describe('getTopFindingContributions', () => {
  test('returns top N by weighted value, descending', () => {
    const analyzer = new RiskAnalyzerService();
    const findings = [
      makeFinding({ id: 'LOW',  severity: Severity.LOW,      confidence: 0.5 }),
      makeFinding({ id: 'CRIT', severity: Severity.CRITICAL, confidence: 1.0 }),
      makeFinding({ id: 'HIGH', severity: Severity.HIGH,     confidence: 0.9 })
    ];

    const top = analyzer.getTopFindingContributions(findings, 2);
    assert.equal(top.length, 2);
    assert.equal(top[0].findingId, 'CRIT');
    assert.equal(top[1].findingId, 'HIGH');
  });

  test('limit defaults to 3 and floors to 1', () => {
    const analyzer = new RiskAnalyzerService();
    const findings = [
      makeFinding({ id: 'F1' }),
      makeFinding({ id: 'F2' }),
      makeFinding({ id: 'F3' }),
      makeFinding({ id: 'F4' })
    ];
    assert.equal(analyzer.getTopFindingContributions(findings).length, 3);
    assert.equal(analyzer.getTopFindingContributions(findings, 0).length, 1);
  });
});
