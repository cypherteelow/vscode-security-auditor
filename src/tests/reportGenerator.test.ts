import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { ReportGeneratorService } from '../services/reportGenerator';
import {
  RiskLevel,
  Severity,
  FindingCategory,
  ScanResult,
  ExtensionInfo,
  SecurityFinding,
  ScanSummary
} from '../types';

let _counter = 0;
function makeScanResult(overrides?: Partial<ScanResult> & { riskLevel?: RiskLevel; riskScore?: number }): ScanResult {
  _counter++;
  const ext: ExtensionInfo = {
    id: `test.ext-${_counter}`,
    displayName: 'Test Extension',
    version: '1.0.0',
    publisher: 'test',
    description: '',
    installPath: '/tmp',
    isBuiltin: false,
    packageJSON: {}
  };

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
    riskScore: 50,
    riskLevel: RiskLevel.MEDIUM,
    findings: [],
    summary,
    ...overrides
  };
}

describe('generateAuditReport', () => {
  test('risk distribution counts match scan results', () => {
    const generator = new ReportGeneratorService();

    const results = [
      makeScanResult({ riskLevel: RiskLevel.CRITICAL, riskScore: 90 }),
      makeScanResult({ riskLevel: RiskLevel.CRITICAL, riskScore: 85 }),
      makeScanResult({ riskLevel: RiskLevel.HIGH, riskScore: 70 }),
      makeScanResult({ riskLevel: RiskLevel.MEDIUM, riskScore: 50 }),
      makeScanResult({ riskLevel: RiskLevel.LOW, riskScore: 25 }),
      makeScanResult({ riskLevel: RiskLevel.SAFE, riskScore: 5 }),
      makeScanResult({ riskLevel: RiskLevel.SAFE, riskScore: 0 })
    ];

    const report = generator.generateAuditReport(results);

    assert.equal(report.riskDistribution.get(RiskLevel.CRITICAL), 2);
    assert.equal(report.riskDistribution.get(RiskLevel.HIGH), 1);
    assert.equal(report.riskDistribution.get(RiskLevel.MEDIUM), 1);
    assert.equal(report.riskDistribution.get(RiskLevel.LOW), 1);
    assert.equal(report.riskDistribution.get(RiskLevel.SAFE), 2);
    assert.equal(report.totalExtensions, 7);
  });

  test('aggregates all findings from all scan results', () => {
    const generator = new ReportGeneratorService();

    const finding1: SecurityFinding = {
      id: 'F1',
      severity: Severity.HIGH,
      category: FindingCategory.CODE_EXECUTION,
      title: 'Test',
      description: 'Desc',
      evidence: 'ev',
      recommendation: 'Fix',
      confidence: 0.9
    };
    const finding2: SecurityFinding = {
      id: 'F2',
      severity: Severity.LOW,
      category: FindingCategory.TELEMETRY,
      title: 'Test 2',
      description: 'Desc',
      evidence: 'ev',
      recommendation: 'Fix',
      confidence: 0.5
    };

    const results = [
      makeScanResult({ findings: [finding1] }),
      makeScanResult({ findings: [finding2] })
    ];

    const report = generator.generateAuditReport(results);
    assert.equal(report.findings.length, 2);
  });

  test('empty results has zero distribution', () => {
    const generator = new ReportGeneratorService();
    const report = generator.generateAuditReport([]);

    assert.equal(report.totalExtensions, 0);
    for (const level of Object.values(RiskLevel)) {
      assert.equal(report.riskDistribution.get(level), 0, `${level} should be 0`);
    }
  });

  test('topRisks sorted by risk score descending', () => {
    const generator = new ReportGeneratorService();

    const results = [
      makeScanResult({ riskScore: 30, riskLevel: RiskLevel.LOW }),
      makeScanResult({ riskScore: 90, riskLevel: RiskLevel.CRITICAL }),
      makeScanResult({ riskScore: 60, riskLevel: RiskLevel.HIGH })
    ];

    const report = generator.generateAuditReport(results);
    const topScores = report.topRisks.map(r => r.riskScore ?? 0);

    for (let i = 1; i < topScores.length; i++) {
      assert.ok(topScores[i - 1] >= topScores[i], `topRisks not sorted: ${topScores}`);
    }
  });

  test('recommendations include critical/high warnings', () => {
    const generator = new ReportGeneratorService();
    const results = [
      makeScanResult({ riskLevel: RiskLevel.CRITICAL, riskScore: 90 }),
      makeScanResult({ riskLevel: RiskLevel.HIGH, riskScore: 70 })
    ];

    const report = generator.generateAuditReport(results);
    assert.ok(report.recommendations.some(r => r.includes('critical-risk')), 'Should warn about critical');
    assert.ok(report.recommendations.some(r => r.includes('high-risk')), 'Should warn about high');
  });

  test('scanResults in report is a shallow copy', () => {
    const generator = new ReportGeneratorService();
    const results = [makeScanResult()];
    const report = generator.generateAuditReport(results);
    assert.notEqual(report.scanResults, results, 'Should be a different array reference');
    assert.equal(report.scanResults!.length, 1);
  });
});
