import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import {
  countFindingsByType,
  resolveFindingType
} from '../utils/findingType';
import {
  Severity,
  FindingCategory,
  FindingType,
  SecurityFinding
} from '../types';

function makeFinding(overrides?: Partial<SecurityFinding>): SecurityFinding {
  return {
    id: 'TEST_001',
    severity: Severity.MEDIUM,
    category: FindingCategory.SUSPICIOUS_API,
    title: 'Test',
    description: 'Desc',
    evidence: 'ev',
    recommendation: 'Fix',
    confidence: 0.8,
    ...overrides
  };
}

describe('resolveFindingType', () => {
  test('explicit findingType is returned', () => {
    const finding = makeFinding({ findingType: FindingType.CVE });
    assert.equal(resolveFindingType(finding), FindingType.CVE);
  });

  test('finding with cveId resolves to CVE', () => {
    const finding = makeFinding({ cveId: 'CVE-2024-0001' });
    assert.equal(resolveFindingType(finding), FindingType.CVE);
  });

  test('permissions category → OVER_PRIVILEGED', () => {
    const finding = makeFinding({ category: FindingCategory.PERMISSIONS });
    assert.equal(resolveFindingType(finding), FindingType.OVER_PRIVILEGED);
  });

  test('unsafe-dependency category → VULNERABILITY', () => {
    const finding = makeFinding({ category: FindingCategory.UNSAFE_DEPENDENCY });
    assert.equal(resolveFindingType(finding), FindingType.VULNERABILITY);
  });

  test('reputation category → REPUTATION', () => {
    const finding = makeFinding({ category: FindingCategory.REPUTATION });
    assert.equal(resolveFindingType(finding), FindingType.REPUTATION);
  });

  test('default is BEHAVIORAL', () => {
    const finding = makeFinding({ category: FindingCategory.CODE_EXECUTION });
    assert.equal(resolveFindingType(finding), FindingType.BEHAVIORAL);
  });

  test('explicit type takes precedence over cveId', () => {
    const finding = makeFinding({ findingType: FindingType.BEHAVIORAL, cveId: 'CVE-2024-0001' });
    assert.equal(resolveFindingType(finding), FindingType.BEHAVIORAL);
  });
});

describe('countFindingsByType', () => {
  test('empty array returns zero counts', () => {
    const counts = countFindingsByType([]);
    assert.equal(counts.cve, 0);
    assert.equal(counts.vulnerability, 0);
    assert.equal(counts.overPrivileged, 0);
    assert.equal(counts.reputation, 0);
    assert.equal(counts.behavioral, 0);
  });

  test('mixed findings are counted correctly', () => {
    const findings = [
      makeFinding({ findingType: FindingType.CVE }),
      makeFinding({ findingType: FindingType.CVE }),
      makeFinding({ findingType: FindingType.VULNERABILITY }),
      makeFinding({ findingType: FindingType.OVER_PRIVILEGED }),
      makeFinding({ findingType: FindingType.REPUTATION }),
      makeFinding({ findingType: FindingType.BEHAVIORAL }),
      makeFinding({ findingType: FindingType.BEHAVIORAL })
    ];

    const counts = countFindingsByType(findings);
    assert.equal(counts.cve, 2);
    assert.equal(counts.vulnerability, 1);
    assert.equal(counts.overPrivileged, 1);
    assert.equal(counts.reputation, 1);
    assert.equal(counts.behavioral, 2);
  });
});
