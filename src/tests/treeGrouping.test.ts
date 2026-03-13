import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { buildPolicyAwareGrouping } from '../ui/treeGrouping';
import { RiskLevel, ScanResult } from '../types';

function makeResult(id: string, riskLevel: RiskLevel, riskScore: number): ScanResult {
  return {
    extensionInfo: {
      id,
      displayName: id,
      version: '1.0.0',
      publisher: 'test',
      description: '',
      installPath: '/tmp',
      isBuiltin: false,
      packageJSON: {}
    },
    scanDate: new Date('2026-03-01T00:00:00.000Z'),
    riskScore,
    riskLevel,
    findings: [],
    summary: {
      totalFindings: 0,
      criticalFindings: 0,
      highFindings: 0,
      mediumFindings: 0,
      lowFindings: 0,
      infoFindings: 0,
      categoryCounts: new Map()
    }
  };
}

describe('buildPolicyAwareGrouping', () => {
  test('allowlisted results are excluded from risk buckets', () => {
  const grouping = buildPolicyAwareGrouping(
    [
      makeResult('pub.alpha', RiskLevel.CRITICAL, 92),
      makeResult('pub.beta', RiskLevel.HIGH, 75),
      makeResult('pub.gamma', RiskLevel.SAFE, 5)
    ],
    ['pub.beta'],
    []
  );

  const highBucket = grouping.riskBuckets.get(RiskLevel.HIGH) || [];
  const allowlistedIds = grouping.allowlistedResults.map(result => result.extensionInfo.id);

  assert.deepEqual(allowlistedIds, ['pub.beta']);
  assert.equal(highBucket.length, 0);
  assert.equal(grouping.nonAllowlistedResults.length, 2);
  });

  test('safe bucket keeps only non-allowlisted safe entries', () => {
  const grouping = buildPolicyAwareGrouping(
    [
      makeResult('pub.safe-allow', RiskLevel.SAFE, 10),
      makeResult('pub.safe-regular', RiskLevel.SAFE, 8)
    ],
    ['pub.safe-allow'],
    []
  );

  const safeBucket = grouping.riskBuckets.get(RiskLevel.SAFE) || [];
  assert.deepEqual(
    safeBucket.map(result => result.extensionInfo.id),
    ['pub.safe-regular']
  );
  });

  test('blocklist ids remain separate, deduped, and sorted', () => {
  const grouping = buildPolicyAwareGrouping(
    [makeResult('pub.delta', RiskLevel.MEDIUM, 45)],
    [],
    ['pub.zeta', 'pub.alpha', 'pub.zeta', ' pub.alpha ']
  );

  assert.deepEqual(grouping.blocklistIds, ['pub.alpha', 'pub.zeta']);
  });
});
