import { RiskLevel, ScanResult } from '../types';

export interface PolicyAwareGrouping {
  allowlistedResults: ScanResult[];
  nonAllowlistedResults: ScanResult[];
  riskBuckets: Map<RiskLevel, ScanResult[]>;
  blocklistIds: string[];
}

export function buildPolicyAwareGrouping(
  scanResults: ScanResult[],
  allowlistedIds: string[],
  blockedIds: string[]
): PolicyAwareGrouping {
  const allowSet = new Set(allowlistedIds.map(id => id.trim()).filter(id => id.length > 0));
  const dedupedBlockedIds = Array.from(new Set(blockedIds.map(id => id.trim()).filter(id => id.length > 0)))
    .sort((left, right) => left.localeCompare(right));

  const allowlistedResults = scanResults
    .filter(result => allowSet.has(result.extensionInfo.id))
    .sort((left, right) => right.riskScore - left.riskScore);

  const nonAllowlistedResults = scanResults
    .filter(result => !allowSet.has(result.extensionInfo.id));

  const riskBuckets = new Map<RiskLevel, ScanResult[]>();
  for (const level of [RiskLevel.CRITICAL, RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW, RiskLevel.SAFE]) {
    riskBuckets.set(level, []);
  }

  for (const result of nonAllowlistedResults) {
    const bucket = riskBuckets.get(result.riskLevel) || [];
    bucket.push(result);
    riskBuckets.set(result.riskLevel, bucket);
  }

  for (const level of riskBuckets.keys()) {
    const bucket = riskBuckets.get(level) || [];
    bucket.sort((left, right) => right.riskScore - left.riskScore);
    riskBuckets.set(level, bucket);
  }

  return {
    allowlistedResults,
    nonAllowlistedResults,
    riskBuckets,
    blocklistIds: dedupedBlockedIds
  };
}
