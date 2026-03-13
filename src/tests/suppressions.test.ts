import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import {
  parseSuppressionConfig,
  cleanupExpiredSuppressions,
  getSuppressedFindingIds,
  upsertSuppressionRule,
  FindingSuppressionConfig
} from '../utils/suppressions';

describe('parseSuppressionConfig', () => {
  test('returns empty for null input', () => {
    assert.deepEqual(parseSuppressionConfig(null), {});
  });

  test('returns empty for non-object input', () => {
    assert.deepEqual(parseSuppressionConfig('hello'), {});
  });

  test('parses valid config', () => {
  const raw = {
    'pub.ext': [
      { findingId: 'F1', createdAt: '2026-01-01T00:00:00Z', expiresAt: '2026-12-01T00:00:00Z', reason: 'FP' }
    ]
  };
  const result = parseSuppressionConfig(raw);
  assert.equal(Object.keys(result).length, 1);
  assert.equal(result['pub.ext'].length, 1);
  assert.equal(result['pub.ext'][0].findingId, 'F1');
  });
});

describe('cleanupExpiredSuppressions', () => {
  test('removes expired rules', () => {
  const config: FindingSuppressionConfig = {
    'pub.ext': [
      { findingId: 'F1', createdAt: '2025-01-01T00:00:00Z', expiresAt: '2025-06-01T00:00:00Z', reason: 'FP' },
      { findingId: 'F2', createdAt: '2025-01-01T00:00:00Z', expiresAt: '2027-01-01T00:00:00Z' }
    ]
  };

  const now = new Date('2026-03-12T00:00:00Z');
  const result = cleanupExpiredSuppressions(config, now);

  assert.equal(result.changed, true);
  assert.equal(result.removedExpiredCount, 1);
  assert.equal(result.config['pub.ext'].length, 1);
  assert.equal(result.config['pub.ext'][0].findingId, 'F2');
  });

  test('keeps all if none expired', () => {
  const config: FindingSuppressionConfig = {
    'pub.ext': [
      { findingId: 'F1', createdAt: '2026-01-01T00:00:00Z', expiresAt: '2027-01-01T00:00:00Z' }
    ]
  };

  const now = new Date('2026-03-12T00:00:00Z');
  const result = cleanupExpiredSuppressions(config, now);
  assert.equal(result.removedExpiredCount, 0);
  assert.equal(result.config['pub.ext'].length, 1);
  });

  test('removes extension key when all rules expire', () => {
  const config: FindingSuppressionConfig = {
    'pub.ext': [
      { findingId: 'F1', createdAt: '2025-01-01T00:00:00Z', expiresAt: '2025-06-01T00:00:00Z' }
    ]
  };

  const now = new Date('2026-03-12T00:00:00Z');
  const result = cleanupExpiredSuppressions(config, now);
  assert.equal(Object.keys(result.config).length, 0);
  });
});

describe('getSuppressedFindingIds', () => {
  test('returns active suppressions', () => {
  const config: FindingSuppressionConfig = {
    'pub.ext': [
      { findingId: 'F1', createdAt: '2026-01-01T00:00:00Z', expiresAt: '2027-01-01T00:00:00Z' },
      { findingId: 'F2', createdAt: '2025-01-01T00:00:00Z', expiresAt: '2025-06-01T00:00:00Z' }
    ]
  };

  const now = new Date('2026-03-12T00:00:00Z');
  const suppressed = getSuppressedFindingIds(config, 'pub.ext', now);

  assert.equal(suppressed.has('F1'), true, 'F1 should be suppressed (not expired)');
  assert.equal(suppressed.has('F2'), false, 'F2 should NOT be suppressed (expired)');
  });

  test('returns empty for unknown extension', () => {
  const config: FindingSuppressionConfig = {};
  const suppressed = getSuppressedFindingIds(config, 'pub.unknown');
  assert.equal(suppressed.size, 0);
  });
});

describe('upsertSuppressionRule', () => {
  test('adds new rule', () => {
  const config: FindingSuppressionConfig = {};
  const now = new Date('2026-03-12T00:00:00Z');

  const updated = upsertSuppressionRule(config, 'pub.ext', 'F1', 30, 'False positive', now);

  assert.equal(updated['pub.ext'].length, 1);
  assert.equal(updated['pub.ext'][0].findingId, 'F1');
  assert.equal(updated['pub.ext'][0].reason, 'False positive');

  const expiresAt = new Date(updated['pub.ext'][0].expiresAt);
  const expectedExpiry = new Date('2026-04-11T00:00:00Z');
  assert.ok(Math.abs(expiresAt.getTime() - expectedExpiry.getTime()) < 1000, 'Expiry should be ~30 days from now');
  });

  test('replaces existing rule for same findingId', () => {
  const config: FindingSuppressionConfig = {
    'pub.ext': [
      { findingId: 'F1', createdAt: '2026-01-01T00:00:00Z', expiresAt: '2026-06-01T00:00:00Z', reason: 'Old' }
    ]
  };
  const now = new Date('2026-03-12T00:00:00Z');

  const updated = upsertSuppressionRule(config, 'pub.ext', 'F1', 90, 'Updated', now);

  assert.equal(updated['pub.ext'].length, 1);
  assert.equal(updated['pub.ext'][0].reason, 'Updated');
  });

  test('does not mutate original config', () => {
  const config: FindingSuppressionConfig = {};
  upsertSuppressionRule(config, 'pub.ext', 'F1', 30);

  assert.equal(Object.keys(config).length, 0, 'Original config should be unchanged');
  });
});
