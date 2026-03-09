export interface FindingSuppressionRule {
  findingId: string;
  createdAt: string;
  expiresAt: string;
  reason?: string;
}

export type FindingSuppressionConfig = Record<string, FindingSuppressionRule[]>;

export interface SuppressionCleanupResult {
  config: FindingSuppressionConfig;
  changed: boolean;
  removedExpiredCount: number;
}

export function parseSuppressionConfig(rawValue: unknown): FindingSuppressionConfig {
  if (!rawValue || typeof rawValue !== 'object') {
    return {};
  }

  const result: FindingSuppressionConfig = {};

  for (const [extensionId, rules] of Object.entries(rawValue as Record<string, unknown>)) {
    if (!Array.isArray(rules)) {
      continue;
    }

    const normalizedRules = rules
      .map(rule => normalizeRule(rule))
      .filter((rule): rule is FindingSuppressionRule => Boolean(rule));

    if (normalizedRules.length > 0) {
      result[extensionId] = normalizedRules;
    }
  }

  return result;
}

export function cleanupExpiredSuppressions(
  config: FindingSuppressionConfig,
  at: Date = new Date()
): SuppressionCleanupResult {
  const cleaned: FindingSuppressionConfig = {};
  let changed = false;
  let removedExpiredCount = 0;

  for (const [extensionId, rules] of Object.entries(config)) {
    const activeRules = rules.filter(rule => {
      const expiresAt = Date.parse(rule.expiresAt);
      if (Number.isNaN(expiresAt)) {
        changed = true;
        removedExpiredCount += 1;
        return false;
      }

      if (expiresAt <= at.getTime()) {
        changed = true;
        removedExpiredCount += 1;
        return false;
      }

      return true;
    });

    if (activeRules.length > 0) {
      cleaned[extensionId] = activeRules;
    } else if (rules.length > 0) {
      changed = true;
    }
  }

  if (!changed) {
    const originalKeys = Object.keys(config).sort();
    const cleanedKeys = Object.keys(cleaned).sort();
    changed = originalKeys.join('|') !== cleanedKeys.join('|');
  }

  return {
    config: cleaned,
    changed,
    removedExpiredCount
  };
}

export function getSuppressedFindingIds(
  config: FindingSuppressionConfig,
  extensionId: string,
  at: Date = new Date()
): Set<string> {
  const rules = config[extensionId] || [];
  const suppressed = new Set<string>();

  for (const rule of rules) {
    const expiresAt = Date.parse(rule.expiresAt);
    if (!Number.isNaN(expiresAt) && expiresAt > at.getTime()) {
      suppressed.add(rule.findingId);
    }
  }

  return suppressed;
}

export function upsertSuppressionRule(
  config: FindingSuppressionConfig,
  extensionId: string,
  findingId: string,
  durationDays: number,
  reason?: string,
  now: Date = new Date()
): FindingSuppressionConfig {
  const next = cloneConfig(config);
  const existing = next[extensionId] || [];
  const expiresAtDate = new Date(now.getTime() + durationDays * 24 * 60 * 60 * 1000);

  const replacementRule: FindingSuppressionRule = {
    findingId,
    createdAt: now.toISOString(),
    expiresAt: expiresAtDate.toISOString(),
    reason: reason?.trim() || undefined
  };

  const withoutSameId = existing.filter(rule => rule.findingId !== findingId);
  next[extensionId] = [...withoutSameId, replacementRule].sort((left, right) => {
    if (left.findingId === right.findingId) {
      return left.expiresAt.localeCompare(right.expiresAt);
    }

    return left.findingId.localeCompare(right.findingId);
  });

  return next;
}

function cloneConfig(config: FindingSuppressionConfig): FindingSuppressionConfig {
  const cloned: FindingSuppressionConfig = {};

  for (const [extensionId, rules] of Object.entries(config)) {
    cloned[extensionId] = rules.map(rule => ({ ...rule }));
  }

  return cloned;
}

function normalizeRule(rawRule: unknown): FindingSuppressionRule | undefined {
  if (!rawRule || typeof rawRule !== 'object') {
    return undefined;
  }

  const candidate = rawRule as Record<string, unknown>;
  const findingId = typeof candidate.findingId === 'string' ? candidate.findingId.trim() : '';
  const createdAt = typeof candidate.createdAt === 'string' ? candidate.createdAt : '';
  const expiresAt = typeof candidate.expiresAt === 'string' ? candidate.expiresAt : '';

  if (!findingId || !createdAt || !expiresAt) {
    return undefined;
  }

  return {
    findingId,
    createdAt,
    expiresAt,
    reason: typeof candidate.reason === 'string' ? candidate.reason : undefined
  };
}
