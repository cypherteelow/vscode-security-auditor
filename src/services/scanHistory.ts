import * as vscode from 'vscode';
import { RiskLevel, ScanResult, ScanTrendSummary, riskRank } from '../types';

export interface StoredSnapshotEntry {
  extensionId: string;
  displayName?: string;
  riskScore: number;
  riskLevel: RiskLevel;
}

export interface StoredScanSnapshot {
  scannedAt: string;
  entries: StoredSnapshotEntry[];
}

export const SCAN_HISTORY_KEY = 'securityAuditor.scanHistory.v1';
export const MAX_SCAN_HISTORY = 40;

/**
 * Persists compact per-scan snapshots (id, score, level) in global state and derives trend
 * summaries between consecutive scans.
 */
export class ScanHistoryStore {
  constructor(private readonly memento: vscode.Memento) {}

  public getSnapshots(): StoredScanSnapshot[] {
    return normalizeHistory(this.memento.get<unknown>(SCAN_HISTORY_KEY));
  }

  public async append(results: ScanResult[]): Promise<ScanTrendSummary> {
    const history = this.getSnapshots();
    const current: StoredScanSnapshot = {
      scannedAt: new Date().toISOString(),
      entries: results.map(r => ({
        extensionId: r.extensionInfo.id,
        displayName: r.extensionInfo.displayName,
        riskScore: r.riskScore,
        riskLevel: r.riskLevel
      }))
    };
    const previous = history[history.length - 1];
    const trend = computeTrend(previous, current);
    const next = [...history, current].slice(-MAX_SCAN_HISTORY);
    await this.memento.update(SCAN_HISTORY_KEY, next);
    return trend;
  }

  public getLatestTrend(): ScanTrendSummary | undefined {
    const history = this.getSnapshots();
    if (history.length === 0) {
      return undefined;
    }
    return computeTrend(history[history.length - 2], history[history.length - 1]);
  }

  public async clear(): Promise<void> {
    await this.memento.update(SCAN_HISTORY_KEY, []);
  }
}

export function computeTrend(previous: StoredScanSnapshot | undefined, current: StoredScanSnapshot): ScanTrendSummary {
  const countBy = (snapshot: StoredScanSnapshot | undefined): Record<RiskLevel, number> => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0, safe: 0 } as Record<RiskLevel, number>;
    for (const entry of snapshot?.entries || []) {
      counts[entry.riskLevel] = (counts[entry.riskLevel] || 0) + 1;
    }
    return counts;
  };

  const currentCounts = countBy(current);
  if (!previous) {
    return {
      hasBaseline: false,
      currentScannedAt: current.scannedAt,
      riskDistributionDelta: { critical: 0, high: 0, medium: 0, low: 0, safe: 0 },
      movedToHigherRisk: 0,
      movedToLowerRisk: 0,
      unchangedRisk: current.entries.length,
      newlyObserved: current.entries.length,
      noLongerObserved: 0,
      movers: []
    };
  }

  const previousCounts = countBy(previous);
  const previousById = new Map(previous.entries.map(e => [e.extensionId, e]));
  const currentIds = new Set(current.entries.map(e => e.extensionId));

  let up = 0;
  let down = 0;
  let unchanged = 0;
  let newly = 0;
  const movers: NonNullable<ScanTrendSummary['movers']> = [];

  for (const entry of current.entries) {
    const before = previousById.get(entry.extensionId);
    if (!before) {
      newly += 1;
      continue;
    }
    const delta = riskRank(entry.riskLevel) - riskRank(before.riskLevel);
    if (delta > 0) {
      up += 1;
    } else if (delta < 0) {
      down += 1;
    } else {
      unchanged += 1;
    }
    if (delta !== 0) {
      movers.push({
        extensionId: entry.extensionId,
        displayName: entry.displayName || before.displayName,
        from: before.riskLevel,
        to: entry.riskLevel,
        fromScore: before.riskScore,
        toScore: entry.riskScore
      });
    }
  }

  movers.sort((a, b) => Math.abs(b.toScore - b.fromScore) - Math.abs(a.toScore - a.fromScore));
  const gone = previous.entries.filter(e => !currentIds.has(e.extensionId)).length;

  return {
    hasBaseline: true,
    previousScannedAt: previous.scannedAt,
    currentScannedAt: current.scannedAt,
    riskDistributionDelta: {
      critical: currentCounts.critical - previousCounts.critical,
      high: currentCounts.high - previousCounts.high,
      medium: currentCounts.medium - previousCounts.medium,
      low: currentCounts.low - previousCounts.low,
      safe: currentCounts.safe - previousCounts.safe
    },
    movedToHigherRisk: up,
    movedToLowerRisk: down,
    unchangedRisk: unchanged,
    newlyObserved: newly,
    noLongerObserved: gone,
    movers
  };
}

function parseLevel(value: unknown): RiskLevel | undefined {
  const text = String(value || '').toLowerCase();
  return (Object.values(RiskLevel) as string[]).includes(text) ? (text as RiskLevel) : undefined;
}

export function normalizeHistory(raw: unknown): StoredScanSnapshot[] {
  if (!Array.isArray(raw)) {
    return [];
  }
  const snapshots: StoredScanSnapshot[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') {
      continue;
    }
    const record = item as Record<string, unknown>;
    const scannedAt = record.scannedAt || record.timestamp || record.date || record.createdAt;
    const rawEntries = record.entries || record.extensions || record.results || record.items;
    if (typeof scannedAt !== 'string' || !Array.isArray(rawEntries)) {
      continue;
    }
    const entries: StoredSnapshotEntry[] = [];
    for (const rawEntry of rawEntries) {
      if (!rawEntry || typeof rawEntry !== 'object') {
        continue;
      }
      const e = rawEntry as Record<string, unknown>;
      const extensionId = e.extensionId || e.id;
      const riskLevel = parseLevel(e.riskLevel || e.level);
      const riskScore = Number(e.riskScore ?? e.score);
      if (typeof extensionId !== 'string' || !riskLevel || !Number.isFinite(riskScore)) {
        continue;
      }
      entries.push({ extensionId, displayName: typeof e.displayName === 'string' ? e.displayName : undefined, riskScore, riskLevel });
    }
    snapshots.push({ scannedAt, entries });
  }
  return snapshots.slice(-MAX_SCAN_HISTORY);
}
