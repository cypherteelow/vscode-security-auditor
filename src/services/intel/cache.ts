export interface CacheMemento {
  get<T>(key: string): T | undefined;
  update(key: string, value: unknown): Thenable<void>;
}

interface CacheEntry {
  expiresAt: number;
  value: unknown;
}

const STORAGE_KEY = 'securityAuditor.intelCache.v1';
const MAX_ENTRIES = 3000;

/**
 * TTL cache for external intelligence lookups. Entries live in memory and are persisted to the
 * extension's global state (debounced) so repeated scans do not re-query OSV, NVD, the Marketplace
 * or GitHub for unchanged inputs.
 */
export class IntelCache {
  private entries: Map<string, CacheEntry> = new Map();
  private dirty = false;
  private flushTimer: NodeJS.Timeout | undefined;
  private hits = 0;
  private misses = 0;

  constructor(private readonly memento?: CacheMemento) {
    if (memento) {
      const stored = memento.get<Record<string, CacheEntry>>(STORAGE_KEY);
      if (stored && typeof stored === 'object') {
        const now = Date.now();
        for (const [key, entry] of Object.entries(stored)) {
          if (entry && typeof entry.expiresAt === 'number' && entry.expiresAt > now) {
            this.entries.set(key, entry);
          }
        }
      }
    }
  }

  get<T>(key: string): T | undefined {
    const entry = this.entries.get(key);
    if (!entry) {
      this.misses += 1;
      return undefined;
    }
    if (entry.expiresAt <= Date.now()) {
      this.entries.delete(key);
      this.dirty = true;
      this.misses += 1;
      return undefined;
    }
    this.hits += 1;
    return entry.value as T;
  }

  set<T>(key: string, value: T, ttlMs: number): void {
    this.entries.set(key, { expiresAt: Date.now() + Math.max(1000, ttlMs), value });
    if (this.entries.size > MAX_ENTRIES) {
      const sorted = Array.from(this.entries.entries()).sort((a, b) => a[1].expiresAt - b[1].expiresAt);
      for (const [key] of sorted.slice(0, this.entries.size - MAX_ENTRIES)) {
        this.entries.delete(key);
      }
    }
    this.dirty = true;
    this.scheduleFlush();
  }

  delete(key: string): void {
    if (this.entries.delete(key)) {
      this.dirty = true;
      this.scheduleFlush();
    }
  }

  clear(): void {
    this.entries.clear();
    this.dirty = true;
    void this.flush();
  }

  get size(): number {
    return this.entries.size;
  }

  getStats(): { hits: number; misses: number; size: number } {
    return { hits: this.hits, misses: this.misses, size: this.entries.size };
  }

  resetStats(): void {
    this.hits = 0;
    this.misses = 0;
  }

  private scheduleFlush(): void {
    if (!this.memento || this.flushTimer) {
      return;
    }
    this.flushTimer = setTimeout(() => {
      this.flushTimer = undefined;
      void this.flush();
    }, 2000);
  }

  async flush(): Promise<void> {
    if (!this.memento || !this.dirty) {
      return;
    }
    this.dirty = false;
    const serialisable: Record<string, CacheEntry> = {};
    for (const [key, entry] of this.entries) {
      serialisable[key] = entry;
    }
    try {
      await this.memento.update(STORAGE_KEY, serialisable);
    } catch {
      // Persistence is best-effort; the in-memory cache still works.
    }
  }
}

export const HOUR = 60 * 60 * 1000;
export const DAY = 24 * HOUR;
