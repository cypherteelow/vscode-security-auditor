import { IntelCache, CacheMemento } from './cache';
import { OsvClient } from './osvClient';
import { NvdClient } from './nvdClient';
import { MarketplaceClient } from './marketplaceClient';
import { GitHubClient } from './githubClient';
import { IntelRecorder, IntelSource, IntelEvent } from './telemetry';

export interface SecretProvider {
  get(key: string): Thenable<string | undefined>;
}

const SECRET_READ_TIMEOUT_MS = 4000;

export const NVD_API_KEY_SECRET = 'securityAuditor.nvdApiKey';
export const GITHUB_TOKEN_SECRET = 'securityAuditor.githubToken';

export interface IntelCounters {
  osvRequests: number;
  osvCacheHits: number;
  osvErrors: number;
  nvdRequests: number;
  nvdCacheHits: number;
  nvdRateLimited: number;
  nvdSkipped: number;
  nvdErrors: number;
  marketplaceRequests: number;
  marketplaceCacheHits: number;
  marketplaceErrors: number;
  githubRequests: number;
  githubCacheHits: number;
  githubRateLimited: number;
  githubErrors: number;
}

export function createIntelCounters(): IntelCounters {
  return {
    osvRequests: 0,
    osvCacheHits: 0,
    osvErrors: 0,
    nvdRequests: 0,
    nvdCacheHits: 0,
    nvdRateLimited: 0,
    nvdSkipped: 0,
    nvdErrors: 0,
    marketplaceRequests: 0,
    marketplaceCacheHits: 0,
    marketplaceErrors: 0,
    githubRequests: 0,
    githubCacheHits: 0,
    githubRateLimited: 0,
    githubErrors: 0
  };
}

/**
 * Aggregates the external intelligence clients behind one object with shared caching, secrets and
 * per-session counters that the scanner exposes in its telemetry snapshot.
 */
export class IntelServices {
  readonly cache: IntelCache;
  readonly osv: OsvClient;
  readonly nvd: NvdClient;
  readonly marketplace: MarketplaceClient;
  readonly github: GitHubClient;
  private counters: IntelCounters = createIntelCounters();
  private readonly listeners: IntelRecorder[] = [];

  constructor(memento?: CacheMemento, private readonly secrets?: SecretProvider) {
    this.cache = new IntelCache(memento);
    const record: IntelRecorder = (source, event, detail) => this.record(source, event, detail);
    this.osv = new OsvClient(this.cache, record);
    this.nvd = new NvdClient(this.cache, () => this.getSecret(NVD_API_KEY_SECRET), record);
    this.marketplace = new MarketplaceClient(this.cache, record);
    this.github = new GitHubClient(this.cache, () => this.getSecret(GITHUB_TOKEN_SECRET), record);
  }

  /**
   * Secret Storage reads go through the renderer's encryption service and have been
   * observed to stall. A stalled read must never block activation or a scan, so every
   * read is bounded; a timeout simply means "no key configured" for this call.
   */
  async getSecret(key: string): Promise<string | undefined> {
    if (!this.secrets) {
      return undefined;
    }
    let timer: NodeJS.Timeout | undefined;
    try {
      const value = await Promise.race([
        this.secrets.get(key),
        new Promise<undefined>(resolve => { timer = setTimeout(() => resolve(undefined), SECRET_READ_TIMEOUT_MS); })
      ]);
      return value && value.trim().length > 0 ? value.trim() : undefined;
    } catch {
      return undefined;
    } finally {
      if (timer) { clearTimeout(timer); }
    }
  }

  async hasNvdApiKey(): Promise<boolean> {
    return Boolean(await this.getSecret(NVD_API_KEY_SECRET));
  }

  async hasGitHubToken(): Promise<boolean> {
    return Boolean(await this.getSecret(GITHUB_TOKEN_SECRET));
  }

  async startSession(): Promise<void> {
    this.counters = createIntelCounters();
    this.cache.resetStats();
    this.nvd.startSession(await this.hasNvdApiKey());
  }

  getCounters(): IntelCounters {
    return { ...this.counters };
  }

  onEvent(listener: IntelRecorder): void {
    this.listeners.push(listener);
  }

  private record(source: IntelSource, event: IntelEvent, detail?: string): void {
    const c = this.counters;
    switch (source) {
      case 'osv':
        if (event === 'request') { c.osvRequests += 1; }
        if (event === 'cache-hit') { c.osvCacheHits += 1; }
        if (event === 'error' || event === 'rate-limited') { c.osvErrors += 1; }
        break;
      case 'nvd':
        if (event === 'request') { c.nvdRequests += 1; }
        if (event === 'cache-hit') { c.nvdCacheHits += 1; }
        if (event === 'rate-limited') { c.nvdRateLimited += 1; }
        if (event === 'skipped') { c.nvdSkipped += 1; }
        if (event === 'error') { c.nvdErrors += 1; }
        break;
      case 'marketplace':
        if (event === 'request') { c.marketplaceRequests += 1; }
        if (event === 'cache-hit') { c.marketplaceCacheHits += 1; }
        if (event === 'error' || event === 'rate-limited') { c.marketplaceErrors += 1; }
        break;
      case 'github':
        if (event === 'request') { c.githubRequests += 1; }
        if (event === 'cache-hit') { c.githubCacheHits += 1; }
        if (event === 'rate-limited') { c.githubRateLimited += 1; }
        if (event === 'error') { c.githubErrors += 1; }
        break;
    }
    for (const listener of this.listeners) {
      try {
        listener(source, event, detail);
      } catch {
        // listeners must never break scanning
      }
    }
  }
}

export { IntelCache } from './cache';
export { OsvClient } from './osvClient';
export { NvdClient } from './nvdClient';
export { MarketplaceClient } from './marketplaceClient';
export { GitHubClient } from './githubClient';
export type { OsvVulnerability } from './osvClient';
export type { NvdCveRecord } from './nvdClient';
export type { MarketplaceListing } from './marketplaceClient';
export type { GitHubRepoInfo } from './githubClient';
