import { nodeFetch } from '../../utils/http';
import { IntelCache, HOUR } from './cache';
import { IntelRecorder, noopRecorder } from './telemetry';

export interface MarketplaceListing {
  found: boolean;
  extensionId?: string;
  extensionName?: string;
  displayName?: string;
  publisherName?: string;
  publisherDisplayName?: string;
  publisherVerified?: boolean;
  publisherDomain?: string;
  flags?: string;
  preview?: boolean;
  installs?: number;
  averageRating?: number;
  ratingCount?: number;
  latestVersion?: string;
  latestIsPreRelease?: boolean;
  lastUpdated?: string;
  releaseDate?: string;
  publishedDate?: string;
  sourceUrl?: string;
  categories?: string[];
  lookupError?: string;
}

const LISTING_TTL = 6 * HOUR;
const NEGATIVE_TTL = 2 * HOUR;

// Flags: IncludeVersions | IncludeCategoryAndTags | IncludeVersionProperties | IncludeStatistics | IncludeLatestVersionOnly
const QUERY_FLAGS = 0x1 | 0x4 | 0x10 | 0x100 | 0x200;
const FILTER_EXTENSION_NAME = 7;

/**
 * Client for the Visual Studio Marketplace gallery API (the same endpoint VS Code itself uses).
 */
export class MarketplaceClient {
  constructor(
    private readonly cache: IntelCache,
    private readonly record: IntelRecorder = noopRecorder
  ) {}

  async lookup(extensionId: string): Promise<MarketplaceListing> {
    const key = `mkt:${extensionId.toLowerCase()}`;
    const cached = this.cache.get<MarketplaceListing>(key);
    if (cached) {
      this.record('marketplace', 'cache-hit');
      return cached;
    }

    this.record('marketplace', 'request', extensionId);
    try {
      const response = await nodeFetch(
        'https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery',
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json;api-version=3.0-preview.1',
            'X-Market-Client-Id': 'BEYLIM VSC Scanner'
          },
          body: JSON.stringify({
            filters: [{
              criteria: [{ filterType: FILTER_EXTENSION_NAME, value: extensionId }],
              pageNumber: 1,
              pageSize: 1,
              sortBy: 0,
              sortOrder: 0
            }],
            assetTypes: [],
            flags: QUERY_FLAGS
          }),
          timeoutMs: 20000
        }
      );

      if (!response.ok) {
        this.record('marketplace', response.status === 429 ? 'rate-limited' : 'error', `HTTP ${response.status}`);
        return { found: false, lookupError: `Marketplace HTTP ${response.status}` };
      }

      const payload = await response.json();
      const raw = payload?.results?.[0]?.extensions?.[0];
      if (!raw) {
        const missing: MarketplaceListing = { found: false };
        this.cache.set(key, missing, NEGATIVE_TTL);
        return missing;
      }

      const listing = MarketplaceClient.parseListing(raw);
      // Guard against the gallery returning a different extension for a fuzzy match.
      const returnedId = `${listing.publisherName || ''}.${listing.extensionName || ''}`.toLowerCase();
      if (returnedId !== extensionId.toLowerCase()) {
        const missing: MarketplaceListing = { found: false };
        this.cache.set(key, missing, NEGATIVE_TTL);
        return missing;
      }

      this.cache.set(key, listing, LISTING_TTL);
      return listing;
    } catch (error) {
      this.record('marketplace', 'error', (error as Error).message);
      return { found: false, lookupError: (error as Error).message };
    }
  }

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  static parseListing(raw: any): MarketplaceListing {
    const stats: Array<{ statisticName?: string; value?: number }> = Array.isArray(raw.statistics) ? raw.statistics : [];
    const stat = (name: string): number | undefined => {
      const entry = stats.find(s => s?.statisticName === name);
      return typeof entry?.value === 'number' ? entry.value : undefined;
    };

    const publisher = raw.publisher || {};
    const publisherFlags = String(publisher.flags || '').toLowerCase();
    const latest = Array.isArray(raw.versions) ? raw.versions[0] : undefined;
    const properties: Array<{ key?: string; value?: string }> = Array.isArray(latest?.properties) ? latest.properties : [];
    const property = (name: string): string | undefined => properties.find(p => p?.key === name)?.value;

    return {
      found: true,
      extensionId: raw.extensionId,
      extensionName: raw.extensionName,
      displayName: raw.displayName,
      publisherName: publisher.publisherName,
      publisherDisplayName: publisher.displayName,
      publisherVerified: Boolean(publisher.isDomainVerified) || publisherFlags.includes('verified'),
      publisherDomain: typeof publisher.domain === 'string' ? publisher.domain : undefined,
      flags: typeof raw.flags === 'string' ? raw.flags : undefined,
      preview: typeof raw.flags === 'string' && /\bpreview\b/i.test(raw.flags),
      installs: stat('install'),
      averageRating: stat('averagerating'),
      ratingCount: stat('ratingcount'),
      latestVersion: latest?.version,
      latestIsPreRelease: property('Microsoft.VisualStudio.Code.PreRelease') === 'true',
      lastUpdated: raw.lastUpdated,
      releaseDate: raw.releaseDate,
      publishedDate: raw.publishedDate,
      sourceUrl: property('Microsoft.VisualStudio.Services.Links.Source') || property('Microsoft.VisualStudio.Services.Links.GitHub'),
      categories: Array.isArray(raw.categories) ? raw.categories.filter((c: unknown): c is string => typeof c === 'string') : undefined
    };
  }
}
