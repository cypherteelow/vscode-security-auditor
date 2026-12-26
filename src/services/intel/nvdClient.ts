import { nodeFetch } from '../../utils/http';
import { cvssSeverityFromScore } from '../../utils/cvss';
import { IntelCache, DAY } from './cache';
import { IntelRecorder, noopRecorder } from './telemetry';

export interface NvdCveRecord {
  id: string;
  published?: string;
  lastModified?: string;
  vulnStatus?: string;
  description?: string;
  cvss?: { score: number; severity: 'none' | 'low' | 'medium' | 'high' | 'critical'; vector?: string; version: string };
  kev: boolean;
  kevDateAdded?: string;
  kevActionDue?: string;
  cwes: string[];
  references: string[];
}

export type NvdLookupResult =
  | { status: 'found'; record: NvdCveRecord }
  | { status: 'not-found' }
  | { status: 'rate-limited' }
  | { status: 'budget-exhausted' }
  | { status: 'error'; message: string };

const RECORD_TTL = 7 * DAY;
const NEGATIVE_TTL = 1 * DAY;

/**
 * Client for the NIST National Vulnerability Database 2.0 API.
 * Without an API key NVD allows 5 requests per rolling 30 seconds; with a key, 50.
 * Lookups are spaced accordingly and capped per scan session to keep scans responsive.
 */
export class NvdClient {
  private lastRequestAt = 0;
  private sessionRequests = 0;
  private sessionBudget = 8;
  private rateLimitedUntil = 0;

  constructor(
    private readonly cache: IntelCache,
    private readonly getApiKey: () => Promise<string | undefined>,
    private readonly record: IntelRecorder = noopRecorder
  ) {}

  startSession(hasApiKey: boolean): void {
    this.sessionRequests = 0;
    this.sessionBudget = hasApiKey ? 80 : 8;
  }

  get remainingBudget(): number {
    return Math.max(0, this.sessionBudget - this.sessionRequests);
  }

  async getCve(cveId: string): Promise<NvdLookupResult> {
    const key = `nvd:${cveId}`;
    const cached = this.cache.get<NvdCveRecord | { missing: true }>(key);
    if (cached) {
      this.record('nvd', 'cache-hit');
      return 'missing' in cached ? { status: 'not-found' } : { status: 'found', record: cached };
    }

    if (Date.now() < this.rateLimitedUntil) {
      this.record('nvd', 'skipped', 'rate-limit cooldown');
      return { status: 'rate-limited' };
    }

    if (this.sessionRequests >= this.sessionBudget) {
      this.record('nvd', 'skipped', 'session budget exhausted');
      return { status: 'budget-exhausted' };
    }

    const apiKey = await this.getApiKey();
    const minSpacingMs = apiKey ? 700 : 6500;
    const wait = this.lastRequestAt + minSpacingMs - Date.now();
    if (wait > 0) {
      await new Promise(resolve => setTimeout(resolve, wait));
    }

    this.lastRequestAt = Date.now();
    this.sessionRequests += 1;
    this.record('nvd', 'request', cveId);

    try {
      const headers: Record<string, string> = { Accept: 'application/json' };
      if (apiKey) {
        headers.apiKey = apiKey;
      }
      const response = await nodeFetch(
        `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cveId)}`,
        { headers, timeoutMs: 25000, retries: 0 }
      );

      if (response.status === 403 || response.status === 429) {
        this.rateLimitedUntil = Date.now() + 35000;
        this.record('nvd', 'rate-limited', `HTTP ${response.status}`);
        return { status: 'rate-limited' };
      }

      if (response.status === 404) {
        this.cache.set(key, { missing: true }, NEGATIVE_TTL);
        return { status: 'not-found' };
      }

      if (!response.ok) {
        this.record('nvd', 'error', `HTTP ${response.status}`);
        return { status: 'error', message: `HTTP ${response.status}` };
      }

      const payload = await response.json();
      const entry = Array.isArray(payload?.vulnerabilities) ? payload.vulnerabilities[0]?.cve : undefined;
      if (!entry || typeof entry.id !== 'string') {
        this.cache.set(key, { missing: true }, NEGATIVE_TTL);
        return { status: 'not-found' };
      }

      const record = NvdClient.parseRecord(entry);
      this.cache.set(key, record, RECORD_TTL);
      return { status: 'found', record };
    } catch (error) {
      this.record('nvd', 'error', (error as Error).message);
      return { status: 'error', message: (error as Error).message };
    }
  }

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  static parseRecord(entry: any): NvdCveRecord {
    const descriptions = Array.isArray(entry.descriptions) ? entry.descriptions : [];
    const english = descriptions.find((d: { lang?: string }) => d?.lang === 'en') || descriptions[0];

    const metrics = entry.metrics || {};
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const metricCandidates: Array<{ data: any; version: string }> = [];
    for (const [metricKey, version] of [['cvssMetricV40', '4.0'], ['cvssMetricV31', '3.1'], ['cvssMetricV30', '3.0'], ['cvssMetricV2', '2.0']] as const) {
      const list = metrics[metricKey];
      if (Array.isArray(list) && list.length > 0) {
        const primary = list.find((m: { type?: string }) => m?.type === 'Primary') || list[0];
        if (primary?.cvssData) {
          metricCandidates.push({ data: primary.cvssData, version });
        }
      }
    }

    let cvss: NvdCveRecord['cvss'];
    const chosen = metricCandidates.find(c => c.version === '3.1') || metricCandidates.find(c => c.version === '3.0') || metricCandidates.find(c => c.version === '4.0') || metricCandidates[0];
    if (chosen && typeof chosen.data.baseScore === 'number') {
      const score = chosen.data.baseScore;
      const declared = String(chosen.data.baseSeverity || '').toLowerCase();
      const severity = (['none', 'low', 'medium', 'high', 'critical'] as const).find(s => s === declared) || cvssSeverityFromScore(score);
      cvss = { score, severity, vector: chosen.data.vectorString, version: chosen.version };
    }

    const cwes: string[] = [];
    for (const weakness of Array.isArray(entry.weaknesses) ? entry.weaknesses : []) {
      for (const description of Array.isArray(weakness?.description) ? weakness.description : []) {
        if (typeof description?.value === 'string' && /^CWE-\d+$/.test(description.value) && !cwes.includes(description.value)) {
          cwes.push(description.value);
        }
      }
    }

    const references = (Array.isArray(entry.references) ? entry.references : [])
      .map((ref: { url?: string }) => ref?.url)
      .filter((url: unknown): url is string => typeof url === 'string')
      .slice(0, 8);

    return {
      id: entry.id,
      published: entry.published,
      lastModified: entry.lastModified,
      vulnStatus: entry.vulnStatus,
      description: typeof english?.value === 'string' ? english.value.slice(0, 1200) : undefined,
      cvss,
      kev: typeof entry.cisaExploitAdd === 'string' && entry.cisaExploitAdd.length > 0,
      kevDateAdded: entry.cisaExploitAdd,
      kevActionDue: entry.cisaActionDue,
      cwes,
      references
    };
  }
}
