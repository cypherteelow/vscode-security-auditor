import semver from 'semver';
import { nodeFetch } from '../../utils/http';
import { parseCvssVector } from '../../utils/cvss';
import { IntelCache, DAY, HOUR } from './cache';
import { IntelRecorder, noopRecorder } from './telemetry';

export interface OsvAffected {
  package?: { ecosystem?: string; name?: string; purl?: string };
  ranges?: Array<{ type?: string; events?: Array<{ introduced?: string; fixed?: string; last_affected?: string }> }>;
  versions?: string[];
  database_specific?: Record<string, unknown>;
  ecosystem_specific?: Record<string, unknown>;
}

export interface OsvVulnerability {
  id: string;
  aliases?: string[];
  related?: string[];
  summary?: string;
  details?: string;
  modified?: string;
  published?: string;
  withdrawn?: string;
  severity?: Array<{ type?: string; score?: string }>;
  affected?: OsvAffected[];
  references?: Array<{ type?: string; url?: string }>;
  database_specific?: { severity?: string; cwe_ids?: string[]; github_reviewed?: boolean; [key: string]: unknown };
}

export interface OsvPackageQuery {
  name: string;
  version: string;
}

export interface OsvSeverityAssessment {
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  cvssScore?: number;
  cvssVector?: string;
  cvssVersion?: string;
}

const BATCH_SIZE = 200;
const QUERY_TTL = 12 * HOUR;
const VULN_TTL = 7 * DAY;
const NEGATIVE_TTL = 6 * HOUR;

/**
 * Client for the OSV.dev vulnerability database (Google / OpenSSF).
 * querybatch returns only ids, so details are fetched per vulnerability and cached.
 */
export class OsvClient {
  constructor(
    private readonly cache: IntelCache,
    private readonly record: IntelRecorder = noopRecorder
  ) {}

  /** Returns a map of "name@version" to the list of OSV vulnerability ids affecting it. */
  async queryBatch(packages: OsvPackageQuery[]): Promise<Map<string, string[]>> {
    const result = new Map<string, string[]>();
    const pending: OsvPackageQuery[] = [];

    for (const pkg of packages) {
      const key = `osv:q:npm:${pkg.name}@${pkg.version}`;
      const cached = this.cache.get<string[]>(key);
      if (cached) {
        this.record('osv', 'cache-hit');
        result.set(`${pkg.name}@${pkg.version}`, cached);
      } else {
        pending.push(pkg);
      }
    }

    for (let start = 0; start < pending.length; start += BATCH_SIZE) {
      const chunk = pending.slice(start, start + BATCH_SIZE);
      this.record('osv', 'request', `querybatch(${chunk.length})`);
      try {
        const response = await nodeFetch('https://api.osv.dev/v1/querybatch', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
          body: JSON.stringify({
            queries: chunk.map(pkg => ({ package: { name: pkg.name, ecosystem: 'npm' }, version: pkg.version }))
          }),
          timeoutMs: 25000
        });

        if (!response.ok) {
          this.record('osv', response.status === 429 ? 'rate-limited' : 'error', `HTTP ${response.status}`);
          continue;
        }

        const payload = await response.json();
        const results = Array.isArray(payload?.results) ? payload.results : [];
        for (let i = 0; i < chunk.length; i++) {
          const entry = results[i];
          const vulns = Array.isArray(entry?.vulns) ? entry.vulns : [];
          const ids: string[] = vulns
            .map((vuln: { id?: string }) => vuln?.id)
            .filter((id: unknown): id is string => typeof id === 'string' && id.length > 0);
          const pkg = chunk[i];
          result.set(`${pkg.name}@${pkg.version}`, ids);
          this.cache.set(`osv:q:npm:${pkg.name}@${pkg.version}`, ids, QUERY_TTL);
        }
      } catch (error) {
        this.record('osv', 'error', (error as Error).message);
      }
    }

    return result;
  }

  async getVulnerability(id: string): Promise<OsvVulnerability | undefined> {
    const key = `osv:v:${id}`;
    const cached = this.cache.get<OsvVulnerability | { missing: true }>(key);
    if (cached) {
      this.record('osv', 'cache-hit');
      return 'missing' in cached ? undefined : cached;
    }

    this.record('osv', 'request', `vulns/${id}`);
    try {
      const response = await nodeFetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, {
        headers: { Accept: 'application/json' }
      });
      if (!response.ok) {
        this.record('osv', response.status === 429 ? 'rate-limited' : 'error', `HTTP ${response.status}`);
        if (response.status === 404) {
          this.cache.set(key, { missing: true }, NEGATIVE_TTL);
        }
        return undefined;
      }
      const payload = await response.json() as OsvVulnerability;
      if (!payload || typeof payload.id !== 'string') {
        return undefined;
      }
      const trimmed: OsvVulnerability = {
        id: payload.id,
        aliases: payload.aliases,
        summary: payload.summary,
        details: typeof payload.details === 'string' ? payload.details.slice(0, 1200) : undefined,
        modified: payload.modified,
        published: payload.published,
        withdrawn: payload.withdrawn,
        severity: payload.severity,
        affected: (payload.affected || []).map(affected => ({
          package: affected.package,
          ranges: affected.ranges,
          database_specific: affected.database_specific
        })),
        references: (payload.references || []).slice(0, 12),
        database_specific: payload.database_specific
      };
      this.cache.set(key, trimmed, VULN_TTL);
      return trimmed;
    } catch (error) {
      this.record('osv', 'error', (error as Error).message);
      return undefined;
    }
  }

  static assessSeverity(vuln: OsvVulnerability): OsvSeverityAssessment {
    const vectors = (vuln.severity || []).filter(s => typeof s?.score === 'string');
    const preferred = vectors.find(s => /CVSS_V3/i.test(String(s.type))) || vectors.find(s => /CVSS_V4/i.test(String(s.type))) || vectors[0];
    if (preferred?.score) {
      const parsed = parseCvssVector(preferred.score);
      if (parsed) {
        return {
          severity: parsed.severity === 'none' ? 'info' : parsed.severity,
          cvssScore: parsed.score,
          cvssVector: parsed.vector,
          cvssVersion: parsed.version
        };
      }
    }

    const dbSeverity = String(vuln.database_specific?.severity || '').toLowerCase();
    if (dbSeverity === 'critical' || dbSeverity === 'high' || dbSeverity === 'low') {
      return { severity: dbSeverity };
    }
    if (dbSeverity === 'moderate' || dbSeverity === 'medium') {
      return { severity: 'medium' };
    }

    if (vuln.id.startsWith('MAL-')) {
      return { severity: 'critical' };
    }

    return { severity: 'medium' };
  }

  static findCveAlias(vuln: OsvVulnerability): string | undefined {
    if (vuln.id.startsWith('CVE-')) {
      return vuln.id;
    }
    return (vuln.aliases || []).find(alias => /^CVE-\d{4}-\d+$/.test(alias));
  }

  static findGhsaAlias(vuln: OsvVulnerability): string | undefined {
    if (vuln.id.startsWith('GHSA-')) {
      return vuln.id;
    }
    return (vuln.aliases || []).find(alias => alias.startsWith('GHSA-'));
  }

  /** Smallest fixed version greater than the installed version for the given package. */
  static findFixedVersion(vuln: OsvVulnerability, packageName: string, installedVersion: string): string | undefined {
    const candidates: string[] = [];
    for (const affected of vuln.affected || []) {
      if (affected.package?.name && affected.package.name !== packageName) {
        continue;
      }
      for (const range of affected.ranges || []) {
        for (const event of range.events || []) {
          if (event.fixed && semver.valid(semver.coerce(event.fixed))) {
            candidates.push(event.fixed);
          }
        }
      }
    }
    const installed = semver.coerce(installedVersion);
    const sorted = candidates
      .map(c => ({ raw: c, parsed: semver.coerce(c) }))
      .filter((c): c is { raw: string; parsed: semver.SemVer } => Boolean(c.parsed))
      .sort((a, b) => semver.compare(a.parsed, b.parsed));
    const next = installed ? sorted.find(c => semver.gt(c.parsed, installed)) : sorted[0];
    return (next || sorted[sorted.length - 1])?.raw;
  }

  static cweIds(vuln: OsvVulnerability): string[] {
    const ids = vuln.database_specific?.cwe_ids;
    return Array.isArray(ids) ? ids.filter((id): id is string => typeof id === 'string') : [];
  }
}
