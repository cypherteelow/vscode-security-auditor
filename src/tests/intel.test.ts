import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { OsvClient, OsvVulnerability } from '../services/intel/osvClient';
import { NvdClient } from '../services/intel/nvdClient';
import { MarketplaceClient } from '../services/intel/marketplaceClient';
import { GitHubClient } from '../services/intel/githubClient';
import { IntelCache } from '../services/intel/cache';
import { computeTrend, normalizeHistory, StoredScanSnapshot } from '../services/scanHistory';
import { RiskLevel } from '../types';

describe('OsvClient helpers', () => {
  const vuln: OsvVulnerability = {
    id: 'GHSA-35jh-r3h4-6jhm',
    aliases: ['CVE-2021-23337'],
    summary: 'Command injection in lodash',
    severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H' }],
    affected: [{ package: { ecosystem: 'npm', name: 'lodash' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }] }],
    database_specific: { severity: 'HIGH', cwe_ids: ['CWE-77'] }
  };

  test('severity is derived from the CVSS vector', () => {
    const assessment = OsvClient.assessSeverity(vuln);
    assert.equal(assessment.severity, 'high');
    assert.equal(assessment.cvssScore, 7.2);
    assert.equal(assessment.cvssVersion, '3.1');
  });

  test('falls back to database_specific severity when no vector', () => {
    assert.equal(OsvClient.assessSeverity({ id: 'GHSA-x', database_specific: { severity: 'MODERATE' } }).severity, 'medium');
    assert.equal(OsvClient.assessSeverity({ id: 'MAL-2024-1' }).severity, 'critical');
  });

  test('aliases resolve CVE and GHSA ids', () => {
    assert.equal(OsvClient.findCveAlias(vuln), 'CVE-2021-23337');
    assert.equal(OsvClient.findGhsaAlias(vuln), 'GHSA-35jh-r3h4-6jhm');
  });

  test('smallest fix above the installed version is chosen', () => {
    assert.equal(OsvClient.findFixedVersion(vuln, 'lodash', '4.17.15'), '4.17.21');
    const multi: OsvVulnerability = { id: 'x', affected: [{ package: { name: 'semver' }, ranges: [{ events: [{ introduced: '0' }, { fixed: '5.7.2' }] }, { events: [{ introduced: '6.0.0' }, { fixed: '6.3.1' }] }, { events: [{ introduced: '7.0.0' }, { fixed: '7.5.2' }] }] }] };
    assert.equal(OsvClient.findFixedVersion(multi, 'semver', '7.3.0'), '7.5.2');
    assert.equal(OsvClient.findFixedVersion(multi, 'semver', '6.1.0'), '6.3.1');
  });

  test('CWE ids are extracted', () => {
    assert.deepEqual(OsvClient.cweIds(vuln), ['CWE-77']);
  });
});

describe('NvdClient.parseRecord', () => {
  test('extracts CVSS 3.1, CWE, description and KEV flag', () => {
    const record = NvdClient.parseRecord({
      id: 'CVE-2021-44228',
      published: '2021-12-10T10:15:09.143',
      vulnStatus: 'Analyzed',
      cisaExploitAdd: '2021-12-10',
      cisaActionDue: '2021-12-24',
      descriptions: [{ lang: 'es', value: 'x' }, { lang: 'en', value: 'Apache Log4j2 JNDI features...' }],
      metrics: {
        cvssMetricV31: [{ type: 'Primary', cvssData: { baseScore: 10.0, baseSeverity: 'CRITICAL', vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H' } }],
        cvssMetricV2: [{ cvssData: { baseScore: 9.3 } }]
      },
      weaknesses: [{ description: [{ lang: 'en', value: 'CWE-917' }, { lang: 'en', value: 'NVD-CWE-Other' }] }],
      references: [{ url: 'https://logging.apache.org/log4j/2.x/security.html' }]
    });
    assert.equal(record.kev, true);
    assert.equal(record.kevDateAdded, '2021-12-10');
    assert.equal(record.cvss?.score, 10);
    assert.equal(record.cvss?.severity, 'critical');
    assert.equal(record.cvss?.version, '3.1');
    assert.deepEqual(record.cwes, ['CWE-917']);
    assert.ok(record.description?.startsWith('Apache Log4j2'));
    assert.equal(record.references.length, 1);
  });

  test('records without KEV or metrics parse safely', () => {
    const record = NvdClient.parseRecord({ id: 'CVE-2020-0001', descriptions: [] });
    assert.equal(record.kev, false);
    assert.equal(record.cvss, undefined);
    assert.deepEqual(record.cwes, []);
  });
});

describe('MarketplaceClient.parseListing', () => {
  test('reads publisher verification, statistics and version properties', () => {
    const listing = MarketplaceClient.parseListing({
      extensionId: 'abc',
      extensionName: 'python',
      displayName: 'Python',
      flags: 'validated, public',
      publisher: { publisherName: 'ms-python', displayName: 'Microsoft', isDomainVerified: true, domain: 'https://microsoft.com', flags: 'verified' },
      statistics: [{ statisticName: 'install', value: 120000000 }, { statisticName: 'averagerating', value: 4.2 }, { statisticName: 'ratingcount', value: 600 }],
      versions: [{ version: '2024.22.0', properties: [{ key: 'Microsoft.VisualStudio.Services.Links.Source', value: 'https://github.com/microsoft/vscode-python' }, { key: 'Microsoft.VisualStudio.Code.PreRelease', value: 'false' }] }],
      lastUpdated: '2024-12-01T00:00:00Z',
      releaseDate: '2016-01-19T00:00:00Z'
    });
    assert.equal(listing.found, true);
    assert.equal(listing.publisherVerified, true);
    assert.equal(listing.publisherDomain, 'https://microsoft.com');
    assert.equal(listing.installs, 120000000);
    assert.equal(listing.averageRating, 4.2);
    assert.equal(listing.latestVersion, '2024.22.0');
    assert.equal(listing.latestIsPreRelease, false);
    assert.equal(listing.sourceUrl, 'https://github.com/microsoft/vscode-python');
    assert.equal(listing.preview, false);
  });
});

describe('GitHubClient.parseOwnerRepo', () => {
  test('normalises common repository url forms', () => {
    assert.deepEqual(GitHubClient.parseOwnerRepo('https://github.com/microsoft/vscode-python.git'), { owner: 'microsoft', repo: 'vscode-python' });
    assert.deepEqual(GitHubClient.parseOwnerRepo('git+https://github.com/foo/bar.git'), { owner: 'foo', repo: 'bar' });
    assert.deepEqual(GitHubClient.parseOwnerRepo('git@github.com:foo/bar.git'), { owner: 'foo', repo: 'bar' });
    assert.deepEqual(GitHubClient.parseOwnerRepo('github:foo/bar'), { owner: 'foo', repo: 'bar' });
    assert.deepEqual(GitHubClient.parseOwnerRepo('foo/bar'), { owner: 'foo', repo: 'bar' });
    assert.deepEqual(GitHubClient.parseOwnerRepo('https://github.com/foo/bar/issues'), { owner: 'foo', repo: 'bar' });
  });

  test('rejects non-GitHub urls', () => {
    assert.equal(GitHubClient.parseOwnerRepo('https://gitlab.com/foo/bar'), undefined);
    assert.equal(GitHubClient.parseOwnerRepo(''), undefined);
  });
});

describe('IntelCache', () => {
  test('stores, expires and persists entries', async () => {
    const store = new Map<string, unknown>();
    const memento = { get: <T>(key: string) => store.get(key) as T | undefined, update: async (key: string, value: unknown) => { store.set(key, value); } };
    const cache = new IntelCache(memento);
    cache.set('a', { v: 1 }, 60_000);
    cache.set('b', { v: 2 }, 1_000);
    assert.deepEqual(cache.get('a'), { v: 1 });
    await cache.flush();
    const reloaded = new IntelCache(memento);
    assert.deepEqual(reloaded.get('a'), { v: 1 });
    assert.equal(reloaded.getStats().hits, 1);
    assert.equal(new IntelCache().get('missing'), undefined);
  });
});

describe('scan history trend', () => {
  const previous: StoredScanSnapshot = {
    scannedAt: '2026-01-01T00:00:00.000Z',
    entries: [
      { extensionId: 'a.one', riskScore: 10, riskLevel: RiskLevel.SAFE },
      { extensionId: 'b.two', riskScore: 65, riskLevel: RiskLevel.HIGH },
      { extensionId: 'c.gone', riskScore: 30, riskLevel: RiskLevel.LOW }
    ]
  };
  const current: StoredScanSnapshot = {
    scannedAt: '2026-01-02T00:00:00.000Z',
    entries: [
      { extensionId: 'a.one', riskScore: 45, riskLevel: RiskLevel.MEDIUM },
      { extensionId: 'b.two', riskScore: 20, riskLevel: RiskLevel.LOW },
      { extensionId: 'd.new', riskScore: 0, riskLevel: RiskLevel.SAFE }
    ]
  };

  test('computes deltas, movers and churn', () => {
    const trend = computeTrend(previous, current);
    assert.equal(trend.hasBaseline, true);
    assert.equal(trend.movedToHigherRisk, 1);
    assert.equal(trend.movedToLowerRisk, 1);
    assert.equal(trend.newlyObserved, 1);
    assert.equal(trend.noLongerObserved, 1);
    assert.equal(trend.riskDistributionDelta.high, -1);
    assert.equal(trend.riskDistributionDelta.medium, 1);
    assert.equal(trend.movers?.length, 2);
    assert.equal(trend.movers?.[0].extensionId, 'b.two');
  });

  test('first scan has no baseline', () => {
    const trend = computeTrend(undefined, current);
    assert.equal(trend.hasBaseline, false);
    assert.equal(trend.newlyObserved, 3);
  });

  test('normalizeHistory accepts legacy shapes and drops junk', () => {
    const history = normalizeHistory([
      { timestamp: '2026-01-01T00:00:00.000Z', results: [{ id: 'x.y', score: 50, level: 'medium' }, { id: 'bad' }] },
      { scannedAt: '2026-01-02T00:00:00.000Z', entries: [{ extensionId: 'x.y', riskScore: 10, riskLevel: 'safe' }] },
      'garbage',
      null
    ]);
    assert.equal(history.length, 2);
    assert.equal(history[0].entries.length, 1);
    assert.equal(history[0].entries[0].riskLevel, RiskLevel.MEDIUM);
  });
});
