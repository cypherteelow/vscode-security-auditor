import { nodeFetch } from '../../utils/http';
import { IntelCache, DAY, HOUR } from './cache';
import { IntelRecorder, noopRecorder } from './telemetry';

export interface GitHubRepoInfo {
  found: boolean;
  url?: string;
  fullName?: string;
  stars?: number;
  openIssues?: number;
  forks?: number;
  archived?: boolean;
  disabled?: boolean;
  pushedAt?: string;
  createdAt?: string;
  license?: string;
  description?: string;
  error?: string;
  rateLimited?: boolean;
}

const REPO_TTL = 1 * DAY;
const NEGATIVE_TTL = 6 * HOUR;

/**
 * Client for the GitHub REST API. Unauthenticated requests are limited to 60 per hour, so the
 * client tracks the rate-limit headers and stops calling once the quota is exhausted. A personal
 * access token can be stored through the "Set GitHub Token" command to raise the limit.
 */
export class GitHubClient {
  private rateLimitRemaining: number | undefined;
  private rateLimitResetAt = 0;

  constructor(
    private readonly cache: IntelCache,
    private readonly getToken: () => Promise<string | undefined>,
    private readonly record: IntelRecorder = noopRecorder
  ) {}

  get isRateLimited(): boolean {
    return this.rateLimitRemaining === 0 && Date.now() < this.rateLimitResetAt;
  }

  async getRepository(owner: string, repo: string): Promise<GitHubRepoInfo> {
    const key = `gh:${owner.toLowerCase()}/${repo.toLowerCase()}`;
    const cached = this.cache.get<GitHubRepoInfo>(key);
    if (cached) {
      this.record('github', 'cache-hit');
      return cached;
    }

    if (this.isRateLimited) {
      this.record('github', 'skipped', 'rate limit exhausted');
      return { found: false, rateLimited: true, error: 'GitHub API rate limit exhausted; results will resume after reset.' };
    }

    const token = await this.getToken();
    const headers: Record<string, string> = {
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28'
    };
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }

    this.record('github', 'request', `${owner}/${repo}`);
    try {
      const response = await nodeFetch(`https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`, {
        headers,
        timeoutMs: 15000,
        retries: 0
      });

      const remaining = Number(response.headers['x-ratelimit-remaining']);
      const reset = Number(response.headers['x-ratelimit-reset']);
      if (Number.isFinite(remaining)) {
        this.rateLimitRemaining = remaining;
      }
      if (Number.isFinite(reset) && reset > 0) {
        this.rateLimitResetAt = reset * 1000;
      }

      if (response.status === 403 || response.status === 429) {
        this.rateLimitRemaining = 0;
        if (!this.rateLimitResetAt || this.rateLimitResetAt < Date.now()) {
          this.rateLimitResetAt = Date.now() + 15 * 60 * 1000;
        }
        this.record('github', 'rate-limited', `HTTP ${response.status}`);
        return { found: false, rateLimited: true, error: 'GitHub API rate limit exceeded. Add a token via "BEYLIM: Set GitHub Token" to raise the limit.' };
      }

      if (response.status === 404) {
        const missing: GitHubRepoInfo = { found: false, error: 'Repository not found (deleted, renamed or private).' };
        this.cache.set(key, missing, NEGATIVE_TTL);
        return missing;
      }

      if (!response.ok) {
        this.record('github', 'error', `HTTP ${response.status}`);
        return { found: false, error: `GitHub HTTP ${response.status}` };
      }

      const payload = await response.json();
      const info: GitHubRepoInfo = {
        found: true,
        url: typeof payload?.html_url === 'string' ? payload.html_url : `https://github.com/${owner}/${repo}`,
        fullName: payload?.full_name,
        stars: Number(payload?.stargazers_count || 0),
        openIssues: Number(payload?.open_issues_count || 0),
        forks: Number(payload?.forks_count || 0),
        archived: Boolean(payload?.archived),
        disabled: Boolean(payload?.disabled),
        pushedAt: payload?.pushed_at,
        createdAt: payload?.created_at,
        license: payload?.license?.spdx_id && payload.license.spdx_id !== 'NOASSERTION' ? payload.license.spdx_id : payload?.license?.name,
        description: typeof payload?.description === 'string' ? payload.description.slice(0, 300) : undefined
      };
      this.cache.set(key, info, REPO_TTL);
      return info;
    } catch (error) {
      this.record('github', 'error', (error as Error).message);
      return { found: false, error: (error as Error).message };
    }
  }

  static parseOwnerRepo(repoUrl: string): { owner: string; repo: string } | undefined {
    let normalized = repoUrl.trim()
      .replace(/^git\+/, '')
      .replace(/^ssh:\/\/git@/, 'https://')
      .replace(/^git@github\.com:/, 'https://github.com/')
      .replace(/^github:/, 'https://github.com/')
      .replace(/\.git(?:[#?].*)?$/, '')
      .replace(/\/+$/, '');

    if (!/^https?:\/\//i.test(normalized) && /^[\w.-]+\/[\w.-]+$/.test(normalized)) {
      normalized = `https://github.com/${normalized}`;
    }

    const match = normalized.match(/github\.com[/:]([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)/i);
    if (!match) {
      return undefined;
    }
    const owner = match[1];
    const repo = match[2];
    if (!owner || !repo || owner === '.' || repo === '.') {
      return undefined;
    }
    return { owner, repo };
  }
}
