import type {
  DepsDevPackageInfo,
  GitHubRepoMetadata,
} from '../types/intelligence.js';
import type { DepGuardRepository } from '../storage/repositories.js';
import type { ResilientHttpClient } from './http-client.js';
import { sanitizeExternalText } from '../security/sanitizer.js';

export class GitHubClient {
  private readonly http: ResilientHttpClient;
  private readonly repo?: DepGuardRepository;
  private readonly token?: string;
  private readonly cacheTtlMinutes: number;

  constructor(
    http: ResilientHttpClient,
    repo?: DepGuardRepository,
    cacheTtlMinutes = 360,
  ) {
    this.http = http;
    this.repo = repo;
    this.token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
    this.cacheTtlMinutes = cacheTtlMinutes;
  }

  public async fetchRepositoryMetadata(
    owner: string,
    repoName: string,
  ): Promise<GitHubRepoMetadata | null> {
    const cacheKey = `gh:repo:${owner}/${repoName}`;
    const cached = this.repo?.getCachedIntel<GitHubRepoMetadata>(
      cacheKey,
      this.http.isOffline(),
    );
    if (cached) return cached;
    if (this.http.isOffline()) return null;

    const headers: Record<string, string> = {
      accept: 'application/vnd.github+json',
    };
    if (this.token) {
      headers.authorization = `Bearer ${this.token}`;
    }

    const repoResp = await this.http.getJson<{
      html_url?: string;
      archived?: boolean;
      disabled?: boolean;
      pushed_at?: string;
      open_issues_count?: number;
      stargazers_count?: number;
      forks_count?: number;
      default_branch?: string;
      license?: { spdx_id?: string; name?: string } | null;
    }>(`https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}`, headers);

    if (!repoResp) return null;

    const releasesResp = await this.http.getJson<
      Array<{
        tag_name?: string;
        name?: string;
        body?: string;
        published_at?: string;
      }>
    >(
      `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}/releases?per_page=10`,
      headers,
    );

    const oneYearAgo = Date.now() - 365 * 24 * 60 * 60 * 1000;
    const releases = (releasesResp ?? []).map((r) => ({
      tag: sanitizeExternalText(r.tag_name ?? '', 60),
      name: sanitizeExternalText(r.name ?? r.tag_name ?? '', 120),
      body: sanitizeExternalText(r.body ?? '', 1500),
      publishedAt: r.published_at ?? '',
    }));

    const recentReleasesCount = releases.filter(
      (r) => r.publishedAt && Date.parse(r.publishedAt) >= oneYearAgo,
    ).length;

    const meta: GitHubRepoMetadata = {
      owner,
      repo: repoName,
      htmlUrl: repoResp.html_url ?? `https://github.com/${owner}/${repoName}`,
      archived: Boolean(repoResp.archived),
      disabled: Boolean(repoResp.disabled),
      pushedAt: repoResp.pushed_at ?? null,
      openIssuesCount: repoResp.open_issues_count ?? 0,
      stars: repoResp.stargazers_count ?? 0,
      forks: repoResp.forks_count ?? 0,
      defaultBranch: repoResp.default_branch ?? 'main',
      license: repoResp.license?.spdx_id ?? repoResp.license?.name ?? null,
      latestReleaseTag: releases[0]?.tag ?? null,
      latestReleaseDate: releases[0]?.publishedAt || null,
      recentReleasesCount,
      releaseNotesSummary: releases.slice(0, 5),
    };

    this.repo?.setCachedIntel(cacheKey, 'github', meta, this.cacheTtlMinutes);
    return meta;
  }

  public async fetchGlobalNpmAdvisories(
    packageName: string,
  ): Promise<
    Array<{
      ghsaId: string;
      cveId: string | null;
      summary: string;
      severity: string;
      cvssScore: number | null;
      vulnerableRange: string | null;
      patchedVersion: string | null;
      url: string | null;
    }>
  > {
    const cacheKey = `gh:advisories:${packageName}`;
    const cached = this.repo?.getCachedIntel<
      Array<{
        ghsaId: string;
        cveId: string | null;
        summary: string;
        severity: string;
        cvssScore: number | null;
        vulnerableRange: string | null;
        patchedVersion: string | null;
        url: string | null;
      }>
    >(cacheKey, this.http.isOffline());
    if (cached) return cached;
    if (this.http.isOffline()) return [];

    const headers: Record<string, string> = {
      accept: 'application/vnd.github+json',
    };
    if (this.token) {
      headers.authorization = `Bearer ${this.token}`;
    }

    const resp = await this.http.getJson<
      Array<{
        ghsa_id?: string;
        cve_id?: string | null;
        summary?: string;
        severity?: string;
        html_url?: string;
        cvss?: { score?: number | null };
        vulnerabilities?: Array<{
          package?: { name?: string };
          vulnerable_version_range?: string;
          first_patched_version?: string | null;
        }>;
      }>
    >(
      `https://api.github.com/advisories?ecosystem=npm&affects=${encodeURIComponent(packageName)}`,
      headers,
    );

    if (!Array.isArray(resp)) return [];

    const out = resp.map((adv) => {
      const matched = adv.vulnerabilities?.find(
        (v) => v.package?.name === packageName,
      );
      return {
        ghsaId: adv.ghsa_id ?? '',
        cveId: adv.cve_id ?? null,
        summary: sanitizeExternalText(adv.summary ?? 'GitHub Advisory', 300),
        severity: adv.severity ?? 'medium',
        cvssScore: adv.cvss?.score ?? null,
        vulnerableRange: matched?.vulnerable_version_range ?? null,
        patchedVersion: matched?.first_patched_version ?? null,
        url: adv.html_url ?? null,
      };
    });

    this.repo?.setCachedIntel(cacheKey, 'github-ghsa', out, Math.min(this.cacheTtlMinutes, 60));
    return out;
  }
}

export class DepsDevClient {
  private readonly http: ResilientHttpClient;
  private readonly repo?: DepGuardRepository;
  private readonly cacheTtlMinutes: number;

  constructor(
    http: ResilientHttpClient,
    repo?: DepGuardRepository,
    cacheTtlMinutes = 720,
  ) {
    this.http = http;
    this.repo = repo;
    this.cacheTtlMinutes = cacheTtlMinutes;
  }

  public async fetchPackageInfo(
    packageName: string,
    version?: string | null,
  ): Promise<DepsDevPackageInfo | null> {
    const cacheKey = `depsdev:${packageName}:${version ?? 'latest'}`;
    const cached = this.repo?.getCachedIntel<DepsDevPackageInfo>(
      cacheKey,
      this.http.isOffline(),
    );
    if (cached) return cached;
    if (this.http.isOffline()) return null;

    const encPkg = encodeURIComponent(packageName);
    const pkgData = await this.http.getJson<{
      versions?: Array<{
        versionKey?: { version?: string };
        advisoryKeys?: Array<{ id?: string }>;
        isDefault?: boolean;
      }>;
    }>(`https://api.deps.dev/v3/systems/npm/packages/${encPkg}`);

    if (!pkgData) return null;

    let openSsfScorecard: number | null = null;
    const projectKeys: string[] = [];
    const advisoryKeys: string[] = [];

    const matchedVer =
      pkgData.versions?.find((v) => v.versionKey?.version === version) ??
      pkgData.versions?.find((v) => v.isDefault);

    if (matchedVer?.advisoryKeys) {
      for (const a of matchedVer.advisoryKeys) {
        if (a.id) advisoryKeys.push(a.id);
      }
    }

    if (version) {
      const verResp = await this.http.getJson<{
        links?: Array<{ label?: string; url?: string }>;
        relatedProjects?: Array<{
          projectKey?: { id?: string };
          relationType?: string;
        }>;
      }>(
        `https://api.deps.dev/v3/systems/npm/packages/${encPkg}/versions/${encodeURIComponent(version)}`,
      );
      const sourceProject = verResp?.relatedProjects?.find(
        (p) => p.projectKey?.id,
      )?.projectKey?.id;
      if (sourceProject) {
        projectKeys.push(sourceProject);
        const projResp = await this.http.getJson<{
          scorecard?: { overallScore?: number };
        }>(
          `https://api.deps.dev/v3/projects/${encodeURIComponent(sourceProject)}`,
        );
        if (typeof projResp?.scorecard?.overallScore === 'number') {
          openSsfScorecard = projResp.scorecard.overallScore;
        }
      }
    }

    const result: DepsDevPackageInfo = {
      openSsfScorecard,
      projectKeys,
      advisoryKeys,
    };

    this.repo?.setCachedIntel(cacheKey, 'deps.dev', result, this.cacheTtlMinutes);
    return result;
  }
}
