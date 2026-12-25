import semver from 'semver';
import type { PackageIdentity } from '../types/intelligence.js';
import type { DepGuardRepository } from '../storage/repositories.js';
import type { ResilientHttpClient } from './http-client.js';
import { sanitizeExternalText, sanitizeUrl } from '../security/sanitizer.js';

interface RawNpmPackument {
  name?: string;
  description?: string;
  homepage?: string;
  license?: string | { type?: string };
  repository?: string | { url?: string };
  'dist-tags'?: Record<string, string>;
  time?: Record<string, string>;
  maintainers?: Array<{ name?: string; email?: string }>;
  readme?: string;
  versions?: Record<
    string,
    {
      deprecated?: string;
      engines?: Record<string, string>;
      dependencies?: Record<string, string>;
      gypfile?: boolean;
      scripts?: Record<string, string>;
      license?: string | { type?: string };
      dist?: {
        integrity?: string;
        shasum?: string;
        attestations?: unknown;
        signatures?: unknown[];
      };
    }
  >;
}

function extractLicense(raw: RawNpmPackument['license']): string | null {
  if (typeof raw === 'string') return sanitizeExternalText(raw, 80);
  if (raw && typeof raw === 'object' && typeof raw.type === 'string') {
    return sanitizeExternalText(raw.type, 80);
  }
  return null;
}

function extractRepoUrl(raw: RawNpmPackument['repository']): string | null {
  const str =
    typeof raw === 'string'
      ? raw
      : raw && typeof raw === 'object' && typeof raw.url === 'string'
        ? raw.url
        : null;
  return sanitizeUrl(str);
}

export function extractGitHubOwnerRepo(
  repoUrl: string | null,
): { owner: string; repo: string } | null {
  if (!repoUrl) return null;
  const match = repoUrl.match(/github\.com\/([^/]+)\/([^/#?]+)/i);
  if (!match) return null;
  return {
    owner: match[1]!,
    repo: match[2]!.replace(/\.git$/, ''),
  };
}

function trimPackumentForCache(
  raw: RawNpmPackument,
  installedVersion: string | null,
): RawNpmPackument {
  const latestTag = raw['dist-tags']?.latest ?? null;
  const slimVersions: NonNullable<RawNpmPackument['versions']> = {};
  for (const [ver, meta] of Object.entries(raw.versions ?? {})) {
    const isTarget = ver === installedVersion || ver === latestTag;
    if (isTarget) {
      slimVersions[ver] = {
        deprecated: meta.deprecated,
        engines: meta.engines,
        gypfile: meta.gypfile,
        scripts: meta.scripts,
        license: meta.license,
        dist: meta.dist
          ? {
              shasum: meta.dist.shasum,
              integrity: meta.dist.integrity,
              attestations: meta.dist.attestations,
            }
          : undefined,
      };
    } else if (typeof meta.deprecated === 'string' && meta.deprecated.trim()) {
      slimVersions[ver] = { deprecated: meta.deprecated };
    } else {
      slimVersions[ver] = {};
    }
  }

  return {
    name: raw.name,
    description: typeof raw.description === 'string' ? raw.description.slice(0, 500) : undefined,
    homepage: raw.homepage,
    license: raw.license,
    repository: raw.repository,
    'dist-tags': raw['dist-tags'],
    time: raw.time,
    maintainers: raw.maintainers?.slice(0, 20),
    readme: typeof raw.readme === 'string' ? raw.readme.slice(0, 1200) : undefined,
    versions: slimVersions,
  };
}

export class NpmRegistryClient {
  private readonly http: ResilientHttpClient;
  private readonly repo?: DepGuardRepository;
  private readonly cacheTtlMinutes: number;

  constructor(
    http: ResilientHttpClient,
    repo?: DepGuardRepository,
    cacheTtlMinutes = 360,
  ) {
    this.http = http;
    this.repo = repo;
    this.cacheTtlMinutes = cacheTtlMinutes;
  }

  public async fetchPackageIdentity(
    packageName: string,
    installedVersion: string | null,
    options?: { includeDownloads?: boolean },
  ): Promise<PackageIdentity> {
    const encoded = encodeURIComponent(packageName).replace(/^%40/, '@');
    const cacheKey = `npm:packument:${packageName}`;
    const cached = this.repo?.getCachedIntel<RawNpmPackument>(
      cacheKey,
      this.http.isOffline(),
    );

    let packument = cached;
    if (!packument) {
      const fetched = await this.http.getJson<RawNpmPackument>(
        `https://registry.npmjs.org/${encoded}`,
      );
      if (fetched) {
        packument = trimPackumentForCache(fetched, installedVersion);
        this.repo?.setCachedIntel(
          cacheKey,
          'npm-registry',
          packument,
          this.cacheTtlMinutes,
        );
      }
    }

    const dlCacheKey = `npm:downloads:${packageName}`;
    let weeklyDownloads: number | null =
      this.repo?.getCachedIntel<{ downloads?: number }>(
        dlCacheKey,
        this.http.isOffline(),
      )?.downloads ?? null;

    if (
      weeklyDownloads === null &&
      !this.http.isOffline() &&
      options?.includeDownloads !== false
    ) {
      const dlResp = await this.http.getJson<{ downloads?: number }>(
        `https://api.npmjs.org/downloads/point/last-week/${encoded}`,
      );
      if (dlResp && typeof dlResp.downloads === 'number') {
        weeklyDownloads = dlResp.downloads;
        this.repo?.setCachedIntel(
          dlCacheKey,
          'npm-downloads',
          dlResp,
          this.cacheTtlMinutes,
        );
      }
    }

    const npmUrl = `https://www.npmjs.com/package/${packageName}`;
    if (!packument) {
      return {
        name: packageName,
        description: '',
        officialWebsite: null,
        npmRegistryUrl: npmUrl,
        githubRepositoryUrl: null,
        currentVersion: installedVersion,
        latestVersion: null,
        latestStableVersion: null,
        currentReleaseDate: null,
        latestReleaseDate: null,
        initialPublicationDate: null,
        license: null,
        maintainers: [],
        weeklyDownloads,
        documentationAvailable: false,
        readmeExcerpt: null,
        hasNativeDependencies: false,
        hasProvenance: false,
        lifecycleScripts: [],
        enginesNode: null,
        availableVersions: [],
        deprecatedMessageByVersion: {},
      };
    }

    const versionsMap = packument.versions ?? {};
    const availableVersions = Object.keys(versionsMap)
      .filter((v) => semver.valid(v))
      .sort(semver.compare);
    const stableVersions = availableVersions.filter(
      (v) => !semver.prerelease(v),
    );
    const latestTag = packument['dist-tags']?.latest ?? null;
    const latestStable =
      latestTag && !semver.prerelease(latestTag)
        ? latestTag
        : stableVersions[stableVersions.length - 1] ?? latestTag;

    const targetMeta =
      (installedVersion ? versionsMap[installedVersion] : undefined) ??
      (latestTag ? versionsMap[latestTag] : undefined);

    const deprecatedMessageByVersion: Record<string, string> = {};
    for (const [ver, meta] of Object.entries(versionsMap)) {
      if (typeof meta.deprecated === 'string' && meta.deprecated.trim()) {
        deprecatedMessageByVersion[ver] = sanitizeExternalText(
          meta.deprecated,
          500,
        );
      }
    }

    const readmeStr =
      typeof packument.readme === 'string'
        ? sanitizeExternalText(packument.readme, 1200)
        : null;

    const hasNativeDependencies = Boolean(
      targetMeta?.gypfile ||
        targetMeta?.scripts?.install?.includes('node-gyp') ||
        targetMeta?.scripts?.install?.includes('prebuild'),
    );

    const lifecycleScripts = ['preinstall', 'install', 'postinstall'].filter(
      (hook) => typeof targetMeta?.scripts?.[hook] === 'string' && targetMeta.scripts[hook]!.trim().length > 0,
    );
    const hasProvenance = Boolean(targetMeta?.dist?.attestations);

    const timeMap = packument.time ?? {};
    const repoUrl = extractRepoUrl(packument.repository);

    return {
      name: packageName,
      description: sanitizeExternalText(packument.description ?? '', 500),
      officialWebsite: sanitizeUrl(packument.homepage) ?? repoUrl,
      npmRegistryUrl: npmUrl,
      githubRepositoryUrl:
        repoUrl && repoUrl.includes('github.com') ? repoUrl : null,
      currentVersion: installedVersion,
      latestVersion: latestTag ?? availableVersions[availableVersions.length - 1] ?? null,
      latestStableVersion: latestStable ?? null,
      currentReleaseDate: installedVersion
        ? timeMap[installedVersion] ?? null
        : null,
      latestReleaseDate: latestTag ? timeMap[latestTag] ?? null : null,
      initialPublicationDate: timeMap.created ?? null,
      license:
        extractLicense(targetMeta?.license) ?? extractLicense(packument.license),
      maintainers: (packument.maintainers ?? [])
        .map((m) => sanitizeExternalText(m.name ?? '', 80))
        .filter(Boolean),
      weeklyDownloads,
      documentationAvailable: Boolean(
        (readmeStr && readmeStr.length > 80) || packument.homepage,
      ),
      readmeExcerpt: readmeStr,
      hasNativeDependencies,
      hasProvenance,
      lifecycleScripts,
      enginesNode: targetMeta?.engines?.node ?? null,
      availableVersions,
      deprecatedMessageByVersion,
    };
  }
}
