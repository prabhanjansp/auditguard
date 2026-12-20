import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeDeprecation,
  analyzeMaintenance,
  analyzePackageSecurity,
  computePackageHealthScore,
  DepGuardDatabase,
  DepGuardRepository,
  DepsDevClient,
  estimateCvssV3BaseScore,
  GitHubClient,
  mapCvssScoreToSeverity,
  NpmRegistryClient,
  OsvClient,
  ResilientHttpClient,
} from '../../dist/index.js';
import type { ExtractedDependency, ProjectEnvironmentProfile } from '../../dist/index.js';

const baseEnv: ProjectEnvironmentProfile = {
  nodeEngineRange: '>=20',
  typescriptVersionRange: '^5.7.0',
  reactVersionRange: '^18.2.0',
  reactNativeVersionRange: null,
  viteVersionRange: '^6.0.0',
  nextVersionRange: null,
  angularVersionRange: null,
  browserslist: null,
  tsconfigTarget: 'ES2022',
  tsconfigModuleResolution: 'bundler',
};

const sampleDep: ExtractedDependency = {
  id: 'lodash@4.17.20',
  name: 'lodash',
  declaredRange: '^4.17.20',
  resolvedVersion: '4.17.20',
  installedVersion: '4.17.20',
  installedOnDisk: true,
  missingFromLockfile: false,
  dependencyType: 'dependencies',
  isDirect: true,
  isTransitive: false,
  parentDependencies: ['app'],
  shortestChain: ['app', 'lodash'],
  workspaceNames: ['app'],
  installationSource: 'registry',
  isGitOrUrl: false,
  peerDependencies: {},
};

describe('Milestone 3: Storage, Intelligence Adapters, Security & Health Scoring', () => {
  it('calculates CVSS v3 scores deterministically and never claims zero-CVE is safe', () => {
    // High/Critical CVSS v3.1 vector
    const critScore = estimateCvssV3BaseScore(
      'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    );
    assert.equal(critScore, 9.8);
    assert.equal(mapCvssScoreToSeverity(critScore!), 'Critical');

    const secClean = analyzePackageSecurity({
      dependency: sampleDep,
      identity: {
        name: 'lodash',
        description: 'Utility library',
        officialWebsite: 'https://lodash.com',
        npmRegistryUrl: 'https://www.npmjs.com/package/lodash',
        githubRepositoryUrl: 'https://github.com/lodash/lodash',
        currentVersion: '4.17.21',
        latestVersion: '4.17.21',
        latestStableVersion: '4.17.21',
        currentReleaseDate: '2024-01-01T00:00:00.000Z',
        latestReleaseDate: '2024-01-01T00:00:00.000Z',
        initialPublicationDate: '2012-04-23T00:00:00.000Z',
        license: 'MIT',
        maintainers: ['jdalton'],
        weeklyDownloads: 40_000_000,
        documentationAvailable: true,
        readmeExcerpt: 'Lodash modular utilities '.repeat(20),
        hasNativeDependencies: false,
        enginesNode: null,
        availableVersions: ['4.17.21'],
        deprecatedMessageByVersion: {},
      },
      osvVulns: [],
      pmAdvisories: [],
    });

    assert.equal(secClean.vulnerabilities.length, 0);
    assert.ok(secClean.safetyDisclaimer.includes('not a guarantee of safety'));
  });

  it('uses mocked npm, OSV, GitHub & deps.dev adapters with SQLite caching and retries', async () => {
    const db = new DepGuardDatabase({ inMemory: true });
    const repo = new DepGuardRepository(db);

    let registryAttempts = 0;
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes('registry.npmjs.org/lodash')) {
        registryAttempts++;
        if (registryAttempts === 1) {
          return new Response('busy', { status: 503 });
        }
        return new Response(
          JSON.stringify({
            name: 'lodash',
            description: 'Lodash modular utilities',
            license: 'MIT',
            homepage: 'https://lodash.com/',
            repository: { url: 'git+https://github.com/lodash/lodash.git' },
            'dist-tags': { latest: '4.17.21' },
            time: {
              created: '2012-04-23T00:00:00.000Z',
              '4.17.20': '2020-08-13T00:00:00.000Z',
              '4.17.21': new Date().toISOString(),
            },
            maintainers: [{ name: 'jdalton' }, { name: 'mathias' }],
            readme: 'Lodash utility library documentation '.repeat(15),
            versions: {
              '4.17.20': {},
              '4.17.21': {},
            },
          }),
          { status: 200 },
        );
      }
      if (url.includes('api.npmjs.org/downloads')) {
        return new Response(JSON.stringify({ downloads: 50_000_000 }), { status: 200 });
      }
      if (url.includes('api.osv.dev/v1/querybatch')) {
        return new Response(
          JSON.stringify({ results: [{ vulns: [{ id: 'GHSA-35jh-r3h4-6jhm' }] }] }),
          { status: 200 },
        );
      }
      if (url.includes('api.osv.dev/v1/vulns/GHSA-35jh-r3h4-6jhm')) {
        return new Response(
          JSON.stringify({
            id: 'GHSA-35jh-r3h4-6jhm',
            aliases: ['CVE-2021-23337'],
            summary: 'Command injection in lodash',
            severity: [
              {
                type: 'CVSS_V3',
                score: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H',
              },
            ],
            affected: [
              {
                package: { name: 'lodash', ecosystem: 'npm' },
                ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (url.includes('api.github.com/repos/lodash/lodash/releases')) {
        return new Response(
          JSON.stringify([
            {
              tag_name: '4.17.21',
              name: '4.17.21',
              body: 'Security fix',
              published_at: new Date().toISOString(),
            },
          ]),
          { status: 200 },
        );
      }
      if (url.includes('api.github.com/repos/lodash/lodash')) {
        return new Response(
          JSON.stringify({
            html_url: 'https://github.com/lodash/lodash',
            archived: false,
            disabled: false,
            pushed_at: new Date().toISOString(),
            open_issues_count: 100,
            stargazers_count: 60000,
            forks_count: 7000,
            default_branch: 'main',
          }),
          { status: 200 },
        );
      }
      if (url.includes('api.deps.dev')) {
        return new Response(
          JSON.stringify({
            versions: [{ versionKey: { version: '4.17.20' }, advisoryKeys: [{ id: 'GHSA-35jh-r3h4-6jhm' }] }],
          }),
          { status: 200 },
        );
      }
      return new Response('{}', { status: 404 });
    };

    const http = new ResilientHttpClient({ fetchImpl: mockFetch, maxRetries: 2 });
    const npmClient = new NpmRegistryClient(http, repo);
    const osvClient = new OsvClient(http, repo);
    const ghClient = new GitHubClient(http, repo);
    const depsDevClient = new DepsDevClient(http, repo);

    const identity = await npmClient.fetchPackageIdentity('lodash', '4.17.20');
    assert.equal(registryAttempts, 2); // retried once after 503
    assert.equal(identity.latestVersion, '4.17.21');
    assert.equal(identity.weeklyDownloads, 50_000_000);

    // Second call uses SQLite cache (no extra HTTP call)
    await npmClient.fetchPackageIdentity('lodash', '4.17.20');
    assert.equal(registryAttempts, 2);

    const osvMap = await osvClient.queryBatch([{ name: 'lodash', version: '4.17.20' }]);
    const vulns = osvMap.get('lodash@4.17.20') ?? [];
    assert.equal(vulns.length, 1);

    const gh = await ghClient.fetchRepositoryMetadata('lodash', 'lodash');
    const depsDev = await depsDevClient.fetchPackageInfo('lodash', '4.17.20');

    const security = analyzePackageSecurity({
      dependency: sampleDep,
      identity,
      osvVulns: vulns,
      pmAdvisories: [],
    });
    assert.equal(security.highestSeverity, 'High');
    assert.equal(security.vulnerabilities[0]?.cveId, 'CVE-2021-23337');
    assert.equal(security.vulnerabilities[0]?.patchedVersion, '4.17.21');

    const maintenance = analyzeMaintenance({
      identity,
      github: gh,
      environment: baseEnv,
      openVulnsCount: security.vulnerabilities.length,
    });
    assert.equal(maintenance.status, 'Actively maintained');

    const deprecation = analyzeDeprecation({
      identity,
      github: gh,
      installedVersion: '4.17.20',
    });
    assert.equal(deprecation.isDeprecated, false);

    const health = computePackageHealthScore({
      dependency: sampleDep,
      identity,
      security,
      maintenance,
      deprecation,
      github: gh,
      depsDev,
      peerConflictsCount: 0,
    });
    assert.equal(typeof health.overallHealthScore, 'number');
    assert.equal(health.dimensions.length, 10);
    // Maintenance score stays healthy independently of the High CVE!
    assert.equal(health.maintenanceScore, 95);
    assert.ok((health.securityScore as number) < 80);

    db.close();
  });

  it('preserves Unknown for missing telemetry and detects archived/deprecated packages', () => {
    const unknownIdentity = {
      name: 'offline-pkg',
      description: '',
      officialWebsite: null,
      npmRegistryUrl: 'https://www.npmjs.com/package/offline-pkg',
      githubRepositoryUrl: null,
      currentVersion: '1.0.0',
      latestVersion: null,
      latestStableVersion: null,
      currentReleaseDate: null,
      latestReleaseDate: null,
      initialPublicationDate: null,
      license: null,
      maintainers: [],
      weeklyDownloads: null,
      documentationAvailable: false,
      readmeExcerpt: null,
      hasNativeDependencies: false,
      enginesNode: null,
      availableVersions: [],
      deprecatedMessageByVersion: {},
    };

    const maintUnknown = analyzeMaintenance({
      identity: unknownIdentity,
      github: null,
      environment: baseEnv,
      openVulnsCount: 0,
    });
    assert.equal(maintUnknown.status, 'Unknown');

    const secUnknown = analyzePackageSecurity({
      dependency: { ...sampleDep, name: 'offline-pkg', resolvedVersion: '1.0.0' },
      identity: unknownIdentity,
      osvVulns: [],
      pmAdvisories: [],
    });

    const healthUnknown = computePackageHealthScore({
      dependency: { ...sampleDep, name: 'offline-pkg', resolvedVersion: '1.0.0' },
      identity: unknownIdentity,
      security: secUnknown,
      maintenance: maintUnknown,
      deprecation: analyzeDeprecation({
        identity: unknownIdentity,
        github: null,
        installedVersion: '1.0.0',
      }),
      github: null,
      depsDev: null,
      peerConflictsCount: 0,
    });
    assert.equal(healthUnknown.overallHealthScore, 'Unknown');
    assert.ok(healthUnknown.unknownDimensionsCount >= 6);

    // Deprecated package detection + replacement extraction
    const depCheck = analyzeDeprecation({
      identity: {
        ...unknownIdentity,
        name: 'react-beautiful-dnd',
        availableVersions: ['13.1.1'],
        deprecatedMessageByVersion: {
          '13.1.1': 'Deprecated: please migrate to @hello-pangea/dnd instead.',
        },
      },
      github: {
        owner: 'atlassian',
        repo: 'react-beautiful-dnd',
        htmlUrl: 'https://github.com/atlassian/react-beautiful-dnd',
        archived: true,
        disabled: false,
        pushedAt: '2023-01-01T00:00:00.000Z',
        openIssuesCount: 400,
        stars: 33000,
        forks: 2500,
        defaultBranch: 'master',
        license: 'Apache-2.0',
        latestReleaseTag: 'v13.1.1',
        latestReleaseDate: '2022-08-22T00:00:00.000Z',
        recentReleasesCount: 0,
        releaseNotesSummary: [],
      },
      installedVersion: '13.1.1',
    });

    assert.equal(depCheck.isDeprecated, true);
    assert.equal(depCheck.scope, 'entire-package-deprecated');
    assert.ok(depCheck.replacementHints.includes('@hello-pangea/dnd'));
  });
});
