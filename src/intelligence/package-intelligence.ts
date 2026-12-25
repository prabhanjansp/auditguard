import type { DepGuardConfig } from '../types/config.js';
import type { NonSecurityFindingKind, ReachabilityStatus } from '../types/common.js';
import type {
  DependencyGraph,
  ExtractedDependency,
  ProjectEnvironmentProfile,
} from '../types/dependency.js';
import type { AuditedPackageRecord } from '../types/report.js';
import type { PackageUsageSummary } from '../types/usage.js';
import type { RawAuditAdvisory } from '../pm/types.js';
import type { DepGuardRepository } from '../storage/repositories.js';
import { AIReasoningEngine } from '../ai/reasoning-engine.js';
import { analyzeDeprecation } from './deprecation-analyzer.js';
import { DepsDevClient, GitHubClient } from './github-client.js';
import { computePackageHealthScore } from './health-scorer.js';
import { ResilientHttpClient, runWithConcurrency } from './http-client.js';
import { analyzeMaintenance } from './maintenance-analyzer.js';
import { extractGitHubOwnerRepo, NpmRegistryClient } from './npm-registry.js';
import { OsvClient, type OsvRawVulnerability } from './osv-client.js';
import { analyzePackageSecurity } from './security-analyzer.js';
import { discoverAlternatives } from './alternative-engine.js';
import { recommendUpgrade } from './upgrade-advisor.js';

export interface IntelligenceClients {
  http: ResilientHttpClient;
  npm: NpmRegistryClient;
  osv: OsvClient;
  github: GitHubClient;
  depsDev: DepsDevClient;
}

export function createIntelligenceClients(
  config: DepGuardConfig,
  repo?: DepGuardRepository,
  options?: { offline?: boolean; fetchImpl?: typeof fetch },
): IntelligenceClients {
  const http = new ResilientHttpClient({
    timeoutMs: config.scan.requestTimeoutMs,
    offline: options?.offline ?? false,
    fetchImpl: options?.fetchImpl,
  });
  return {
    http,
    npm: new NpmRegistryClient(http, repo, config.scan.cacheTtlMinutes),
    osv: new OsvClient(http, repo, Math.min(config.scan.cacheTtlMinutes, 60)),
    github: new GitHubClient(http, repo, config.scan.cacheTtlMinutes),
    depsDev: new DepsDevClient(http, repo, config.scan.cacheTtlMinutes * 2),
  };
}

function correlateReachability(
  dep: ExtractedDependency,
  usage: PackageUsageSummary | undefined,
  usageByPkg: Map<string, PackageUsageSummary>,
): { status: ReachabilityStatus; reason: string } {
  if (dep.isDirect) {
    if (!usage || !usage.isUsed) {
      return {
        status: 'unreachable-in-source',
        reason: 'Direct dependency has no AST imports or references in scanned files.',
      };
    }
    if (usage.usedOnlyInDevOrBuild) {
      return {
        status: 'dev-or-build-only',
        reason: 'Imported or invoked only in test, build-config, or CLI scripts.',
      };
    }
    return {
      status: 'reachable',
      reason: `Imported directly in ${usage.filesCount} runtime source file(s).`,
    };
  }

  // Transitive dependency: inspect top ancestor in shortestChain
  const rootParent = dep.shortestChain[1];
  if (rootParent) {
    const parentUsage = usageByPkg.get(rootParent);
    if (parentUsage && !parentUsage.isUsed) {
      return {
        status: 'unreachable-in-source',
        reason: `Transitive via ${rootParent}, which has no detected AST source imports.`,
      };
    }
    if (parentUsage?.usedOnlyInDevOrBuild) {
      return {
        status: 'dev-or-build-only',
        reason: `Transitive via dev/build dependency ${rootParent}.`,
      };
    }
  }

  return {
    status: 'potentially-reachable',
    reason: `Transitive dependency via chain ${dep.shortestChain.join(' -> ')}.`,
  };
}

export async function investigatePackages(params: {
  projectRoot: string;
  dependencies: ExtractedDependency[];
  graph: DependencyGraph;
  environment: ProjectEnvironmentProfile;
  usageByPkg: Map<string, PackageUsageSummary>;
  pmAdvisories: RawAuditAdvisory[];
  config: DepGuardConfig;
  clients: IntelligenceClients;
  aiEngine: AIReasoningEngine;
  onProgress?: (info: { completed: number; total: number; currentPackage: string }) => void;
}): Promise<AuditedPackageRecord[]> {
  const {
    projectRoot,
    dependencies,
    graph,
    environment,
    usageByPkg,
    pmAdvisories,
    config,
    clients,
    aiEngine,
    onProgress,
  } = params;

  // 1. Batch OSV lookup for all packages with concrete resolved versions
  const osvTargets = dependencies
    .map((d) => ({
      name: d.name,
      version: d.resolvedVersion ?? d.installedVersion ?? '',
    }))
    .filter((t) => Boolean(t.version));

  const osvMap: Map<string, OsvRawVulnerability[]> =
    await clients.osv.queryBatch(osvTargets);

  let completed = 0;
  const total = dependencies.length;

  return runWithConcurrency(
    dependencies,
    config.scan.concurrency,
    async (dep) => {
      const version = dep.resolvedVersion ?? dep.installedVersion;
      const isNonRegistrySource =
        dep.installationSource === 'workspace' ||
        dep.installationSource === 'file' ||
        dep.installationSource === 'git' ||
        dep.installationSource === 'url';

      const identity: import('../types/intelligence.js').PackageIdentity = isNonRegistrySource
        ? {
            name: dep.name,
            description: `Non-registry (${dep.installationSource}) package`,
            officialWebsite: null,
            npmRegistryUrl: `https://www.npmjs.com/package/${dep.name}`,
            githubRepositoryUrl: null,
            currentVersion: version,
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
            hasProvenance: false,
            lifecycleScripts: [],
            enginesNode: null,
            availableVersions: [],
            deprecatedMessageByVersion: {},
          }
        : await clients.npm.fetchPackageIdentity(dep.name, version, {
            includeDownloads: dep.isDirect,
          });

      const ghOwnerRepo = extractGitHubOwnerRepo(identity.githubRepositoryUrl);
      const shouldFetchGhAdvisories =
        !isNonRegistrySource &&
        (dep.isDirect || Boolean(process.env.GITHUB_TOKEN || process.env.GH_TOKEN));
      const [github, depsDev, ghAdvisories] = await Promise.all([
        !isNonRegistrySource && ghOwnerRepo
          ? clients.github.fetchRepositoryMetadata(ghOwnerRepo.owner, ghOwnerRepo.repo)
          : Promise.resolve(null),
        !isNonRegistrySource && dep.isDirect
          ? clients.depsDev.fetchPackageInfo(dep.name, version)
          : Promise.resolve(null),
        shouldFetchGhAdvisories
          ? clients.github.fetchGlobalNpmAdvisories(dep.name)
          : Promise.resolve([]),
      ]);

      const usage = usageByPkg.get(dep.name) ?? {
        packageName: dep.name,
        isUsed: false,
        usedOnlyInDevOrBuild: dep.dependencyType === 'devDependencies',
        potentiallyUnused: dep.isDirect,
        unusedCheckNotes: '',
        totalUsageCount: 0,
        importedSymbols: [],
        apiUsages: [],
        filesCount: 0,
        locations: [],
        executionRoles: [],
      };

      const reachability = correlateReachability(dep, usage, usageByPkg);
      const osvVulns = version ? osvMap.get(`${dep.name}@${version}`) ?? [] : [];

      const security = analyzePackageSecurity({
        dependency: dep,
        identity,
        osvVulns,
        pmAdvisories,
        ghAdvisories,
        reachability,
        includeInformational: config.security.includeInformational,
      });

      const maintenance = analyzeMaintenance({
        identity,
        github,
        environment,
        openVulnsCount: security.vulnerabilities.length,
      });

      const deprecation = analyzeDeprecation({
        identity,
        github,
        installedVersion: version,
      });

      const pkgPeerConflicts = graph.peerConflicts.filter(
        (c) => c.consumerName === dep.name || c.peerName === dep.name,
      );

      const healthScore = computePackageHealthScore({
        dependency: dep,
        identity,
        security,
        maintenance,
        deprecation,
        github,
        depsDev,
        peerConflictsCount: pkgPeerConflicts.length,
      });

      const alternatives = discoverAlternatives({
        packageName: dep.name,
        identity,
        security,
        maintenance,
        deprecation,
        environment,
      });

      const upgrade = recommendUpgrade({
        dependency: dep,
        identity,
        security,
        maintenance,
        deprecation,
        github,
        environment,
        usage,
        peerConflicts: graph.peerConflicts,
        hasAlternativeAvailable: alternatives.length > 0,
      });

      const isFlaggedOrDirect =
        dep.isDirect ||
        security.vulnerabilities.length > 0 ||
        deprecation.isDeprecated ||
        maintenance.status === 'Archived' ||
        maintenance.status === 'Unmaintained' ||
        upgrade.requiresCodeChanges;

      const functionalProfile = await aiEngine.buildFunctionalProfile({
        dependency: dep,
        identity,
        usage,
        useExternalAi: isFlaggedOrDirect,
      });

      const migrationPlan = await aiEngine.buildMigrationPlan({
        projectRoot,
        dependency: dep,
        upgrade,
        alternatives,
        usage,
        security,
        maintenance,
        deprecation,
        github,
      });

      const securitySeverity = security.highestSeverity;
      let nonSecurityFinding: NonSecurityFindingKind = 'None';
      if (deprecation.isDeprecated) nonSecurityFinding = 'Deprecated';
      else if (
        maintenance.status === 'Archived' ||
        maintenance.status === 'Unmaintained'
      ) {
        nonSecurityFinding = 'Unmaintained';
      } else if (pkgPeerConflicts.length > 0) {
        nonSecurityFinding = 'PeerConflict';
      } else if (
        upgrade.decision !== 'No upgrade required' &&
        upgrade.recommendedTargetVersion !== upgrade.installedVersion
      ) {
        nonSecurityFinding = 'Outdated';
      } else if (dep.isDirect && usage.potentiallyUnused) {
        nonSecurityFinding = 'UnusedCandidate';
      }

      // Bucket strictly keeps security severity separate from non-security maintenance!
      let findingBucket: AuditedPackageRecord['findingBucket'] = 'Healthy';
      if (
        securitySeverity === 'Critical' ||
        securitySeverity === 'High' ||
        securitySeverity === 'Medium' ||
        securitySeverity === 'Low'
      ) {
        findingBucket = securitySeverity;
      } else if (nonSecurityFinding !== 'None') {
        findingBucket = 'NonSecurity';
      }

      const isUpgradeEligible =
        dep.isDirect &&
        (upgrade.decision === 'Upgrade recommended' ||
          upgrade.decision === 'Upgrade available without code changes' ||
          upgrade.decision === 'Upgrade available with code changes' ||
          (upgrade.decision === 'Alternative recommended' &&
            alternatives.length > 0 &&
            (Boolean(migrationPlan?.patches.length) || !usage.isUsed)));

      const evidenceSources = [
        identity.latestVersion ? 'npm Registry' : null,
        osvVulns.length > 0 ? 'OSV.dev' : null,
        ghAdvisories.length > 0 ? 'GitHub Advisory' : null,
        github ? 'GitHub API' : null,
        depsDev ? 'deps.dev' : null,
        usage.isUsed ? 'TypeScript AST' : null,
      ].filter((x): x is string => Boolean(x));

      completed++;
      onProgress?.({ completed, total, currentPackage: dep.name });

      return {
        dependency: dep,
        identity,
        functionalProfile,
        maintenance,
        deprecation,
        security,
        healthScore,
        usage,
        upgrade,
        alternatives,
        migrationPlan,
        github,
        securitySeverity,
        nonSecurityFinding,
        isUpgradeEligible,
        findingBucket,
        evidenceSources,
      } satisfies AuditedPackageRecord;
    },
  );
}
