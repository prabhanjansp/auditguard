import semver from 'semver';
import type {
  MigrationComplexity,
  UpgradeDecision,
  UpgradeType,
} from '../types/common.js';
import type {
  ExtractedDependency,
  PeerDependencyConflict,
  ProjectEnvironmentProfile,
} from '../types/dependency.js';
import type {
  DeprecationAnalysis,
  GitHubRepoMetadata,
  MaintenanceAnalysis,
  PackageIdentity,
  SecurityAnalysis,
} from '../types/intelligence.js';
import type {
  UpgradeCompatibilityCheck,
  UpgradeRecommendation,
} from '../types/upgrade.js';
import type { PackageUsageSummary } from '../types/usage.js';

function checkFrameworkCompat(
  frameworkRange: string | null,
  requiredPeerRange: string | undefined,
): boolean | 'Unknown' {
  if (!frameworkRange || !requiredPeerRange) return 'Unknown';
  const minVer = semver.minVersion(frameworkRange);
  if (!minVer) return 'Unknown';
  return semver.satisfies(minVer.version, requiredPeerRange, {
    includePrerelease: true,
  });
}

function extractBreakingChangeNotes(
  github: GitHubRepoMetadata | null,
  installedVersion: string | null,
  targetVersion: string | null,
): { breakingChanges: string[]; knownRegressions: string[] } {
  const breakingChanges: string[] = [];
  const knownRegressions: string[] = [];

  if (
    installedVersion &&
    targetVersion &&
    semver.valid(installedVersion) &&
    semver.valid(targetVersion) &&
    semver.major(targetVersion) > semver.major(installedVersion)
  ) {
    breakingChanges.push(
      `Major SemVer jump (${semver.major(installedVersion)}.x -> ${semver.major(targetVersion)}.x) may introduce breaking API, Node engine, or ESM/CJS changes.`,
    );
  }

  for (const rel of github?.releaseNotesSummary ?? []) {
    const lines = rel.body.split(/\r?\n/);
    for (const line of lines) {
      const trimmed = line.trim();
      if (/breaking\s*change|breaking:|removed\s+|dropped\s+support|migration/i.test(trimmed)) {
        breakingChanges.push(`[${rel.tag}] ${trimmed.slice(0, 180)}`);
      } else if (/regression|known\s*issue|reverted/i.test(trimmed)) {
        knownRegressions.push(`[${rel.tag}] ${trimmed.slice(0, 180)}`);
      }
    }
  }

  return {
    breakingChanges: breakingChanges.slice(0, 8),
    knownRegressions: knownRegressions.slice(0, 5),
  };
}

export function recommendUpgrade(params: {
  dependency: ExtractedDependency;
  identity: PackageIdentity;
  security: SecurityAnalysis;
  maintenance: MaintenanceAnalysis;
  deprecation: DeprecationAnalysis;
  github: GitHubRepoMetadata | null;
  environment: ProjectEnvironmentProfile;
  usage: PackageUsageSummary | undefined;
  peerConflicts: PeerDependencyConflict[];
  hasAlternativeAvailable?: boolean;
}): UpgradeRecommendation {
  const {
    dependency,
    identity,
    security,
    maintenance,
    deprecation,
    github,
    environment,
    usage,
    peerConflicts,
    hasAlternativeAvailable = false,
  } = params;

  const installed = dependency.resolvedVersion ?? dependency.installedVersion;
  const latest = identity.latestStableVersion ?? identity.latestVersion;

  const stableVersions = identity.availableVersions.filter(
    (v) => semver.valid(v) && !semver.prerelease(v),
  );

  // Determine latest compatible within declared range AND patched versions when CVEs exist
  let latestCompatible: string | null = null;
  if (stableVersions.length > 0 && dependency.declaredRange && semver.validRange(dependency.declaredRange)) {
    latestCompatible =
      semver.maxSatisfying(stableVersions, dependency.declaredRange) ?? null;
  } else if (installed && stableVersions.length > 0 && semver.valid(installed)) {
    latestCompatible =
      semver.maxSatisfying(stableVersions, `^${installed}`) ?? latest;
  } else {
    latestCompatible = latest;
  }

  // Check compatibility metadata
  const pkgPeers = dependency.peerDependencies;
  const notes: string[] = [];
  const nodeTarget =
    semver.coerce(environment.nodeEngineRange ?? process.versions.node)?.version ?? null;
  const nodeCompatible: boolean | 'Unknown' =
    identity.enginesNode && nodeTarget
      ? semver.satisfies(nodeTarget, identity.enginesNode)
      : 'Unknown';
  if (nodeCompatible === false) {
    notes.push(
      `Project Node engine (${environment.nodeEngineRange ?? nodeTarget}) does not satisfy package engines.node (${identity.enginesNode}).`,
    );
  }

  const reactCompat = checkFrameworkCompat(environment.reactVersionRange, pkgPeers.react);
  const rnCompat = checkFrameworkCompat(
    environment.reactNativeVersionRange,
    pkgPeers['react-native'],
  );
  const viteCompat = checkFrameworkCompat(environment.viteVersionRange, pkgPeers.vite);
  const nextCompat = checkFrameworkCompat(environment.nextVersionRange, pkgPeers.next);
  const tsCompat = checkFrameworkCompat(
    environment.typescriptVersionRange,
    pkgPeers.typescript,
  );

  const relevantPeerConflicts = peerConflicts.filter(
    (c) => c.consumerName === dependency.name || c.peerName === dependency.name,
  );
  for (const c of relevantPeerConflicts) {
    notes.push(
      `Peer conflict: ${c.consumerName}@${c.consumerVersion} requires ${c.peerName} ${c.requiredRange} (installed: ${c.installedVersion ?? 'missing'}).`,
    );
  }

  const compatibility: UpgradeCompatibilityCheck = {
    reactCompatible: reactCompat,
    reactNativeCompatible: rnCompat,
    viteCompatible: viteCompat,
    nextCompatible: nextCompat,
    typescriptCompatible: tsCompat,
    nodeCompatible,
    peerConstraintsSatisfied:
      relevantPeerConflicts.length === 0 ? true : false,
    notes,
  };

  // Determine patched security minimum version if needed
  const requiredSecurityPatch = security.vulnerabilities
    .map((v) => v.patchedVersion)
    .filter((v): v is string => Boolean(v && semver.valid(v)))
    .sort(semver.compare)
    .pop() ?? null;

  // Choose recommendedTargetVersion carefully (never blindly assume latest == best):
  // 1) If a newer compatible version exists inside declaredRange, prefer it unless security requires higher.
  // 2) If already at the top of declaredRange and a newer latest exists, evaluate latest as the candidate upgrade.
  let recommendedTarget: string | null =
    latestCompatible &&
    installed &&
    semver.valid(installed) &&
    semver.valid(latestCompatible) &&
    semver.gt(latestCompatible, installed)
      ? latestCompatible
      : latest ?? latestCompatible;

  if (requiredSecurityPatch && installed && semver.valid(installed)) {
    // Prefer minimal patched version if latestCompatible fixes it, else latest
    if (latestCompatible && semver.gte(latestCompatible, requiredSecurityPatch)) {
      recommendedTarget = latestCompatible;
    } else if (latest && semver.gte(latest, requiredSecurityPatch)) {
      recommendedTarget = latest;
    } else {
      recommendedTarget = requiredSecurityPatch;
    }
  }

  const intermediateVersions =
    installed && recommendedTarget && semver.valid(installed) && semver.valid(recommendedTarget)
      ? stableVersions.filter(
          (v) => semver.gt(v, installed) && semver.lte(v, recommendedTarget!),
        )
      : [];

  const isOutdated = Boolean(
    installed &&
      recommendedTarget &&
      semver.valid(installed) &&
      semver.valid(recommendedTarget) &&
      semver.gt(recommendedTarget, installed),
  );

  const isMajorUpgrade = Boolean(
    installed &&
      recommendedTarget &&
      semver.valid(installed) &&
      semver.valid(recommendedTarget) &&
      semver.major(recommendedTarget) > semver.major(installed),
  );

  const { breakingChanges, knownRegressions } = extractBreakingChangeNotes(
    github,
    installed,
    recommendedTarget,
  );

  // Classify UpgradeType
  let upgradeType: UpgradeType = 'No safe upgrade available';
  if (!isOutdated && security.vulnerabilities.length === 0) {
    upgradeType = 'Patch'; // up to date
  } else if (
    security.vulnerabilities.length > 0 &&
    !requiredSecurityPatch &&
    !isOutdated
  ) {
    upgradeType = 'No safe upgrade available';
  } else if (
    security.vulnerabilities.length > 0 &&
    installed &&
    recommendedTarget &&
    semver.valid(installed) &&
    semver.valid(recommendedTarget)
  ) {
    const diff = semver.diff(installed, recommendedTarget);
    upgradeType =
      diff === 'major' || diff === 'premajor' ? 'Major' : 'Security patch';
  } else if (installed && recommendedTarget && semver.valid(installed) && semver.valid(recommendedTarget)) {
    const diff = semver.diff(installed, recommendedTarget);
    if (diff === 'patch' || diff === 'prepatch') upgradeType = 'Patch';
    else if (diff === 'minor' || diff === 'preminor') upgradeType = 'Minor';
    else upgradeType = 'Major';
  }

  // Classify UpgradeDecision (exact 7 values)
  let decision: UpgradeDecision = 'No upgrade required';
  let decisionReason = 'Installed version matches recommended compatible release.';
  let requiresCodeChanges = false;
  let complexity: MigrationComplexity = 'Trivial';

  const hasCompatibilityBlocker =
    nodeCompatible === false ||
    reactCompat === false ||
    viteCompat === false ||
    nextCompat === false ||
    tsCompat === false;

  if (
    deprecation.scope === 'entire-package-deprecated' ||
    maintenance.status === 'Archived' ||
    (maintenance.status === 'Unmaintained' && hasAlternativeAvailable)
  ) {
    if (hasAlternativeAvailable || deprecation.replacementHints.length > 0) {
      decision = 'Alternative recommended';
      decisionReason = `Package is ${deprecation.isDeprecated ? 'deprecated' : maintenance.status.toLowerCase()}; migrating to a maintained alternative is recommended.`;
      requiresCodeChanges = Boolean(usage?.isUsed);
      complexity = usage?.isUsed ? 'Medium' : 'Low';
    } else {
      decision = 'Manual investigation required';
      decisionReason = `Package is ${deprecation.isDeprecated ? 'deprecated' : maintenance.status.toLowerCase()} with no automated replacement identified.`;
      complexity = 'High';
    }
  } else if (dependency.isGitOrUrl) {
    decision = 'Manual investigation required';
    decisionReason = `Dependency uses a non-registry ${dependency.installationSource} source (${dependency.declaredRange}); inspect pin/commit manually.`;
    complexity = 'Medium';
  } else if (security.vulnerabilities.length > 0 && !requiredSecurityPatch && !isOutdated) {
    decision = hasAlternativeAvailable
      ? 'Alternative recommended'
      : 'Upgrade blocked';
    decisionReason =
      'Known vulnerability has no patched version published for this package.';
    complexity = 'High';
  } else if (hasCompatibilityBlocker && isOutdated) {
    decision = 'Upgrade blocked';
    decisionReason = `Compatible upgrade is blocked by environment constraints: ${notes.join(' ')}`;
    complexity = 'High';
  } else if (isOutdated) {
    if (isMajorUpgrade || breakingChanges.length > 0) {
      if (usage?.isUsed) {
        decision = 'Upgrade available with code changes';
        decisionReason = `Upgrading ${installed} -> ${recommendedTarget} crosses a major version or has breaking changes affecting ${usage.filesCount} source file(s).`;
        requiresCodeChanges = true;
        complexity = usage.filesCount > 5 ? 'High' : 'Medium';
      } else {
        decision = 'Upgrade recommended';
        decisionReason = `Major/breaking update ${installed} -> ${recommendedTarget} available; no direct source usage detected, validate dependency tree and tests.`;
        complexity = 'Low';
      }
    } else if (security.vulnerabilities.length > 0) {
      decision = 'Upgrade recommended';
      decisionReason = `Security upgrade ${installed} -> ${recommendedTarget} remediates ${security.vulnerabilities.length} advisory(ies) without breaking major version changes.`;
      complexity = 'Trivial';
    } else {
      decision = 'Upgrade available without code changes';
      decisionReason = `Compatible ${upgradeType.toLowerCase()} update ${installed} -> ${recommendedTarget} available.`;
      complexity = 'Trivial';
    }
  } else if (relevantPeerConflicts.length > 0) {
    decision = 'Manual investigation required';
    decisionReason = `Version is current, but peer dependency conflicts exist: ${notes.join(' ')}`;
    complexity = 'Medium';
  } else if (!latest) {
    decision = 'Manual investigation required';
    decisionReason = 'Registry metadata unavailable (offline or private package).';
    complexity = 'Unknown';
  }

  const migrationInstructions: string[] = [];
  if (decision === 'Upgrade recommended' || decision === 'Upgrade available without code changes') {
    migrationInstructions.push(
      `Update ${dependency.name} from ${installed ?? 'current'} to ${recommendedTarget ?? 'latest'} via ${dependency.dependencyType}.`,
      'Verify lockfile consistency and run project tests.',
    );
  } else if (decision === 'Upgrade available with code changes') {
    migrationInstructions.push(
      `Review breaking changes between ${installed} and ${recommendedTarget}.`,
      `Inspect ${usage?.filesCount ?? 0} affected source file(s) and apply verified AST code patches.`,
      'Run TypeScript typecheck, ESLint, unit tests, and production build.',
    );
  } else if (decision === 'Alternative recommended') {
    migrationInstructions.push(
      `Evaluate recommended replacement package(s)${deprecation.replacementHints.length ? `: ${deprecation.replacementHints.join(', ')}` : ''}.`,
      'Apply package migration adapter or manual API refactor, uninstall old package, and validate.',
    );
  }

  return {
    packageName: dependency.name,
    installedVersion: installed,
    latestVersion: latest,
    latestCompatibleVersion: latestCompatible,
    recommendedTargetVersion: recommendedTarget,
    intermediateVersions: intermediateVersions.slice(0, 12),
    isPrereleaseTarget: Boolean(
      recommendedTarget && semver.prerelease(recommendedTarget),
    ),
    upgradeType,
    decision,
    decisionReason,
    breakingChanges,
    knownRegressions,
    migrationInstructions,
    complexity,
    compatibility,
    requiresCodeChanges,
  };
}
