import semver from 'semver';
import type { ExtractedDependency } from '../types/dependency.js';
import type {
  DeprecationAnalysis,
  DepsDevPackageInfo,
  GitHubRepoMetadata,
  HealthDimensionScore,
  MaintenanceAnalysis,
  PackageHealthScore,
  PackageIdentity,
  SecurityAnalysis,
} from '../types/intelligence.js';

function scoreVersionFreshness(
  installed: string | null,
  latest: string | null,
): { score: number | 'Unknown'; rationale: string } {
  if (!installed || !latest || !semver.valid(installed) || !semver.valid(latest)) {
    return {
      score: 'Unknown',
      rationale: 'Installed or latest SemVer version is unavailable.',
    };
  }
  if (semver.gte(installed, latest)) {
    return { score: 100, rationale: `Up to date (${installed}).` };
  }
  const diff = semver.diff(installed, latest);
  const majorGap = Math.max(0, semver.major(latest) - semver.major(installed));
  if (diff === 'patch' || diff === 'prepatch') {
    return { score: 90, rationale: `Only patch behind (${installed} -> ${latest}).` };
  }
  if (diff === 'minor' || diff === 'preminor') {
    return { score: 75, rationale: `Minor version behind (${installed} -> ${latest}).` };
  }
  const penalty = Math.min(60, majorGap * 20);
  return {
    score: Math.max(15, 70 - penalty),
    rationale: `${majorGap} major version(s) behind (${installed} -> ${latest}).`,
  };
}

export function computePackageHealthScore(params: {
  dependency: ExtractedDependency;
  identity: PackageIdentity;
  security: SecurityAnalysis;
  maintenance: MaintenanceAnalysis;
  deprecation: DeprecationAnalysis;
  github: GitHubRepoMetadata | null;
  depsDev: DepsDevPackageInfo | null;
  peerConflictsCount: number;
}): PackageHealthScore {
  const {
    dependency,
    identity,
    security,
    maintenance,
    deprecation,
    github,
    depsDev,
    peerConflictsCount,
  } = params;

  const dimensions: HealthDimensionScore[] = [];

  // 1. Security posture (still kept separate from CVE severity alerts!)
  let secScore: number | 'Unknown' = 'Unknown';
  if (
    security.vulnerabilities.length > 0 ||
    identity.latestVersion !== null ||
    security.supplyChainWarnings.length > 0
  ) {
    let s = 100;
    s -= security.vulnerabilityCounts.Critical * 50;
    s -= security.vulnerabilityCounts.High * 30;
    s -= security.vulnerabilityCounts.Medium * 15;
    s -= security.vulnerabilityCounts.Low * 5;
    s -= security.supplyChainWarnings.length * 10;
    secScore = Math.max(0, Math.min(100, s));
  }
  dimensions.push({
    name: 'Security',
    score: secScore,
    weight: 0.2,
    rationale: security.safetyDisclaimer,
  });

  // 2. Maintenance
  const maintMap: Record<MaintenanceAnalysis['status'], number | 'Unknown'> = {
    'Actively maintained': 95,
    Maintained: 78,
    'Low activity': 45,
    Unmaintained: 15,
    Archived: 5,
    Unknown: 'Unknown',
  };
  const maintScore = maintMap[maintenance.status];
  dimensions.push({
    name: 'Maintenance',
    score: maintScore,
    weight: 0.18,
    rationale: maintenance.rationale,
  });

  // 3. Deprecation
  const depScore =
    deprecation.scope === 'none'
      ? identity.latestVersion === null && github === null
        ? 'Unknown'
        : 100
      : deprecation.scope === 'discouraged'
        ? 55
        : deprecation.scope === 'api-deprecated'
          ? 45
          : deprecation.scope === 'version-deprecated'
            ? 30
            : 0;
  dimensions.push({
    name: 'Deprecation',
    score: depScore,
    weight: 0.12,
    rationale: deprecation.isDeprecated
      ? `Deprecated (${deprecation.scope}): ${deprecation.npmDeprecationMessage ?? deprecation.repoNotice ?? 'see notice'}`
      : 'No deprecation notice detected.',
  });

  // 4. Version freshness
  const freshness = scoreVersionFreshness(
    dependency.resolvedVersion ?? dependency.installedVersion,
    identity.latestStableVersion ?? identity.latestVersion,
  );
  dimensions.push({
    name: 'Version freshness',
    score: freshness.score,
    weight: 0.1,
    rationale: freshness.rationale,
  });

  // 5. Compatibility
  let compatScore: number | 'Unknown' = 'Unknown';
  if (
    maintenance.nodeCompatibilityStatus !== 'unknown' ||
    peerConflictsCount > 0 ||
    identity.latestVersion !== null
  ) {
    let c = 100;
    if (maintenance.nodeCompatibilityStatus === 'incompatible') c -= 45;
    c -= Math.min(60, peerConflictsCount * 25);
    if (identity.hasNativeDependencies) c -= 10;
    compatScore = Math.max(0, c);
  }
  dimensions.push({
    name: 'Compatibility',
    score: compatScore,
    weight: 0.1,
    rationale:
      peerConflictsCount > 0
        ? `${peerConflictsCount} peer dependency conflict(s); Node compat=${maintenance.nodeCompatibilityStatus}.`
        : `Node compatibility=${maintenance.nodeCompatibilityStatus}; 0 peer conflicts.`,
  });

  // 6. Ecosystem adoption
  const adoptScore: number | 'Unknown' =
    identity.weeklyDownloads === null
      ? 'Unknown'
      : identity.weeklyDownloads >= 1_000_000
        ? 98
        : identity.weeklyDownloads >= 100_000
          ? 85
          : identity.weeklyDownloads >= 10_000
            ? 68
            : identity.weeklyDownloads >= 1_000
              ? 48
              : 25;
  dimensions.push({
    name: 'Ecosystem adoption',
    score: adoptScore,
    weight: 0.08,
    rationale:
      identity.weeklyDownloads !== null
        ? `${identity.weeklyDownloads.toLocaleString()} weekly npm downloads.`
        : 'Download statistics unavailable.',
  });

  // 7. License risk
  const licMap = { low: 100, medium: 65, high: 20, unknown: 'Unknown' as const };
  const licScore = licMap[security.licenseRisk];
  dimensions.push({
    name: 'License risk',
    score: licScore,
    weight: 0.06,
    rationale: identity.license
      ? `License: ${identity.license} (risk=${security.licenseRisk}).`
      : 'License metadata unavailable.',
  });

  // 8. Documentation quality
  const docMap = { good: 95, basic: 70, missing: 30, unknown: 'Unknown' as const };
  dimensions.push({
    name: 'Documentation quality',
    score: docMap[maintenance.documentationQuality],
    weight: 0.05,
    rationale: `Documentation status: ${maintenance.documentationQuality}.`,
  });

  // 9. Repository health
  let repoScore: number | 'Unknown' = 'Unknown';
  if (github || depsDev?.openSsfScorecard !== null) {
    let r = 70;
    if (github?.archived) r = 5;
    else if (github) {
      r = Math.min(
        100,
        55 + (github.recentReleasesCount > 0 ? 20 : 0) + (github.stars > 500 ? 15 : 5),
      );
    }
    if (depsDev && depsDev.openSsfScorecard !== null) {
      r = Math.round((r + depsDev.openSsfScorecard * 10) / 2);
    }
    repoScore = r;
  }
  dimensions.push({
    name: 'Repository health',
    score: repoScore,
    weight: 0.06,
    rationale: github
      ? `GitHub ${github.owner}/${github.repo}: ${github.stars} stars, archived=${github.archived}${depsDev?.openSsfScorecard !== null && depsDev?.openSsfScorecard !== undefined ? `, OpenSSF Scorecard=${depsDev.openSsfScorecard}/10` : ''}.`
      : 'Repository metadata unavailable.',
  });

  // 10. Dependency stability
  const stabScore: number | 'Unknown' =
    dependency.missingFromLockfile
      ? 35
      : dependency.isGitOrUrl
        ? 45
        : dependency.installedOnDisk
          ? 90
          : 'Unknown';
  dimensions.push({
    name: 'Dependency stability',
    score: stabScore,
    weight: 0.05,
    rationale: `Source=${dependency.installationSource}, locked=${!dependency.missingFromLockfile}, onDisk=${dependency.installedOnDisk}.`,
  });

  let weightedSum = 0;
  let knownWeight = 0;
  let unknownCount = 0;

  for (const dim of dimensions) {
    if (dim.score === 'Unknown') {
      unknownCount++;
    } else {
      weightedSum += dim.score * dim.weight;
      knownWeight += dim.weight;
    }
  }

  // Require at least 40% known dimension weight to avoid misleading overall score
  const overallHealthScore: number | 'Unknown' =
    knownWeight >= 0.4 ? Math.round(weightedSum / knownWeight) : 'Unknown';

  // Upgrade readiness combines compatibility, freshness, deprecation, and security availability
  const readinessInputs = [compatScore, freshness.score, depScore].filter(
    (x): x is number => typeof x === 'number',
  );
  const upgradeReadinessScore: number | 'Unknown' =
    readinessInputs.length >= 2
      ? Math.round(
          readinessInputs.reduce((acc, v) => acc + v, 0) / readinessInputs.length,
        )
      : 'Unknown';

  return {
    overallHealthScore,
    securityScore: secScore,
    maintenanceScore: maintScore,
    compatibilityScore: compatScore,
    upgradeReadinessScore,
    dimensions,
    unknownDimensionsCount: unknownCount,
    formulaSummary:
      'Weighted average across known dimensions only (missing dimensions remain Unknown and are never scored as healthy). Vulnerability severity remains tracked independently from maintenance health.',
  };
}
