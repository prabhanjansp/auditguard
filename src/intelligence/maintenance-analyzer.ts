import semver from 'semver';
import type { MaintenanceStatus } from '../types/common.js';
import type { ProjectEnvironmentProfile } from '../types/dependency.js';
import type {
  GitHubRepoMetadata,
  MaintenanceAnalysis,
  PackageIdentity,
} from '../types/intelligence.js';

function monthsSince(isoDate: string | null): number | null {
  if (!isoDate) return null;
  const ms = Date.parse(isoDate);
  if (Number.isNaN(ms)) return null;
  return Math.max(0, (Date.now() - ms) / (1000 * 60 * 60 * 24 * 30.4375));
}

function detectEolNotice(readmeExcerpt: string | null): string | null {
  if (!readmeExcerpt) return null;
  const match = readmeExcerpt.match(
    /(?:^|\n)([^\n]*(?:end[- ]of[- ]life|no longer maintained|unmaintained|deprecated in favou?r of|archived repository)[^\n]*)/i,
  );
  return match ? match[1]!.trim() : null;
}

export function analyzeMaintenance(params: {
  identity: PackageIdentity;
  github: GitHubRepoMetadata | null;
  environment: ProjectEnvironmentProfile;
  openVulnsCount: number;
  nowNodeVersion?: string;
}): MaintenanceAnalysis {
  const { identity, github, environment, openVulnsCount } = params;
  const signalsUsed: string[] = [];

  const lastRelease =
    identity.latestReleaseDate ?? github?.latestReleaseDate ?? null;
  const lastCommit = github?.pushedAt ?? null;
  const releaseAgeMonths = monthsSince(lastRelease);
  const commitAgeMonths = monthsSince(lastCommit);
  const eolNotice = detectEolNotice(identity.readmeExcerpt);
  const archived = github?.archived ?? null;
  const maintainerCount = identity.maintainers.length || null;

  if (lastRelease) signalsUsed.push(`lastRelease=${lastRelease.slice(0, 10)}`);
  if (lastCommit) signalsUsed.push(`lastCommit=${lastCommit.slice(0, 10)}`);
  if (github) {
    signalsUsed.push(`releases12m=${github.recentReleasesCount}`);
    signalsUsed.push(`openIssues=${github.openIssuesCount}`);
    if (github.archived) signalsUsed.push('repoArchived=true');
  }
  if (identity.weeklyDownloads !== null) {
    signalsUsed.push(`weeklyDownloads=${identity.weeklyDownloads}`);
  }
  if (maintainerCount !== null) {
    signalsUsed.push(`maintainers=${maintainerCount}`);
  }

  let nodeCompat: MaintenanceAnalysis['nodeCompatibilityStatus'] = 'unknown';
  const targetNode =
    semver.coerce(environment.nodeEngineRange ?? params.nowNodeVersion ?? process.versions.node)?.version ??
    null;
  if (identity.enginesNode && targetNode) {
    nodeCompat = semver.satisfies(targetNode, identity.enginesNode)
      ? 'compatible'
      : 'incompatible';
    signalsUsed.push(`enginesNode=${identity.enginesNode} (${nodeCompat})`);
  }

  const adoptionLevel: MaintenanceAnalysis['adoptionLevel'] =
    identity.weeklyDownloads === null
      ? 'unknown'
      : identity.weeklyDownloads >= 100_000
        ? 'high'
        : identity.weeklyDownloads >= 5_000
          ? 'moderate'
          : 'low';

  const documentationQuality: MaintenanceAnalysis['documentationQuality'] =
    identity.readmeExcerpt && identity.readmeExcerpt.length > 300
      ? 'good'
      : identity.documentationAvailable
        ? 'basic'
        : identity.latestVersion === null && github === null
          ? 'unknown'
          : 'missing';

  // Multi-signal status determination (never based on last commit date alone!)
  let status: MaintenanceStatus = 'Unknown';
  let rationale = '';

  if (archived === true || github?.disabled === true) {
    status = 'Archived';
    rationale = 'GitHub repository is explicitly marked archived or disabled.';
  } else if (eolNotice) {
    status = 'Unmaintained';
    rationale = `End-of-life or unmaintained notice found in documentation: "${eolNotice}".`;
  } else if (
    releaseAgeMonths === null &&
    commitAgeMonths === null &&
    identity.weeklyDownloads === null
  ) {
    status = 'Unknown';
    rationale =
      'Insufficient registry and repository telemetry (offline or missing metadata).';
  } else {
    // Weighted multi-signal scoring (not commit-date-only)
    let activityPoints = 0;
    let maxPoints = 0;

    if (releaseAgeMonths !== null) {
      maxPoints += 30;
      if (releaseAgeMonths <= 6) activityPoints += 30;
      else if (releaseAgeMonths <= 12) activityPoints += 22;
      else if (releaseAgeMonths <= 24) activityPoints += 12;
    }

    if (commitAgeMonths !== null) {
      maxPoints += 25;
      if (commitAgeMonths <= 3) activityPoints += 25;
      else if (commitAgeMonths <= 12) activityPoints += 18;
      else if (commitAgeMonths <= 24) activityPoints += 8;
    }

    if (github) {
      maxPoints += 20;
      if (github.recentReleasesCount >= 3) activityPoints += 20;
      else if (github.recentReleasesCount >= 1) activityPoints += 12;
    }

    if (maintainerCount !== null) {
      maxPoints += 10;
      activityPoints += maintainerCount >= 2 ? 10 : 5;
    }

    if (adoptionLevel !== 'unknown') {
      maxPoints += 15;
      activityPoints += adoptionLevel === 'high' ? 15 : adoptionLevel === 'moderate' ? 10 : 3;
    }

    // Penalize unaddressed security advisories without recent releases
    if (openVulnsCount > 0 && (releaseAgeMonths === null || releaseAgeMonths > 18)) {
      activityPoints = Math.max(0, activityPoints - 15);
    }

    const ratio = maxPoints > 0 ? activityPoints / maxPoints : 0;
    if (ratio >= 0.72) {
      status = 'Actively maintained';
      rationale = `Strong multi-signal activity (${Math.round(ratio * 100)}% weighted index across releases, repository activity, maintainers, and adoption).`;
    } else if (ratio >= 0.48) {
      status = 'Maintained';
      rationale = `Steady maintenance signals (${Math.round(ratio * 100)}% weighted index).`;
    } else if (ratio >= 0.25) {
      status = 'Low activity';
      rationale = `Limited recent releases or repository activity (${Math.round(ratio * 100)}% weighted index).`;
    } else {
      status = 'Unmaintained';
      rationale = `Stale releases, low commit cadence, and weak maintenance signals (${Math.round(ratio * 100)}% weighted index).`;
    }
  }

  return {
    status,
    lastReleaseDate: lastRelease,
    lastCommitDate: lastCommit,
    releasesLast12Months: github?.recentReleasesCount ?? null,
    openIssuesCount: github?.openIssuesCount ?? null,
    maintainerCount,
    repositoryArchived: archived,
    eolAnnouncement: eolNotice,
    nodeCompatibilityStatus: nodeCompat,
    adoptionLevel,
    documentationQuality,
    signalsUsed,
    rationale,
  };
}
