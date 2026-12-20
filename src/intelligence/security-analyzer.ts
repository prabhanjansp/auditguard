import semver from 'semver';
import type { ReachabilityStatus, Severity } from '../types/common.js';
import type { ExtractedDependency } from '../types/dependency.js';
import type {
  PackageIdentity,
  SecurityAnalysis,
  VulnerabilityFinding,
} from '../types/intelligence.js';
import type { RawAuditAdvisory } from '../pm/types.js';
import type { OsvRawVulnerability } from './osv-client.js';

const SEVERITY_RANK: Record<Severity, number> = {
  Critical: 5,
  High: 4,
  Medium: 3,
  Low: 2,
  Informational: 1,
};

export function mapCvssScoreToSeverity(score: number): Severity {
  if (score >= 9.0) return 'Critical';
  if (score >= 7.0) return 'High';
  if (score >= 4.0) return 'Medium';
  if (score > 0.0) return 'Low';
  return 'Informational';
}

export function normalizeAuthoritativeSeverity(
  rawSeverity?: string | null,
  cvssScore?: number | null,
): Severity {
  if (typeof cvssScore === 'number' && Number.isFinite(cvssScore)) {
    return mapCvssScoreToSeverity(cvssScore);
  }
  const s = (rawSeverity ?? '').trim().toUpperCase();
  if (s === 'CRITICAL') return 'Critical';
  if (s === 'HIGH') return 'High';
  if (s === 'MODERATE' || s === 'MEDIUM') return 'Medium';
  if (s === 'LOW') return 'Low';
  return 'Informational';
}

/**
 * Parses numeric score from OSV severity entries when numeric or CVSS v3.1 vector.
 * Falls back to null if unable to derive deterministically.
 */
export function extractCvssInfo(
  severities?: Array<{ type?: string; score?: string }>,
): { score: number | null; vector: string | null; attackVector: string | null } {
  if (!severities || severities.length === 0) {
    return { score: null, vector: null, attackVector: null };
  }
  for (const item of severities) {
    const raw = item.score ?? '';
    const num = Number(raw);
    if (!Number.isNaN(num) && Number.isFinite(num) && num >= 0 && num <= 10) {
      return { score: num, vector: null, attackVector: null };
    }
    if (raw.startsWith('CVSS:3.')) {
      const avMatch = raw.match(/\/AV:([NALP])/);
      const avMap: Record<string, string> = {
        N: 'Network',
        A: 'Adjacent',
        L: 'Local',
        P: 'Physical',
      };
      const attackVector = avMatch ? avMap[avMatch[1]!] ?? null : null;
      return {
        score: estimateCvssV3BaseScore(raw),
        vector: raw,
        attackVector,
      };
    }
  }
  return { score: null, vector: null, attackVector: null };
}

/**
 * Deterministic CVSS v3.1 base-score calculator (FIRST.org specification)
 * so vector-only OSV entries still map accurately without AI guessing.
 */
export function estimateCvssV3BaseScore(vector: string): number | null {
  const parts: Record<string, string> = {};
  for (const seg of vector.split('/')) {
    const [k, v] = seg.split(':');
    if (k && v) parts[k] = v;
  }

  const avTable: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const acTable: Record<string, number> = { L: 0.77, H: 0.44 };
  const uiTable: Record<string, number> = { N: 0.85, R: 0.62 };
  const ciaTable: Record<string, number> = { H: 0.56, L: 0.22, N: 0.0 };

  const scopeChanged = parts.S === 'C';
  const prTable: Record<string, number> = scopeChanged
    ? { N: 0.85, L: 0.68, H: 0.5 }
    : { N: 0.85, L: 0.62, H: 0.27 };

  const av = avTable[parts.AV ?? ''];
  const ac = acTable[parts.AC ?? ''];
  const pr = prTable[parts.PR ?? ''];
  const ui = uiTable[parts.UI ?? ''];
  const c = ciaTable[parts.C ?? ''];
  const i = ciaTable[parts.I ?? ''];
  const a = ciaTable[parts.A ?? ''];

  if (
    av === undefined ||
    ac === undefined ||
    pr === undefined ||
    ui === undefined ||
    c === undefined ||
    i === undefined ||
    a === undefined
  ) {
    return null;
  }

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  if (iss <= 0) return 0;

  const impact = scopeChanged
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;

  const exploitability = 8.22 * av * ac * pr * ui;
  if (impact <= 0) return 0;

  const rawScore = scopeChanged
    ? Math.min(1.08 * (impact + exploitability), 10)
    : Math.min(impact + exploitability, 10);

  return Math.ceil(rawScore * 10) / 10;
}

function extractPatchedVersionFromOsv(
  vuln: OsvRawVulnerability,
  packageName: string,
): { affectedRange: string | null; patchedVersion: string | null } {
  const fixedVersions: string[] = [];
  const introducedVersions: string[] = [];

  for (const aff of vuln.affected ?? []) {
    if (aff.package?.name && aff.package.name !== packageName) continue;
    for (const range of aff.ranges ?? []) {
      for (const ev of range.events ?? []) {
        if (ev.introduced) introducedVersions.push(ev.introduced);
        if (ev.fixed) fixedVersions.push(ev.fixed);
      }
    }
  }

  const validFixed = fixedVersions
    .filter((v) => semver.valid(v))
    .sort(semver.compare);
  const patchedVersion = validFixed[0] ?? fixedVersions[0] ?? null;
  const affectedRange =
    introducedVersions.length > 0 && patchedVersion
      ? `>=${introducedVersions[0]} <${patchedVersion}`
      : patchedVersion
        ? `<${patchedVersion}`
        : null;

  return { affectedRange, patchedVersion };
}

export function classifyLicenseRisk(
  license: string | null,
): SecurityAnalysis['licenseRisk'] {
  if (!license) return 'unknown';
  const upper = license.toUpperCase();
  if (
    upper.includes('MIT') ||
    upper.includes('ISC') ||
    upper.includes('APACHE-2.0') ||
    upper.includes('BSD') ||
    upper.includes('0BSD') ||
    upper.includes('CC0')
  ) {
    return 'low';
  }
  if (upper.includes('LGPL') || upper.includes('MPL-2.0')) {
    return 'medium';
  }
  if (
    upper.includes('GPL') ||
    upper.includes('AGPL') ||
    upper.includes('UNLICENSED') ||
    upper.includes('PROPRIETARY')
  ) {
    return 'high';
  }
  return 'unknown';
}

export interface GitHubNpmAdvisoryInput {
  ghsaId: string;
  cveId: string | null;
  summary: string;
  severity: string;
  cvssScore: number | null;
  vulnerableRange: string | null;
  patchedVersion: string | null;
  url: string | null;
}

function matchesGitHubRange(
  installedVersion: string | null,
  rawRange: string | null,
): boolean {
  if (!installedVersion || !semver.valid(installedVersion)) return false;
  if (!rawRange || !rawRange.trim()) return true;
  const normalized = rawRange.replace(/,\s*/g, ' ').trim();
  if (!semver.validRange(normalized)) return false;
  return semver.satisfies(installedVersion, normalized, {
    includePrerelease: true,
  });
}

export function analyzePackageSecurity(params: {
  dependency: ExtractedDependency;
  identity: PackageIdentity;
  osvVulns: OsvRawVulnerability[];
  pmAdvisories: RawAuditAdvisory[];
  ghAdvisories?: GitHubNpmAdvisoryInput[];
  reachability?: { status: ReachabilityStatus; reason: string };
  includeInformational?: boolean;
}): SecurityAnalysis {
  const {
    dependency,
    identity,
    osvVulns,
    pmAdvisories,
    ghAdvisories = [],
    reachability,
  } = params;
  const includeInfo = params.includeInformational ?? true;
  const findingsMap = new Map<string, VulnerabilityFinding>();

  const reachStatus: ReachabilityStatus =
    reachability?.status ??
    (dependency.isDirect
      ? dependency.dependencyType === 'devDependencies'
        ? 'dev-or-build-only'
        : 'potentially-reachable'
      : 'potentially-reachable');
  const reachReason =
    reachability?.reason ??
    (dependency.isDirect
      ? 'Direct dependency pending AST symbol reachability check'
      : `Transitive via ${dependency.shortestChain.join(' -> ')}`);

  for (const osv of osvVulns) {
    const aliases = osv.aliases ?? [];
    const cveId =
      (osv.id.startsWith('CVE-') ? osv.id : aliases.find((a) => a.startsWith('CVE-'))) ??
      null;
    const ghsaId =
      (osv.id.startsWith('GHSA-')
        ? osv.id
        : aliases.find((a) => a.startsWith('GHSA-'))) ?? null;

    const cvss = extractCvssInfo(osv.severity);
    const severity = normalizeAuthoritativeSeverity(
      osv.database_specific?.severity,
      cvss.score,
    );
    if (!includeInfo && severity === 'Informational') continue;

    const { affectedRange, patchedVersion } = extractPatchedVersionFromOsv(
      osv,
      dependency.name,
    );
    const dedupKey = cveId ?? ghsaId ?? osv.id;

    findingsMap.set(dedupKey, {
      id: osv.id,
      cveId,
      ghsaId,
      packageName: dependency.name,
      installedVersion: dependency.resolvedVersion ?? dependency.installedVersion,
      affectedRange,
      patchedVersion,
      title: osv.summary || osv.id,
      description: osv.details || osv.summary || 'Vulnerability reported in OSV database.',
      cvssScore: cvss.score,
      cvssVector: cvss.vector,
      severity,
      attackVector: cvss.attackVector,
      reachability: reachStatus,
      reachabilityReason: reachReason,
      isDirect: dependency.isDirect,
      dependencyChain: dependency.shortestChain,
      fixAvailable: Boolean(patchedVersion),
      remediation: patchedVersion
        ? `Upgrade ${dependency.name} to >= ${patchedVersion}`
        : 'No patched version listed; evaluate mitigation or replacement alternative.',
      sources: ['OSV'],
      referenceUrl: osv.references?.[0]?.url ?? null,
    });
  }

  for (const adv of pmAdvisories) {
    if (adv.packageName !== dependency.name) continue;
    const severity = normalizeAuthoritativeSeverity(adv.severity, null);
    if (!includeInfo && severity === 'Informational') continue;
    const dedupKey = adv.cve ?? adv.ghsa ?? adv.title;
    const existing = findingsMap.get(dedupKey);
    if (existing) {
      if (!existing.sources.includes('PM Audit')) existing.sources.push('PM Audit');
      continue;
    }
    findingsMap.set(dedupKey, {
      id: dedupKey,
      cveId: adv.cve ?? null,
      ghsaId: adv.ghsa ?? null,
      packageName: dependency.name,
      installedVersion: dependency.resolvedVersion ?? dependency.installedVersion,
      affectedRange: adv.range ?? null,
      patchedVersion: adv.patchedVersions ?? null,
      title: adv.title,
      description: adv.title,
      cvssScore: null,
      cvssVector: null,
      severity,
      attackVector: null,
      reachability: reachStatus,
      reachabilityReason: reachReason,
      isDirect: dependency.isDirect,
      dependencyChain: dependency.shortestChain,
      fixAvailable: Boolean(adv.patchedVersions),
      remediation: adv.patchedVersions
        ? `Upgrade to ${adv.patchedVersions}`
        : 'Inspect package advisory for remediation guidance.',
      sources: ['PM Audit'],
      referenceUrl: adv.url ?? null,
    });
  }

  const installedVer = dependency.resolvedVersion ?? dependency.installedVersion;
  for (const gh of ghAdvisories) {
    if (!matchesGitHubRange(installedVer, gh.vulnerableRange)) continue;
    const severity = normalizeAuthoritativeSeverity(gh.severity, gh.cvssScore);
    if (!includeInfo && severity === 'Informational') continue;
    const dedupKey = gh.cveId ?? gh.ghsaId ?? gh.summary;
    const existing = findingsMap.get(dedupKey);
    if (existing) {
      if (!existing.sources.includes('GitHub Advisory')) {
        existing.sources.push('GitHub Advisory');
      }
      if (existing.cvssScore === null && gh.cvssScore !== null) {
        existing.cvssScore = gh.cvssScore;
      }
      continue;
    }
    findingsMap.set(dedupKey, {
      id: gh.ghsaId || dedupKey,
      cveId: gh.cveId,
      ghsaId: gh.ghsaId || null,
      packageName: dependency.name,
      installedVersion: installedVer,
      affectedRange: gh.vulnerableRange,
      patchedVersion: gh.patchedVersion,
      title: gh.summary,
      description: gh.summary,
      cvssScore: gh.cvssScore,
      cvssVector: null,
      severity,
      attackVector: null,
      reachability: reachStatus,
      reachabilityReason: reachReason,
      isDirect: dependency.isDirect,
      dependencyChain: dependency.shortestChain,
      fixAvailable: Boolean(gh.patchedVersion),
      remediation: gh.patchedVersion
        ? `Upgrade ${dependency.name} to >= ${gh.patchedVersion}`
        : 'Evaluate advisory mitigation or replacement alternative.',
      sources: ['GitHub Advisory'],
      referenceUrl: gh.url,
    });
  }

  const vulnerabilities = [...findingsMap.values()].sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity],
  );

  const counts: Record<Severity, number> = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Informational: 0,
  };
  for (const v of vulnerabilities) {
    counts[v.severity]++;
  }

  const supplyChainWarnings: string[] = [];
  if (dependency.isGitOrUrl) {
    supplyChainWarnings.push(
      `Dependency is resolved from ${dependency.installationSource} (${dependency.declaredRange ?? 'unknown URL'}) rather than an immutable registry tarball.`,
    );
  }
  if (dependency.missingFromLockfile) {
    supplyChainWarnings.push(
      'Package is declared in package.json but missing from the project lockfile.',
    );
  }
  if (!dependency.installedOnDisk && dependency.installationSource !== 'workspace') {
    supplyChainWarnings.push(
      'Package is declared or locked but not currently installed in node_modules.',
    );
  }
  if (identity.hasNativeDependencies) {
    supplyChainWarnings.push(
      'Package uses native bindings / gyp install scripts.',
    );
  }
  if (identity.lifecycleScripts && identity.lifecycleScripts.length > 0) {
    supplyChainWarnings.push(
      `Defines npm lifecycle script hook(s): ${identity.lifecycleScripts.join(', ')} (blocked by DepGuard --ignore-scripts policy during upgrades).`,
    );
  }
  if (identity.latestVersion && identity.hasProvenance === false && dependency.isDirect) {
    supplyChainWarnings.push(
      'No npm SLSA provenance attestation metadata observed on target version.',
    );
  }

  const licenseRisk = classifyLicenseRisk(identity.license);
  if (licenseRisk === 'high') {
    supplyChainWarnings.push(
      `Copyleft or restrictive license detected (${identity.license}). Verify policy compliance.`,
    );
  }

  return {
    vulnerabilities,
    highestSeverity: vulnerabilities[0]?.severity ?? null,
    vulnerabilityCounts: counts,
    licenseRisk,
    supplyChainWarnings,
    safetyDisclaimer:
      vulnerabilities.length === 0
        ? 'No known vulnerabilities found (not a guarantee of safety).'
        : `${vulnerabilities.length} known advisory(ies) found across authoritative feeds.`,
  };
}
