import type {
  DeprecationScope,
  MaintenanceStatus,
  ReachabilityStatus,
  Severity,
} from '../types/common.js';

export interface PackageIdentity {
  name: string;
  description: string;
  officialWebsite: string | null;
  npmRegistryUrl: string;
  githubRepositoryUrl: string | null;
  currentVersion: string | null;
  latestVersion: string | null;
  latestStableVersion: string | null;
  currentReleaseDate: string | null;
  latestReleaseDate: string | null;
  initialPublicationDate: string | null;
  license: string | null;
  maintainers: string[];
  weeklyDownloads: number | null;
  documentationAvailable: boolean;
  readmeExcerpt: string | null;
  hasNativeDependencies: boolean;
  hasProvenance?: boolean;
  lifecycleScripts?: string[];
  enginesNode: string | null;
  availableVersions: string[];
  deprecatedMessageByVersion: Record<string, string>;
}

export interface FunctionalProfile {
  summary: string;
  purpose: string;
  howItWorks: string;
  primaryUseCases: string[];
  exposedApis: string[];
  executionEnvironment: 'browser' | 'node' | 'universal' | 'build-time' | 'unknown';
  runtimeOverhead: 'low' | 'moderate' | 'high' | 'none-build-only' | 'unknown';
  requiresSpecialConfig: boolean;
  verifiedFacts: string[];
  aiGeneratedExplanations: string[];
  source: 'verified+ai' | 'verified+heuristic';
}

export interface MaintenanceAnalysis {
  status: MaintenanceStatus;
  lastReleaseDate: string | null;
  lastCommitDate: string | null;
  releasesLast12Months: number | null;
  openIssuesCount: number | null;
  maintainerCount: number | null;
  repositoryArchived: boolean | null;
  eolAnnouncement: string | null;
  nodeCompatibilityStatus: 'compatible' | 'incompatible' | 'unknown';
  adoptionLevel: 'high' | 'moderate' | 'low' | 'unknown';
  documentationQuality: 'good' | 'basic' | 'missing' | 'unknown';
  signalsUsed: string[];
  rationale: string;
}

export interface DeprecationAnalysis {
  isDeprecated: boolean;
  scope: DeprecationScope;
  npmDeprecationMessage: string | null;
  repoNotice: string | null;
  deprecatedApisUsed: string[];
  replacementHints: string[];
  usableButDiscouraged: boolean;
}

export interface VulnerabilityFinding {
  id: string;
  cveId: string | null;
  ghsaId: string | null;
  packageName: string;
  installedVersion: string | null;
  affectedRange: string | null;
  patchedVersion: string | null;
  title: string;
  description: string;
  cvssScore: number | null;
  cvssVector: string | null;
  severity: Severity;
  attackVector: string | null;
  reachability: ReachabilityStatus;
  reachabilityReason: string;
  isDirect: boolean;
  dependencyChain: string[];
  fixAvailable: boolean;
  remediation: string;
  sources: string[];
  referenceUrl: string | null;
}

export interface SecurityAnalysis {
  vulnerabilities: VulnerabilityFinding[];
  highestSeverity: Severity | null;
  vulnerabilityCounts: Record<Severity, number>;
  licenseRisk: 'low' | 'medium' | 'high' | 'unknown';
  supplyChainWarnings: string[];
  safetyDisclaimer: string;
}

export type HealthDimensionName =
  | 'Security'
  | 'Maintenance'
  | 'Deprecation'
  | 'Version freshness'
  | 'Compatibility'
  | 'Ecosystem adoption'
  | 'License risk'
  | 'Documentation quality'
  | 'Repository health'
  | 'Dependency stability';

export interface HealthDimensionScore {
  name: HealthDimensionName;
  score: number | 'Unknown';
  weight: number;
  rationale: string;
}

export interface PackageHealthScore {
  overallHealthScore: number | 'Unknown';
  securityScore: number | 'Unknown';
  maintenanceScore: number | 'Unknown';
  compatibilityScore: number | 'Unknown';
  upgradeReadinessScore: number | 'Unknown';
  dimensions: HealthDimensionScore[];
  unknownDimensionsCount: number;
  formulaSummary: string;
}

export interface GitHubRepoMetadata {
  owner: string;
  repo: string;
  htmlUrl: string;
  archived: boolean;
  disabled: boolean;
  pushedAt: string | null;
  openIssuesCount: number;
  stars: number;
  forks: number;
  defaultBranch: string;
  license: string | null;
  latestReleaseTag: string | null;
  latestReleaseDate: string | null;
  recentReleasesCount: number;
  releaseNotesSummary: Array<{ tag: string; name: string; body: string; publishedAt: string }>;
}

export interface DepsDevPackageInfo {
  openSsfScorecard: number | null;
  projectKeys: string[];
  advisoryKeys: string[];
}
