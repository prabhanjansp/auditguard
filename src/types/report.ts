import type {
  NonSecurityFindingKind,
  PackageManagerName,
  RunnerName,
  Severity,
} from './common.js';
import type {
  DuplicateVersionGroup,
  ExtractedDependency,
  PeerDependencyConflict,
  ProjectConfigFiles,
  ProjectEnvironmentProfile,
  WorkspacePackageInfo,
} from './dependency.js';
import type {
  DeprecationAnalysis,
  FunctionalProfile,
  GitHubRepoMetadata,
  MaintenanceAnalysis,
  PackageHealthScore,
  PackageIdentity,
  SecurityAnalysis,
} from './intelligence.js';
import type {
  AlternativeCandidate,
  MigrationRecommendationPlan,
  UpgradeRecommendation,
} from './upgrade.js';
import type { PackageUsageSummary } from './usage.js';

export interface AuditedPackageRecord {
  dependency: ExtractedDependency;
  identity: PackageIdentity;
  functionalProfile: FunctionalProfile;
  maintenance: MaintenanceAnalysis;
  deprecation: DeprecationAnalysis;
  security: SecurityAnalysis;
  healthScore: PackageHealthScore;
  usage: PackageUsageSummary;
  upgrade: UpgradeRecommendation;
  alternatives: AlternativeCandidate[];
  migrationPlan: MigrationRecommendationPlan | null;
  github: GitHubRepoMetadata | null;
  /** Security severity when vulnerabilities exist, else null */
  securitySeverity: Severity | null;
  /** Explicit non-security finding when 0 CVEs exist */
  nonSecurityFinding: NonSecurityFindingKind;
  /** Eligible for automated/assisted migration selection */
  isUpgradeEligible: boolean;
  /** Whether package should appear in maintenance/upgrade findings rather than security */
  findingBucket: 'Critical' | 'High' | 'Medium' | 'Low' | 'NonSecurity' | 'Healthy';
  evidenceSources: string[];
}

export interface AuditReportSummary {
  totalDependencies: number;
  directDependencies: number;
  transitiveDependencies: number;
  criticalVulnerabilities: number;
  highVulnerabilities: number;
  mediumVulnerabilities: number;
  lowVulnerabilities: number;
  informationalVulnerabilities: number;
  deprecatedPackages: number;
  outdatedPackages: number;
  upgradeablePackages: number;
  manualMigrationPackages: number;
  blockedPackages: number;
  unusedCandidatePackages: number;
  peerConflictsCount: number;
  duplicatePackagesCount: number;
  circularChainsCount: number;
}

export interface SerializableGraphNode {
  id: string;
  name: string;
  version: string;
  isDirect: boolean;
  severity: Severity | null;
  nonSecurityFinding: NonSecurityFindingKind;
}

export interface SerializableGraphEdge {
  from: string;
  to: string;
  kind: string;
}

export interface AuditReport {
  scanId: string;
  generatedAt: string;
  projectRoot: string;
  projectName: string;
  packageManager: PackageManagerName;
  runner: RunnerName;
  lockfileFormat: string | null;
  workspaces: Array<Pick<WorkspacePackageInfo, 'name' | 'version' | 'relativePath' | 'isRoot'>>;
  configFiles: ProjectConfigFiles;
  environment: ProjectEnvironmentProfile;
  summary: AuditReportSummary;
  packages: AuditedPackageRecord[];
  graph: {
    rootId: string;
    nodes: SerializableGraphNode[];
    edges: SerializableGraphEdge[];
    duplicateVersions: DuplicateVersionGroup[];
    circularChains: string[][];
    peerConflicts: PeerDependencyConflict[];
    mermaidSample: string;
  };
  warnings: string[];
  reportHtmlPath: string | null;
}
