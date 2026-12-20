import type {
  MigrationComplexity,
  UpgradeDecision,
  UpgradeType,
} from '../types/common.js';

export interface UpgradeCompatibilityCheck {
  reactCompatible: boolean | 'Unknown';
  reactNativeCompatible: boolean | 'Unknown';
  viteCompatible: boolean | 'Unknown';
  nextCompatible: boolean | 'Unknown';
  typescriptCompatible: boolean | 'Unknown';
  nodeCompatible: boolean | 'Unknown';
  peerConstraintsSatisfied: boolean | 'Unknown';
  notes: string[];
}

export interface UpgradeRecommendation {
  packageName: string;
  installedVersion: string | null;
  latestVersion: string | null;
  latestCompatibleVersion: string | null;
  recommendedTargetVersion: string | null;
  intermediateVersions: string[];
  isPrereleaseTarget: boolean;
  upgradeType: UpgradeType;
  decision: UpgradeDecision;
  decisionReason: string;
  breakingChanges: string[];
  knownRegressions: string[];
  migrationInstructions: string[];
  complexity: MigrationComplexity;
  compatibility: UpgradeCompatibilityCheck;
  requiresCodeChanges: boolean;
}

export interface AlternativeComparisonCriterion {
  criterion: string;
  existingPackage: string;
  alternativePackage: string;
}

export interface AlternativeCandidate {
  name: string;
  description: string;
  maintenanceStatus: string;
  securityStatus: string;
  license: string;
  typeScriptSupport: 'Native' | 'Community @types' | 'Limited' | 'Unknown';
  frameworkCompatibility: string;
  apiSimilarity: 'Drop-in / Very High' | 'High' | 'Moderate' | 'Low';
  migrationComplexity: MigrationComplexity;
  compatibilityConfidence: 'verified' | 'estimated';
  breakingChanges: string[];
  rationale: string;
  comparisonTable: AlternativeComparisonCriterion[];
  npmUrl: string;
}

export interface CodeMigrationPatch {
  filePath: string;
  relativePath: string;
  beforeCode: string;
  afterCode: string;
  unifiedDiff: string;
  explanation: string;
  risk: 'Low' | 'Medium' | 'High';
  requiresHumanApproval: boolean;
  approvalReasons: string[];
}

export interface MigrationRecommendationPlan {
  packageName: string;
  targetPackageName: string;
  fromVersion: string | null;
  toVersion: string | null;
  currentImplementationSummary: string;
  newPackageApiSummary: string;
  breakingChanges: string[];
  patches: CodeMigrationPatch[];
  validationInstructions: string[];
  overallRisk: 'Low' | 'Medium' | 'High';
  requiresHumanApproval: boolean;
  sensitiveWarnings: string[];
  source: 'adapter+ast' | 'ai+ast' | 'manual-guidance';
}
