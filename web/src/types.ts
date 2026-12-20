export type SelectionCategory = 'critical' | 'high' | 'medium-low' | 'all';

export type AIProviderKind =
  | 'local-fallback'
  | 'groq'
  | 'openai'
  | 'openai-compatible'
  | 'anthropic'
  | 'gemini'
  | 'none';

export interface AIProviderDescriptor {
  id: AIProviderKind;
  label: string;
  defaultModel: string;
  defaultEndpoint: string | null;
  defaultEnvVar: string | null;
  requiresApiKey: boolean;
  keyConfigured: boolean;
}

export interface HealthResponse {
  status: string;
  projectRoot: string;
  sessionToken: string;
  ai?: {
    configuredProvider: AIProviderKind;
    activeProvider: string;
    model: string | null;
    apiKeyEnvVar: string | null;
    allowSourceUpload: boolean;
    providers: AIProviderDescriptor[];
  };
}

export interface DashboardReport {
  scanId: string;
  generatedAt: string;
  projectName: string;
  projectRoot: string;
  packageManager: string;
  lockfileFormat: string | null;
  summary: {
    totalDependencies: number;
    directDependencies: number;
    transitiveDependencies: number;
    criticalVulnerabilities: number;
    highVulnerabilities: number;
    mediumVulnerabilities: number;
    lowVulnerabilities: number;
    deprecatedPackages: number;
    outdatedPackages: number;
    upgradeablePackages: number;
    manualMigrationPackages: number;
    blockedPackages: number;
    peerConflictsCount: number;
    duplicatePackagesCount: number;
    circularChainsCount: number;
  };
  packages: DashboardPackageRecord[];
  graph: {
    rootId: string;
    nodes: Array<{ id: string; name: string; version: string; isDirect: boolean; severity: string | null }>;
    edges: Array<{ from: string; to: string; kind: string }>;
  };
}

export interface DashboardPackageRecord {
  dependency: {
    id: string;
    name: string;
    dependencyType: string;
    isDirect: boolean;
    shortestChain: string[];
  };
  identity: {
    description: string;
    npmRegistryUrl: string;
    officialWebsite: string | null;
    githubRepositoryUrl: string | null;
    license: string | null;
    weeklyDownloads: number | null;
  };
  functionalProfile: {
    summary: string;
    purpose: string;
    howItWorks: string;
    executionEnvironment: string;
    runtimeOverhead: string;
    source: string;
  };
  maintenance: {
    status: string;
    rationale: string;
  };
  deprecation: {
    isDeprecated: boolean;
    scope: string;
    npmDeprecationMessage: string | null;
  };
  security: {
    safetyDisclaimer: string;
    supplyChainWarnings?: string[];
    vulnerabilities: Array<{
      id: string;
      cveId: string | null;
      ghsaId: string | null;
      severity: string;
      cvssScore: number | null;
      title: string;
      patchedVersion: string | null;
      reachability: string;
      reachabilityReason: string;
      sources?: string[];
    }>;
  };
  healthScore: {
    overallHealthScore: number | 'Unknown';
    securityScore: number | 'Unknown';
    maintenanceScore: number | 'Unknown';
    compatibilityScore: number | 'Unknown';
    upgradeReadinessScore: number | 'Unknown';
    dimensions: Array<{ name: string; score: number | 'Unknown'; rationale: string }>;
  };
  usage: {
    isUsed: boolean;
    filesCount: number;
    totalUsageCount: number;
    importedSymbols: string[];
    locations: Array<{ relativePath: string; line: number; kind: string; snippet: string }>;
  };
  upgrade: {
    installedVersion: string | null;
    latestVersion: string | null;
    recommendedTargetVersion: string | null;
    decision: string;
    decisionReason: string;
    complexity: string;
    requiresCodeChanges: boolean;
    breakingChanges: string[];
  };
  alternatives: Array<{
    name: string;
    description: string;
    compatibilityConfidence: string;
    rationale: string;
    comparisonTable: Array<{
      criterion: string;
      existingPackage: string;
      alternativePackage: string;
    }>;
  }>;
  migrationPlan: {
    targetPackageName: string;
    overallRisk: string;
    requiresHumanApproval: boolean;
    sensitiveWarnings: string[];
    patches: Array<{
      relativePath: string;
      beforeCode: string;
      afterCode: string;
      unifiedDiff: string;
      explanation: string;
      risk: string;
    }>;
  } | null;
  securitySeverity: string | null;
  nonSecurityFinding: string;
  isUpgradeEligible: boolean;
  findingBucket: 'Critical' | 'High' | 'Medium' | 'Low' | 'NonSecurity' | 'Healthy';
}

export interface MigrationPreviewResponse {
  selection: {
    selectedPackageNames: string[];
    eligiblePackageNames: string[];
    packagesAffectedCount: number;
    securityFixesCount: number;
    deprecationFixesCount: number;
    upgradesRequiringCodeChangesCount: number;
    blockedUpgradesCount: number;
    manualInterventionCount: number;
  };
  items: Array<{
    packageName: string;
    targetPackageName: string;
    fromVersion: string | null;
    toVersion: string | null;
    dependencyType: string;
    requiresCodeChanges: boolean;
    requiresHumanApproval: boolean;
    sensitiveWarnings: string[];
    patches: Array<{
      relativePath: string;
      unifiedDiff: string;
      explanation: string;
      risk: string;
    }>;
  }>;
  hasSensitiveChanges: boolean;
}

export interface MigrationExecuteResponse {
  migrationId: string;
  status: string;
  rollbackCommand: string;
  reportHtmlPath: string | null;
  securityIssuesResolved: number;
  securityIssuesRemaining: number;
  lockfileVerification: {
    passed: boolean;
    warnings: string[];
  } | null;
  validationResults: Array<{
    checkName: string;
    command: string;
    exitCode: number;
    durationMs: number;
    passed: boolean;
  }>;
  error?: string;
}
