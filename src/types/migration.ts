import type { CommandResult, DependencyType, PackageManagerName, SelectionCategory } from '../types/common.js';
import type { CodeMigrationPatch } from '../types/upgrade.js';
import type { SelectionSummary } from '../migration/selection-calculator.js';

export type MigrationOverallStatus =
  | 'Successful'
  | 'Partially successful'
  | 'Failed'
  | 'Requires manual intervention'
  | 'Rolled back';

export interface MigrationPlanItem {
  packageName: string;
  targetPackageName: string;
  fromVersion: string | null;
  toVersion: string | null;
  dependencyType: DependencyType;
  workspaceName?: string;
  targetWorkspaces?: string[];
  requiresCodeChanges: boolean;
  requiresHumanApproval: boolean;
  sensitiveWarnings: string[];
  patches: CodeMigrationPatch[];
}

export interface MigrationPreview {
  scanId: string;
  projectRoot: string;
  packageManager: PackageManagerName;
  selection: SelectionSummary;
  items: MigrationPlanItem[];
  hasSensitiveChanges: boolean;
  gitDirtyFiles: string[];
}

export interface BackupManifest {
  migrationId: string;
  createdAt: string;
  projectRoot: string;
  packageManager: PackageManagerName;
  gitHeadCommit: string | null;
  gitDirtyFiles: string[];
  backedUpFiles: Array<{
    originalRelativePath: string;
    backupRelativePath: string;
    existed: boolean;
  }>;
  selectedPackages: Array<{
    packageName: string;
    targetPackageName: string;
    fromVersion: string | null;
    toVersion: string | null;
  }>;
}

export interface LockfileVerificationResult {
  passed: boolean;
  lockfileFormat: string | null;
  secondaryLockfilesCreated: string[];
  unexpectedRemovals: string[];
  unexpectedTransitiveChangesCount: number;
  frozenCheckResult: CommandResult | null;
  warnings: string[];
}

export interface ValidationCheckResult {
  checkName: string;
  command: string;
  exitCode: number;
  durationMs: number;
  stdout: string;
  stderr: string;
  passed: boolean;
  baselinePassed?: boolean | null;
  regressionCausedByMigration: boolean;
}

export interface MigrationItemResult {
  packageName: string;
  targetPackageName: string;
  fromVersion: string | null;
  toVersion: string | null;
  status: 'updated' | 'skipped' | 'failed' | 'manual-required';
  pmCommandResult: CommandResult | null;
  modifiedFiles: string[];
  errorMessage: string | null;
}

export interface MigrationExecutionResult {
  migrationId: string;
  scanId: string | null;
  projectRoot: string;
  packageManager: PackageManagerName;
  startedAt: string;
  completedAt: string;
  dryRun: boolean;
  status: MigrationOverallStatus;
  backupPath: string | null;
  selectedCategories: SelectionCategory[];
  itemResults: MigrationItemResult[];
  removedDependencies: string[];
  addedDependencies: string[];
  modifiedSourceFiles: string[];
  modifiedManifests: string[];
  modifiedLockfiles: string[];
  lockfileVerification: LockfileVerificationResult | null;
  validationResults: ValidationCheckResult[];
  securityIssuesResolved: number;
  securityIssuesRemaining: number;
  deprecatedRemaining: number;
  rollbackCommand: string;
  reportHtmlPath: string | null;
}
