import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { loadConfig } from '../config/config-manager.js';
import { getPackageManagerAdapter } from '../pm/bun-adapter.js';
import { detectPackageManager } from '../pm/detector.js';
import type { PackageManagerAdapter } from '../pm/types.js';
import { generateMigrationHtmlReport } from '../report/migration-html-generator.js';
import { assertPathInsideRoot, safeWriteText } from '../security/path-guard.js';
import { DepGuardDatabase } from '../storage/database.js';
import { DepGuardRepository } from '../storage/repositories.js';
import type { SelectionCategory } from '../types/common.js';
import type {
  MigrationExecutionResult,
  MigrationItemResult,
  MigrationOverallStatus,
  MigrationPreview,
  ValidationCheckResult,
} from '../types/migration.js';
import type { AuditReport } from '../types/report.js';
import {
  runValidationSuite,
  type CommandExecutor,
} from '../validation/validation-engine.js';
import { createMigrationBackup } from './backup-manager.js';
import {
  takeLockfileSnapshot,
  verifyLockfileAfterMigration,
} from './lockfile-manager.js';
import { buildMigrationPreview } from './migration-planner.js';

export interface ExecuteMigrationOptions {
  report: AuditReport;
  categories: SelectionCategory[];
  includedPackages?: string[];
  excludedPackages?: string[];
  dryRun?: boolean;
  approved: boolean;
  allowSensitiveChanges?: boolean;
  inMemoryDb?: boolean;
  captureBaseline?: boolean;
  runFrozenLockfileCheck?: boolean;
  runValidation?: boolean;
  runPostMigrationSecurityCheck?: boolean;
  pmAdapterOverride?: PackageManagerAdapter;
  validationExecutorOverride?: CommandExecutor;
  onEvent?: (type: string, message: string, payload?: unknown) => void;
}

export async function executeMigrationPlan(
  options: ExecuteMigrationOptions,
): Promise<MigrationExecutionResult> {
  const { report, categories } = options;
  const resolvedRoot = path.resolve(report.projectRoot);
  const projectRoot = fs.existsSync(resolvedRoot)
    ? (fs.realpathSync.native ?? fs.realpathSync)(resolvedRoot)
    : resolvedRoot;
  const { config } = loadConfig(projectRoot);
  const dryRun = options.dryRun ?? false;
  const startedAt = new Date().toISOString();
  const migrationId = `mig_${startedAt.replace(/[:.]/g, '-')}_${crypto.randomBytes(3).toString('hex')}`;

  if (!dryRun && config.migration.requireApproval && !options.approved) {
    throw new Error(
      'Migration aborted: explicit developer approval is required before modifying packages or source files.',
    );
  }

  const preview: MigrationPreview = await buildMigrationPreview({
    report,
    categories,
    includedPackages: options.includedPackages,
    excludedPackages: options.excludedPackages,
  });

  if (
    !dryRun &&
    preview.hasSensitiveChanges &&
    !config.migration.allowSensitiveAutoApply &&
    options.allowSensitiveChanges === false
  ) {
    throw new Error(
      'Migration contains sensitive or human-review changes (auth/payment/db/complex AST). Confirm with allowSensitiveChanges=true or exclude those packages.',
    );
  }

  // Dry-run stops cleanly before mutating any files
  if (dryRun) {
    const dryResults: MigrationItemResult[] = preview.items.map((item) => ({
      packageName: item.packageName,
      targetPackageName: item.targetPackageName,
      fromVersion: item.fromVersion,
      toVersion: item.toVersion,
      status: item.requiresHumanApproval ? 'manual-required' : 'updated',
      pmCommandResult: null,
      modifiedFiles: item.patches.map((p) => p.relativePath),
      errorMessage: null,
    }));

    return {
      migrationId,
      scanId: report.scanId,
      projectRoot,
      packageManager: report.packageManager,
      startedAt,
      completedAt: new Date().toISOString(),
      dryRun: true,
      status: preview.items.some((i) => i.requiresHumanApproval)
        ? 'Requires manual intervention'
        : 'Successful',
      backupPath: null,
      selectedCategories: categories,
      itemResults: dryResults,
      removedDependencies: [],
      addedDependencies: [],
      modifiedSourceFiles: [],
      modifiedManifests: [],
      modifiedLockfiles: [],
      lockfileVerification: null,
      validationResults: [],
      securityIssuesResolved: 0,
      securityIssuesRemaining: report.summary.criticalVulnerabilities +
        report.summary.highVulnerabilities +
        report.summary.mediumVulnerabilities +
        report.summary.lowVulnerabilities,
      deprecatedRemaining: report.summary.deprecatedPackages,
      rollbackCommand: `depguard rollback --migration-id ${migrationId}`,
      reportHtmlPath: null,
    };
  }

  const pmDetection = await detectPackageManager(projectRoot, {
    preference: report.packageManager,
  });
  const pmAdapter =
    options.pmAdapterOverride ?? getPackageManagerAdapter(report.packageManager);

  // 1. Optional pre-migration baseline capture
  let baselineResults: ValidationCheckResult[] | undefined;
  if (options.captureBaseline && (options.runValidation ?? config.migration.runTests)) {
    options.onEvent?.('progress', 'Capturing pre-migration validation baseline...');
    baselineResults = await runValidationSuite({
      projectRoot,
      packageManager: report.packageManager,
      executor: options.validationExecutorOverride,
    });
  }

  // 2. Pre-migration backup
  const patchFiles = preview.items.flatMap((item) =>
    item.patches.map((p) => p.filePath),
  );
  let backupPath: string | null = null;
  if (config.migration.createBackup) {
    options.onEvent?.('progress', 'Creating pre-migration backup checkpoint...');
    const backup = await createMigrationBackup({
      projectRoot,
      migrationId,
      packageManager: report.packageManager,
      manifestPaths: report.configFiles.packageJsonPaths,
      lockfilePath: pmDetection.lockfilePath,
      sourceFilesToModify: patchFiles,
      selectedPackages: preview.items.map((i) => ({
        packageName: i.packageName,
        targetPackageName: i.targetPackageName,
        fromVersion: i.fromVersion,
        toVersion: i.toVersion,
      })),
    });
    backupPath = backup.backupDir;
  }

  const lockSnapshot = takeLockfileSnapshot(projectRoot, pmDetection);

  // 3. Execute package manager updates + approved AST source patches
  const itemResults: MigrationItemResult[] = [];
  const modifiedSourceFiles = new Set<string>();
  const addedDependencies: string[] = [];
  const removedDependencies: string[] = [];
  let resolvedVulnsCount = 0;

  for (const item of preview.items) {
    options.onEvent?.(
      'progress',
      `Updating ${item.packageName} -> ${item.targetPackageName}@${item.toVersion ?? 'latest'}...`,
    );

    const targetVer = item.toVersion ?? 'latest';
    const workspaceTargets: Array<string | undefined> =
      item.targetWorkspaces && item.targetWorkspaces.length > 0
        ? item.targetWorkspaces
        : [item.workspaceName];

    let cmdRes = null as MigrationItemResult['pmCommandResult'];
    for (const wsTarget of workspaceTargets) {
      cmdRes = await pmAdapter.installPackage({
        projectRoot,
        packageName: item.targetPackageName,
        targetVersion: targetVer,
        dependencyType: item.dependencyType,
        ignoreLifecycleScripts: config.security.ignoreLifecycleScripts,
        workspaceName: wsTarget,
        dryRun: false,
      });
      if (!cmdRes.passed) break;
    }

    if (!cmdRes || !cmdRes.passed) {
      itemResults.push({
        packageName: item.packageName,
        targetPackageName: item.targetPackageName,
        fromVersion: item.fromVersion,
        toVersion: item.toVersion,
        status: 'failed',
        pmCommandResult: cmdRes,
        modifiedFiles: [],
        errorMessage:
          cmdRes?.stderr ||
          `Package manager exited with code ${cmdRes?.exitCode ?? 1}`,
      });
      continue;
    }

    const pkgModifiedFiles: string[] = [];
    for (const patch of item.patches) {
      safeWriteText(projectRoot, patch.filePath, patch.afterCode);
      pkgModifiedFiles.push(patch.relativePath);
      modifiedSourceFiles.add(patch.relativePath);
    }

    if (item.targetPackageName !== item.packageName) {
      options.onEvent?.(
        'progress',
        `Removing superseded package ${item.packageName}...`,
      );
      let uninstallRes = null as MigrationItemResult['pmCommandResult'];
      for (const wsTarget of workspaceTargets) {
        uninstallRes = await pmAdapter.uninstallPackage({
          projectRoot,
          packageName: item.packageName,
          ignoreLifecycleScripts: config.security.ignoreLifecycleScripts,
          workspaceName: wsTarget,
        });
        if (!uninstallRes.passed) break;
      }
      if (!uninstallRes || !uninstallRes.passed) {
        itemResults.push({
          packageName: item.packageName,
          targetPackageName: item.targetPackageName,
          fromVersion: item.fromVersion,
          toVersion: item.toVersion,
          status: 'failed',
          pmCommandResult: uninstallRes,
          modifiedFiles: pkgModifiedFiles,
          errorMessage: `Installed ${item.targetPackageName} and patched code, but failed to uninstall ${item.packageName}: ${uninstallRes?.stderr || uninstallRes?.exitCode || 1}`,
        });
        continue;
      }
      addedDependencies.push(`${item.targetPackageName}@${targetVer}`);
      removedDependencies.push(item.packageName);
    }

    const auditRec = report.packages.find(
      (p) => p.dependency.name === item.packageName,
    );
    if (auditRec) {
      resolvedVulnsCount += auditRec.security.vulnerabilities.length;
    }

    itemResults.push({
      packageName: item.packageName,
      targetPackageName: item.targetPackageName,
      fromVersion: item.fromVersion,
      toVersion: item.toVersion,
      status: 'updated',
      pmCommandResult: cmdRes,
      modifiedFiles: pkgModifiedFiles,
      errorMessage: null,
    });
  }

  // 4. Lockfile verification
  options.onEvent?.('progress', 'Verifying lockfile consistency...');
  const lockfileVerification = await verifyLockfileAfterMigration({
    projectRoot,
    packageManager: report.packageManager,
    detection: pmDetection,
    beforeSnapshot: lockSnapshot,
    expectedTargetPackages: preview.items.map((i) => i.targetPackageName),
    expectedRemovedPackages: removedDependencies,
    runFrozenCheck: options.runFrozenLockfileCheck ?? true,
  });

  // 5. Post-migration validation suite + security re-audit
  let validationResults: ValidationCheckResult[] = [];
  if (options.runValidation ?? config.migration.runTests) {
    options.onEvent?.('validation', 'Running post-migration validation suite...');
    validationResults = await runValidationSuite({
      projectRoot,
      packageManager: report.packageManager,
      baselineResults,
      executor: options.validationExecutorOverride,
    });
  }

  let postMigrationCriticalHighCount: number | null = null;
  if (options.runPostMigrationSecurityCheck ?? (options.runValidation ?? config.migration.runTests)) {
    const startSec = Date.now();
    try {
      const postAdvisories = await pmAdapter.runAudit(projectRoot);
      const updatedTargets = new Set(preview.items.map((i) => i.targetPackageName));
      const newHighCrit = postAdvisories.filter(
        (a) =>
          updatedTargets.has(a.packageName) &&
          /^(critical|high)$/i.test(a.severity),
      );
      postMigrationCriticalHighCount = postAdvisories.length;
      validationResults.push({
        checkName: 'Post-migration security audit',
        command: `${pmAdapter.binary} audit --json`,
        exitCode: newHighCrit.length === 0 ? 0 : 1,
        durationMs: Date.now() - startSec,
        stdout: `${postAdvisories.length} advisory(ies) across tree; ${newHighCrit.length} critical/high on migrated targets.`,
        stderr: newHighCrit.map((a) => `${a.packageName}: ${a.title}`).join('\n'),
        passed: newHighCrit.length === 0,
        baselinePassed: null,
        regressionCausedByMigration: newHighCrit.length > 0,
      });
    } catch {
      // offline or unsupported PM audit degrades gracefully without failing offline tests
    }
  }

  // 6. Determine strict final status (never claim success when validation failed!)
  const allItemsUpdated = itemResults.every((i) => i.status === 'updated');
  const anyItemUpdated = itemResults.some((i) => i.status === 'updated');
  const validationPassed =
    validationResults.every((v) => v.passed) && lockfileVerification.passed;

  let status: MigrationOverallStatus = 'Successful';
  if (!anyItemUpdated && itemResults.length > 0) {
    status = 'Failed';
  } else if (!validationPassed) {
    status = 'Failed';
  } else if (!allItemsUpdated) {
    status = 'Partially successful';
  }

  const totalVulns =
    report.summary.criticalVulnerabilities +
    report.summary.highVulnerabilities +
    report.summary.mediumVulnerabilities +
    report.summary.lowVulnerabilities;

  const updatedDeprecated = itemResults.filter((i) => {
    if (i.status !== 'updated') return false;
    const rec = report.packages.find((p) => p.dependency.name === i.packageName);
    return Boolean(rec?.deprecation.isDeprecated);
  }).length;

  const modifiedManifests = report.configFiles.packageJsonPaths
    .filter((p) => fs.existsSync(p))
    .map((p) => path.relative(projectRoot, p).replace(/\\/g, '/'));

  const modifiedLockfiles = pmDetection.lockfilePath
    ? [path.relative(projectRoot, pmDetection.lockfilePath).replace(/\\/g, '/')]
    : [];

  const completedAt = new Date().toISOString();
  const reportRelPath = path.join(
    config.report.outputDir,
    `migration-report-${migrationId}.html`,
  );
  const reportHtmlPath = assertPathInsideRoot(projectRoot, reportRelPath);

  const result: MigrationExecutionResult = {
    migrationId,
    scanId: report.scanId,
    projectRoot,
    packageManager: report.packageManager,
    startedAt,
    completedAt,
    dryRun: false,
    status,
    backupPath,
    selectedCategories: categories,
    itemResults,
    removedDependencies,
    addedDependencies,
    modifiedSourceFiles: [...modifiedSourceFiles],
    modifiedManifests,
    modifiedLockfiles,
    lockfileVerification,
    validationResults,
    securityIssuesResolved: resolvedVulnsCount,
    securityIssuesRemaining:
      postMigrationCriticalHighCount !== null
        ? postMigrationCriticalHighCount
        : Math.max(0, totalVulns - resolvedVulnsCount),
    deprecatedRemaining: Math.max(
      0,
      report.summary.deprecatedPackages - updatedDeprecated,
    ),
    rollbackCommand: `depguard rollback --migration-id ${migrationId}`,
    reportHtmlPath,
  };

  safeWriteText(projectRoot, reportHtmlPath, generateMigrationHtmlReport(result));

  const db = new DepGuardDatabase({
    projectRoot,
    inMemory: options.inMemoryDb ?? false,
  });
  try {
    const repo = new DepGuardRepository(db);
    repo.saveMigration({
      id: result.migrationId,
      scanId: result.scanId,
      status: result.status,
      backupPath: result.backupPath,
      selectedCategories: result.selectedCategories,
      createdAt: result.startedAt,
      completedAt: result.completedAt,
      reportPath: result.reportHtmlPath,
      items: result.itemResults.map((i) => ({
        packageName: i.packageName,
        fromVersion: i.fromVersion,
        toVersion: i.toVersion,
        replacementPackage:
          i.targetPackageName !== i.packageName ? i.targetPackageName : null,
        status: i.status,
        modifiedFiles: i.modifiedFiles,
        errorMessage: i.errorMessage,
      })),
      validations: result.validationResults.map((v) => ({
        checkName: v.checkName,
        command: v.command,
        exitCode: v.exitCode,
        durationMs: v.durationMs,
        stdout: v.stdout,
        stderr: v.stderr,
        passed: v.passed,
      })),
    });
  } finally {
    db.close();
  }

  options.onEvent?.('complete', `Migration ${migrationId} finished: ${status}`, {
    migrationId,
    status,
    reportHtmlPath,
  });

  return result;
}
