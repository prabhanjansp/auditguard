import type { SelectionCategory } from '../types/common.js';
import type { MigrationPlanItem, MigrationPreview } from '../types/migration.js';
import type { AuditReport } from '../types/report.js';
import { inspectGitStatus } from './backup-manager.js';
import { computeUpgradeSelection } from './selection-calculator.js';

export async function buildMigrationPreview(params: {
  report: AuditReport;
  categories: SelectionCategory[];
  includedPackages?: string[];
  excludedPackages?: string[];
}): Promise<MigrationPreview> {
  const { report, categories, includedPackages, excludedPackages } = params;

  const selection = computeUpgradeSelection(report.packages, {
    selectedCategories: categories,
    manuallyIncluded: includedPackages,
    manuallyExcluded: excludedPackages,
  });

  const selectedSet = new Set(selection.selectedPackageNames);
  const items: MigrationPlanItem[] = [];
  const seen = new Set<string>();

  for (const pkg of report.packages) {
    const name = pkg.dependency.name;
    if (!selectedSet.has(name) || seen.has(name)) continue;
    seen.add(name);

    const isAlt =
      pkg.upgrade.decision === 'Alternative recommended' &&
      pkg.alternatives.length > 0;
    const targetPackageName = isAlt
      ? pkg.alternatives[0]!.name
      : name;
    const toVersion = isAlt
      ? pkg.migrationPlan?.toVersion ?? 'latest'
      : pkg.upgrade.recommendedTargetVersion ?? pkg.upgrade.latestVersion;

    const childWorkspaces = pkg.dependency.workspaceNames.filter(
      (w) => w !== report.projectName,
    );
    const isMultiManifest = report.configFiles.packageJsonPaths.length > 1;
    const targetWorkspaces =
      isMultiManifest && childWorkspaces.length > 0 ? childWorkspaces : undefined;
    const workspaceName = targetWorkspaces?.[0];

    const patches = pkg.migrationPlan?.patches ?? [];
    const sensitiveWarnings = pkg.migrationPlan?.sensitiveWarnings ?? [];
    const requiresHumanApproval =
      Boolean(pkg.migrationPlan?.requiresHumanApproval) ||
      sensitiveWarnings.length > 0 ||
      pkg.upgrade.requiresCodeChanges;

    items.push({
      packageName: name,
      targetPackageName,
      fromVersion: pkg.upgrade.installedVersion,
      toVersion,
      dependencyType: pkg.dependency.dependencyType,
      workspaceName,
      ...(targetWorkspaces ? { targetWorkspaces } : {}),
      requiresCodeChanges:
        pkg.upgrade.requiresCodeChanges || patches.length > 0,
      requiresHumanApproval,
      sensitiveWarnings,
      patches,
    });
  }

  const gitInfo = await inspectGitStatus(report.projectRoot);

  return {
    scanId: report.scanId,
    projectRoot: report.projectRoot,
    packageManager: report.packageManager,
    selection,
    items,
    hasSensitiveChanges: items.some(
      (i) => i.sensitiveWarnings.length > 0 || i.requiresHumanApproval,
    ),
    gitDirtyFiles: gitInfo.dirtyFiles,
  };
}
