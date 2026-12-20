import readline from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';
import path from 'node:path';
import { loadConfig } from '../../config/config-manager.js';
import { loadProjectDotEnv } from '../../config/env-loader.js';
import { executeMigrationPlan } from '../../migration/migration-engine.js';
import { buildMigrationPreview } from '../../migration/migration-planner.js';
import { runAuditScan } from '../../orchestrator/scan-orchestrator.js';
import { DepGuardDatabase } from '../../storage/database.js';
import {
  DepGuardRepository,
  rehydrateAuditReport,
} from '../../storage/repositories.js';
import type { SelectionCategory } from '../../types/common.js';
import type { AuditReport } from '../../types/report.js';

function parseSeverityCategories(raw?: string): SelectionCategory[] {
  if (!raw) return ['critical'];
  const tokens = raw
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  const categories = new Set<SelectionCategory>();
  for (const tok of tokens) {
    if (tok === 'all') categories.add('all');
    else if (tok === 'critical') categories.add('critical');
    else if (tok === 'high') categories.add('high');
    else if (tok === 'medium' || tok === 'low' || tok === 'medium-low') {
      categories.add('medium-low');
    }
  }
  return categories.size > 0 ? [...categories] : ['critical'];
}

export async function runUpgradeCommand(options: {
  cwd?: string;
  severity?: string;
  packages?: string;
  dryRun?: boolean;
  interactive?: boolean;
  yes?: boolean;
  allowSensitive?: boolean;
  offline?: boolean;
}): Promise<void> {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  loadProjectDotEnv(cwd);
  const { config } = loadConfig(cwd);
  const categories = parseSeverityCategories(options.severity);
  const includedPackages = options.packages
    ? options.packages
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
    : [];

  let report: AuditReport | null = null;
  const db = new DepGuardDatabase({ projectRoot: cwd });
  try {
    const repo = new DepGuardRepository(db);
    const latest = repo.getLatestScan();
    if (latest) {
      report = rehydrateAuditReport(latest);
    }
  } finally {
    db.close();
  }

  if (!report) {
    console.log('No prior scan found in SQLite; running scan first...');
    report = await runAuditScan({
      projectRoot: cwd,
      offline: options.offline,
    });
  }

  const preview = await buildMigrationPreview({
    report,
    categories,
    includedPackages,
  });

  console.log('\n=== Review and select dependency upgrades ===');
  console.log(`Selected categories: ${categories.join(', ')}`);
  console.log(
    `Affected packages: ${preview.selection.packagesAffectedCount} | Security fixes: ${preview.selection.securityFixesCount} | Deprecations: ${preview.selection.deprecationFixesCount} | Code changes: ${preview.selection.upgradesRequiringCodeChangesCount} | Blocked: ${preview.selection.blockedUpgradesCount}`,
  );

  for (const item of preview.items) {
    console.log(
      ` - ${item.packageName}: ${item.fromVersion ?? '?'} -> ${item.targetPackageName}@${item.toVersion ?? 'latest'} (${item.dependencyType})${item.requiresCodeChanges ? ' [code changes]' : ''}`,
    );
    for (const warn of item.sensitiveWarnings) {
      console.log(`   [SENSITIVE] ${warn}`);
    }
  }

  if (preview.gitDirtyFiles.length > 0) {
    console.warn(
      `\n[WARN] Git working tree has ${preview.gitDirtyFiles.length} uncommitted file(s). Backups will still be saved before modification.`,
    );
  }

  const isDryRun =
    options.dryRun ?? (options.yes ? false : config.migration.dryRunByDefault);
  if (isDryRun && !options.interactive && !options.yes) {
    console.log(
      '\nDry-run mode active: no files were modified. Pass --interactive or --yes to apply after review.',
    );
    return;
  }

  let approved = Boolean(options.yes);
  if (!approved && options.interactive) {
    const rl = readline.createInterface({ input, output });
    const ans = await rl.question(
      '\nExplicit approval required. Apply these dependency upgrades now? (yes/no): ',
    );
    rl.close();
    approved =
      ans.trim().toLowerCase() === 'yes' || ans.trim().toLowerCase() === 'y';
  }

  if (!approved) {
    console.log('Migration cancelled by developer (approval not granted).');
    return;
  }

  const result = await executeMigrationPlan({
    report,
    categories,
    includedPackages,
    dryRun: false,
    approved: true,
    allowSensitiveChanges: options.allowSensitive ?? false,
    onEvent: (type, msg) => console.log(`[depguard:${type}] ${msg}`),
  });

  console.log(`\nMigration Status: ${result.status}`);
  console.log(`Final Report:     ${result.reportHtmlPath}`);
  console.log(`Rollback Command: ${result.rollbackCommand}`);
  if (result.status === 'Failed') {
    process.exitCode = 1;
  }
}
