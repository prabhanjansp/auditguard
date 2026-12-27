import path from 'node:path';
import {
  listAvailableBackups,
  rollbackMigration,
} from '../../migration/rollback-manager.js';
import { DepGuardDatabase } from '../../storage/database.js';
import { DepGuardRepository } from '../../storage/repositories.js';

export function runHistoryCommand(options: {
  cwd?: string;
  limit?: number;
  json?: boolean;
}): void {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const db = new DepGuardDatabase({ projectRoot: cwd });
  try {
    const repo = new DepGuardRepository(db);
    const scans = repo.listScans(options.limit ?? 15);
    const migrations = repo.listMigrations(options.limit ?? 15);

    if (options.json) {
      console.log(JSON.stringify({ scans, migrations }, null, 2));
      return;
    }

    console.log(`=== DepGuard Scan History (${scans.length}) ===`);
    for (const s of scans) {
      console.log(
        `- ${s.id} | ${s.created_at} | pm=${s.package_manager} | total=${s.total_packages} (direct=${s.direct_count})`,
      );
    }

    console.log(`\n=== DepGuard Migration History (${migrations.length}) ===`);
    for (const m of migrations) {
      console.log(
        `- ${m.id} | ${m.created_at} | status=${m.status} | categories=${m.selected_categories_json}`,
      );
    }
  } finally {
    db.close();
  }
}

export async function runRollbackCommand(options: {
  cwd?: string;
  migrationId?: string;
  latest?: boolean;
  sync?: boolean;
}): Promise<void> {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const backups = listAvailableBackups(cwd);
  if (backups.length === 0) {
    throw new Error('No migration backups found in .depguard-backups/.');
  }

  const res = await rollbackMigration({
    projectRoot: cwd,
    migrationId: options.latest ? undefined : options.migrationId,
    sync: options.sync,
  });

  console.log(`Rolled back migration: ${res.migrationId}`);
  console.log(`Restored ${res.restoredFiles.length} file(s):`);
  for (const f of res.restoredFiles) {
    console.log(`  - ${f}`);
  }
  if (res.syncResult) {
    console.log(
      `Dependency sync (${res.syncResult.command}): ${res.syncResult.passed ? 'passed' : `failed (exit ${res.syncResult.exitCode})`}`,
    );
    if (!res.syncResult.passed) {
      process.exitCode = 1;
    }
  } else {
    console.log(
      `\nNext step: run "${res.syncCommandHint}" to resynchronize node_modules with the restored lockfile.`,
    );
  }
}
