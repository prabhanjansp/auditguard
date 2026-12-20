import fs from 'node:fs';
import path from 'node:path';
import type { BackupManifest } from '../types/migration.js';
import { assertPathInsideRoot, safeReadJson, safeReadText, safeWriteText } from '../security/path-guard.js';
import { DepGuardDatabase } from '../storage/database.js';
import { DepGuardRepository } from '../storage/repositories.js';
import { BACKUPS_DIR } from './backup-manager.js';

export function listAvailableBackups(projectRoot: string): BackupManifest[] {
  const backupsRoot = path.join(projectRoot, BACKUPS_DIR);
  if (!fs.existsSync(backupsRoot)) return [];

  const entries = fs.readdirSync(backupsRoot, { withFileTypes: true });
  const manifests: BackupManifest[] = [];
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    const manifestFile = path.join(backupsRoot, entry.name, 'manifest.json');
    if (fs.existsSync(manifestFile)) {
      try {
        manifests.push(safeReadJson<BackupManifest>(projectRoot, manifestFile));
      } catch {
        // ignore corrupt backup dir
      }
    }
  }
  return manifests.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export async function rollbackMigration(params: {
  projectRoot: string;
  migrationId?: string;
  inMemoryDb?: boolean;
}): Promise<{
  migrationId: string;
  restoredFiles: string[];
  packageManager: string;
  syncCommandHint: string;
}> {
  const resolved = path.resolve(params.projectRoot);
  const projectRoot = fs.existsSync(resolved)
    ? (fs.realpathSync.native ?? fs.realpathSync)(resolved)
    : resolved;
  const backups = listAvailableBackups(projectRoot);
  if (backups.length === 0) {
    throw new Error('No DepGuard migration backups found to roll back.');
  }

  const targetManifest = params.migrationId
    ? backups.find((b) => b.migrationId === params.migrationId)
    : backups[0];

  if (!targetManifest) {
    throw new Error(
      `Backup manifest not found for migration ID: ${params.migrationId}`,
    );
  }

  const backupDir = assertPathInsideRoot(
    projectRoot,
    path.join(BACKUPS_DIR, targetManifest.migrationId),
  );
  const restoredFiles: string[] = [];

  for (const fileEntry of targetManifest.backedUpFiles) {
    const destPath = assertPathInsideRoot(
      projectRoot,
      fileEntry.originalRelativePath,
    );
    if (!fileEntry.existed) {
      if (fs.existsSync(destPath)) {
        fs.unlinkSync(destPath);
        restoredFiles.push(fileEntry.originalRelativePath);
      }
      continue;
    }

    const srcBackup = assertPathInsideRoot(
      projectRoot,
      path.join(backupDir, fileEntry.backupRelativePath),
    );
    if (fs.existsSync(srcBackup)) {
      const originalContent = safeReadText(projectRoot, srcBackup);
      safeWriteText(projectRoot, destPath, originalContent);
      restoredFiles.push(fileEntry.originalRelativePath);
    }
  }

  if (!params.inMemoryDb) {
    try {
      const db = new DepGuardDatabase({ projectRoot });
      const repo = new DepGuardRepository(db);
      repo.updateMigrationStatus(targetManifest.migrationId, 'Rolled back');
      db.close();
    } catch {
      // non-fatal if DB unavailable
    }
  }

  const syncHintMap: Record<string, string> = {
    npm: 'npm install --ignore-scripts',
    pnpm: 'pnpm install --frozen-lockfile --ignore-scripts',
    'yarn-classic': 'yarn install --frozen-lockfile --ignore-scripts',
    'yarn-berry': 'yarn install --immutable',
    bun: 'bun install --frozen-lockfile --ignore-scripts',
  };

  return {
    migrationId: targetManifest.migrationId,
    restoredFiles,
    packageManager: targetManifest.packageManager,
    syncCommandHint:
      syncHintMap[targetManifest.packageManager] ?? 'npm install --ignore-scripts',
  };
}
