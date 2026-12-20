import fs from 'node:fs';
import path from 'node:path';
import { execa } from 'execa';
import type { PackageManagerName } from '../types/common.js';
import type { BackupManifest } from '../types/migration.js';
import { assertPathInsideRoot, safeReadText, safeWriteText } from '../security/path-guard.js';

export const BACKUPS_DIR = '.depguard-backups';

export async function inspectGitStatus(projectRoot: string): Promise<{
  isGitRepo: boolean;
  headCommit: string | null;
  dirtyFiles: string[];
}> {
  try {
    const [statusRes, headRes] = await Promise.all([
      execa('git', ['status', '--porcelain'], {
        cwd: projectRoot,
        shell: false,
        reject: false,
        timeout: 4000,
      }),
      execa('git', ['rev-parse', 'HEAD'], {
        cwd: projectRoot,
        shell: false,
        reject: false,
        timeout: 4000,
      }),
    ]);

    if (statusRes.exitCode !== 0) {
      return { isGitRepo: false, headCommit: null, dirtyFiles: [] };
    }

    const dirtyFiles = statusRes.stdout
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean)
      .map((l) => l.slice(3).trim());

    return {
      isGitRepo: true,
      headCommit: headRes.exitCode === 0 ? headRes.stdout.trim() : null,
      dirtyFiles,
    };
  } catch {
    return { isGitRepo: false, headCommit: null, dirtyFiles: [] };
  }
}

export async function createMigrationBackup(params: {
  projectRoot: string;
  migrationId: string;
  packageManager: PackageManagerName;
  manifestPaths: string[];
  lockfilePath: string | null;
  sourceFilesToModify: string[];
  selectedPackages: BackupManifest['selectedPackages'];
}): Promise<{ backupDir: string; manifest: BackupManifest }> {
  const {
    projectRoot,
    migrationId,
    packageManager,
    manifestPaths,
    lockfilePath,
    sourceFilesToModify,
    selectedPackages,
  } = params;

  const realRoot = fs.existsSync(projectRoot)
    ? (fs.realpathSync.native ?? fs.realpathSync)(path.resolve(projectRoot))
    : path.resolve(projectRoot);
  const backupDir = assertPathInsideRoot(
    realRoot,
    path.join(BACKUPS_DIR, migrationId),
  );
  fs.mkdirSync(path.join(backupDir, 'files'), { recursive: true });

  const gitInfo = await inspectGitStatus(realRoot);
  const candidates = new Set<string>(manifestPaths);
  if (lockfilePath) candidates.add(lockfilePath);
  for (const s of sourceFilesToModify) candidates.add(s);

  const backedUpFiles: BackupManifest['backedUpFiles'] = [];

  for (const absOrRel of candidates) {
    const absPath = assertPathInsideRoot(realRoot, absOrRel);
    const relPath = path.relative(realRoot, absPath).replace(/\\/g, '/');
    const existed = fs.existsSync(absPath);
    const backupRel = path.join('files', relPath);

    if (existed) {
      const content = safeReadText(realRoot, absPath);
      safeWriteText(realRoot, path.join(backupDir, backupRel), content);
    }

    backedUpFiles.push({
      originalRelativePath: relPath,
      backupRelativePath: backupRel,
      existed,
    });
  }

  const manifest: BackupManifest = {
    migrationId,
    createdAt: new Date().toISOString(),
    projectRoot,
    packageManager,
    gitHeadCommit: gitInfo.headCommit,
    gitDirtyFiles: gitInfo.dirtyFiles,
    backedUpFiles,
    selectedPackages,
  };

  safeWriteText(
    projectRoot,
    path.join(backupDir, 'manifest.json'),
    `${JSON.stringify(manifest, null, 2)}\n`,
  );

  return { backupDir, manifest };
}
