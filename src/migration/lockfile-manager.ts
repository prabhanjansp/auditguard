import fs from 'node:fs';
import path from 'node:path';
import type { PackageManagerName } from '../types/common.js';
import type { LockfileVerificationResult } from '../types/migration.js';
import type { PackageManagerDetectionResult } from '../pm/types.js';
import { getPackageManagerAdapter } from '../pm/bun-adapter.js';
import { parseLockfile, parseLockfileWithBunSupport } from '../pm/lockfile-parsers.js';

const ALL_LOCKFILE_NAMES = [
  'package-lock.json',
  'npm-shrinkwrap.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lock',
  'bun.lockb',
];

export interface LockfileSnapshot {
  existingLockfiles: string[];
  resolvedPackages: Map<string, string>; // name -> version
  format: PackageManagerDetectionResult['lockfileFormat'];
}

export function takeLockfileSnapshot(
  projectRoot: string,
  detection: PackageManagerDetectionResult,
): LockfileSnapshot {
  const existingLockfiles = ALL_LOCKFILE_NAMES.filter((f) =>
    fs.existsSync(path.join(projectRoot, f)),
  );
  const parsed = parseLockfile(projectRoot, detection);
  const resolvedPackages = new Map<string, string>();
  for (const entry of parsed.entries.values()) {
    resolvedPackages.set(entry.name, entry.version);
  }
  return {
    existingLockfiles,
    resolvedPackages,
    format: detection.lockfileFormat,
  };
}

export async function verifyLockfileAfterMigration(params: {
  projectRoot: string;
  packageManager: PackageManagerName;
  detection: PackageManagerDetectionResult;
  beforeSnapshot: LockfileSnapshot;
  expectedTargetPackages: string[];
  expectedRemovedPackages: string[];
  runFrozenCheck?: boolean;
}): Promise<LockfileVerificationResult> {
  const {
    projectRoot,
    packageManager,
    detection,
    beforeSnapshot,
    expectedTargetPackages,
    expectedRemovedPackages,
    runFrozenCheck = true,
  } = params;

  const afterLockfiles = ALL_LOCKFILE_NAMES.filter((f) =>
    fs.existsSync(path.join(projectRoot, f)),
  );

  const secondaryLockfilesCreated = afterLockfiles.filter(
    (f) => !beforeSnapshot.existingLockfiles.includes(f),
  );

  const afterParsed = await parseLockfileWithBunSupport(projectRoot, detection);
  const afterResolved = new Map<string, string>();
  for (const entry of afterParsed.entries.values()) {
    afterResolved.set(entry.name, entry.version);
  }

  const expectedSet = new Set([
    ...expectedTargetPackages,
    ...expectedRemovedPackages,
  ]);
  const unexpectedRemovals: string[] = [];
  let unexpectedTransitiveChangesCount = 0;

  for (const [name, oldVer] of beforeSnapshot.resolvedPackages.entries()) {
    if (expectedSet.has(name)) continue;
    const newVer = afterResolved.get(name);
    if (!newVer && afterResolved.size > 0) {
      unexpectedRemovals.push(name);
    } else if (newVer && newVer !== oldVer) {
      unexpectedTransitiveChangesCount++;
    }
  }

  const warnings: string[] = [];
  if (secondaryLockfilesCreated.length > 0) {
    warnings.push(
      `Secondary lockfile(s) created unexpectedly: ${secondaryLockfilesCreated.join(', ')}`,
    );
  }
  if (unexpectedRemovals.length > 0) {
    warnings.push(
      `Unexpected package removals from lockfile: ${unexpectedRemovals.slice(0, 8).join(', ')}`,
    );
  }

  let frozenCheckResult = null;
  if (runFrozenCheck && detection.lockfilePath && fs.existsSync(detection.lockfilePath)) {
    const adapter = getPackageManagerAdapter(packageManager);
    frozenCheckResult = await adapter.verifyFrozenLockfile(projectRoot);
    if (!frozenCheckResult.passed) {
      warnings.push(
        `Frozen lockfile verification failed (${frozenCheckResult.command}): ${frozenCheckResult.stderr.slice(0, 200)}`,
      );
    }
  }

  const passed =
    secondaryLockfilesCreated.length === 0 &&
    unexpectedRemovals.length === 0 &&
    (frozenCheckResult === null || frozenCheckResult.passed);

  return {
    passed,
    lockfileFormat: detection.lockfileFormat,
    secondaryLockfilesCreated,
    unexpectedRemovals,
    unexpectedTransitiveChangesCount,
    frozenCheckResult,
    warnings,
  };
}
