import fs from 'node:fs';
import path from 'node:path';
import { execa } from 'execa';
import type { PackageManagerName, RunnerName } from '../types/common.js';
import type { PackageManagerPreference } from '../types/config.js';
import type {
  DetectionSignal,
  PackageManagerConflict,
  PackageManagerDetectionResult,
} from './types.js';
import { safeReadJson, safeReadText } from '../security/path-guard.js';

export class PackageManagerConflictError extends Error {
  public readonly detection: PackageManagerDetectionResult;

  constructor(detection: PackageManagerDetectionResult) {
    const conflictText = detection.conflicts
      .map((c) => `${c.managers.join(' vs ')}: ${c.reason}`)
      .join('; ');
    super(
      `Conflicting package manager signals detected (${conflictText}). Specify --pm or set "packageManager" in .depguardrc.json instead of guessing.`,
    );
    this.name = 'PackageManagerConflictError';
    this.detection = detection;
  }
}

export function detectInvokingRunner(
  env: NodeJS.ProcessEnv = process.env,
): RunnerName {
  const execPath = (env.npm_execpath ?? '').toLowerCase();
  const ua = (env.npm_config_user_agent ?? '').toLowerCase();
  const argv0 = (process.argv[1] ?? '').toLowerCase();

  if (execPath.includes('pnpm') || ua.includes('pnpm')) {
    if (argv0.includes('dlx') || env.PNPM_HOME) {
      return ua.includes('pnpm') && execPath.includes('dlx') ? 'pnpm dlx' : 'pnpm dlx';
    }
    return 'pnpm dlx';
  }
  if (execPath.includes('yarn') || ua.includes('yarn')) {
    return 'yarn dlx';
  }
  if (execPath.includes('bun') || ua.includes('bun') || argv0.includes('.bun')) {
    return 'bunx';
  }
  if (execPath.includes('npx') || argv0.includes('_npx') || ua.includes('npm')) {
    return 'npx';
  }
  return 'direct';
}

export async function detectAvailableBinaries(): Promise<
  Record<PackageManagerName, boolean>
> {
  const check = async (bin: string): Promise<boolean> => {
    try {
      const res = await execa(bin, ['--version'], {
        shell: false,
        reject: false,
        timeout: 3000,
      });
      return res.exitCode === 0;
    } catch {
      return false;
    }
  };

  const [hasNpm, hasPnpm, hasYarn, hasBun] = await Promise.all([
    check('npm'),
    check('pnpm'),
    check('yarn'),
    check('bun'),
  ]);

  let yarnMajor = 1;
  if (hasYarn) {
    try {
      const res = await execa('yarn', ['--version'], {
        shell: false,
        reject: false,
        timeout: 3000,
      });
      const major = Number.parseInt((res.stdout ?? '1').split('.')[0] ?? '1', 10);
      if (!Number.isNaN(major)) yarnMajor = major;
    } catch {
      yarnMajor = 1;
    }
  }

  return {
    npm: hasNpm,
    pnpm: hasPnpm,
    'yarn-classic': hasYarn && yarnMajor < 2,
    'yarn-berry': hasYarn && yarnMajor >= 2,
    bun: hasBun,
  };
}

function classifyYarnLock(
  projectRoot: string,
  yarnLockPath: string,
): 'yarn-classic' | 'yarn-berry' {
  const yarnrcYml = path.join(projectRoot, '.yarnrc.yml');
  const yarnDir = path.join(projectRoot, '.yarn');
  if (fs.existsSync(yarnrcYml) || fs.existsSync(yarnDir)) {
    return 'yarn-berry';
  }
  const head = safeReadText(projectRoot, yarnLockPath).slice(0, 1024);
  if (head.includes('__metadata:')) {
    return 'yarn-berry';
  }
  return 'yarn-classic';
}

function parsePackageManagerField(rawField: unknown): {
  manager: PackageManagerName | null;
  version: string | null;
} {
  if (typeof rawField !== 'string' || !rawField.trim()) {
    return { manager: null, version: null };
  }
  const [rawName, rawVer] = rawField.trim().split('@');
  const version = rawVer ?? null;
  if (rawName === 'npm') return { manager: 'npm', version };
  if (rawName === 'pnpm') return { manager: 'pnpm', version };
  if (rawName === 'bun') return { manager: 'bun', version };
  if (rawName === 'yarn') {
    const major = version ? Number.parseInt(version.split('.')[0] ?? '1', 10) : 1;
    return {
      manager: !Number.isNaN(major) && major >= 2 ? 'yarn-berry' : 'yarn-classic',
      version,
    };
  }
  return { manager: null, version: null };
}

export interface DetectPackageManagerOptions {
  preference?: PackageManagerPreference;
  checkBinaries?: boolean;
  env?: NodeJS.ProcessEnv;
}

export async function detectPackageManager(
  projectRoot: string,
  options: DetectPackageManagerOptions = {},
): Promise<PackageManagerDetectionResult> {
  const preference = options.preference ?? 'auto';
  const runner = detectInvokingRunner(options.env);
  const availableBinaries =
    options.checkBinaries === false
      ? { npm: true, pnpm: false, 'yarn-classic': false, 'yarn-berry': false, bun: false }
      : await detectAvailableBinaries();

  const signals: DetectionSignal[] = [];
  let declaredVersion: string | null = null;
  let lockfilePath: string | null = null;
  let lockfileFormat: PackageManagerDetectionResult['lockfileFormat'] = null;

  // 1. package.json packageManager field + workspaces
  const rootPkgPath = path.join(projectRoot, 'package.json');
  if (fs.existsSync(rootPkgPath)) {
    try {
      const pkg = safeReadJson<Record<string, unknown>>(projectRoot, rootPkgPath);
      const pmParsed = parsePackageManagerField(pkg.packageManager);
      if (pmParsed.manager) {
        declaredVersion = pmParsed.version;
        signals.push({
          source: 'packageManager-field',
          manager: pmParsed.manager,
          detail: `package.json packageManager="${String(pkg.packageManager)}"`,
          weight: 50,
          filePath: rootPkgPath,
        });
      }
    } catch {
      // Malformed package.json will be surfaced by project discovery
    }
  }

  // 2. Lockfiles
  const lockCandidates: Array<{
    file: string;
    format: PackageManagerDetectionResult['lockfileFormat'];
    resolveManager: (p: string) => PackageManagerName;
  }> = [
    { file: 'package-lock.json', format: 'package-lock.json', resolveManager: () => 'npm' },
    { file: 'npm-shrinkwrap.json', format: 'npm-shrinkwrap.json', resolveManager: () => 'npm' },
    { file: 'pnpm-lock.yaml', format: 'pnpm-lock.yaml', resolveManager: () => 'pnpm' },
    {
      file: 'yarn.lock',
      format: 'yarn-classic',
      resolveManager: (p) => classifyYarnLock(projectRoot, p),
    },
    { file: 'bun.lock', format: 'bun.lock', resolveManager: () => 'bun' },
    { file: 'bun.lockb', format: 'bun.lockb', resolveManager: () => 'bun' },
  ];

  const detectedLockfiles: Array<{
    manager: PackageManagerName;
    filePath: string;
    format: NonNullable<PackageManagerDetectionResult['lockfileFormat']>;
  }> = [];

  for (const cand of lockCandidates) {
    const fullPath = path.join(projectRoot, cand.file);
    if (fs.existsSync(fullPath)) {
      const mgr = cand.resolveManager(fullPath);
      const fmt =
        cand.file === 'yarn.lock'
          ? mgr === 'yarn-berry'
            ? 'yarn-berry'
            : 'yarn-classic'
          : cand.format!;
      detectedLockfiles.push({ manager: mgr, filePath: fullPath, format: fmt });
      signals.push({
        source: 'lockfile',
        manager: mgr,
        detail: `Found lockfile ${cand.file}`,
        weight: 45,
        filePath: fullPath,
      });
    }
  }

  // 3. Workspace & RC config files
  if (fs.existsSync(path.join(projectRoot, 'pnpm-workspace.yaml'))) {
    signals.push({
      source: 'workspace-config',
      manager: 'pnpm',
      detail: 'Found pnpm-workspace.yaml',
      weight: 30,
      filePath: path.join(projectRoot, 'pnpm-workspace.yaml'),
    });
  }
  if (fs.existsSync(path.join(projectRoot, '.yarnrc.yml'))) {
    signals.push({
      source: 'rc-file',
      manager: 'yarn-berry',
      detail: 'Found .yarnrc.yml',
      weight: 30,
      filePath: path.join(projectRoot, '.yarnrc.yml'),
    });
  }
  if (fs.existsSync(path.join(projectRoot, 'bunfig.toml'))) {
    signals.push({
      source: 'rc-file',
      manager: 'bun',
      detail: 'Found bunfig.toml',
      weight: 25,
      filePath: path.join(projectRoot, 'bunfig.toml'),
    });
  }
  if (fs.existsSync(path.join(projectRoot, '.npmrc'))) {
    signals.push({
      source: 'rc-file',
      manager: 'npm',
      detail: 'Found .npmrc (note: shared by pnpm as well)',
      weight: 5,
      filePath: path.join(projectRoot, '.npmrc'),
    });
  }

  // 4. Explicit preference overrides conflict ambiguity
  if (preference !== 'auto') {
    signals.unshift({
      source: 'config-override',
      manager: preference,
      detail: `Explicit packageManager preference="${preference}"`,
      weight: 100,
    });
    const matchedLock = detectedLockfiles.find((l) => l.manager === preference);
    return {
      manager: preference,
      runner,
      lockfilePath: matchedLock?.filePath ?? detectedLockfiles[0]?.filePath ?? null,
      lockfileFormat: matchedLock?.format ?? detectedLockfiles[0]?.format ?? null,
      declaredVersion,
      availableBinaries,
      confidence: 'high',
      signals,
      conflicts: [],
    };
  }

  // 5. Check for hard conflicts
  const conflicts: PackageManagerConflict[] = [];
  const uniqueLockManagers = [...new Set(detectedLockfiles.map((l) => l.manager))];
  if (uniqueLockManagers.length > 1) {
    conflicts.push({
      managers: uniqueLockManagers,
      reason: `Multiple lockfiles found: ${detectedLockfiles.map((l) => path.basename(l.filePath)).join(', ')}`,
      signals: signals.filter((s) => s.source === 'lockfile'),
    });
  }

  const pmFieldSignal = signals.find((s) => s.source === 'packageManager-field');
  if (
    pmFieldSignal &&
    uniqueLockManagers.length === 1 &&
    uniqueLockManagers[0] !== pmFieldSignal.manager
  ) {
    conflicts.push({
      managers: [pmFieldSignal.manager, uniqueLockManagers[0]!],
      reason: `${pmFieldSignal.detail} conflicts with lockfile for ${uniqueLockManagers[0]}`,
      signals: [pmFieldSignal, ...signals.filter((s) => s.source === 'lockfile')],
    });
  }

  // Also detect pnpm-workspace.yaml conflicting with non-pnpm lockfile
  const pnpmWs = signals.find((s) => s.source === 'workspace-config');
  if (pnpmWs && uniqueLockManagers.length === 1 && uniqueLockManagers[0] !== 'pnpm') {
    conflicts.push({
      managers: ['pnpm', uniqueLockManagers[0]!],
      reason: `pnpm-workspace.yaml conflicts with ${uniqueLockManagers[0]} lockfile`,
      signals: [pnpmWs, ...signals.filter((s) => s.source === 'lockfile')],
    });
  }

  if (conflicts.length > 0) {
    return {
      manager: null,
      runner,
      lockfilePath: null,
      lockfileFormat: null,
      declaredVersion,
      availableBinaries,
      confidence: 'conflict',
      signals,
      conflicts,
    };
  }

  // 6. Score strong signals when no conflicts exist
  const totals = new Map<PackageManagerName, number>();
  for (const sig of signals) {
    totals.set(sig.manager, (totals.get(sig.manager) ?? 0) + sig.weight);
  }

  // Fallback to invoking runner or available binary if no project signals exist
  if (totals.size === 0) {
    const runnerMap: Partial<Record<RunnerName, PackageManagerName>> = {
      npx: 'npm',
      'pnpm dlx': 'pnpm',
      'yarn dlx': availableBinaries['yarn-berry'] ? 'yarn-berry' : 'yarn-classic',
      bunx: 'bun',
    };
    const fromRunner = runnerMap[runner];
    if (fromRunner) {
      signals.push({
        source: 'invoking-runner',
        manager: fromRunner,
        detail: `Inferred from invoking runner ${runner}`,
        weight: 10,
      });
      return {
        manager: fromRunner,
        runner,
        lockfilePath: null,
        lockfileFormat: null,
        declaredVersion,
        availableBinaries,
        confidence: 'low',
        signals,
        conflicts: [],
      };
    }
    if (availableBinaries.npm) {
      signals.push({
        source: 'available-binary',
        manager: 'npm',
        detail: 'Defaulted to available npm binary (no lockfile present)',
        weight: 5,
      });
      return {
        manager: 'npm',
        runner,
        lockfilePath: null,
        lockfileFormat: null,
        declaredVersion,
        availableBinaries,
        confidence: 'low',
        signals,
        conflicts: [],
      };
    }
    return {
      manager: null,
      runner,
      lockfilePath: null,
      lockfileFormat: null,
      declaredVersion,
      availableBinaries,
      confidence: 'none',
      signals,
      conflicts: [],
    };
  }

  const ranked = [...totals.entries()].sort((a, b) => b[1] - a[1]);
  const winner = ranked[0]![0];
  const topScore = ranked[0]![1];
  const matchedLock = detectedLockfiles.find((l) => l.manager === winner);
  lockfilePath = matchedLock?.filePath ?? null;
  lockfileFormat = matchedLock?.format ?? null;

  return {
    manager: winner,
    runner,
    lockfilePath,
    lockfileFormat,
    declaredVersion,
    availableBinaries,
    confidence: topScore >= 45 ? 'high' : topScore >= 20 ? 'medium' : 'low',
    signals,
    conflicts: [],
  };
}
