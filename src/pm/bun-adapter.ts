import fs from 'node:fs';
import path from 'node:path';
import { execa } from 'execa';
import type { CommandResult, PackageManagerName } from '../types/common.js';
import type {
  InstallPackageOptions,
  PackageManagerAdapter,
  RawAuditAdvisory,
  UninstallPackageOptions,
} from './types.js';
import {
  runAllowlistedCommand,
  validatePackageName,
  validatePackageSpec,
  validateWorkspaceName,
} from '../security/command-guard.js';
import { assertPathInsideRoot, safeReadJson } from '../security/path-guard.js';
import { stripTrailingGlobSuffix } from '../security/sanitizer.js';
import { NpmAdapter } from './npm-adapter.js';
import { PnpmAdapter } from './pnpm-adapter.js';
import { YarnBerryAdapter, YarnClassicAdapter } from './yarn-adapters.js';

function resolveBunWorkspaceCwd(projectRoot: string, workspaceName?: string): string {
  if (!workspaceName) return projectRoot;
  const clean = validateWorkspaceName(workspaceName);
  const directDir = path.join(projectRoot, clean);
  if (fs.existsSync(path.join(directDir, 'package.json'))) {
    return assertPathInsideRoot(projectRoot, directDir);
  }
  const rootPkg = path.join(projectRoot, 'package.json');
  if (fs.existsSync(rootPkg)) {
    const raw = safeReadJson<{ workspaces?: string[] | { packages?: string[] } }>(projectRoot, rootPkg);
    const globs = Array.isArray(raw.workspaces)
      ? raw.workspaces
      : raw.workspaces?.packages ?? [];
    for (const g of globs) {
      const base = stripTrailingGlobSuffix(g);
      const candidateDir = path.join(projectRoot, base);
      if (!fs.existsSync(candidateDir)) continue;
      for (const entry of fs.readdirSync(candidateDir, { withFileTypes: true })) {
        if (!entry.isDirectory()) continue;
        const pkgFile = path.join(candidateDir, entry.name, 'package.json');
        if (!fs.existsSync(pkgFile)) continue;
        try {
          const pkg = safeReadJson<{ name?: string }>(projectRoot, pkgFile);
          if (pkg.name === clean) {
            return assertPathInsideRoot(projectRoot, path.join(candidateDir, entry.name));
          }
        } catch {
          // ignore malformed workspace manifest
        }
      }
    }
  }
  return projectRoot;
}

export class BunAdapter implements PackageManagerAdapter {
  public readonly name = 'bun' as const;
  public readonly binary = 'bun' as const;
  public readonly lockfileNames = ['bun.lock', 'bun.lockb'];

  public async checkBinaryAvailable(): Promise<boolean> {
    try {
      const res = await execa('bun', ['--version'], { shell: false, reject: false });
      return res.exitCode === 0;
    } catch {
      return false;
    }
  }

  public async installPackage(options: InstallPackageOptions): Promise<CommandResult> {
    const pkg = validatePackageName(options.packageName);
    const spec = validatePackageSpec(`${pkg}@${options.targetVersion}`);
    const args = ['add', spec];

    if (options.dependencyType === 'devDependencies') {
      args.push('--dev');
    } else if (options.dependencyType === 'optionalDependencies') {
      args.push('--optional');
    } else if (options.dependencyType === 'peerDependencies') {
      args.push('--peer');
    }

    if (options.ignoreLifecycleScripts) {
      args.push('--ignore-scripts');
    }
    if (options.dryRun) {
      args.push('--dry-run');
    }

    const cwd = resolveBunWorkspaceCwd(options.projectRoot, options.workspaceName);
    return runAllowlistedCommand(this.binary, args, { cwd });
  }

  public async uninstallPackage(
    options: UninstallPackageOptions,
  ): Promise<CommandResult> {
    const pkg = validatePackageName(options.packageName);
    const args = ['remove', pkg];
    if (options.ignoreLifecycleScripts) {
      args.push('--ignore-scripts');
    }
    const cwd = resolveBunWorkspaceCwd(options.projectRoot, options.workspaceName);
    return runAllowlistedCommand(this.binary, args, { cwd });
  }

  public async verifyFrozenLockfile(projectRoot: string): Promise<CommandResult> {
    return runAllowlistedCommand(
      this.binary,
      ['install', '--frozen-lockfile', '--ignore-scripts'],
      { cwd: projectRoot },
    );
  }

  public async runAudit(_projectRoot: string): Promise<RawAuditAdvisory[]> {
    // Bun relies on OSV + npm registry intelligence in DepGuard
    return [];
  }
}

export function getPackageManagerAdapter(
  manager: PackageManagerName,
): PackageManagerAdapter {
  switch (manager) {
    case 'npm':
      return new NpmAdapter();
    case 'pnpm':
      return new PnpmAdapter();
    case 'yarn-classic':
      return new YarnClassicAdapter();
    case 'yarn-berry':
      return new YarnBerryAdapter();
    case 'bun':
      return new BunAdapter();
  }
}
