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
} from '../security/command-guard.js';
import { NpmAdapter } from './npm-adapter.js';
import { PnpmAdapter } from './pnpm-adapter.js';
import { YarnBerryAdapter, YarnClassicAdapter } from './yarn-adapters.js';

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

    return runAllowlistedCommand(this.binary, args, { cwd: options.projectRoot });
  }

  public async uninstallPackage(
    options: UninstallPackageOptions,
  ): Promise<CommandResult> {
    const pkg = validatePackageName(options.packageName);
    const args = ['remove', pkg];
    if (options.ignoreLifecycleScripts) {
      args.push('--ignore-scripts');
    }
    return runAllowlistedCommand(this.binary, args, { cwd: options.projectRoot });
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
