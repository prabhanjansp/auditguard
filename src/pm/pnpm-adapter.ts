import { execa } from 'execa';
import type { CommandResult } from '../types/common.js';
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

export class PnpmAdapter implements PackageManagerAdapter {
  public readonly name = 'pnpm' as const;
  public readonly binary = 'pnpm' as const;
  public readonly lockfileNames = ['pnpm-lock.yaml'];

  public async checkBinaryAvailable(): Promise<boolean> {
    try {
      const res = await execa('pnpm', ['--version'], { shell: false, reject: false });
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
      args.push('--save-dev');
    } else if (options.dependencyType === 'optionalDependencies') {
      args.push('--save-optional');
    } else if (options.dependencyType === 'peerDependencies') {
      args.push('--save-peer');
    }

    if (options.workspaceName) {
      args.push('--filter', validateWorkspaceName(options.workspaceName));
    }
    if (options.ignoreLifecycleScripts) {
      args.push('--ignore-scripts');
    }
    if (options.dryRun) {
      args.push('--lockfile-only');
    }

    return runAllowlistedCommand(this.binary, args, { cwd: options.projectRoot });
  }

  public async uninstallPackage(
    options: UninstallPackageOptions,
  ): Promise<CommandResult> {
    const pkg = validatePackageName(options.packageName);
    const args = ['remove', pkg];
    if (options.workspaceName) {
      args.push('--filter', validateWorkspaceName(options.workspaceName));
    }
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

  public async runAudit(projectRoot: string): Promise<RawAuditAdvisory[]> {
    const res = await runAllowlistedCommand(this.binary, ['audit', '--json'], {
      cwd: projectRoot,
      timeoutMs: 30_000,
    });
    if (!res.stdout.trim()) return [];
    try {
      const parsed = JSON.parse(res.stdout) as Record<string, unknown>;
      const advisories: RawAuditAdvisory[] = [];
      const advMap = parsed.advisories as Record<string, Record<string, unknown>> | undefined;
      if (advMap && typeof advMap === 'object') {
        for (const adv of Object.values(advMap)) {
          advisories.push({
            packageName: String(adv.module_name ?? ''),
            title: String(adv.title ?? 'pnpm advisory'),
            severity: String(adv.severity ?? 'medium'),
            url: typeof adv.url === 'string' ? adv.url : undefined,
            cve: Array.isArray(adv.cves) ? String(adv.cves[0] ?? '') : undefined,
            patchedVersions:
              typeof adv.patched_versions === 'string' ? adv.patched_versions : undefined,
          });
        }
      }
      return advisories;
    } catch {
      return [];
    }
  }
}
