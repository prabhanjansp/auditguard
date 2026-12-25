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

export class NpmAdapter implements PackageManagerAdapter {
  public readonly name = 'npm' as const;
  public readonly binary = 'npm' as const;
  public readonly lockfileNames = ['package-lock.json', 'npm-shrinkwrap.json'];

  public async checkBinaryAvailable(): Promise<boolean> {
    const res = await execa('npm', ['--version'], { shell: false, reject: false });
    return res.exitCode === 0;
  }

  public async installPackage(options: InstallPackageOptions): Promise<CommandResult> {
    const pkg = validatePackageName(options.packageName);
    const spec = validatePackageSpec(`${pkg}@${options.targetVersion}`);
    const args = ['install', spec];

    if (options.dependencyType === 'devDependencies') {
      args.push('--save-dev');
    } else if (options.dependencyType === 'optionalDependencies') {
      args.push('--save-optional');
    } else if (options.dependencyType === 'dependencies') {
      args.push('--save-prod');
    }

    if (options.workspaceName) {
      args.push('--workspace', validateWorkspaceName(options.workspaceName));
    }
    if (options.ignoreLifecycleScripts) {
      args.push('--ignore-scripts');
    }
    if (options.dryRun) {
      args.push('--dry-run');
    }

    return runAllowlistedCommand(this.binary, args, { cwd: options.projectRoot });
  }

  public async uninstallPackage(
    options: UninstallPackageOptions,
  ): Promise<CommandResult> {
    const pkg = validatePackageName(options.packageName);
    const args = ['uninstall', pkg];
    if (options.workspaceName) {
      args.push('--workspace', validateWorkspaceName(options.workspaceName));
    }
    if (options.ignoreLifecycleScripts) {
      args.push('--ignore-scripts');
    }
    return runAllowlistedCommand(this.binary, args, { cwd: options.projectRoot });
  }

  public async verifyFrozenLockfile(projectRoot: string): Promise<CommandResult> {
    return runAllowlistedCommand(
      this.binary,
      ['ci', '--dry-run', '--ignore-scripts'],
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
      const vulns = parsed.vulnerabilities as Record<string, Record<string, unknown>> | undefined;
      if (vulns && typeof vulns === 'object') {
        for (const [pkgName, entry] of Object.entries(vulns)) {
          const via = Array.isArray(entry.via) ? entry.via : [];
          for (const item of via) {
            if (item && typeof item === 'object') {
              const obj = item as Record<string, unknown>;
              advisories.push({
                packageName: pkgName,
                title: String(obj.title ?? 'npm audit advisory'),
                severity: String(obj.severity ?? entry.severity ?? 'medium'),
                url: typeof obj.url === 'string' ? obj.url : undefined,
                range: typeof obj.range === 'string' ? obj.range : undefined,
              });
            }
          }
        }
      }
      return advisories;
    } catch {
      return [];
    }
  }
}
