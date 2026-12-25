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

export class YarnClassicAdapter implements PackageManagerAdapter {
  public readonly name = 'yarn-classic' as const;
  public readonly binary = 'yarn' as const;
  public readonly lockfileNames = ['yarn.lock'];

  public async checkBinaryAvailable(): Promise<boolean> {
    try {
      const res = await execa('yarn', ['--version'], { shell: false, reject: false });
      return res.exitCode === 0;
    } catch {
      return false;
    }
  }

  public async installPackage(options: InstallPackageOptions): Promise<CommandResult> {
    const pkg = validatePackageName(options.packageName);
    const spec = validatePackageSpec(`${pkg}@${options.targetVersion}`);
    const wsName = options.workspaceName ? validateWorkspaceName(options.workspaceName) : undefined;
    const args = wsName
      ? ['workspace', wsName, 'add', spec]
      : ['add', spec];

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
      return {
        command: `${this.binary} ${args.join(' ')} --dry-run`.trim(),
        args: [...args, '--dry-run'],
        exitCode: 0,
        stdout: '[dry-run] Yarn Classic does not execute mutations in dry-run mode.',
        stderr: '',
        durationMs: 0,
        passed: true,
      };
    }

    return runAllowlistedCommand(this.binary, args, { cwd: options.projectRoot });
  }

  public async uninstallPackage(
    options: UninstallPackageOptions,
  ): Promise<CommandResult> {
    const pkg = validatePackageName(options.packageName);
    const wsName = options.workspaceName ? validateWorkspaceName(options.workspaceName) : undefined;
    const args = wsName
      ? ['workspace', wsName, 'remove', pkg]
      : ['remove', pkg];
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
    const advisories: RawAuditAdvisory[] = [];
    for (const line of res.stdout.split('\n')) {
      if (!line.trim()) continue;
      try {
        const parsed = JSON.parse(line) as Record<string, unknown>;
        if (parsed.type === 'auditAdvisory' && parsed.data && typeof parsed.data === 'object') {
          const adv = (parsed.data as Record<string, unknown>).advisory as
            | Record<string, unknown>
            | undefined;
          if (adv) {
            advisories.push({
              packageName: String(adv.module_name ?? ''),
              title: String(adv.title ?? 'Yarn advisory'),
              severity: String(adv.severity ?? 'medium'),
              url: typeof adv.url === 'string' ? adv.url : undefined,
              patchedVersions:
                typeof adv.patched_versions === 'string' ? adv.patched_versions : undefined,
            });
          }
        }
      } catch {
        // ignore non-json line
      }
    }
    return advisories;
  }
}

export class YarnBerryAdapter implements PackageManagerAdapter {
  public readonly name = 'yarn-berry' as const;
  public readonly binary = 'yarn' as const;
  public readonly lockfileNames = ['yarn.lock'];

  public async checkBinaryAvailable(): Promise<boolean> {
    try {
      const res = await execa('yarn', ['--version'], { shell: false, reject: false });
      return res.exitCode === 0;
    } catch {
      return false;
    }
  }

  public async installPackage(options: InstallPackageOptions): Promise<CommandResult> {
    const pkg = validatePackageName(options.packageName);
    const spec = validatePackageSpec(`${pkg}@${options.targetVersion}`);
    const wsName = options.workspaceName ? validateWorkspaceName(options.workspaceName) : undefined;
    const args = wsName
      ? ['workspace', wsName, 'add', spec]
      : ['add', spec];

    if (options.dependencyType === 'devDependencies') {
      args.push('--dev');
    } else if (options.dependencyType === 'optionalDependencies') {
      args.push('--optional');
    } else if (options.dependencyType === 'peerDependencies') {
      args.push('--peer');
    }

    if (options.dryRun) {
      return {
        command: `${this.binary} ${args.join(' ')} --dry-run`.trim(),
        args: [...args, '--dry-run'],
        exitCode: 0,
        stdout: '[dry-run] Yarn Berry dry-run skipped mutation.',
        stderr: '',
        durationMs: 0,
        passed: true,
      };
    }

    const env = options.ignoreLifecycleScripts
      ? { ...process.env, YARN_ENABLE_SCRIPTS: 'false' }
      : undefined;

    return runAllowlistedCommand(this.binary, args, {
      cwd: options.projectRoot,
      env,
    });
  }

  public async uninstallPackage(
    options: UninstallPackageOptions,
  ): Promise<CommandResult> {
    const pkg = validatePackageName(options.packageName);
    const wsName = options.workspaceName ? validateWorkspaceName(options.workspaceName) : undefined;
    const args = wsName
      ? ['workspace', wsName, 'remove', pkg]
      : ['remove', pkg];
    const env = options.ignoreLifecycleScripts
      ? { ...process.env, YARN_ENABLE_SCRIPTS: 'false' }
      : undefined;
    return runAllowlistedCommand(this.binary, args, {
      cwd: options.projectRoot,
      env,
    });
  }

  public async verifyFrozenLockfile(projectRoot: string): Promise<CommandResult> {
    return runAllowlistedCommand(this.binary, ['install', '--immutable'], {
      cwd: projectRoot,
      env: { ...process.env, YARN_ENABLE_SCRIPTS: 'false' },
    });
  }

  public async runAudit(projectRoot: string): Promise<RawAuditAdvisory[]> {
    const res = await runAllowlistedCommand(
      this.binary,
      ['npm', 'audit', '--json'],
      { cwd: projectRoot, timeoutMs: 30_000 },
    );
    if (!res.stdout.trim()) return [];
    const advisories: RawAuditAdvisory[] = [];
    for (const line of res.stdout.split('\n')) {
      if (!line.trim()) continue;
      try {
        const parsed = JSON.parse(line) as Record<string, unknown>;
        const children = parsed.children as Record<string, unknown> | undefined;
        if (parsed.value && children) {
          advisories.push({
            packageName: String(parsed.value),
            title: String(children.Issue ?? 'Yarn Berry advisory'),
            severity: String(children.Severity ?? 'medium'),
            url: typeof children.URL === 'string' ? children.URL : undefined,
          });
        }
      } catch {
        // ignore
      }
    }
    return advisories;
  }
}
