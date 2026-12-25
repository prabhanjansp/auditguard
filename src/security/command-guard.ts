import { execa } from 'execa';
import type { CommandResult } from '../types/common.js';
import { redactSecrets } from '../logging/logger.js';

const ALLOWED_BINARIES = new Set(['npm', 'pnpm', 'yarn', 'bun', 'git', 'node', 'npx']);

const VALID_NPM_PACKAGE_NAME =
  /^(?:@[A-Za-z0-9][A-Za-z0-9-._~]*\/)?[A-Za-z0-9][A-Za-z0-9-._~]*$/;

const VALID_NPM_SPECIFIER =
  /^(?:@[A-Za-z0-9][A-Za-z0-9-._~]*\/)?[A-Za-z0-9][A-Za-z0-9-._~]*(?:@[A-Za-z0-9._^~>=<*+-]+)?$/;

export class CommandSecurityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CommandSecurityError';
  }
}

export function validatePackageName(name: string): string {
  if (!VALID_NPM_PACKAGE_NAME.test(name) || name.length > 214) {
    throw new CommandSecurityError(`Invalid or unsafe package name: "${name}"`);
  }
  return name;
}

export function validatePackageSpec(spec: string): string {
  if (!VALID_NPM_SPECIFIER.test(spec) || spec.length > 260) {
    throw new CommandSecurityError(`Invalid or unsafe package specifier: "${spec}"`);
  }
  return spec;
}

export function validateWorkspaceName(name: string): string {
  const trimmed = name.trim();
  if (
    !trimmed ||
    trimmed.length > 214 ||
    trimmed.startsWith('-') ||
    trimmed.includes('..') ||
    /[\s\0]/.test(trimmed) ||
    !/^(?:@[A-Za-z0-9][A-Za-z0-9-._~]*\/)?[A-Za-z0-9.][A-Za-z0-9-._~/]*$/.test(trimmed)
  ) {
    throw new CommandSecurityError(`Invalid or unsafe workspace identifier: "${name}"`);
  }
  return trimmed;
}

export function assertAllowedBinary(binary: string): void {
  if (!ALLOWED_BINARIES.has(binary)) {
    throw new CommandSecurityError(
      `Executable "${binary}" is not in the DepGuard allowlist.`,
    );
  }
}

export interface RunCommandOptions {
  cwd: string;
  timeoutMs?: number;
  env?: Record<string, string | undefined>;
  allowArbitraryScriptBinary?: boolean;
}

/**
 * Executes a process strictly via argument arrays (`shell: false`) to prevent
 * command injection. By default only allowlisted binaries may run; project
 * validation scripts can explicitly opt into running npm/pnpm/yarn/bun scripts.
 */
export async function runAllowlistedCommand(
  binary: string,
  args: string[],
  options: RunCommandOptions,
): Promise<CommandResult> {
  if (!options.allowArbitraryScriptBinary) {
    assertAllowedBinary(binary);
  }

  for (const arg of args) {
    if (arg.includes('\0')) {
      throw new CommandSecurityError('Null byte detected in command argument.');
    }
  }

  const start = Date.now();
  const res = await execa(binary, args, {
    cwd: options.cwd,
    shell: false,
    reject: false,
    timeout: options.timeoutMs ?? 120_000,
    env: options.env,
  });

  const durationMs = Date.now() - start;
  const exitCode = res.exitCode ?? (res.failed ? 1 : 0);

  return {
    command: `${binary} ${args.join(' ')}`.trim(),
    args,
    exitCode,
    stdout: redactSecrets(res.stdout ?? ''),
    stderr: redactSecrets(res.stderr ?? ''),
    durationMs,
    passed: exitCode === 0 && !res.timedOut,
  };
}
