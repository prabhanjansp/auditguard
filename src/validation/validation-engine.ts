import fs from 'node:fs';
import path from 'node:path';
import type { CommandResult, PackageManagerName } from '../types/common.js';
import type { RawPackageJson } from '../types/dependency.js';
import type { ValidationCheckResult } from '../types/migration.js';
import { runAllowlistedCommand } from '../security/command-guard.js';
import { safeReadJson } from '../security/path-guard.js';

export interface ValidationCommandSpec {
  checkName: string;
  binary: 'npm' | 'pnpm' | 'yarn' | 'bun' | 'npx';
  args: string[];
}

export function discoverValidationCommands(
  projectRoot: string,
  packageManager: PackageManagerName,
): ValidationCommandSpec[] {
  const pkgPath = path.join(projectRoot, 'package.json');
  if (!fs.existsSync(pkgPath)) return [];

  const manifest = safeReadJson<RawPackageJson>(projectRoot, pkgPath);
  const scripts = manifest.scripts ?? {};
  const pmBin: 'npm' | 'pnpm' | 'yarn' | 'bun' =
    packageManager === 'yarn-classic' || packageManager === 'yarn-berry'
      ? 'yarn'
      : packageManager;

  const makeRunArgs = (scriptName: string): string[] =>
    pmBin === 'npm' ? ['run', scriptName] : ['run', scriptName];

  const orderedScripts: Array<[string, string]> = [
    ['typecheck', 'TypeScript typecheck'],
    ['check-types', 'TypeScript check-types'],
    ['lint', 'ESLint'],
    ['test:unit', 'Unit tests'],
    ['test:integration', 'Integration tests'],
    ['test', 'Project tests'],
    ['build', 'Production build'],
  ];

  const specs: ValidationCommandSpec[] = [];
  for (const [scriptName, label] of orderedScripts) {
    if (scripts[scriptName] && !scripts[scriptName]!.includes('no test specified')) {
      specs.push({
        checkName: label,
        binary: pmBin,
        args: makeRunArgs(scriptName),
      });
    }
  }

  // Fallback tsc check if tsconfig.json exists and no explicit typecheck script was declared
  const hasTypecheckScript = Boolean(scripts.typecheck || scripts['check-types']);
  if (!hasTypecheckScript && fs.existsSync(path.join(projectRoot, 'tsconfig.json'))) {
    const localTsc = path.join(projectRoot, 'node_modules', '.bin', 'tsc');
    if (fs.existsSync(localTsc) || fs.existsSync(`${localTsc}.cmd`)) {
      specs.unshift({
        checkName: 'TypeScript tsc --noEmit',
        binary: 'npx',
        args: ['--no-install', 'tsc', '--noEmit'],
      });
    }
  }

  return specs;
}

export type CommandExecutor = (
  binary: string,
  args: string[],
  cwd: string,
) => Promise<CommandResult>;

export async function runValidationSuite(params: {
  projectRoot: string;
  packageManager: PackageManagerName;
  baselineResults?: ValidationCheckResult[];
  customSpecs?: ValidationCommandSpec[];
  executor?: CommandExecutor;
}): Promise<ValidationCheckResult[]> {
  const specs =
    params.customSpecs ??
    discoverValidationCommands(params.projectRoot, params.packageManager);

  const execFn: CommandExecutor =
    params.executor ??
    ((binary, args, cwd) =>
      runAllowlistedCommand(binary, args, {
        cwd,
        timeoutMs: 180_000,
      }));

  const baselineMap = new Map(
    (params.baselineResults ?? []).map((b) => [b.checkName, b.passed]),
  );

  const results: ValidationCheckResult[] = [];
  for (const spec of specs) {
    const res = await execFn(spec.binary, spec.args, params.projectRoot);
    const baselinePassed = baselineMap.has(spec.checkName)
      ? baselineMap.get(spec.checkName)!
      : null;

    results.push({
      checkName: spec.checkName,
      command: res.command,
      exitCode: res.exitCode,
      durationMs: res.durationMs,
      stdout: res.stdout.slice(-4000),
      stderr: res.stderr.slice(-4000),
      passed: res.passed,
      baselinePassed,
      regressionCausedByMigration:
        !res.passed && (baselinePassed === null || baselinePassed === true),
    });
  }

  return results;
}
