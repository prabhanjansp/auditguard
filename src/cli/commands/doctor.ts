import fs from 'node:fs';
import path from 'node:path';
import { execa } from 'execa';
import {
  createAIProviderFromConfig,
  listSupportedAIProviders,
} from '../../ai/reasoning-engine.js';
import { getDefaultConfig, loadConfig } from '../../config/config-manager.js';
import { loadProjectDotEnv } from '../../config/env-loader.js';
import { detectPackageManager } from '../../pm/detector.js';

export interface DoctorCheck {
  name: string;
  status: 'pass' | 'warn' | 'fail';
  detail: string;
}

export interface DoctorReport {
  cwd: string;
  healthy: boolean;
  checks: DoctorCheck[];
}

export async function runDoctorCommand(cwd = process.cwd()): Promise<DoctorReport> {
  const resolved = path.resolve(cwd);
  loadProjectDotEnv(resolved);
  const checks: DoctorCheck[] = [];

  // 1. Node version check
  const major = Number.parseInt(process.versions.node.split('.')[0] ?? '0', 10);
  checks.push({
    name: 'Node.js runtime',
    status: major >= 22 ? 'pass' : 'fail',
    detail: `v${process.versions.node} (requires >=22.0.0 for built-in node:sqlite)`,
  });

  // 2. Built-in node:sqlite check
  try {
    const sqlite = await import('node:sqlite');
    const db = new sqlite.DatabaseSync(':memory:');
    db.close();
    checks.push({
      name: 'SQLite storage engine',
      status: 'pass',
      detail: 'node:sqlite DatabaseSync operational',
    });
  } catch (err) {
    checks.push({
      name: 'SQLite storage engine',
      status: 'fail',
      detail: `node:sqlite unavailable: ${(err as Error).message}`,
    });
  }

  // 3. Config check
  let pmPref: 'auto' | 'npm' | 'pnpm' | 'yarn-classic' | 'yarn-berry' | 'bun' = 'auto';
  let loadedConfig = getDefaultConfig();
  try {
    const cfg = loadConfig(resolved);
    pmPref = cfg.config.packageManager;
    loadedConfig = cfg.config;
    checks.push({
      name: 'DepGuard configuration',
      status: 'pass',
      detail: cfg.exists
        ? `Valid .depguardrc.json loaded (${cfg.configPath})`
        : 'Using safe defaults (.depguardrc.json not present)',
    });
  } catch (err) {
    checks.push({
      name: 'DepGuard configuration',
      status: 'fail',
      detail: (err as Error).message,
    });
  }

  // 4. AI Provider status check
  const providers = listSupportedAIProviders();
  const activeProvider = createAIProviderFromConfig(loadedConfig);
  const configuredDesc = providers.find((p) => p.id === loadedConfig.ai.provider);
  const detectedKeyProviders = providers
    .filter((p) => p.requiresApiKey && p.keyConfigured)
    .map((p) => p.id);
  const aiStatus: DoctorCheck['status'] =
    loadedConfig.ai.provider !== 'local-fallback' &&
    loadedConfig.ai.provider !== 'none' &&
    activeProvider.name === 'local-fallback'
      ? 'warn'
      : 'pass';
  checks.push({
    name: 'AI provider',
    status: aiStatus,
    detail: `Configured="${loadedConfig.ai.provider}", Active="${activeProvider.name}"${configuredDesc?.defaultEnvVar ? ` (expected env: ${loadedConfig.ai.apiKeyEnvVar ?? configuredDesc.defaultEnvVar})` : ''}; API keys detected in env: [${detectedKeyProviders.join(', ') || 'none'}]`,
  });

  // 5. Manifest & Package manager detection
  const hasPkgJson = fs.existsSync(path.join(resolved, 'package.json'));
  checks.push({
    name: 'Project manifest',
    status: hasPkgJson ? 'pass' : 'warn',
    detail: hasPkgJson
      ? 'Found root package.json'
      : 'No package.json in current directory',
  });

  const pmResult = await detectPackageManager(resolved, { preference: pmPref });
  checks.push({
    name: 'Package manager detection',
    status:
      pmResult.conflicts.length > 0
        ? 'fail'
        : pmResult.manager
          ? 'pass'
          : 'warn',
    detail:
      pmResult.conflicts.length > 0
        ? `Conflicts: ${pmResult.conflicts.map((c) => c.reason).join('; ')}`
        : `Detected ${pmResult.manager ?? 'none'} (confidence: ${pmResult.confidence}, runner: ${pmResult.runner}, lockfile: ${pmResult.lockfileFormat ?? 'none'})`,
  });

  // 6. Git status check
  try {
    const gitRes = await execa('git', ['status', '--porcelain'], {
      cwd: resolved,
      shell: false,
      reject: false,
      timeout: 3000,
    });
    if (gitRes.exitCode === 0) {
      const dirtyLines = gitRes.stdout.trim() ? gitRes.stdout.trim().split('\n').length : 0;
      checks.push({
        name: 'Git working tree',
        status: dirtyLines === 0 ? 'pass' : 'warn',
        detail:
          dirtyLines === 0
            ? 'Clean working tree'
            : `${dirtyLines} uncommitted change(s) detected (pre-migration backups recommended)`,
      });
    } else {
      checks.push({
        name: 'Git working tree',
        status: 'warn',
        detail: 'Not a Git repository (file backups will still protect migrations)',
      });
    }
  } catch {
    checks.push({
      name: 'Git working tree',
      status: 'warn',
      detail: 'git binary not available',
    });
  }

  return {
    cwd: resolved,
    healthy: checks.every((c) => c.status !== 'fail'),
    checks,
  };
}
