#!/usr/bin/env node
import { Command } from 'commander';
import fs from 'node:fs';
import path from 'node:path';
import { runInitCommand } from './commands/init.js';
import {
  runConfigGet,
  runConfigSet,
  runConfigShow,
  runConfigValidate,
} from './commands/config.js';
import { runDoctorCommand } from './commands/doctor.js';
import { runReportCommand, runScanCommand } from './commands/scan.js';
import { runUpgradeCommand } from './commands/upgrade.js';
import {
  runHistoryCommand,
  runRollbackCommand,
} from './commands/history-rollback.js';
import type {
  AIProviderKind,
  PackageManagerPreference,
} from '../types/config.js';
import { listSupportedAIProviders } from '../ai/reasoning-engine.js';
import { loadProjectDotEnv } from '../config/env-loader.js';

function readPackageVersion(): string {
  try {
    const pkgPath = new URL('../../package.json', import.meta.url);
    const parsed = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { version?: string };
    return parsed.version || '0.1.0';
  } catch {
    return '0.1.0';
  }
}

export const DEPGUARD_VERSION = readPackageVersion();

export function createCliProgram(): Command {
  const program = new Command();

  program
    .name('auditguard')
    .description(
      'AuditGuard — Intelligent dependency auditing, ecosystem intelligence, and automated package migration agent.',
    )
    .version(DEPGUARD_VERSION);

  program
    .command('init')
    .description('Initialize .depguardrc.json with safe defaults')
    .option('-y, --yes', 'Accept default settings without prompting', false)
    .option('--force', 'Overwrite an existing .depguardrc.json', false)
    .option(
      '--pm <manager>',
      'Explicit package manager (auto, npm, pnpm, yarn-classic, yarn-berry, bun)',
    )
    .option(
      '--ai-provider <provider>',
      'AI provider (groq, openai, anthropic, gemini, openai-compatible, local-fallback, none)',
    )
    .option('--ai-model <model>', 'Model override for configured AI provider')
    .option('--cwd <dir>', 'Target project directory', process.cwd())
    .action(
      async (opts: {
        yes?: boolean;
        force?: boolean;
        pm?: PackageManagerPreference;
        aiProvider?: AIProviderKind;
        aiModel?: string;
        cwd?: string;
      }) => {
        await runInitCommand({
          cwd: opts.cwd,
          yes: opts.yes,
          force: opts.force,
          pm: opts.pm,
          aiProvider: opts.aiProvider,
          aiModel: opts.aiModel,
        });
      },
    );

  program
    .command('scan')
    .description('Scan project dependencies, ecosystem health, CVEs, and AST usage')
    .option('--severity <level>', 'Filter report output by severity (critical, high, medium, low)')
    .option('--fail-on <level>', 'Exit with non-zero code if vulnerabilities meet threshold (critical, high, medium, low, informational)')
    .option('--format <format>', 'Report format (html, json, or sarif)', 'html')
    .option('--no-ai', 'Disable AI reasoning and run deterministic local analysis only')
    .option('--offline', 'Use local SQLite cache and lockfile data without network calls', false)
    .option('--workspace <name>', 'Scan a specific monorepo workspace')
    .option('--open', 'Open the interactive local dashboard after scan', false)
    .option('--out <path>', 'Custom output report path')
    .option('--concurrency <n>', 'Concurrent package investigation workers')
    .option('--pm <manager>', 'Explicit package manager override')
    .option('--no-db', 'Run scan using ephemeral in-memory SQLite storage')
    .option('--cwd <dir>', 'Target project directory', process.cwd())
    .action(async (opts) => {
      await runScanCommand({
        cwd: opts.cwd,
        severity: opts.severity,
        failOn: opts.failOn,
        format: opts.format,
        noAi: opts.ai === false,
        offline: opts.offline,
        workspace: opts.workspace,
        open: opts.open,
        out: opts.out,
        concurrency: opts.concurrency ? Number(opts.concurrency) : undefined,
        pm: opts.pm,
        noDb: opts.db === false,
      });
    });

  program
    .command('report')
    .description('Inspect or open the generated audit report and local dashboard')
    .option('--open', 'Launch local dashboard UI in browser', false)
    .option('--scan-id <id>', 'Inspect a specific scan ID')
    .option('--cwd <dir>', 'Target project directory', process.cwd())
    .action(async (opts: { open?: boolean; scanId?: string; cwd?: string }) => {
      await runReportCommand(opts);
    });

  program
    .command('upgrade')
    .description('Review and apply approved dependency & AST code migrations')
    .option('--dry-run', 'Preview migration plan and code diffs without applying changes')
    .option('--severity <categories>', 'Severity categories (critical, high, medium-low, all)', 'critical')
    .option('--packages <csv>', 'Specific comma-separated package names to include')
    .option('--interactive', 'Prompt interactively for approval before migrating', false)
    .option('--yes', 'Explicitly approve executing the selected migration plan', false)
    .option('--allow-sensitive', 'Permit modifying files flagged as auth/payment/db/public-API', false)
    .option('--offline', 'Use cached data if a scan is needed', false)
    .option('--cwd <dir>', 'Target project directory', process.cwd())
    .action(async (opts) => {
      await runUpgradeCommand(opts);
    });

  program
    .command('history')
    .description('View past dependency scans and migration records')
    .option('--limit <n>', 'Maximum rows to show', '15')
    .option('--json', 'Output JSON', false)
    .option('--cwd <dir>', 'Target project directory', process.cwd())
    .action((opts: { limit?: string; json?: boolean; cwd?: string }) => {
      runHistoryCommand({
        cwd: opts.cwd,
        limit: opts.limit ? Number(opts.limit) : 15,
        json: opts.json,
      });
    });

  program
    .command('rollback')
    .description('Restore package.json, lockfile, and source files from a migration backup')
    .option('--migration-id <id>', 'Specific migration backup ID to restore')
    .option('--latest', 'Restore the most recent migration backup', true)
    .option('--sync', 'Re-install dependencies (--ignore-scripts) after restoring lockfile', false)
    .option('--cwd <dir>', 'Target project directory', process.cwd())
    .action(async (opts: { migrationId?: string; latest?: boolean; sync?: boolean; cwd?: string }) => {
      await runRollbackCommand(opts);
    });

  program
    .command('doctor')
    .description('Check Node runtime, package manager detection, config, SQLite, and Git status')
    .option('--json', 'Output JSON diagnostics', false)
    .option('--cwd <dir>', 'Target project directory', process.cwd())
    .action(async (opts: { json?: boolean; cwd?: string }) => {
      const report = await runDoctorCommand(opts.cwd);
      if (opts.json) {
        console.log(JSON.stringify(report, null, 2));
      } else {
        console.log(`DepGuard AI Doctor — ${report.cwd}\n`);
        for (const check of report.checks) {
          const icon =
            check.status === 'pass' ? '[PASS]' : check.status === 'warn' ? '[WARN]' : '[FAIL]';
          console.log(`${icon} ${check.name}: ${check.detail}`);
        }
      }
      if (!report.healthy) {
        process.exitCode = 1;
      }
    });

  const cfgCmd = program
    .command('config')
    .description('Inspect, validate, or update .depguardrc.json');

  cfgCmd
    .command('show')
    .option('--cwd <dir>', 'Target project directory', process.cwd())
    .action((opts: { cwd?: string }) => {
      console.log(JSON.stringify(runConfigShow(opts.cwd), null, 2));
    });

  cfgCmd
    .command('validate')
    .option('--cwd <dir>', 'Target project directory', process.cwd())
    .action((opts: { cwd?: string }) => {
      const res = runConfigValidate(opts.cwd);
      console.log(`Configuration is valid (${res.configPath ?? 'defaults'}).`);
    });

  cfgCmd
    .command('get <key>')
    .option('--cwd <dir>', 'Target project directory', process.cwd())
    .action((key: string, opts: { cwd?: string }) => {
      console.log(JSON.stringify(runConfigGet(key, opts.cwd), null, 2));
    });

  cfgCmd
    .command('set <key> <value>')
    .option('--cwd <dir>', 'Target project directory', process.cwd())
    .action((key: string, value: string, opts: { cwd?: string }) => {
      const saved = runConfigSet(key, value, opts.cwd);
      console.log(`Updated ${path.basename(saved)}`);
    });

  program
    .command('ai-providers')
    .description('List all supported AI providers, models, and environment key detection status')
    .option('--cwd <dir>', 'Target project directory', process.cwd())
    .action((opts: { cwd?: string }) => {
      loadProjectDotEnv(path.resolve(opts.cwd ?? process.cwd()));
      const providers = listSupportedAIProviders();
      console.log('Supported DepGuard AI Providers:\n');
      for (const p of providers) {
        const keyInfo = p.requiresApiKey
          ? `env=${p.defaultEnvVar} (${p.keyConfigured ? 'key detected' : 'key not set'})`
          : 'no API key required';
        console.log(`- ${p.id}: ${p.label} | defaultModel=${p.defaultModel} | ${keyInfo}`);
      }
    });

  return program;
}

const isMain =
  process.argv[1] &&
  (process.argv[1].endsWith('index.js') ||
    process.argv[1].endsWith('auditguard') ||
    process.argv[1].endsWith('depguard'));

if (isMain) {
  createCliProgram()
    .parseAsync(process.argv)
    .catch((err: unknown) => {
      console.error(`[depguard:error] ${(err as Error).message}`);
      process.exit(1);
    });
}
