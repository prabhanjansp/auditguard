import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';
import { execa } from 'execa';
import { loadConfig } from '../../config/config-manager.js';
import { safeWriteText } from '../../security/path-guard.js';
import { loadProjectDotEnv } from '../../config/env-loader.js';
import { executeMigrationPlan } from '../../migration/migration-engine.js';
import { buildMigrationPreview } from '../../migration/migration-planner.js';
import { rollbackMigration } from '../../migration/rollback-manager.js';
import { runAuditScan } from '../../orchestrator/scan-orchestrator.js';
import { getPackageManagerAdapter } from '../../pm/bun-adapter.js';
import { PackageManagerConflictError } from '../../pm/detector.js';
import { generateSarifReport } from '../../report/sarif-generator.js';
import { createDashboardServer } from '../../server/app.js';
import { DepGuardDatabase } from '../../storage/database.js';
import {
  DepGuardRepository,
  rehydrateAuditReport,
} from '../../storage/repositories.js';
import type { PackageManagerName, Severity } from '../../types/common.js';
import type { PackageManagerPreference } from '../../types/config.js';
import type { AuditReport } from '../../types/report.js';

const SEVERITY_ORDER: Record<Severity, number> = {
  Critical: 5,
  High: 4,
  Medium: 3,
  Low: 2,
  Informational: 1,
};

function normalizeSeverityArg(raw?: string): Severity | undefined {
  if (!raw) return undefined;
  const s = raw.trim().toLowerCase();
  if (s === 'critical') return 'Critical';
  if (s === 'high') return 'High';
  if (s === 'medium') return 'Medium';
  if (s === 'low') return 'Low';
  if (s === 'informational' || s === 'info') return 'Informational';
  return undefined;
}

export function evaluateFailOnThreshold(
  report: AuditReport,
  threshold?: Severity,
): { exceeded: boolean; matchingCount: number; threshold: Severity | null } {
  if (!threshold) {
    return { exceeded: false, matchingCount: 0, threshold: null };
  }
  const minRank = SEVERITY_ORDER[threshold];
  let matchingCount = 0;
  for (const pkg of report.packages) {
    for (const vuln of pkg.security.vulnerabilities) {
      if (SEVERITY_ORDER[vuln.severity] >= minRank) {
        matchingCount++;
      }
    }
  }
  return {
    exceeded: matchingCount > 0,
    matchingCount,
    threshold,
  };
}

export async function startLocalDashboard(
  projectRoot: string,
  report: AuditReport,
  opts?: { port?: number; openBrowser?: boolean },
): Promise<{ url: string; close: () => Promise<void> }> {
  const { app } = await createDashboardServer({
    projectRoot,
    latestReport: report,
    handlers: {
      onPreviewMigration: ({ report: r, categories, includedPackages, excludedPackages }) =>
        buildMigrationPreview({
          report: r,
          categories,
          includedPackages,
          excludedPackages,
        }),
      onExecuteMigration: ({
        report: r,
        categories,
        includedPackages,
        excludedPackages,
        dryRun,
        approved,
        allowSensitiveChanges,
        emitEvent,
      }) =>
        executeMigrationPlan({
          report: r,
          categories,
          includedPackages,
          excludedPackages,
          dryRun,
          approved,
          allowSensitiveChanges,
          onEvent: emitEvent,
        }),
      onRollbackMigration: ({ migrationId, projectRoot: root }) =>
        rollbackMigration({ projectRoot: root, migrationId }),
      onRescan: ({ projectRoot: root, offline, emitEvent }) =>
        runAuditScan({
          projectRoot: root,
          offline,
          onProgress: (ev) => emitEvent(ev.phase, ev.message, ev),
        }),
    },
  });

  const preferred = opts?.port ?? 4848;
  const candidates = [preferred, 4849, 4850, 4851, 4852, 0];
  let address = '';
  for (const candidatePort of candidates) {
    try {
      address = await app.listen({ host: '127.0.0.1', port: candidatePort });
      break;
    } catch {
      if (candidatePort === 0) {
        throw new Error('Failed to bind local dashboard HTTP port.');
      }
    }
  }

  const shutdown = () => {
    void app.close().finally(() => process.exit(0));
  };
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);

  if (opts?.openBrowser) {
    const opener =
      process.platform === 'darwin'
        ? 'open'
        : process.platform === 'win32'
          ? 'cmd'
          : 'xdg-open';
    const args =
      process.platform === 'win32' ? ['/c', 'start', '', address] : [address];
    await execa(opener, args, { shell: false, reject: false }).catch(() => {});
  }

  return {
    url: address,
    close: () => app.close(),
  };
}

async function promptConflictChoice(
  err: PackageManagerConflictError,
): Promise<PackageManagerName | null> {
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    return null;
  }
  console.warn(`\n[WARN] ${err.message}`);
  const options = ['npm', 'pnpm', 'yarn-classic', 'yarn-berry', 'bun'];
  const rl = readline.createInterface({ input, output });
  try {
    const ans = await rl.question(
      `Select package manager to use (${options.join(' / ')}): `,
    );
    const cleaned = ans.trim() as PackageManagerName;
    return options.includes(cleaned) ? cleaned : null;
  } finally {
    rl.close();
  }
}

export async function runScanCommand(options: {
  cwd?: string;
  severity?: string;
  failOn?: string;
  format?: 'html' | 'json' | 'sarif';
  noAi?: boolean;
  offline?: boolean;
  workspace?: string;
  open?: boolean;
  out?: string;
  concurrency?: number;
  pm?: PackageManagerPreference;
  noDb?: boolean;
  fetchImpl?: typeof fetch;
}): Promise<AuditReport> {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  loadProjectDotEnv(cwd);
  const { config } = loadConfig(cwd);
  const severityFilter = normalizeSeverityArg(options.severity);
  const failOnThreshold = normalizeSeverityArg(
    options.failOn ?? config.security.failOnSeverity,
  );
  const format = options.format ?? config.report.format;
  const isMachineFormat = format === 'json' || format === 'sarif';

  let lastLog = 0;
  const executeScan = (pmOverride?: PackageManagerPreference) =>
    runAuditScan({
      projectRoot: cwd,
      pmOverride: pmOverride ?? options.pm,
      noAi: options.noAi,
      offline: options.offline,
      inMemoryDb: options.noDb,
      concurrency: options.concurrency,
      workspaceFilter: options.workspace,
      severityFilter,
      fetchImpl: options.fetchImpl,
      outputHtmlPath: format === 'html' ? options.out : undefined,
      skipWriteReport: isMachineFormat,
      onProgress: (ev) => {
        const now = Date.now();
        if (
          ev.phase !== 'intelligence' ||
          now - lastLog > 200 ||
          ev.completed === ev.total
        ) {
          lastLog = now;
          const pct =
            ev.completed !== undefined && ev.total
              ? ` [${ev.completed}/${ev.total}]`
              : '';
          if (!isMachineFormat) {
            console.log(`[depguard:${ev.phase}]${pct} ${ev.message}`);
          }
        }
      },
    });

  let report: AuditReport;
  try {
    report = await executeScan();
  } catch (err) {
    if (err instanceof PackageManagerConflictError && !isMachineFormat) {
      const chosen = await promptConflictChoice(err);
      if (!chosen) throw err;
      report = await executeScan(chosen);
    } else {
      throw err;
    }
  }

  const gate = evaluateFailOnThreshold(report, failOnThreshold);

  if (format === 'json' || format === 'sarif') {
    const filtered = severityFilter
      ? {
          ...report,
          packages: report.packages.filter(
            (p) => p.securitySeverity === severityFilter,
          ),
        }
      : report;
    const outputText =
      format === 'sarif'
        ? `${JSON.stringify(generateSarifReport(filtered), null, 2)}\n`
        : `${JSON.stringify(filtered, null, 2)}\n`;
    if (options.out) {
      const savedOut = safeWriteText(cwd, options.out, outputText);
      console.log(
        `${format.toUpperCase()} audit report written to ${path.relative(cwd, savedOut) || options.out}`,
      );
    } else {
      console.log(outputText.trimEnd());
    }
    if (gate.exceeded) {
      console.error(
        `[depguard:policy] Failing CI exit code: ${gate.matchingCount} vulnerability(ies) meet or exceed --fail-on ${gate.threshold}.`,
      );
      process.exitCode = 1;
    }
    return report;
  }

  console.log('\n=== DepGuard AI Audit Summary ===');
  console.log(`Project:         ${report.projectName} (${report.packageManager})`);
  console.log(
    `Dependencies:    ${report.summary.totalDependencies} total (${report.summary.directDependencies} direct, ${report.summary.transitiveDependencies} transitive)`,
  );
  console.log(
    `Vulnerabilities: Critical=${report.summary.criticalVulnerabilities} High=${report.summary.highVulnerabilities} Medium=${report.summary.mediumVulnerabilities} Low=${report.summary.lowVulnerabilities}`,
  );
  console.log(
    `Ecosystem:       Deprecated=${report.summary.deprecatedPackages} Outdated=${report.summary.outdatedPackages} Upgradeable=${report.summary.upgradeablePackages} Manual=${report.summary.manualMigrationPackages}`,
  );
  if (report.reportHtmlPath) {
    console.log(`HTML Report:     ${report.reportHtmlPath}`);
  }
  if (report.warnings.length > 0) {
    console.log(`Warnings (${report.warnings.length}):`);
    for (const w of report.warnings.slice(0, 5)) {
      console.log(`  - ${w}`);
    }
  }

  if (gate.exceeded) {
    console.error(
      `[depguard:policy] Failing CI exit code: ${gate.matchingCount} vulnerability(ies) meet or exceed --fail-on ${gate.threshold}.`,
    );
    process.exitCode = 1;
  }

  if (options.open || config.report.openAfterScan) {
    const srv = await startLocalDashboard(cwd, report, { openBrowser: true });
    console.log(`Local dashboard running at ${srv.url} (Ctrl+C to exit)`);
  }

  return report;
}

export async function runReportCommand(options: {
  cwd?: string;
  scanId?: string;
  open?: boolean;
}): Promise<void> {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  loadProjectDotEnv(cwd);
  const db = new DepGuardDatabase({ projectRoot: cwd });
  try {
    const repo = new DepGuardRepository(db);
    const loaded = options.scanId
      ? repo.getScanById(options.scanId)
      : repo.getLatestScan();
    if (!loaded) {
      throw new Error('No saved scan found. Run `depguard scan` first.');
    }
    const report = rehydrateAuditReport(loaded);
    console.log(`Scan ID:     ${report.scanId}`);
    console.log(`Report HTML: ${report.reportHtmlPath ?? 'not generated'}`);
    if (options.open) {
      const srv = await startLocalDashboard(cwd, report, { openBrowser: true });
      console.log(`Dashboard running at ${srv.url} (Ctrl+C to exit)`);
    }
  } finally {
    db.close();
  }
}
