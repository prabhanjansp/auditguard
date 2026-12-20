import path from 'node:path';
import type { AuditReport } from '../types/report.js';
import type { DepGuardDatabase } from './database.js';

export interface ScanRecordRow {
  id: string;
  project_root: string;
  package_manager: string;
  created_at: string;
  total_packages: number;
  direct_count: number;
  transitive_count: number;
  summary_json: string;
  metadata_json: string | null;
  report_path: string | null;
}

export interface MigrationRecordRow {
  id: string;
  scan_id: string | null;
  status: string;
  backup_path: string | null;
  selected_categories_json: string;
  created_at: string;
  completed_at: string | null;
  report_path: string | null;
}

export class DepGuardRepository {
  private readonly store: DepGuardDatabase;

  constructor(store: DepGuardDatabase) {
    this.store = store;
  }

  public getCachedIntel<T>(
    cacheKey: string,
    allowExpired = false,
  ): T | null {
    const row = this.store.db
      .prepare(
        `SELECT payload_json, expires_at FROM package_intel_cache WHERE cache_key = ?`,
      )
      .get(cacheKey) as { payload_json: string; expires_at: string } | undefined;

    if (!row) return null;
    if (!allowExpired && Date.parse(row.expires_at) < Date.now()) {
      return null;
    }
    try {
      return JSON.parse(row.payload_json) as T;
    } catch {
      return null;
    }
  }

  public setCachedIntel(
    cacheKey: string,
    source: string,
    payload: unknown,
    ttlMinutes: number,
  ): void {
    const now = Date.now();
    const fetchedAt = new Date(now).toISOString();
    const expiresAt = new Date(now + ttlMinutes * 60_000).toISOString();
    this.store.db
      .prepare(
        `INSERT INTO package_intel_cache (cache_key, source, payload_json, fetched_at, expires_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(cache_key) DO UPDATE SET
           source = excluded.source,
           payload_json = excluded.payload_json,
           fetched_at = excluded.fetched_at,
           expires_at = excluded.expires_at`,
      )
      .run(cacheKey, source, JSON.stringify(payload), fetchedAt, expiresAt);
  }

  public saveScan(params: {
    id: string;
    projectRoot: string;
    packageManager: string;
    createdAt: string;
    totalPackages: number;
    directCount: number;
    transitiveCount: number;
    summary: unknown;
    metadata?: unknown;
    reportPath: string | null;
    packages: Array<{
      name: string;
      installedVersion: string | null;
      latestVersion: string | null;
      depType: string;
      isDirect: boolean;
      severity: string | null;
      upgradeDecision: string;
      overallHealthScore: number | null;
      analysis: unknown;
      vulnerabilities: Array<{
        vulnId: string;
        cveId: string | null;
        ghsaId: string | null;
        severity: string;
        cvssScore: number | null;
        patchedVersion: string | null;
        reachability: string;
        raw: unknown;
      }>;
    }>;
  }): void {
    const insertScan = this.store.db.prepare(
      `INSERT OR REPLACE INTO scans (
        id, project_root, package_manager, created_at, total_packages,
        direct_count, transitive_count, summary_json, metadata_json, report_path
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    const insertPkg = this.store.db.prepare(
      `INSERT INTO scan_packages (
        scan_id, name, installed_version, latest_version, dep_type, is_direct,
        severity, upgrade_decision, overall_health_score, analysis_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    const insertVuln = this.store.db.prepare(
      `INSERT INTO package_vulnerabilities (
        scan_package_id, vuln_id, cve_id, ghsa_id, severity, cvss_score,
        patched_version, reachability, raw_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    this.store.db.exec('BEGIN');
    try {
      insertScan.run(
        params.id,
        params.projectRoot,
        params.packageManager,
        params.createdAt,
        params.totalPackages,
        params.directCount,
        params.transitiveCount,
        JSON.stringify(params.summary),
        params.metadata ? JSON.stringify(params.metadata) : null,
        params.reportPath,
      );

      for (const pkg of params.packages) {
        const res = insertPkg.run(
          params.id,
          pkg.name,
          pkg.installedVersion,
          pkg.latestVersion,
          pkg.depType,
          pkg.isDirect ? 1 : 0,
          pkg.severity,
          pkg.upgradeDecision,
          pkg.overallHealthScore,
          JSON.stringify(pkg.analysis),
        );
        const scanPkgId = Number(res.lastInsertRowid);
        for (const v of pkg.vulnerabilities) {
          insertVuln.run(
            scanPkgId,
            v.vulnId,
            v.cveId,
            v.ghsaId,
            v.severity,
            v.cvssScore,
            v.patchedVersion,
            v.reachability,
            JSON.stringify(v.raw),
          );
        }
      }
      this.store.db.exec('COMMIT');
    } catch (err) {
      this.store.db.exec('ROLLBACK');
      throw err;
    }
  }

  public listScans(limit = 20): ScanRecordRow[] {
    return this.store.db
      .prepare(
        `SELECT * FROM scans ORDER BY created_at DESC LIMIT ?`,
      )
      .all(limit) as unknown as ScanRecordRow[];
  }

  public getScanById(scanId: string): {
    scan: ScanRecordRow;
    packages: Array<Record<string, unknown>>;
  } | null {
    const scan = this.store.db
      .prepare(`SELECT * FROM scans WHERE id = ?`)
      .get(scanId) as ScanRecordRow | undefined;
    if (!scan) return null;

    const pkgRows = this.store.db
      .prepare(`SELECT analysis_json FROM scan_packages WHERE scan_id = ?`)
      .all(scanId) as Array<{ analysis_json: string }>;

    return {
      scan,
      packages: pkgRows.map((r) => JSON.parse(r.analysis_json) as Record<string, unknown>),
    };
  }

  public getLatestScan(): {
    scan: ScanRecordRow;
    packages: Array<Record<string, unknown>>;
  } | null {
    const latest = this.listScans(1)[0];
    if (!latest) return null;
    return this.getScanById(latest.id);
  }

  public saveMigration(params: {
    id: string;
    scanId: string | null;
    status: string;
    backupPath: string | null;
    selectedCategories: string[];
    createdAt: string;
    completedAt: string | null;
    reportPath: string | null;
    items: Array<{
      packageName: string;
      fromVersion: string | null;
      toVersion: string | null;
      replacementPackage: string | null;
      status: string;
      modifiedFiles: string[];
      errorMessage: string | null;
    }>;
    validations: Array<{
      checkName: string;
      command: string;
      exitCode: number;
      durationMs: number;
      stdout: string;
      stderr: string;
      passed: boolean;
    }>;
  }): void {
    this.store.db.exec('BEGIN');
    try {
      this.store.db
        .prepare(
          `INSERT OR REPLACE INTO migrations (
            id, scan_id, status, backup_path, selected_categories_json,
            created_at, completed_at, report_path
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          params.id,
          params.scanId,
          params.status,
          params.backupPath,
          JSON.stringify(params.selectedCategories),
          params.createdAt,
          params.completedAt,
          params.reportPath,
        );

      const insItem = this.store.db.prepare(
        `INSERT INTO migration_items (
          migration_id, package_name, from_version, to_version, replacement_package,
          status, modified_files_json, error_message
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      for (const item of params.items) {
        insItem.run(
          params.id,
          item.packageName,
          item.fromVersion,
          item.toVersion,
          item.replacementPackage,
          item.status,
          JSON.stringify(item.modifiedFiles),
          item.errorMessage,
        );
      }

      const insVal = this.store.db.prepare(
        `INSERT INTO validation_runs (
          migration_id, check_name, command, exit_code, duration_ms, stdout, stderr, passed
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      for (const v of params.validations) {
        insVal.run(
          params.id,
          v.checkName,
          v.command,
          v.exitCode,
          v.durationMs,
          v.stdout,
          v.stderr,
          v.passed ? 1 : 0,
        );
      }

      this.store.db.exec('COMMIT');
    } catch (err) {
      this.store.db.exec('ROLLBACK');
      throw err;
    }
  }

  public updateMigrationStatus(
    migrationId: string,
    status: string,
    completedAt?: string,
  ): void {
    this.store.db
      .prepare(
        `UPDATE migrations SET status = ?, completed_at = COALESCE(?, completed_at) WHERE id = ?`,
      )
      .run(status, completedAt ?? new Date().toISOString(), migrationId);
  }

  public listMigrations(limit = 20): MigrationRecordRow[] {
    return this.store.db
      .prepare(`SELECT * FROM migrations ORDER BY created_at DESC LIMIT ?`)
      .all(limit) as unknown as MigrationRecordRow[];
  }
}

export function rehydrateAuditReport(loaded: {
  scan: ScanRecordRow;
  packages: Array<Record<string, unknown>>;
}): AuditReport {
  const summary = JSON.parse(loaded.scan.summary_json);
  const meta = loaded.scan.metadata_json
    ? (JSON.parse(loaded.scan.metadata_json) as Partial<AuditReport>)
    : {};

  return {
    scanId: loaded.scan.id,
    generatedAt: loaded.scan.created_at,
    projectRoot: loaded.scan.project_root,
    projectName:
      meta.projectName ?? path.basename(loaded.scan.project_root),
    packageManager: loaded.scan.package_manager as AuditReport['packageManager'],
    runner: meta.runner ?? 'direct',
    lockfileFormat: meta.lockfileFormat ?? null,
    workspaces: meta.workspaces ?? [],
    configFiles: meta.configFiles ?? {
      packageJsonPaths: [path.join(loaded.scan.project_root, 'package.json')],
      lockfilePath: null,
      npmrcPath: null,
      yarnrcPath: null,
      pnpmWorkspacePath: null,
      bunfigPath: null,
      tsconfigPaths: [],
      viteConfigPaths: [],
      webpackConfigPaths: [],
      nextConfigPaths: [],
      angularJsonPath: null,
      eslintConfigPaths: [],
      babelConfigPaths: [],
      testConfigPaths: [],
    },
    environment: meta.environment ?? {
      nodeEngineRange: null,
      typescriptVersionRange: null,
      reactVersionRange: null,
      reactNativeVersionRange: null,
      viteVersionRange: null,
      nextVersionRange: null,
      angularVersionRange: null,
      browserslist: null,
      tsconfigTarget: null,
      tsconfigModuleResolution: null,
    },
    summary,
    packages: loaded.packages as unknown as AuditReport['packages'],
    graph: meta.graph ?? {
      rootId: 'root',
      nodes: [],
      edges: [],
      duplicateVersions: [],
      circularChains: [],
      peerConflicts: [],
      mermaidSample: '',
    },
    warnings: meta.warnings ?? [],
    reportHtmlPath: loaded.scan.report_path,
  };
}
