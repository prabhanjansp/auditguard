import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export interface DepGuardDatabaseOptions {
  projectRoot?: string;
  inMemory?: boolean;
  dbPath?: string;
}

export class DepGuardDatabase {
  public readonly db: DatabaseSync;
  public readonly dbPath: string;

  constructor(options: DepGuardDatabaseOptions = {}) {
    if (options.inMemory) {
      this.dbPath = ':memory:';
    } else if (options.dbPath) {
      this.dbPath = options.dbPath;
      fs.mkdirSync(path.dirname(this.dbPath), { recursive: true });
    } else {
      const root = path.resolve(options.projectRoot ?? process.cwd());
      const dir = path.join(root, '.depguard');
      fs.mkdirSync(dir, { recursive: true });
      this.dbPath = path.join(dir, 'depguard.db');
    }

    this.db = new DatabaseSync(this.dbPath);
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec(`
      PRAGMA foreign_keys = ON;

      CREATE TABLE IF NOT EXISTS scans (
        id TEXT PRIMARY KEY,
        project_root TEXT NOT NULL,
        package_manager TEXT NOT NULL,
        created_at TEXT NOT NULL,
        total_packages INTEGER NOT NULL,
        direct_count INTEGER NOT NULL,
        transitive_count INTEGER NOT NULL,
        summary_json TEXT NOT NULL,
        metadata_json TEXT,
        report_path TEXT
      );

      CREATE TABLE IF NOT EXISTS scan_packages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        installed_version TEXT,
        latest_version TEXT,
        dep_type TEXT NOT NULL,
        is_direct INTEGER NOT NULL,
        severity TEXT,
        upgrade_decision TEXT NOT NULL,
        overall_health_score REAL,
        analysis_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS package_vulnerabilities (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_package_id INTEGER NOT NULL REFERENCES scan_packages(id) ON DELETE CASCADE,
        vuln_id TEXT NOT NULL,
        cve_id TEXT,
        ghsa_id TEXT,
        severity TEXT NOT NULL,
        cvss_score REAL,
        patched_version TEXT,
        reachability TEXT NOT NULL,
        raw_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS package_intel_cache (
        cache_key TEXT PRIMARY KEY,
        source TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        fetched_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS migrations (
        id TEXT PRIMARY KEY,
        scan_id TEXT REFERENCES scans(id) ON DELETE SET NULL,
        status TEXT NOT NULL,
        backup_path TEXT,
        selected_categories_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        completed_at TEXT,
        report_path TEXT
      );

      CREATE TABLE IF NOT EXISTS migration_items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        migration_id TEXT NOT NULL REFERENCES migrations(id) ON DELETE CASCADE,
        package_name TEXT NOT NULL,
        from_version TEXT,
        to_version TEXT,
        replacement_package TEXT,
        status TEXT NOT NULL,
        modified_files_json TEXT NOT NULL,
        error_message TEXT
      );

      CREATE TABLE IF NOT EXISTS validation_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        migration_id TEXT NOT NULL REFERENCES migrations(id) ON DELETE CASCADE,
        check_name TEXT NOT NULL,
        command TEXT NOT NULL,
        exit_code INTEGER NOT NULL,
        duration_ms INTEGER NOT NULL,
        stdout TEXT NOT NULL,
        stderr TEXT NOT NULL,
        passed INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS preferences (
        key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
    `);

    // Forward-compatible migration for existing depguard.db files
    const cols = this.db
      .prepare(`PRAGMA table_info(scans)`)
      .all() as Array<{ name: string }>;
    if (!cols.some((c) => c.name === 'metadata_json')) {
      this.db.exec(`ALTER TABLE scans ADD COLUMN metadata_json TEXT`);
    }
  }

  public close(): void {
    this.db.close();
  }
}
