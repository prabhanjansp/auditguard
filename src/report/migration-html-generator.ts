import type { MigrationExecutionResult } from '../types/migration.js';
import { escapeHtml } from '../security/sanitizer.js';

export function generateMigrationHtmlReport(
  result: MigrationExecutionResult,
): string {
  const statusColor =
    result.status === 'Successful'
      ? '#10b981'
      : result.status === 'Partially successful'
        ? '#f59e0b'
        : '#ef4444';

  const itemRows = result.itemResults
    .map(
      (item) => `
      <tr>
        <td><strong>${escapeHtml(item.packageName)}</strong>${item.targetPackageName !== item.packageName ? ` → <strong>${escapeHtml(item.targetPackageName)}</strong>` : ''}</td>
        <td><code>${escapeHtml(item.fromVersion ?? 'unknown')}</code></td>
        <td><code>${escapeHtml(item.toVersion ?? 'latest')}</code></td>
        <td><span class="badge">${escapeHtml(item.status)}</span></td>
        <td>${item.modifiedFiles.length ? item.modifiedFiles.map((f) => `<code>${escapeHtml(f)}</code>`).join(', ') : '<span class="muted">None</span>'}</td>
        <td>${item.errorMessage ? escapeHtml(item.errorMessage) : '<span class="muted">—</span>'}</td>
      </tr>
    `,
    )
    .join('');

  const valRows =
    result.validationResults.length === 0
      ? '<tr><td colspan="5" class="muted">No validation scripts configured or executed.</td></tr>'
      : result.validationResults
          .map(
            (v) => `
          <tr>
            <td><strong>${escapeHtml(v.checkName)}</strong></td>
            <td><code>${escapeHtml(v.command)}</code></td>
            <td>${v.passed ? '<span class="badge badge-ok">PASS</span>' : '<span class="badge badge-fail">FAIL</span>'} (exit ${v.exitCode})</td>
            <td>${v.durationMs} ms</td>
            <td>
              ${v.regressionCausedByMigration ? '<div style="color:#fca5a5;"><strong>Migration regression detected</strong></div>' : ''}
              <details><summary>Output</summary><pre class="code-box">${escapeHtml((v.stdout + '\n' + v.stderr).trim() || '(no output)')}</pre></details>
            </td>
          </tr>
        `,
          )
          .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>DepGuard AI Final Migration Report — ${escapeHtml(result.migrationId)}</title>
  <style>
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #f8fafc; line-height: 1.5; }
    .container { max-width: 1180px; margin: 0 auto; padding: 24px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 18px; margin-bottom: 18px; }
    .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 18px; }
    .kpi { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px; }
    .label { font-size: 12px; color: #94a3b8; text-transform: uppercase; }
    .val { font-size: 22px; font-weight: 700; margin-top: 4px; }
    table { width: 100%; border-collapse: collapse; }
    th, td { padding: 10px; text-align: left; border-bottom: 1px solid #334155; font-size: 13.5px; vertical-align: top; }
    th { background: #162032; color: #cbd5e1; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; background: #334155; }
    .badge-ok { background: rgba(16,185,129,0.2); color: #6ee7b7; border: 1px solid #10b981; }
    .badge-fail { background: rgba(239,68,68,0.2); color: #fca5a5; border: 1px solid #ef4444; }
    .muted { color: #94a3b8; font-size: 13px; }
    pre.code-box { background: #020617; border: 1px solid #334155; border-radius: 6px; padding: 10px; overflow-x: auto; font-size: 12px; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; }
  </style>
</head>
<body>
  <div class="container">
    <div class="card" style="border-left: 6px solid ${statusColor};">
      <h1 style="margin:0;">DepGuard AI — Final Migration Report</h1>
      <p class="muted" style="margin:4px 0 0;">Migration ID: <code>${escapeHtml(result.migrationId)}</code> · Status: <strong style="color:${statusColor};">${escapeHtml(result.status)}</strong> · Mode: ${result.dryRun ? 'Dry-Run' : 'Executed'}</p>
      <p class="muted" style="margin:4px 0 0;">Package Manager: <code>${escapeHtml(result.packageManager)}</code> · Started: ${escapeHtml(result.startedAt)} · Completed: ${escapeHtml(result.completedAt)}</p>
    </div>

    <div class="kpi-grid">
      <div class="kpi"><div class="label">Packages Updated</div><div class="val">${result.itemResults.filter((i) => i.status === 'updated').length}</div></div>
      <div class="kpi"><div class="label">Failed / Skipped</div><div class="val">${result.itemResults.filter((i) => i.status !== 'updated').length}</div></div>
      <div class="kpi"><div class="label">Modified Source Files</div><div class="val">${result.modifiedSourceFiles.length}</div></div>
      <div class="kpi"><div class="label">Security Issues Resolved</div><div class="val" style="color:#6ee7b7;">${result.securityIssuesResolved}</div></div>
      <div class="kpi"><div class="label">Security Remaining</div><div class="val" style="color:#fca5a5;">${result.securityIssuesRemaining}</div></div>
      <div class="kpi"><div class="label">Deprecated Remaining</div><div class="val">${result.deprecatedRemaining}</div></div>
    </div>

    <div class="card">
      <h2 style="margin-top:0;">Package Changes</h2>
      <table>
        <thead><tr><th>Package</th><th>Original Version</th><th>Target Version</th><th>Status</th><th>Modified Source Files</th><th>Notes</th></tr></thead>
        <tbody>${itemRows}</tbody>
      </table>
      <p class="muted" style="margin-top:12px;">
        <strong>Added:</strong> ${escapeHtml(result.addedDependencies.join(', ') || 'None')} ·
        <strong>Removed:</strong> ${escapeHtml(result.removedDependencies.join(', ') || 'None')} ·
        <strong>Manifests:</strong> ${escapeHtml(result.modifiedManifests.join(', ') || 'None')} ·
        <strong>Lockfile:</strong> ${escapeHtml(result.modifiedLockfiles.join(', ') || 'Unchanged')}
      </p>
    </div>

    <div class="card">
      <h2 style="margin-top:0;">Lockfile &amp; Post-Migration Validation</h2>
      <p class="muted">Lockfile Verification: <strong>${result.lockfileVerification ? (result.lockfileVerification.passed ? 'PASSED' : 'FAILED') : 'Not run'}</strong>${result.lockfileVerification?.warnings.length ? ` — ${escapeHtml(result.lockfileVerification.warnings.join('; '))}` : ''}</p>
      <table>
        <thead><tr><th>Check</th><th>Command</th><th>Result</th><th>Duration</th><th>Details</th></tr></thead>
        <tbody>${valRows}</tbody>
      </table>
    </div>

    <div class="card">
      <h2 style="margin-top:0;">Rollback Instructions</h2>
      <p>To restore pre-migration <code>package.json</code>, lockfile, and modified source files:</p>
      <pre class="code-box">${escapeHtml(result.rollbackCommand)}</pre>
      ${result.backupPath ? `<p class="muted">Backup directory: <code>${escapeHtml(result.backupPath)}</code></p>` : ''}
    </div>
  </div>
</body>
</html>`;
}
