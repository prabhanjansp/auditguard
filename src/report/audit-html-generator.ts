import type {
  AuditedPackageRecord,
  AuditReport,
} from '../types/report.js';
import {
  escapeHtml,
  safeJsonForHtmlScript,
  sanitizeUrl,
} from '../security/sanitizer.js';

function renderSafeLink(url: string | null | undefined, label: string): string {
  const clean = sanitizeUrl(url);
  if (!clean) return `<span class="muted">${escapeHtml(label)}</span>`;
  return `<a href="${escapeHtml(clean)}" target="_blank" rel="noopener noreferrer">${escapeHtml(label)}</a>`;
}

function renderSeverityChartsSvg(report: AuditReport): string {
  const counts = [
    { label: 'Critical', count: report.summary.criticalVulnerabilities, color: '#dc2626' },
    { label: 'High', count: report.summary.highVulnerabilities, color: '#ea580c' },
    { label: 'Medium', count: report.summary.mediumVulnerabilities, color: '#d97706' },
    { label: 'Low', count: report.summary.lowVulnerabilities, color: '#2563eb' },
    { label: 'Deprecated', count: report.summary.deprecatedPackages, color: '#7c3aed' },
  ];
  const maxVal = Math.max(1, ...counts.map((c) => c.count));

  const bars = counts
    .map((c, i) => {
      const barWidth = Math.round((c.count / maxVal) * 240);
      const y = 20 + i * 36;
      return `
        <text x="8" y="${y + 16}" fill="#cbd5e1" font-size="12" font-family="system-ui, sans-serif">${escapeHtml(c.label)}</text>
        <rect x="96" y="${y}" width="240" height="22" rx="4" fill="#1e293b" />
        <rect x="96" y="${y}" width="${barWidth}" height="22" rx="4" fill="${c.color}" />
        <text x="346" y="${y + 16}" fill="#f8fafc" font-size="12" font-weight="600" font-family="system-ui, sans-serif">${c.count}</text>
      `;
    })
    .join('');

  // Health buckets SVG
  let healthy = 0;
  let moderate = 0;
  let risky = 0;
  let unknown = 0;
  for (const p of report.packages) {
    const score = p.healthScore.overallHealthScore;
    if (score === 'Unknown') unknown++;
    else if (score >= 75) healthy++;
    else if (score >= 50) moderate++;
    else risky++;
  }
  const healthBuckets = [
    { label: 'Healthy (75+)', count: healthy, color: '#10b981' },
    { label: 'Moderate (50-74)', count: moderate, color: '#f59e0b' },
    { label: 'At Risk (<50)', count: risky, color: '#ef4444' },
    { label: 'Unknown', count: unknown, color: '#64748b' },
  ];
  const maxHealth = Math.max(1, ...healthBuckets.map((b) => b.count));
  const healthBars = healthBuckets
    .map((b, i) => {
      const w = Math.round((b.count / maxHealth) * 200);
      const y = 20 + i * 42;
      return `
        <text x="8" y="${y + 16}" fill="#cbd5e1" font-size="12" font-family="system-ui, sans-serif">${escapeHtml(b.label)}</text>
        <rect x="130" y="${y}" width="200" height="22" rx="4" fill="#1e293b" />
        <rect x="130" y="${y}" width="${w}" height="22" rx="4" fill="${b.color}" />
        <text x="340" y="${y + 16}" fill="#f8fafc" font-size="12" font-weight="600" font-family="system-ui, sans-serif">${b.count}</text>
      `;
    })
    .join('');

  return `
    <div class="charts-grid">
      <div class="card">
        <h3>Security &amp; Deprecation Findings</h3>
        <svg viewBox="0 0 390 210" width="100%" height="190" role="img" aria-label="Severity breakdown chart">${bars}</svg>
      </div>
      <div class="card">
        <h3>Package Health Distribution</h3>
        <svg viewBox="0 0 390 210" width="100%" height="190" role="img" aria-label="Package health chart">${healthBars}</svg>
      </div>
    </div>
  `;
}

function renderDependencyGraphSvg(report: AuditReport): string {
  const nodes = report.graph.nodes.slice(0, 26);
  const nodeIds = new Set(nodes.map((n) => n.id));
  const rootNode = nodes.find((n) => n.id === report.graph.rootId) ?? nodes[0];
  if (!rootNode) return '<p class="muted">No dependency graph nodes recorded.</p>';

  const directNodes = nodes.filter((n) => n.id !== rootNode.id && n.isDirect);
  const transNodes = nodes.filter((n) => n.id !== rootNode.id && !n.isDirect);

  const positions = new Map<string, { x: number; y: number }>();
  positions.set(rootNode.id, { x: 420, y: 36 });

  const placeRow = (list: typeof nodes, y: number) => {
    const count = Math.max(1, list.length);
    list.forEach((n, idx) => {
      const x = Math.round(((idx + 1) / (count + 1)) * 820) + 10;
      positions.set(n.id, { x, y });
    });
  };
  placeRow(directNodes, 130);
  placeRow(transNodes, 240);

  const edgesSvg = report.graph.edges
    .filter((e) => nodeIds.has(e.from) && nodeIds.has(e.to))
    .slice(0, 45)
    .map((e) => {
      const p1 = positions.get(e.from);
      const p2 = positions.get(e.to);
      if (!p1 || !p2) return '';
      return `<line x1="${p1.x}" y1="${p1.y + 14}" x2="${p2.x}" y2="${p2.y - 14}" stroke="#475569" stroke-width="1.4" />`;
    })
    .join('');

  const nodesSvg = nodes
    .map((n) => {
      const pos = positions.get(n.id);
      if (!pos) return '';
      const fill =
        n.severity === 'Critical'
          ? '#991b1b'
          : n.severity === 'High'
            ? '#9a3412'
            : n.severity === 'Medium'
              ? '#92400e'
              : n.id === rootNode.id
                ? '#0284c7'
                : n.isDirect
                  ? '#1e3a8a'
                  : '#334155';
      const label = n.name.length > 16 ? `${n.name.slice(0, 14)}..` : n.name;
      return `
        <g>
          <rect x="${pos.x - 54}" y="${pos.y - 14}" width="108" height="28" rx="6" fill="${fill}" stroke="#94a3b8" stroke-opacity="0.45" />
          <text x="${pos.x}" y="${pos.y + 4}" text-anchor="middle" fill="#f8fafc" font-size="10.5" font-family="ui-monospace, monospace">${escapeHtml(label)}</text>
        </g>
      `;
    })
    .join('');

  return `
    <svg viewBox="0 0 840 285" width="100%" height="260" role="img" aria-label="Dependency graph visualization">
      ${edgesSvg}
      ${nodesSvg}
    </svg>
  `;
}

function renderPackageDetailsHtml(pkg: AuditedPackageRecord, idx: number): string {
  const vulnHtml =
    pkg.security.vulnerabilities.length === 0
      ? `<p class="muted">${escapeHtml(pkg.security.safetyDisclaimer)}</p>`
      : `<ul class="detail-list">${pkg.security.vulnerabilities
          .map(
            (v) => `
          <li>
            <strong>[${escapeHtml(v.severity)}] ${escapeHtml(v.cveId ?? v.ghsaId ?? v.id)}</strong>
            ${v.cvssScore !== null ? `(CVSS ${escapeHtml(String(v.cvssScore))})` : ''}
            — ${escapeHtml(v.title)}<br/>
            <span class="muted">Reachability: ${escapeHtml(v.reachability)} (${escapeHtml(v.reachabilityReason)}) | Patched: ${escapeHtml(v.patchedVersion ?? 'None listed')} | ${renderSafeLink(v.referenceUrl, 'Advisory')}</span>
          </li>`,
          )
          .join('')}</ul>`;

  const usageFiles =
    pkg.usage.locations.length === 0
      ? '<p class="muted">No direct imports or script references detected in scanned source files.</p>'
      : `<ul class="detail-list">${pkg.usage.locations
          .slice(0, 12)
          .map(
            (loc) =>
              `<li><code>${escapeHtml(loc.relativePath)}:${loc.line}</code> [${escapeHtml(loc.kind)}] — <code>${escapeHtml(loc.snippet)}</code></li>`,
          )
          .join('')}</ul>`;

  const altHtml =
    pkg.alternatives.length === 0
      ? '<p class="muted">No alternative replacement needed or identified.</p>'
      : pkg.alternatives
          .map(
            (alt) => `
          <div class="subcard">
            <strong>${renderSafeLink(alt.npmUrl, alt.name)}</strong>
            <span class="badge badge-info">${escapeHtml(alt.compatibilityConfidence)} compatibility</span>
            <p>${escapeHtml(alt.description)} — <em>${escapeHtml(alt.rationale)}</em></p>
            <table class="mini-table">
              <thead><tr><th>Criteria</th><th>${escapeHtml(pkg.dependency.name)}</th><th>${escapeHtml(alt.name)}</th></tr></thead>
              <tbody>
                ${alt.comparisonTable
                  .map(
                    (row) =>
                      `<tr><td>${escapeHtml(row.criterion)}</td><td>${escapeHtml(row.existingPackage)}</td><td>${escapeHtml(row.alternativePackage)}</td></tr>`,
                  )
                  .join('')}
              </tbody>
            </table>
          </div>`,
          )
          .join('');

  const patchesHtml =
    !pkg.migrationPlan || pkg.migrationPlan.patches.length === 0
      ? '<p class="muted">No automated code patches required or generated.</p>'
      : pkg.migrationPlan.patches
          .map(
            (patch) => `
          <div class="subcard">
            <div class="patch-head">
              <strong>File: <code>${escapeHtml(patch.relativePath)}</code></strong>
              <span class="badge badge-warn">Risk: ${escapeHtml(patch.risk)}${patch.requiresHumanApproval ? ' • Approval Required' : ''}</span>
            </div>
            <p>${escapeHtml(patch.explanation)}</p>
            <div class="diff-grid">
              <div><div class="diff-label">Before</div><pre class="code-box">${escapeHtml(patch.beforeCode.slice(0, 1200))}</pre></div>
              <div><div class="diff-label">After</div><pre class="code-box">${escapeHtml(patch.afterCode.slice(0, 1200))}</pre></div>
            </div>
            <details><summary>Unified Diff</summary><pre class="code-box">${escapeHtml(patch.unifiedDiff)}</pre></details>
          </div>`,
          )
          .join('');

  const healthDimsHtml = pkg.healthScore.dimensions
    .map(
      (d) =>
        `<tr><td>${escapeHtml(d.name)}</td><td><strong>${escapeHtml(String(d.score))}</strong></td><td>${escapeHtml(d.rationale)}</td></tr>`,
    )
    .join('');

  return `
    <tr class="detail-row" id="detail-${idx}" hidden>
      <td colspan="10">
        <div class="detail-panel">
          <div class="detail-grid">
            <div>
              <h4>Package Identity &amp; Functional Understanding</h4>
              <p><strong>Description:</strong> ${escapeHtml(pkg.identity.description || 'N/A')}</p>
              <p><strong>Purpose:</strong> ${escapeHtml(pkg.functionalProfile.purpose)}</p>
              <p><strong>How it works:</strong> ${escapeHtml(pkg.functionalProfile.howItWorks)}</p>
              <p><strong>Execution context:</strong> ${escapeHtml(pkg.functionalProfile.executionEnvironment)} | <strong>Runtime overhead:</strong> ${escapeHtml(pkg.functionalProfile.runtimeOverhead)} | <strong>Source:</strong> ${escapeHtml(pkg.functionalProfile.source)}</p>
              <p><strong>Links:</strong> ${renderSafeLink(pkg.identity.npmRegistryUrl, 'npm')} · ${renderSafeLink(pkg.identity.officialWebsite, 'Homepage')} · ${renderSafeLink(pkg.identity.githubRepositoryUrl, 'GitHub')}</p>
              <p><strong>Evidence sources:</strong> ${escapeHtml(pkg.evidenceSources.join(', ') || 'Local lockfile')}</p>
            </div>
            <div>
              <h4>Maintenance, Deprecation &amp; Upgrade Decision</h4>
              <p><strong>Maintenance:</strong> ${escapeHtml(pkg.maintenance.status)} — ${escapeHtml(pkg.maintenance.rationale)}</p>
              <p><strong>Deprecation:</strong> ${pkg.deprecation.isDeprecated ? `YES (${escapeHtml(pkg.deprecation.scope)}): ${escapeHtml(pkg.deprecation.npmDeprecationMessage ?? pkg.deprecation.repoNotice ?? '')}` : 'Not deprecated'}</p>
              <p><strong>Upgrade Decision:</strong> <strong>${escapeHtml(pkg.upgrade.decision)}</strong> — ${escapeHtml(pkg.upgrade.decisionReason)}</p>
              <p><strong>Target Version:</strong> ${escapeHtml(pkg.upgrade.recommendedTargetVersion ?? 'None')} (Type: ${escapeHtml(pkg.upgrade.upgradeType)}, Complexity: ${escapeHtml(pkg.upgrade.complexity)})</p>
              ${pkg.upgrade.breakingChanges.length ? `<p><strong>Breaking changes:</strong> ${escapeHtml(pkg.upgrade.breakingChanges.join(' | '))}</p>` : ''}
            </div>
          </div>

          <h4>Security &amp; Vulnerability Details</h4>
          ${vulnHtml}

          <h4>10-Dimension Health Breakdown (Overall: ${escapeHtml(String(pkg.healthScore.overallHealthScore))})</h4>
          <table class="mini-table">
            <thead><tr><th>Dimension</th><th>Score</th><th>Rationale</th></tr></thead>
            <tbody>${healthDimsHtml}</tbody>
          </table>

          <h4>Source Code Usage (${pkg.usage.filesCount} file(s), ${pkg.usage.totalUsageCount} occurrence(s))</h4>
          ${usageFiles}

          <h4>Alternative Packages</h4>
          ${altHtml}

          <h4>Code Migration Preview</h4>
          ${patchesHtml}
        </div>
      </td>
    </tr>
  `;
}

function renderAuditSectionTable(
  title: string,
  sectionId: string,
  packages: AuditedPackageRecord[],
  offsetIdx: { value: number },
  emptyMessage: string,
): string {
  if (packages.length === 0) {
    return `
      <section class="section-block" data-section="${escapeHtml(sectionId)}">
        <h2>${escapeHtml(title)} <span class="count-pill">0</span></h2>
        <p class="muted">${escapeHtml(emptyMessage)}</p>
      </section>
    `;
  }

  const rows = packages
    .map((pkg) => {
      const idx = offsetIdx.value++;
      const sevLabel =
        pkg.securitySeverity ??
        (pkg.nonSecurityFinding !== 'None'
          ? `Non-Security: ${pkg.nonSecurityFinding}`
          : 'Clean');
      const sevClass =
        pkg.securitySeverity === 'Critical'
          ? 'badge-critical'
          : pkg.securitySeverity === 'High'
            ? 'badge-high'
            : pkg.securitySeverity === 'Medium'
              ? 'badge-medium'
              : pkg.securitySeverity === 'Low'
                ? 'badge-low'
                : pkg.nonSecurityFinding !== 'None'
                  ? 'badge-warn'
                  : 'badge-ok';

      const vulnCount = pkg.security.vulnerabilities.length;
      const upgradeableText = pkg.isUpgradeEligible
        ? `Yes (${pkg.upgrade.recommendedTargetVersion ?? 'alt'})`
        : pkg.upgrade.decision === 'Upgrade blocked'
          ? 'Blocked'
          : 'No';

      return `
        <tr class="pkg-row" data-idx="${idx}" data-name="${escapeHtml(pkg.dependency.name.toLowerCase())}" data-bucket="${escapeHtml(pkg.findingBucket)}" data-deprecated="${pkg.deprecation.isDeprecated ? 'yes' : 'no'}" data-upgradeable="${pkg.isUpgradeEligible ? 'yes' : 'no'}">
          <td><span class="badge ${sevClass}">${escapeHtml(sevLabel)}</span></td>
          <td>
            <button type="button" class="link-btn" onclick="toggleDetail(${idx})">${escapeHtml(pkg.dependency.name)}</button>
            <div class="sub-meta">${pkg.dependency.isDirect ? 'Direct' : 'Transitive'} · ${escapeHtml(pkg.dependency.dependencyType)} · Maint: ${escapeHtml(pkg.maintenance.status)}</div>
          </td>
          <td><code>${escapeHtml(pkg.upgrade.installedVersion ?? 'unknown')}</code></td>
          <td><code>${escapeHtml(pkg.upgrade.latestVersion ?? 'unknown')}</code></td>
          <td>${pkg.deprecation.isDeprecated ? 'Yes' : 'No'}</td>
          <td>${escapeHtml(upgradeableText)}</td>
          <td>${vulnCount > 0 ? `${vulnCount} issue(s)` : '0 known'}</td>
          <td><strong>${escapeHtml(pkg.upgrade.decision)}</strong><div class="sub-meta">Complexity: ${escapeHtml(pkg.upgrade.complexity)}</div></td>
        </tr>
        ${renderPackageDetailsHtml(pkg, idx)}
      `;
    })
    .join('');

  return `
    <section class="section-block" data-section="${escapeHtml(sectionId)}">
      <h2>${escapeHtml(title)} <span class="count-pill">${packages.length}</span></h2>
      <div class="table-wrap">
        <table class="audit-table">
          <thead>
            <tr>
              <th>Severity</th>
              <th>Package name</th>
              <th>Installed version</th>
              <th>Latest version</th>
              <th>Deprecated</th>
              <th>Upgradeable</th>
              <th>Security</th>
              <th>Recommendation</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </section>
  `;
}

export function generateAuditHtmlReport(report: AuditReport): string {
  const criticalPkgs = report.packages.filter((p) => p.findingBucket === 'Critical');
  const highPkgs = report.packages.filter((p) => p.findingBucket === 'High');
  const mediumPkgs = report.packages.filter((p) => p.findingBucket === 'Medium');
  const lowPkgs = report.packages.filter((p) => p.findingBucket === 'Low');
  const nonSecPkgs = report.packages.filter((p) => p.findingBucket === 'NonSecurity');
  const healthyPkgs = report.packages.filter((p) => p.findingBucket === 'Healthy');

  const offsetIdx = { value: 0 };

  const selectionPayload = report.packages
    .filter((p) => p.isUpgradeEligible)
    .map((p) => ({
      name: p.dependency.name,
      bucket: p.findingBucket,
      hasSecurityFix: p.security.vulnerabilities.length > 0,
      hasDeprecationFix: p.deprecation.isDeprecated || p.deprecation.usableButDiscouraged,
      requiresCodeChanges: p.upgrade.requiresCodeChanges || Boolean(p.migrationPlan?.patches.length),
      target: p.upgrade.recommendedTargetVersion,
    }));

  const blockedCount = report.summary.blockedPackages;
  const manualCount = report.summary.manualMigrationPackages;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>DepGuard AI Audit Report — ${escapeHtml(report.projectName)}</title>
  <style>
    :root {
      --bg: #0f172a;
      --surface: #1e293b;
      --surface-alt: #0b1220;
      --border: #334155;
      --text: #f8fafc;
      --muted: #94a3b8;
      --accent: #38bdf8;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .container { max-width: 1320px; margin: 0 auto; padding: 24px; }
    header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 24px; gap: 12px; }
    .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 24px; }
    .kpi-card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }
    .kpi-label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
    .kpi-value { font-size: 24px; font-weight: 700; margin-top: 4px; }
    .charts-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 16px; margin-bottom: 24px; }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 18px; margin-bottom: 20px; }
    .subcard { background: var(--surface-alt); border: 1px solid var(--border); border-radius: 8px; padding: 12px; margin-top: 10px; }
    .toolbar { display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 18px; align-items: center; }
    input[type="search"], select { background: var(--surface); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; font-size: 14px; }
    .table-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: 10px; }
    table.audit-table { width: 100%; border-collapse: collapse; background: var(--surface); }
    table.audit-table th, table.audit-table td { padding: 11px 12px; text-align: left; border-bottom: 1px solid var(--border); font-size: 13.5px; vertical-align: top; }
    table.audit-table th { background: #162032; color: #cbd5e1; font-weight: 600; }
    .mini-table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 12.5px; }
    .mini-table th, .mini-table td { border: 1px solid var(--border); padding: 6px 8px; text-align: left; }
    .badge { display: inline-block; padding: 3px 8px; border-radius: 999px; font-size: 11.5px; font-weight: 600; }
    .badge-critical { background: rgba(220,38,38,0.2); color: #fca5a5; border: 1px solid #dc2626; }
    .badge-high { background: rgba(234,88,12,0.2); color: #fdba74; border: 1px solid #ea580c; }
    .badge-medium { background: rgba(217,119,6,0.2); color: #fcd34d; border: 1px solid #d97706; }
    .badge-low { background: rgba(37,99,235,0.2); color: #93c5fd; border: 1px solid #2563eb; }
    .badge-warn { background: rgba(124,58,237,0.2); color: #ddd6fe; border: 1px solid #7c3aed; }
    .badge-ok { background: rgba(16,185,129,0.2); color: #6ee7b7; border: 1px solid #10b981; }
    .badge-info { background: rgba(56,189,248,0.18); color: #7dd3fc; border: 1px solid #0284c7; }
    .count-pill { background: #334155; padding: 2px 9px; border-radius: 999px; font-size: 13px; margin-left: 6px; }
    .muted { color: var(--muted); font-size: 13px; }
    .sub-meta { font-size: 11.5px; color: var(--muted); margin-top: 2px; }
    .link-btn { background: none; border: none; color: var(--accent); cursor: pointer; font-weight: 600; font-size: 14px; padding: 0; text-align: left; }
    .link-btn:hover { text-decoration: underline; }
    .detail-panel { background: #0f172a; border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
    .detail-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 16px; }
    .detail-list { margin: 6px 0; padding-left: 18px; font-size: 13px; }
    .diff-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
    .diff-label { font-size: 12px; color: var(--muted); margin-bottom: 4px; }
    pre.code-box { background: #020617; border: 1px solid var(--border); border-radius: 6px; padding: 10px; overflow-x: auto; font-size: 12px; margin: 0; }
    .checkbox-cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin: 14px 0; }
    .checkbox-card { display: flex; gap: 10px; align-items: flex-start; background: var(--surface-alt); border: 1px solid var(--border); border-radius: 10px; padding: 12px; cursor: pointer; }
    .checkbox-card:has(input:checked) { border-color: var(--accent); background: rgba(56,189,248,0.08); }
    .section-block { margin-bottom: 26px; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; }
    @media (max-width: 720px) { .diff-grid { grid-template-columns: 1fr; } }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1 style="margin:0;">DepGuard AI — Dependency Audit Report</h1>
        <p class="muted" style="margin:4px 0 0;">Project: <strong>${escapeHtml(report.projectName)}</strong> · PM: <code>${escapeHtml(report.packageManager)}</code> (${escapeHtml(report.lockfileFormat ?? 'no lockfile')}) · Scan ID: <code>${escapeHtml(report.scanId)}</code></p>
      </div>
      <div class="muted">Generated ${escapeHtml(report.generatedAt)}</div>
    </header>

    <div class="kpi-grid">
      <div class="kpi-card"><div class="kpi-label">Total Deps</div><div class="kpi-value">${report.summary.totalDependencies}</div></div>
      <div class="kpi-card"><div class="kpi-label">Direct</div><div class="kpi-value">${report.summary.directDependencies}</div></div>
      <div class="kpi-card"><div class="kpi-label">Transitive</div><div class="kpi-value">${report.summary.transitiveDependencies}</div></div>
      <div class="kpi-card"><div class="kpi-label">Critical Vulns</div><div class="kpi-value" style="color:#fca5a5;">${report.summary.criticalVulnerabilities}</div></div>
      <div class="kpi-card"><div class="kpi-label">High Vulns</div><div class="kpi-value" style="color:#fdba74;">${report.summary.highVulnerabilities}</div></div>
      <div class="kpi-card"><div class="kpi-label">Medium Vulns</div><div class="kpi-value" style="color:#fcd34d;">${report.summary.mediumVulnerabilities}</div></div>
      <div class="kpi-card"><div class="kpi-label">Low Vulns</div><div class="kpi-value" style="color:#93c5fd;">${report.summary.lowVulnerabilities}</div></div>
      <div class="kpi-card"><div class="kpi-label">Deprecated</div><div class="kpi-value">${report.summary.deprecatedPackages}</div></div>
      <div class="kpi-card"><div class="kpi-label">Outdated</div><div class="kpi-value">${report.summary.outdatedPackages}</div></div>
      <div class="kpi-card"><div class="kpi-label">Upgradeable</div><div class="kpi-value" style="color:#6ee7b7;">${report.summary.upgradeablePackages}</div></div>
      <div class="kpi-card"><div class="kpi-label">Manual Migration</div><div class="kpi-value">${report.summary.manualMigrationPackages}</div></div>
    </div>

    ${renderSeverityChartsSvg(report)}

    <div class="card">
      <h2 style="margin-top:0;">Dependency Graph Overview</h2>
      <p class="muted">Root, direct, and transitive connections · Duplicates: ${report.summary.duplicatePackagesCount} · Peer conflicts: ${report.summary.peerConflictsCount} · Circular chains: ${report.summary.circularChainsCount}</p>
      ${renderDependencyGraphSvg(report)}
    </div>

    <div class="card" id="upgrade-selector-panel">
      <h2 style="margin-top:0;">Review and select dependency upgrades</h2>
      <p class="muted">Choose which severity categories you want DepGuard AI to remediate. (Read-only static report preview — run <code>depguard upgrade</code> or open the local dashboard to execute after approval.)</p>
      <div class="checkbox-cards">
        <label class="checkbox-card"><input type="checkbox" name="sev-cat" value="critical" onchange="recalcSelection()" /><div><strong>Only Critical</strong><div class="sub-meta">Upgrade eligible Critical security findings</div></div></label>
        <label class="checkbox-card"><input type="checkbox" name="sev-cat" value="high" onchange="recalcSelection()" /><div><strong>Only High</strong><div class="sub-meta">Upgrade eligible High security findings</div></div></label>
        <label class="checkbox-card"><input type="checkbox" name="sev-cat" value="medium-low" onchange="recalcSelection()" /><div><strong>Medium + Low</strong><div class="sub-meta">Upgrade Medium, Low &amp; maintenance findings</div></div></label>
        <label class="checkbox-card"><input type="checkbox" name="sev-cat" value="all" onchange="recalcSelection()" /><div><strong>All</strong><div class="sub-meta">Union of all eligible upgrades without duplicates</div></div></label>
      </div>
      <div id="selection-summary" class="muted">
        Selected packages: <strong id="sel-count">0</strong> · Security fixes: <strong id="sel-sec">0</strong> · Deprecation fixes: <strong id="sel-dep">0</strong> · Code changes: <strong id="sel-code">0</strong> · Blocked: <strong>${blockedCount}</strong> · Manual intervention: <strong>${manualCount}</strong>
      </div>
      <div style="margin-top:8px;" class="muted">CLI command: <code id="cli-preview">depguard upgrade --dry-run</code></div>
    </div>

    <div class="toolbar">
      <input type="search" id="pkg-search" placeholder="Search package name..." oninput="filterRows()" />
      <select id="filter-deprecated" onchange="filterRows()">
        <option value="">All deprecation states</option>
        <option value="yes">Deprecated only</option>
        <option value="no">Not deprecated</option>
      </select>
      <select id="filter-upgradeable" onchange="filterRows()">
        <option value="">All upgradeability</option>
        <option value="yes">Upgradeable only</option>
        <option value="no">Not auto-upgradeable</option>
      </select>
    </div>

    ${renderAuditSectionTable('1. Critical Severity Findings', 'critical', criticalPkgs, offsetIdx, 'No Critical security vulnerabilities detected.')}
    ${renderAuditSectionTable('2. High Severity Findings', 'high', highPkgs, offsetIdx, 'No High security vulnerabilities detected.')}
    ${renderAuditSectionTable('3. Medium Severity Findings', 'medium', mediumPkgs, offsetIdx, 'No Medium security vulnerabilities detected.')}
    ${renderAuditSectionTable('4. Low Severity Findings', 'low', lowPkgs, offsetIdx, 'No Low security vulnerabilities detected.')}
    ${renderAuditSectionTable('5. Maintenance & Non-Security Upgrade Findings', 'non-security', nonSecPkgs, offsetIdx, 'No deprecated, unmaintained, peer-conflict, or outdated non-security findings.')}
    ${renderAuditSectionTable('6. Clean / Up-to-Date Packages (0 Known Vulnerabilities — Not a Guarantee of Safety)', 'healthy', healthyPkgs, offsetIdx, 'No clean packages in scope.')}
  </div>

  <script type="application/json" id="eligible-data">${safeJsonForHtmlScript(selectionPayload)}</script>
  <script>
    function toggleDetail(idx) {
      var el = document.getElementById('detail-' + idx);
      if (el) el.hidden = !el.hidden;
    }
    function filterRows() {
      var q = (document.getElementById('pkg-search').value || '').trim().toLowerCase();
      var dep = document.getElementById('filter-deprecated').value;
      var upg = document.getElementById('filter-upgradeable').value;
      var rows = document.querySelectorAll('tr.pkg-row');
      rows.forEach(function (row) {
        var name = row.getAttribute('data-name') || '';
        var isDep = row.getAttribute('data-deprecated');
        var isUpg = row.getAttribute('data-upgradeable');
        var match = (!q || name.indexOf(q) !== -1) && (!dep || isDep === dep) && (!upg || isUpg === upg);
        row.style.display = match ? '' : 'none';
        var detail = document.getElementById('detail-' + row.getAttribute('data-idx'));
        if (detail && !match) detail.hidden = true;
      });
    }
    function recalcSelection() {
      var dataEl = document.getElementById('eligible-data');
      var eligible = JSON.parse(dataEl.textContent || '[]');
      var boxes = Array.from(document.querySelectorAll('input[name="sev-cat"]:checked')).map(function (c) { return c.value; });
      var useAll = boxes.indexOf('all') !== -1;
      var matched = new Map();
      eligible.forEach(function (item) {
        var ok = useAll ||
          (boxes.indexOf('critical') !== -1 && item.bucket === 'Critical') ||
          (boxes.indexOf('high') !== -1 && item.bucket === 'High') ||
          (boxes.indexOf('medium-low') !== -1 && (item.bucket === 'Medium' || item.bucket === 'Low' || item.bucket === 'NonSecurity'));
        if (ok) matched.set(item.name, item);
      });
      var vals = Array.from(matched.values());
      document.getElementById('sel-count').textContent = String(vals.length);
      document.getElementById('sel-sec').textContent = String(vals.filter(function (v) { return v.hasSecurityFix; }).length);
      document.getElementById('sel-dep').textContent = String(vals.filter(function (v) { return v.hasDeprecationFix; }).length);
      document.getElementById('sel-code').textContent = String(vals.filter(function (v) { return v.requiresCodeChanges; }).length);
      var cliSev = useAll ? 'all' : (boxes.join(',') || 'critical');
      document.getElementById('cli-preview').textContent = 'depguard upgrade --severity ' + cliSev + ' --dry-run';
    }
  </script>
</body>
</html>`;
}
