import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  computeUpgradeSelection,
  createDashboardServer,
  runAuditScan,
} from '../../dist/index.js';

function mkTemp(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'depguard-m5-'));
}

describe('Milestone 5: Scan Orchestrator, Standalone HTML Report, XSS Safety & Dashboard API', () => {
  it('runs end-to-end scan, generates XSS-safe HTML report, separates non-security findings, and computes union selections', async () => {
    const dir = mkTemp();
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({
        name: 'demo-dashboard-app',
        version: '1.0.0',
        dependencies: {
          lodash: '^4.17.20',
          'react-beautiful-dnd': '^13.1.1',
          zod: '^3.24.2',
        },
      }),
    );
    fs.writeFileSync(
      path.join(dir, 'package-lock.json'),
      JSON.stringify({
        name: 'demo-dashboard-app',
        lockfileVersion: 3,
        packages: {
          '': { name: 'demo-dashboard-app', version: '1.0.0' },
          'node_modules/lodash': { version: '4.17.20' },
          'node_modules/react-beautiful-dnd': { version: '13.1.1' },
          'node_modules/zod': { version: '3.24.2' },
        },
      }),
    );
    fs.writeFileSync(
      path.join(dir, 'src/app.tsx'),
      `import _ from 'lodash';\nimport { DragDropContext } from 'react-beautiful-dnd';\nimport { z } from 'zod';\nexport const schema = z.string();\nexport const run = () => _.camelCase('hi');\nexport const Ui = () => <DragDropContext onDragEnd={() => {}} />;\n`,
    );

    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes('registry.npmjs.org/lodash')) {
        return new Response(
          JSON.stringify({
            name: 'lodash',
            description: 'Utility <script>alert("xss")</script>',
            license: 'MIT',
            'dist-tags': { latest: '4.17.21' },
            time: { '4.17.20': '2020-01-01T00:00:00.000Z', '4.17.21': new Date().toISOString() },
            versions: { '4.17.20': {}, '4.17.21': {} },
          }),
          { status: 200 },
        );
      }
      if (url.includes('registry.npmjs.org/react-beautiful-dnd')) {
        return new Response(
          JSON.stringify({
            name: 'react-beautiful-dnd',
            description: 'Drag and drop',
            license: 'Apache-2.0',
            'dist-tags': { latest: '13.1.1' },
            versions: {
              '13.1.1': { deprecated: 'Use @hello-pangea/dnd instead' },
            },
          }),
          { status: 200 },
        );
      }
      if (url.includes('registry.npmjs.org/zod')) {
        return new Response(
          JSON.stringify({
            name: 'zod',
            description: 'TypeScript-first schema validation',
            license: 'MIT',
            'dist-tags': { latest: '3.24.2' },
            time: { '3.24.2': new Date().toISOString() },
            versions: { '3.24.2': {} },
          }),
          { status: 200 },
        );
      }
      if (url.includes('api.osv.dev/v1/querybatch')) {
        return new Response(
          JSON.stringify({
            results: [
              { vulns: [{ id: 'GHSA-crit-lodash' }] },
              { vulns: [] },
              { vulns: [] },
            ],
          }),
          { status: 200 },
        );
      }
      if (url.includes('api.osv.dev/v1/vulns/GHSA-crit-lodash')) {
        return new Response(
          JSON.stringify({
            id: 'GHSA-crit-lodash',
            aliases: ['CVE-2021-99999'],
            summary: 'Critical prototype pollution <img src=x onerror=alert(1)>',
            severity: [{ type: 'CVSS_V3', score: '9.8' }],
            affected: [
              {
                package: { name: 'lodash', ecosystem: 'npm' },
                ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
              },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response('{}', { status: 404 });
    };

    const report = await runAuditScan({
      projectRoot: dir,
      fetchImpl: mockFetch,
      inMemoryDb: true,
    });

    assert.ok(report.reportHtmlPath);
    assert.ok(fs.existsSync(report.reportHtmlPath));
    const html = fs.readFileSync(report.reportHtmlPath, 'utf8');

    // Verify XSS payloads are strictly escaped
    assert.ok(!html.includes('<script>alert("xss")</script>'));
    assert.ok(!html.includes('<img src=x onerror=alert(1)>'));
    assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));

    // Verify required report structure & Phase 11 copy
    assert.ok(html.includes('Review and select dependency upgrades'));
    assert.ok(html.includes('Only Critical'));
    assert.ok(html.includes('Only High'));
    assert.ok(html.includes('Medium + Low'));
    assert.ok(html.includes('Maintenance &amp; Non-Security Upgrade Findings'));

    // Multi-select checkbox union logic
    const critOnly = computeUpgradeSelection(report.packages, {
      selectedCategories: ['critical'],
    });
    assert.deepEqual(critOnly.selectedPackageNames, ['lodash']);
    assert.equal(critOnly.securityFixesCount, 1);

    const medLow = computeUpgradeSelection(report.packages, {
      selectedCategories: ['medium-low'],
    });
    assert.deepEqual(medLow.selectedPackageNames, ['react-beautiful-dnd']);

    const unionAll = computeUpgradeSelection(report.packages, {
      selectedCategories: ['critical', 'medium-low'],
    });
    assert.deepEqual(unionAll.selectedPackageNames, [
      'lodash',
      'react-beautiful-dnd',
    ]);

    const allFlag = computeUpgradeSelection(report.packages, {
      selectedCategories: ['all'],
    });
    assert.deepEqual(allFlag.selectedPackageNames, [
      'lodash',
      'react-beautiful-dnd',
    ]);

    // Exclusion override
    const excluded = computeUpgradeSelection(report.packages, {
      selectedCategories: ['all'],
      manuallyExcluded: ['lodash'],
    });
    assert.deepEqual(excluded.selectedPackageNames, ['react-beautiful-dnd']);

    // Fastify dashboard server API + CSRF protection
    const { app, sessionToken } = await createDashboardServer({
      projectRoot: dir,
      latestReport: report,
      inMemoryDb: true,
    });
    const healthRes = await app.inject({ method: 'GET', url: '/api/health' });
    assert.equal(healthRes.statusCode, 200);
    const latestRes = await app.inject({ method: 'GET', url: '/api/scans/latest' });
    assert.equal(latestRes.statusCode, 200);
    assert.equal(latestRes.json().report.scanId, report.scanId);

    const forbiddenRes = await app.inject({
      method: 'POST',
      url: '/api/migrations/preview',
      payload: { scanId: report.scanId, categories: ['critical'] },
    });
    assert.equal(forbiddenRes.statusCode, 403);
    assert.ok(sessionToken.length >= 32);
    await app.close();
  });
});
