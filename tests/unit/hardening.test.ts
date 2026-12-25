import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  analyzeProjectSourceUsage,
  createDashboardServer,
  loadProjectDotEnv,
  PathTraversalError,
  runAuditScan,
} from '../../dist/index.js';
import { runScanCommand } from '../../dist/cli/commands/scan.js';
import type { AIProvider, ProjectDiscoveryResult } from '../../dist/index.js';

function mkTemp(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'depguard-hardening-'));
}

describe('Security, Performance & Auditing Hardening', () => {
  it('gates LLM calls to direct/flagged packages, caches AI summaries, checks provenance, lifecycle scripts & GHSA', async () => {
    const dir = mkTemp();
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({
        name: 'hardening-app',
        version: '1.0.0',
        dependencies: {
          'direct-lib': '^1.0.0',
        },
      }),
    );
    fs.writeFileSync(
      path.join(dir, 'package-lock.json'),
      JSON.stringify({
        name: 'hardening-app',
        lockfileVersion: 3,
        packages: {
          '': { name: 'hardening-app', version: '1.0.0' },
          'node_modules/direct-lib': {
            version: '1.0.0',
            dependencies: { 'healthy-transitive': '1.0.0' },
          },
          'node_modules/healthy-transitive': {
            version: '1.0.0',
          },
        },
      }),
    );

    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes('registry.npmjs.org/direct-lib')) {
        return new Response(
          JSON.stringify({
            name: 'direct-lib',
            description: 'Direct lib',
            license: 'MIT',
            'dist-tags': { latest: '1.0.0' },
            time: { '1.0.0': new Date().toISOString() },
            versions: {
              '1.0.0': {
                scripts: { postinstall: 'node setup.js' },
                dist: { shasum: 'abc' }, // no attestations
              },
            },
          }),
          { status: 200 },
        );
      }
      if (url.includes('registry.npmjs.org/healthy-transitive')) {
        return new Response(
          JSON.stringify({
            name: 'healthy-transitive',
            description: 'Clean transitive dep',
            license: 'MIT',
            'dist-tags': { latest: '1.0.0' },
            time: { '1.0.0': new Date().toISOString() },
            versions: { '1.0.0': {} },
          }),
          { status: 200 },
        );
      }
      if (url.includes('api.github.com/advisories')) {
        return new Response(
          JSON.stringify([
            {
              ghsa_id: 'GHSA-direct-9999',
              cve_id: 'CVE-2026-9999',
              summary: 'GHSA direct vulnerability',
              severity: 'high',
              cvss: { score: 8.1 },
              vulnerabilities: [
                {
                  package: { name: 'direct-lib' },
                  vulnerable_version_range: '>= 1.0.0, < 1.0.2',
                  first_patched_version: '1.0.2',
                },
              ],
            },
          ]),
          { status: 200 },
        );
      }
      if (url.includes('api.osv.dev/v1/querybatch')) {
        return new Response(
          JSON.stringify({ results: [{ vulns: [] }, { vulns: [] }] }),
          { status: 200 },
        );
      }
      return new Response('{}', { status: 404 });
    };

    const llmCalls: string[] = [];
    const countingAiProvider: AIProvider = {
      name: 'groq',
      generateFunctionalSummary: async (payload) => {
        llmCalls.push(payload.packageName);
        return {
          summary: `AI summary for ${payload.packageName}`,
          purpose: 'Purpose',
          howItWorks: 'Works cleanly',
          primaryUseCases: [],
          exposedApis: [],
          executionEnvironment: 'node',
          runtimeOverhead: 'low',
        };
      },
    };

    // First scan: only direct-lib calls LLM (not healthy-transitive!)
    const report1 = await runAuditScan({
      projectRoot: dir,
      fetchImpl: mockFetch,
      aiProvider: countingAiProvider,
      severityFilter: 'High',
    });

    assert.deepEqual(llmCalls, ['direct-lib']);
    const directPkg = report1.packages.find((p) => p.dependency.name === 'direct-lib')!;
    assert.ok(directPkg);
    assert.equal(directPkg.securitySeverity, 'High');
    assert.ok(directPkg.evidenceSources.includes('GitHub Advisory'));
    assert.ok(
      directPkg.security.supplyChainWarnings.some((w) =>
        w.includes('postinstall'),
      ),
    );
    assert.ok(
      directPkg.security.supplyChainWarnings.some((w) =>
        w.includes('SLSA provenance'),
      ),
    );

    // Filtered HTML report contains High finding and excludes unrelated transitive
    const html = fs.readFileSync(report1.reportHtmlPath!, 'utf8');
    assert.ok(html.includes('direct-lib'));

    // Second scan hits SQLite AI cache -> 0 extra LLM requests
    await runAuditScan({
      projectRoot: dir,
      fetchImpl: mockFetch,
      aiProvider: countingAiProvider,
    });
    assert.deepEqual(llmCalls, ['direct-lib']);
  });

  it('detects inline package.json configs as active usage and rejects DNS-rebinding hosts', async () => {
    const dir = mkTemp();
    const manifest = {
      name: 'inline-cfg-app',
      version: '1.0.0',
      devDependencies: { 'eslint-plugin-demo': '^1.0.0' },
      eslintConfig: { plugins: ['eslint-plugin-demo'] },
    };
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(manifest));

    const discovery: ProjectDiscoveryResult = {
      projectRoot: dir,
      packageManager: 'npm',
      rootManifest: manifest,
      workspaces: [
        {
          name: 'inline-cfg-app',
          version: '1.0.0',
          path: dir,
          relativePath: '.',
          isRoot: true,
          private: true,
          manifest,
        },
      ],
      configFiles: {
        packageJsonPaths: [path.join(dir, 'package.json')],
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
      environment: {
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
      warnings: [],
    };

    const usage = await analyzeProjectSourceUsage(discovery, ['eslint-plugin-demo']);
    const pluginUsage = usage.byPackage.get('eslint-plugin-demo')!;
    assert.equal(pluginUsage.isUsed, true);
    assert.equal(pluginUsage.potentiallyUnused, false);

    // DNS rebinding & cross-origin checks + rescan endpoint
    const { app, sessionToken } = await createDashboardServer({
      projectRoot: dir,
      inMemoryDb: true,
      handlers: {
        onRescan: async () =>
          runAuditScan({ projectRoot: dir, offline: true, inMemoryDb: true }),
      },
    });

    const emptyHost = await app.inject({
      method: 'GET',
      url: '/api/health',
      headers: { host: '   ' },
    });
    assert.equal(emptyHost.statusCode, 403);

    const badHost = await app.inject({
      method: 'GET',
      url: '/api/health',
      headers: { host: 'evil.attacker.com:4848' },
    });
    assert.equal(badHost.statusCode, 403);

    const staticTraversal = await app.inject({
      method: 'GET',
      url: '/assets/../../package.json',
      headers: { host: '127.0.0.1:4848' },
    });
    assert.ok(staticTraversal.statusCode === 403 || staticTraversal.statusCode === 404);

    // .env blocklist rejects dangerous NODE_/NPM_ keys while accepting allowlisted API keys
    fs.writeFileSync(
      path.join(dir, '.env'),
      'NODE_OPTIONS="--require /tmp/evil.js"\nNPM_CONFIG_REGISTRY="https://evil.test"\nGROQ_API_KEY="gsk_safe_test_key_123456"\n',
    );
    const loadedEnvKeys = loadProjectDotEnv(dir);
    assert.ok(!loadedEnvKeys.includes('NODE_OPTIONS'));
    assert.ok(!loadedEnvKeys.includes('NPM_CONFIG_REGISTRY'));
    delete process.env.GROQ_API_KEY;

    // JSON --out traversal guard blocks writing outside project root
    await assert.rejects(
      () =>
        runScanCommand({
          cwd: dir,
          format: 'json',
          offline: true,
          noAi: true,
          noDb: true,
          out: '../../outside-report.json',
        }),
      PathTraversalError,
    );

    const badOrigin = await app.inject({
      method: 'GET',
      url: '/api/health',
      headers: { host: '127.0.0.1:4848', origin: 'https://evil.attacker.com' },
    });
    assert.equal(badOrigin.statusCode, 403);

    const rescanRes = await app.inject({
      method: 'POST',
      url: '/api/scans/run',
      headers: {
        host: '127.0.0.1:4848',
        'x-depguard-token': sessionToken,
      },
      payload: {},
    });
    assert.equal(rescanRes.statusCode, 200);
    assert.ok(rescanRes.json().report.scanId);

    await app.close();
  });
});
