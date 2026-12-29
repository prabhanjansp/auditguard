import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  analyzeProjectSourceUsage,
  createDashboardServer,
  detectPackageManager,
  generateSarifReport,
  loadProjectDotEnv,
  parseBunBinaryDecodedText,
  parseLockfileWithBunSupport,
  PathTraversalError,
  runAuditScan,
  stripJsonCommentsAndTrailingCommas,
  stripTrailingGlobSuffix,
  trimTrailingSlashes,
} from '../../dist/index.js';
import {
  evaluateFailOnThreshold,
  runScanCommand,
} from '../../dist/cli/commands/scan.js';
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

  it('supports SARIF v2.1.0 output, --fail-on gate, bun.lockb decoding & AST file-size guard', async () => {
    const dir = mkTemp();
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });

    const manifest = {
      name: 'sarif-gate-app',
      version: '1.0.0',
      dependencies: {
        'vuln-lib': '^1.0.0',
      },
    };
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(manifest));
    fs.writeFileSync(
      path.join(dir, 'package-lock.json'),
      JSON.stringify({
        name: 'sarif-gate-app',
        lockfileVersion: 3,
        packages: {
          '': { name: 'sarif-gate-app', version: '1.0.0' },
          'node_modules/vuln-lib': { version: '1.0.0' },
        },
      }),
    );

    fs.writeFileSync(
      path.join(dir, 'src/app.ts'),
      "import { runTask } from 'vuln-lib';\nexport const out = runTask();\n",
    );
    fs.writeFileSync(
      path.join(dir, 'src/huge-bundle.ts'),
      `import { runTask } from 'vuln-lib';\nconst blob = '${'x'.repeat(400)}';\nexport const big = runTask() + blob;\n`,
    );

    // 1. AST size guard: custom 200-byte limit skips src/huge-bundle.ts with warning
    const discovery: ProjectDiscoveryResult = {
      projectRoot: dir,
      packageManager: 'npm',
      rootManifest: manifest,
      workspaces: [
        {
          name: 'sarif-gate-app',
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
        lockfilePath: path.join(dir, 'package-lock.json'),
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

    const astWithLimit = await analyzeProjectSourceUsage(
      discovery,
      ['vuln-lib'],
      undefined,
      undefined,
      200,
    );
    assert.ok(
      astWithLimit.parseWarnings.some((w) => w.includes('src/huge-bundle.ts')),
    );
    assert.equal(astWithLimit.byPackage.get('vuln-lib')?.filesCount, 1);

    // 2. Native bun.lockb decoding via bunDecoder + clean fallback when unavailable
    const bunDir = mkTemp();
    fs.writeFileSync(
      path.join(bunDir, 'package.json'),
      JSON.stringify({
        name: 'bun-binary-app',
        version: '1.0.0',
        dependencies: { 'vuln-lib': '^1.0.0' },
      }),
    );
    fs.writeFileSync(path.join(bunDir, 'bun.lockb'), 'BUNB_PLACEHOLDER');
    const bunDetection = await detectPackageManager(bunDir);
    assert.equal(bunDetection.lockfileFormat, 'bun.lockb');

    const decodedFromText = parseBunBinaryDecodedText(
      `# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n# yarn lockfile v1\n\nvuln-lib@^1.0.0:\n  version "1.0.4"\n  resolved "https://registry.npmjs.org/vuln-lib/-/vuln-lib-1.0.4.tgz"\n`,
    );
    assert.equal(decodedFromText.format, 'bun.lockb');
    assert.equal(
      decodedFromText.directSpecResolutions.get('vuln-lib@^1.0.0'),
      '1.0.4',
    );

    const decodedViaAdapter = await parseLockfileWithBunSupport(
      bunDir,
      bunDetection,
      async () =>
        `vuln-lib@^1.0.0:\n  version "1.0.5"\n`,
    );
    assert.equal(decodedViaAdapter.format, 'bun.lockb');
    assert.equal(
      decodedViaAdapter.directSpecResolutions.get('vuln-lib@^1.0.0'),
      '1.0.5',
    );

    const fallbackBun = await parseLockfileWithBunSupport(
      bunDir,
      bunDetection,
      async () => null,
    );
    assert.equal(fallbackBun.format, 'bun.lockb');
    assert.ok(fallbackBun.warnings.some((w) => w.includes('bun.lockb')));

    // 3. SARIF v2.1.0 output + --fail-on threshold gate (always restore process.exitCode!)
    const mockSarifFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes('registry.npmjs.org/vuln-lib')) {
        return new Response(
          JSON.stringify({
            name: 'vuln-lib',
            description: 'Vuln test lib',
            license: 'MIT',
            'dist-tags': { latest: '1.0.2' },
            time: { '1.0.0': new Date().toISOString(), '1.0.2': new Date().toISOString() },
            versions: { '1.0.0': {}, '1.0.2': {} },
          }),
          { status: 200 },
        );
      }
      if (url.includes('api.osv.dev/v1/querybatch')) {
        return new Response(
          JSON.stringify({ results: [{ vulns: [{ id: 'GHSA-sarif-8888' }] }] }),
          { status: 200 },
        );
      }
      if (url.includes('api.osv.dev/v1/vulns/GHSA-sarif-8888')) {
        return new Response(
          JSON.stringify({
            id: 'GHSA-sarif-8888',
            aliases: ['CVE-2026-8888'],
            summary: 'Prototype pollution in runTask',
            severity: [
              { type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' },
            ],
            affected: [
              {
                ranges: [
                  {
                    type: 'SEMVER',
                    events: [{ introduced: '0' }, { fixed: '1.0.2' }],
                  },
                ],
              },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response('{}', { status: 404 });
    };

    const prevExitCode = process.exitCode;
    try {
      process.exitCode = undefined;
      const report = await runScanCommand({
        cwd: dir,
        format: 'sarif',
        failOn: 'high',
        out: 'depguard-reports/audit.sarif',
        noAi: true,
        noDb: true,
        fetchImpl: mockSarifFetch,
      });

      assert.equal(process.exitCode, 1);

      const sarifFile = path.join(dir, 'depguard-reports/audit.sarif');
      assert.ok(fs.existsSync(sarifFile));
      const sarif = JSON.parse(fs.readFileSync(sarifFile, 'utf8')) as ReturnType<
        typeof generateSarifReport
      >;
      assert.equal(sarif.version, '2.1.0');
      assert.equal(sarif.runs[0]?.tool.driver.name, 'AuditGuard');
      assert.ok((sarif.runs[0]?.results.length ?? 0) >= 1);
      const firstResult = sarif.runs[0]?.results[0] as {
        ruleId: string;
        level: string;
        locations: Array<{
          physicalLocation: {
            artifactLocation: { uri: string };
            region: { startLine: number };
          };
        }>;
      };
      assert.equal(firstResult.ruleId, 'CVE-2026-8888');
      assert.equal(firstResult.level, 'error');
      assert.equal(
        firstResult.locations[0]?.physicalLocation.artifactLocation.uri,
        'src/app.ts',
      );
      assert.equal(
        firstResult.locations[0]?.physicalLocation.region.startLine,
        1,
      );

      // Gate check when threshold is stricter (critical) vs existing High finding
      const criticalGate = evaluateFailOnThreshold(report, 'Critical');
      assert.equal(criticalGate.exceeded, false);

      process.exitCode = undefined;
      await runScanCommand({
        cwd: dir,
        format: 'sarif',
        failOn: 'critical',
        out: 'depguard-reports/audit-crit.sarif',
        noAi: true,
        noDb: true,
        fetchImpl: mockSarifFetch,
      });
      assert.equal(process.exitCode, undefined);
    } finally {
      process.exitCode = prevExitCode;
    }
  });

  it('uses linear JSONC/glob helpers, validates rollback IDs safely & parses quoted yarn deps', async () => {
    const dir = mkTemp();
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ name: 'remediation-check', version: '1.0.0' }),
    );

    // 1. Linear trailing-slash / glob suffix trimmers (ReDoS-immune on huge runs)
    assert.equal(trimTrailingSlashes('packages///'), 'packages');
    assert.equal(stripTrailingGlobSuffix('packages/**'), 'packages');
    assert.equal(stripTrailingGlobSuffix('packages/*'), 'packages');
    assert.equal(stripTrailingGlobSuffix('packages*'), 'packages*');
    const longSlashInput = `${'/'.repeat(50_000)}x`;
    assert.equal(trimTrailingSlashes(longSlashInput), longSlashInput);

    // 2. JSONC comment & trailing comma stripper preserves URLs inside strings
    const jsonc = `{
      // line comment
      "url": "https://registry.npmjs.org//pkg/*keep*/",
      /* block
         comment */
      "list": [1, 2, ],
    }`;
    const parsedJsonc = JSON.parse(stripJsonCommentsAndTrailingCommas(jsonc)) as {
      url: string;
      list: number[];
    };
    assert.equal(parsedJsonc.url, 'https://registry.npmjs.org//pkg/*keep*/');
    assert.deepEqual(parsedJsonc.list, [1, 2]);

    // 3. Linear Yarn Classic dependency parser handles scoped & spaced ranges
    const yarnDecoded = parseBunBinaryDecodedText(
      `app@^1.0.0:\n  version "1.0.0"\n  dependencies:\n    "@babel/core" "^7.24.0"\n    semver ">=7.0.0 <8.0.0"\n`,
    );
    const appEntry = yarnDecoded.entries.get('app@1.0.0');
    assert.equal(appEntry?.dependencies['@babel/core'], '^7.24.0');
    assert.equal(appEntry?.dependencies.semver, '>=7.0.0 <8.0.0');

    // 4. Safe POST /api/migrations/rollback rejects invalid IDs and handles valid ones
    const { app, sessionToken } = await createDashboardServer({
      projectRoot: dir,
      inMemoryDb: true,
      handlers: {
        onRollbackMigration: async ({ migrationId }) => ({
          restoredFiles: [`package.json (${migrationId})`],
        }),
      },
    });

    const badRollback = await app.inject({
      method: 'POST',
      url: '/api/migrations/rollback',
      headers: {
        host: '127.0.0.1:4848',
        'x-depguard-token': sessionToken,
      },
      payload: { migrationId: '../etc/passwd' },
    });
    assert.equal(badRollback.statusCode, 400);

    const goodRollback = await app.inject({
      method: 'POST',
      url: '/api/migrations/rollback',
      headers: {
        host: '127.0.0.1:4848',
        'x-depguard-token': sessionToken,
      },
      payload: { migrationId: 'mig_2026_12_29_abc123' },
    });
    assert.equal(goodRollback.statusCode, 200);
    assert.deepEqual(goodRollback.json(), {
      restoredFiles: ['package.json (mig_2026_12_29_abc123)'],
    });

    await app.close();
  });
});
