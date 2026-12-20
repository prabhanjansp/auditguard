import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execa } from 'execa';
import {
  buildMigrationPreview,
  createDashboardServer,
  executeMigrationPlan,
  rollbackMigration,
  runAuditScan,
} from '../../dist/index.js';
import type { PackageManagerAdapter, RawPackageJson } from '../../dist/index.js';

function mkTemp(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'depguard-e2e-'));
}

describe('Milestone 8: Full End-to-End DepGuard AI Lifecycle', () => {
  it('completes CLI init -> scan -> dashboard preview -> approved migration -> validation -> history -> CLI rollback', async () => {
    const dir = mkTemp();
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify(
        {
          name: 'e2e-pnpm-project',
          version: '1.0.0',
          packageManager: 'pnpm@10.0.0',
          scripts: {
            lint: 'echo lint ok',
            test: 'echo test ok',
          },
          dependencies: {
            lodash: '^4.17.20',
            moment: '^2.29.4',
          },
        },
        null,
        2,
      ),
    );
    fs.writeFileSync(
      path.join(dir, 'pnpm-lock.yaml'),
      [
        'lockfileVersion: "9.0"',
        'importers:',
        '  .:',
        '    dependencies:',
        '      lodash:',
        '        specifier: ^4.17.20',
        '        version: 4.17.20',
        '      moment:',
        '        specifier: ^2.29.4',
        '        version: 2.29.4',
        'packages:',
        '  lodash@4.17.20: {}',
        '  moment@2.29.4: {}',
      ].join('\n'),
    );
    fs.writeFileSync(
      path.join(dir, 'src/index.ts'),
      `import _ from 'lodash';\nimport moment from 'moment';\nexport const d = () => moment().format();\nexport const c = (s: string) => _.trim(s);\n`,
    );

    const cliBin = path.resolve(process.cwd(), 'dist/cli/index.js');

    // 1. CLI init
    const initProc = await execa('node', [cliBin, 'init', '--yes', '--cwd', dir], {
      shell: false,
    });
    assert.equal(initProc.exitCode, 0);
    assert.ok(fs.existsSync(path.join(dir, '.depguardrc.json')));

    // 2. CLI doctor
    const doctorProc = await execa('node', [cliBin, 'doctor', '--json', '--cwd', dir], {
      shell: false,
    });
    assert.equal(doctorProc.exitCode, 0);
    const doctorJson = JSON.parse(doctorProc.stdout) as { healthy: boolean };
    assert.equal(doctorJson.healthy, true);

    // 3. Scan with mocked external intelligence
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes('registry.npmjs.org/lodash')) {
        return new Response(
          JSON.stringify({
            name: 'lodash',
            description: 'Lodash utilities',
            license: 'MIT',
            'dist-tags': { latest: '4.17.21' },
            versions: { '4.17.20': {}, '4.17.21': {} },
          }),
          { status: 200 },
        );
      }
      if (url.includes('registry.npmjs.org/moment')) {
        return new Response(
          JSON.stringify({
            name: 'moment',
            description: 'Date library',
            license: 'MIT',
            'dist-tags': { latest: '2.30.1' },
            readme: 'Moment is now considered a legacy project in maintenance mode.',
            versions: {
              '2.29.4': {},
              '2.30.1': {},
            },
          }),
          { status: 200 },
        );
      }
      if (url.includes('api.osv.dev/v1/querybatch')) {
        return new Response(
          JSON.stringify({
            results: [{ vulns: [{ id: 'GHSA-high-lodash' }] }, { vulns: [] }],
          }),
          { status: 200 },
        );
      }
      if (url.includes('api.osv.dev/v1/vulns/GHSA-high-lodash')) {
        return new Response(
          JSON.stringify({
            id: 'GHSA-high-lodash',
            aliases: ['CVE-2021-23337'],
            summary: 'Command injection',
            severity: [{ type: 'CVSS_V3', score: '8.2' }],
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

    const report = await runAuditScan({ projectRoot: dir, fetchImpl: mockFetch });
    assert.equal(report.packageManager, 'pnpm');
    assert.ok(report.reportHtmlPath && fs.existsSync(report.reportHtmlPath));

    // 4. Dashboard API preview -> execute -> rollback
    const simPnpmAdapter: PackageManagerAdapter = {
      name: 'pnpm',
      binary: 'pnpm',
      lockfileNames: ['pnpm-lock.yaml'],
      checkBinaryAvailable: async () => true,
      verifyFrozenLockfile: async () => ({
        command: 'pnpm install --frozen-lockfile --ignore-scripts',
        args: ['install', '--frozen-lockfile', '--ignore-scripts'],
        exitCode: 0,
        stdout: 'Lockfile is up to date',
        stderr: '',
        durationMs: 10,
        passed: true,
      }),
      runAudit: async () => [],
      installPackage: async (opts) => {
        const pkgPath = path.join(dir, 'package.json');
        const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as RawPackageJson;
        pkg.dependencies = pkg.dependencies ?? {};
        pkg.dependencies[opts.packageName] = `^${opts.targetVersion}`;
        fs.writeFileSync(pkgPath, `${JSON.stringify(pkg, null, 2)}\n`);
        return {
          command: `pnpm add ${opts.packageName}@${opts.targetVersion} --ignore-scripts`,
          args: ['add', `${opts.packageName}@${opts.targetVersion}`, '--ignore-scripts'],
          exitCode: 0,
          stdout: 'done',
          stderr: '',
          durationMs: 20,
          passed: true,
        };
      },
      uninstallPackage: async (opts) => ({
        command: `pnpm remove ${opts.packageName} --ignore-scripts`,
        args: ['remove', opts.packageName, '--ignore-scripts'],
        exitCode: 0,
        stdout: 'removed',
        stderr: '',
        durationMs: 10,
        passed: true,
      }),
    };

    const { app, sessionToken } = await createDashboardServer({
      projectRoot: dir,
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
            runFrozenLockfileCheck: false,
            pmAdapterOverride: simPnpmAdapter,
            validationExecutorOverride: async (b, a) => ({
              command: `${b} ${a.join(' ')}`,
              args: a,
              exitCode: 0,
              stdout: 'ok',
              stderr: '',
              durationMs: 5,
              passed: true,
            }),
            onEvent: emitEvent,
          }),
        onRollbackMigration: ({ migrationId, projectRoot }) =>
          rollbackMigration({ projectRoot, migrationId }),
      },
    });

    const previewRes = await app.inject({
      method: 'POST',
      url: '/api/migrations/preview',
      headers: { 'x-depguard-token': sessionToken },
      payload: { scanId: report.scanId, categories: ['high'] },
    });
    assert.equal(previewRes.statusCode, 200);
    assert.deepEqual(previewRes.json().selection.selectedPackageNames, ['lodash']);

    const execRes = await app.inject({
      method: 'POST',
      url: '/api/migrations/execute',
      headers: { 'x-depguard-token': sessionToken },
      payload: {
        scanId: report.scanId,
        categories: ['high'],
        approved: true,
        dryRun: false,
      },
    });
    assert.equal(execRes.statusCode, 200);
    const migBody = execRes.json() as { migrationId: string; status: string };
    assert.equal(migBody.status, 'Successful');
    assert.ok(!fs.existsSync(path.join(dir, 'package-lock.json')));

    // 5. CLI history lists scan + migration
    const histProc = await execa('node', [cliBin, 'history', '--json', '--cwd', dir], {
      shell: false,
    });
    assert.equal(histProc.exitCode, 0);
    const hist = JSON.parse(histProc.stdout) as { scans: unknown[]; migrations: unknown[] };
    assert.equal(hist.scans.length, 1);
    assert.equal(hist.migrations.length, 1);

    // 6. CLI rollback restores original lodash version
    const rbProc = await execa(
      'node',
      [cliBin, 'rollback', '--migration-id', migBody.migrationId, '--cwd', dir],
      { shell: false },
    );
    assert.equal(rbProc.exitCode, 0);
    const restoredPkg = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'));
    assert.equal(restoredPkg.dependencies.lodash, '^4.17.20');

    await app.close();
  });
});
