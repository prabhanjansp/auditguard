import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  buildMigrationPreview,
  discoverValidationCommands,
  executeMigrationPlan,
  rollbackMigration,
  runAuditScan,
} from '../../dist/index.js';
import type { PackageManagerAdapter, RawPackageJson } from '../../dist/index.js';

function mkTemp(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'depguard-m67-'));
}

function makeSimulatedNpmAdapter(projectRoot: string): PackageManagerAdapter {
  return {
    name: 'npm',
    binary: 'npm',
    lockfileNames: ['package-lock.json'],
    checkBinaryAvailable: async () => true,
    verifyFrozenLockfile: async () => ({
      command: 'npm ci --dry-run --ignore-scripts',
      args: ['ci', '--dry-run', '--ignore-scripts'],
      exitCode: 0,
      stdout: 'added 3 packages',
      stderr: '',
      durationMs: 12,
      passed: true,
    }),
    runAudit: async () => [],
    installPackage: async (opts) => {
      const pkgPath = path.join(projectRoot, 'package.json');
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as RawPackageJson;
      const section = opts.dependencyType as keyof RawPackageJson;
      const deps = (pkg[section] ?? {}) as Record<string, string>;
      const resolvedVer = opts.targetVersion === 'latest' ? '17.0.0' : opts.targetVersion;
      deps[opts.packageName] = `^${resolvedVer}`;
      (pkg as Record<string, unknown>)[section] = deps;
      fs.writeFileSync(pkgPath, `${JSON.stringify(pkg, null, 2)}\n`);

      const lockPath = path.join(projectRoot, 'package-lock.json');
      const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8')) as {
        packages: Record<string, { version: string }>;
      };
      lock.packages[`node_modules/${opts.packageName}`] = { version: resolvedVer };
      fs.writeFileSync(lockPath, `${JSON.stringify(lock, null, 2)}\n`);

      return {
        command: `npm install ${opts.packageName}@${opts.targetVersion} --ignore-scripts`,
        args: ['install', `${opts.packageName}@${opts.targetVersion}`, '--ignore-scripts'],
        exitCode: 0,
        stdout: `+ ${opts.packageName}@${resolvedVer}`,
        stderr: '',
        durationMs: 25,
        passed: true,
      };
    },
    uninstallPackage: async (opts) => {
      const pkgPath = path.join(projectRoot, 'package.json');
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as RawPackageJson;
      if (pkg.dependencies) delete pkg.dependencies[opts.packageName];
      if (pkg.devDependencies) delete pkg.devDependencies[opts.packageName];
      fs.writeFileSync(pkgPath, `${JSON.stringify(pkg, null, 2)}\n`);
      return {
        command: `npm uninstall ${opts.packageName} --ignore-scripts`,
        args: ['uninstall', opts.packageName, '--ignore-scripts'],
        exitCode: 0,
        stdout: `- ${opts.packageName}`,
        stderr: '',
        durationMs: 15,
        passed: true,
      };
    },
  };
}

describe('Milestone 6 & 7: Automated Migration, Validation Baseline, Final Report & Rollback', () => {
  const mockFetch: typeof fetch = async (input, init) => {
    const url = String(input);
    if (url.includes('registry.npmjs.org/lodash')) {
      return new Response(
        JSON.stringify({
          name: 'lodash',
          description: 'Utilities',
          license: 'MIT',
          'dist-tags': { latest: '4.17.21' },
          versions: { '4.17.20': {}, '4.17.21': {} },
        }),
        { status: 200 },
      );
    }
    if (url.includes('registry.npmjs.org/react-beautiful-dnd')) {
      return new Response(
        JSON.stringify({
          name: 'react-beautiful-dnd',
          description: 'DnD',
          license: 'Apache-2.0',
          'dist-tags': { latest: '13.1.1' },
          versions: { '13.1.1': { deprecated: 'Use @hello-pangea/dnd instead' } },
        }),
        { status: 200 },
      );
    }
    if (url.includes('api.osv.dev/v1/querybatch')) {
      const bodyStr = typeof init?.body === 'string' ? init.body : '';
      if (bodyStr) {
        try {
          const parsed = JSON.parse(bodyStr) as {
            queries?: Array<{ package?: { name?: string } }>;
          };
          if (Array.isArray(parsed.queries)) {
            return new Response(
              JSON.stringify({
                results: parsed.queries.map((q) =>
                  q.package?.name === 'lodash'
                    ? { vulns: [{ id: 'GHSA-crit-1' }] }
                    : { vulns: [] },
                ),
              }),
              { status: 200 },
            );
          }
        } catch {
          // fallback below
        }
      }
      return new Response(
        JSON.stringify({
          results: [{ vulns: [{ id: 'GHSA-crit-1' }] }, { vulns: [] }],
        }),
        { status: 200 },
      );
    }
    if (url.includes('api.osv.dev/v1/vulns/GHSA-crit-1')) {
      return new Response(
        JSON.stringify({
          id: 'GHSA-crit-1',
          aliases: ['CVE-2026-0001'],
          summary: 'Critical prototype pollution',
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

  it('enforces approval, runs dry-run, applies updates + AST codemods, validates, generates final report & rolls back cleanly', async () => {
    const dir = mkTemp();
    fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
    const origPkg = JSON.stringify(
      {
        name: 'mig-app',
        version: '1.0.0',
        scripts: { typecheck: 'tsc --noEmit', test: 'node --test', build: 'vite build' },
        dependencies: {
          lodash: '^4.17.20',
          'react-beautiful-dnd': '^13.1.1',
        },
      },
      null,
      2,
    );
    const origLock = JSON.stringify(
      {
        name: 'mig-app',
        lockfileVersion: 3,
        packages: {
          '': { name: 'mig-app', version: '1.0.0' },
          'node_modules/lodash': { version: '4.17.20' },
          'node_modules/react-beautiful-dnd': { version: '13.1.1' },
        },
      },
      null,
      2,
    );
    const origBoard = [
      `import React from 'react';`,
      `import { DragDropContext, Droppable } from 'react-beautiful-dnd';`,
      `import _ from 'lodash';`,
      `export const title = _.capitalize('board');`,
      `export const Board = () => <DragDropContext onDragEnd={() => {}}><Droppable droppableId="1">{() => null}</Droppable></DragDropContext>;`,
    ].join('\n');

    fs.writeFileSync(path.join(dir, 'package.json'), origPkg);
    fs.writeFileSync(path.join(dir, 'package-lock.json'), origLock);
    fs.writeFileSync(path.join(dir, 'src/Board.tsx'), origBoard);

    const report = await runAuditScan({ projectRoot: dir, fetchImpl: mockFetch });

    // Discover validation commands from package.json
    const cmds = discoverValidationCommands(dir, 'npm');
    assert.deepEqual(
      cmds.map((c) => c.checkName),
      ['TypeScript typecheck', 'Project tests', 'Production build'],
    );

    // 1. Refuse unapproved mutation
    await assert.rejects(() =>
      executeMigrationPlan({
        report,
        categories: ['critical'],
        dryRun: false,
        approved: false,
      }),
    );

    // 2. Dry-run does not modify files
    const dryRes = await executeMigrationPlan({
      report,
      categories: ['all'],
      dryRun: true,
      approved: false,
    });
    assert.equal(dryRes.dryRun, true);
    assert.equal(fs.readFileSync(path.join(dir, 'src/Board.tsx'), 'utf8'), origBoard);

    // 3. Preview + approved migration with simulated passing validation
    const preview = await buildMigrationPreview({ report, categories: ['all'] });
    assert.equal(preview.items.length, 2);

    const execRes = await executeMigrationPlan({
      report,
      categories: ['all'],
      dryRun: false,
      approved: true,
      allowSensitiveChanges: true,
      runFrozenLockfileCheck: false,
      pmAdapterOverride: makeSimulatedNpmAdapter(dir),
      validationExecutorOverride: async (binary, args) => ({
        command: `${binary} ${args.join(' ')}`,
        args,
        exitCode: 0,
        stdout: 'ok',
        stderr: '',
        durationMs: 10,
        passed: true,
      }),
    });

    assert.equal(execRes.status, 'Successful');
    assert.equal(execRes.validationResults.length, 4);
    assert.ok(
      execRes.validationResults.some(
        (v) => v.checkName === 'Post-migration security audit' && v.passed,
      ),
    );
    assert.ok(execRes.reportHtmlPath && fs.existsSync(execRes.reportHtmlPath));
    assert.ok(!fs.existsSync(path.join(dir, 'pnpm-lock.yaml')));
    assert.ok(!fs.existsSync(path.join(dir, 'yarn.lock')));

    const updatedBoard = fs.readFileSync(path.join(dir, 'src/Board.tsx'), 'utf8');
    assert.ok(updatedBoard.includes(`from '@hello-pangea/dnd'`));
    assert.ok(!updatedBoard.includes(`from 'react-beautiful-dnd'`));

    const updatedPkg = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'));
    assert.equal(updatedPkg.dependencies.lodash, '^4.17.21');
    assert.equal(updatedPkg.dependencies['@hello-pangea/dnd'], '^17.0.0');
    assert.equal(updatedPkg.dependencies['react-beautiful-dnd'], undefined);

    // 4. Rollback restores original package.json, package-lock.json & src/Board.tsx
    const rb = await rollbackMigration({ projectRoot: dir, migrationId: execRes.migrationId });
    assert.ok(rb.restoredFiles.includes('package.json'));
    assert.ok(rb.restoredFiles.includes('package-lock.json'));
    assert.ok(rb.restoredFiles.includes('src/Board.tsx'));
    assert.equal(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'), origPkg);
    assert.equal(fs.readFileSync(path.join(dir, 'package-lock.json'), 'utf8'), origLock);
    assert.equal(fs.readFileSync(path.join(dir, 'src/Board.tsx'), 'utf8'), origBoard);
  });

  it('never marks migration Successful when validation fails and reports regression against baseline', async () => {
    const dir = mkTemp();
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({
        name: 'fail-app',
        version: '1.0.0',
        scripts: { test: 'node --test' },
        dependencies: { lodash: '^4.17.20' },
      }),
    );
    fs.writeFileSync(
      path.join(dir, 'package-lock.json'),
      JSON.stringify({
        name: 'fail-app',
        lockfileVersion: 3,
        packages: {
          '': { name: 'fail-app', version: '1.0.0' },
          'node_modules/lodash': { version: '4.17.20' },
        },
      }),
    );

    const report = await runAuditScan({ projectRoot: dir, fetchImpl: mockFetch });
    let callCount = 0;

    const res = await executeMigrationPlan({
      report,
      categories: ['critical'],
      dryRun: false,
      approved: true,
      captureBaseline: true,
      runFrozenLockfileCheck: false,
      pmAdapterOverride: makeSimulatedNpmAdapter(dir),
      validationExecutorOverride: async (binary, args) => {
        callCount++;
        const passed = callCount === 1; // baseline passes, post-migration fails!
        return {
          command: `${binary} ${args.join(' ')}`,
          args,
          exitCode: passed ? 0 : 1,
          stdout: '',
          stderr: passed ? '' : 'TypeError: breaking behavior in test',
          durationMs: 15,
          passed,
        };
      },
    });

    assert.equal(res.status, 'Failed');
    assert.equal(res.validationResults[0]?.passed, false);
    assert.equal(res.validationResults[0]?.regressionCausedByMigration, true);
    const html = fs.readFileSync(res.reportHtmlPath!, 'utf8');
    assert.ok(html.includes('Failed'));
    assert.ok(html.includes('Migration regression detected'));
    assert.ok(html.includes('depguard rollback'));
  });

  it('updates multiple affected workspaces in a monorepo and runs rollback --sync cleanly', async () => {
    const dir = mkTemp();
    fs.mkdirSync(path.join(dir, 'packages/api'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'packages/web'), { recursive: true });

    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({
        name: 'mono-root',
        version: '1.0.0',
        private: true,
        workspaces: ['packages/*'],
      }),
    );
    fs.writeFileSync(
      path.join(dir, 'packages/api/package.json'),
      JSON.stringify({
        name: '@acme/api',
        version: '1.0.0',
        dependencies: { lodash: '^4.17.20' },
      }),
    );
    fs.writeFileSync(
      path.join(dir, 'packages/web/package.json'),
      JSON.stringify({
        name: '@acme/web',
        version: '1.0.0',
        dependencies: { lodash: '^4.17.20' },
      }),
    );
    fs.writeFileSync(
      path.join(dir, 'package-lock.json'),
      JSON.stringify({
        name: 'mono-root',
        lockfileVersion: 3,
        packages: {
          '': { name: 'mono-root', version: '1.0.0' },
          'packages/api': { name: '@acme/api', version: '1.0.0' },
          'packages/web': { name: '@acme/web', version: '1.0.0' },
          'node_modules/lodash': { version: '4.17.20' },
        },
      }),
    );

    const report = await runAuditScan({ projectRoot: dir, fetchImpl: mockFetch });
    const preview = await buildMigrationPreview({
      report,
      categories: ['critical'],
    });
    assert.equal(preview.items.length, 1);
    assert.deepEqual(
      [...(preview.items[0]?.targetWorkspaces ?? [])].sort(),
      ['@acme/api', '@acme/web'],
    );

    const installedWorkspaces: Array<string | undefined> = [];
    const baseSimAdapter = makeSimulatedNpmAdapter(dir);
    const monoAdapter: PackageManagerAdapter = {
      ...baseSimAdapter,
      installPackage: async (opts) => {
        installedWorkspaces.push(opts.workspaceName);
        const wsRel =
          opts.workspaceName === '@acme/api'
            ? 'packages/api/package.json'
            : opts.workspaceName === '@acme/web'
              ? 'packages/web/package.json'
              : 'package.json';
        const pkgPath = path.join(dir, wsRel);
        const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as RawPackageJson;
        pkg.dependencies = {
          ...(pkg.dependencies ?? {}),
          [opts.packageName]: `^${opts.targetVersion}`,
        };
        fs.writeFileSync(pkgPath, `${JSON.stringify(pkg, null, 2)}\n`);
        return {
          command: `npm install ${opts.packageName}@${opts.targetVersion} -w ${opts.workspaceName ?? 'root'}`,
          args: ['install', `${opts.packageName}@${opts.targetVersion}`],
          exitCode: 0,
          stdout: `+ ${opts.packageName}@${opts.targetVersion}`,
          stderr: '',
          durationMs: 10,
          passed: true,
        };
      },
    };

    const migration = await executeMigrationPlan({
      report,
      categories: ['critical'],
      dryRun: false,
      approved: true,
      captureBaseline: false,
      runFrozenLockfileCheck: false,
      pmAdapterOverride: monoAdapter,
    });
    assert.equal(migration.status, 'Successful');
    assert.deepEqual([...installedWorkspaces].sort(), ['@acme/api', '@acme/web']);
    assert.match(
      fs.readFileSync(path.join(dir, 'packages/api/package.json'), 'utf8'),
      /\^4\.17\.21/,
    );
    assert.match(
      fs.readFileSync(path.join(dir, 'packages/web/package.json'), 'utf8'),
      /\^4\.17\.21/,
    );

    let syncedBinary = '';
    let syncedArgs: string[] = [];
    const rolledBack = await rollbackMigration({
      projectRoot: dir,
      migrationId: migration.migrationId,
      inMemoryDb: true,
      sync: true,
      syncExecutor: async (binary, args) => {
        syncedBinary = binary;
        syncedArgs = args;
        return {
          command: `${binary} ${args.join(' ')}`,
          args,
          exitCode: 0,
          stdout: 'up to date',
          stderr: '',
          durationMs: 15,
          passed: true,
        };
      },
    });

    assert.equal(syncedBinary, 'npm');
    assert.deepEqual(syncedArgs, ['install', '--ignore-scripts']);
    assert.equal(rolledBack.syncResult?.passed, true);
    assert.match(
      fs.readFileSync(path.join(dir, 'packages/api/package.json'), 'utf8'),
      /\^4\.17\.20/,
    );
    assert.match(
      fs.readFileSync(path.join(dir, 'packages/web/package.json'), 'utf8'),
      /\^4\.17\.20/,
    );
  });
});
