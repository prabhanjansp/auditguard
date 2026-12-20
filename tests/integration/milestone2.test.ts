import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  buildDependencyGraph,
  detectPackageManager,
  extractDependencies,
  parseLockfile,
  scanProject,
} from '../../dist/index.js';

function mkTemp(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'depguard-m2-'));
}

describe('Milestone 2: Project Discovery, Lockfile Parsers & Dependency Graph', () => {
  it('parses npm lockfile v3, detects transitive chains, duplicates, peer conflicts & cycles', async () => {
    const dir = mkTemp();
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({
        name: 'my-npm-app',
        version: '1.0.0',
        engines: { node: '>=20' },
        dependencies: {
          express: '^4.18.2',
          'legacy-ui': '^1.0.0',
          react: '^19.0.0',
        },
        devDependencies: {
          typescript: '^5.7.0',
        },
      }),
    );
    fs.writeFileSync(
      path.join(dir, 'tsconfig.json'),
      '{\n  // comment\n  "compilerOptions": { "target": "ES2022", "moduleResolution": "bundler" },\n}',
    );
    fs.writeFileSync(path.join(dir, 'vite.config.ts'), 'export default {};');
    fs.writeFileSync(path.join(dir, 'eslint.config.mjs'), 'export default [];');

    fs.writeFileSync(
      path.join(dir, 'package-lock.json'),
      JSON.stringify({
        name: 'my-npm-app',
        lockfileVersion: 3,
        packages: {
          '': { name: 'my-npm-app', version: '1.0.0' },
          'node_modules/express': {
            version: '4.18.2',
            dependencies: { qs: '6.11.0', 'body-parser': '1.20.1' },
          },
          'node_modules/body-parser': {
            version: '1.20.1',
            dependencies: { qs: '6.11.0' },
          },
          'node_modules/qs': {
            version: '6.11.0',
          },
          'node_modules/legacy-ui': {
            version: '1.0.0',
            peerDependencies: { react: '^17.0.0 || ^18.0.0' },
            dependencies: { 'cycle-a': '1.0.0' },
          },
          'node_modules/legacy-ui/node_modules/qs': {
            version: '6.5.3',
          },
          'node_modules/cycle-a': {
            version: '1.0.0',
            dependencies: { 'cycle-b': '1.0.0' },
          },
          'node_modules/cycle-b': {
            version: '1.0.0',
            dependencies: { 'cycle-a': '1.0.0' },
          },
          'node_modules/react': {
            version: '19.0.0',
          },
          'node_modules/typescript': {
            version: '5.7.3',
            dev: true,
          },
        },
      }),
    );

    // Install express on disk, intentionally omit legacy-ui from node_modules to verify disk reconciliation
    fs.mkdirSync(path.join(dir, 'node_modules/express'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'node_modules/express/package.json'),
      JSON.stringify({ name: 'express', version: '4.18.2' }),
    );

    const pm = await detectPackageManager(dir, { checkBinaries: false });
    assert.equal(pm.manager, 'npm');

    const discovery = await scanProject(dir, pm.manager!, { lockfilePath: pm.lockfilePath });
    assert.equal(discovery.environment.nodeEngineRange, '>=20');
    assert.equal(discovery.environment.tsconfigTarget, 'ES2022');
    assert.equal(discovery.configFiles.viteConfigPaths.length, 1);
    assert.equal(discovery.configFiles.eslintConfigPaths.length, 1);

    const lockfile = parseLockfile(dir, pm);
    const extracted = extractDependencies(discovery, lockfile);

    const expressDep = extracted.find((d) => d.name === 'express');
    assert.ok(expressDep);
    assert.equal(expressDep.installedOnDisk, true);
    assert.equal(expressDep.isDirect, true);

    const legacyDep = extracted.find((d) => d.name === 'legacy-ui');
    assert.ok(legacyDep);
    assert.equal(legacyDep.installedOnDisk, false);

    const bodyParser = extracted.find((d) => d.name === 'body-parser');
    assert.ok(bodyParser);
    assert.equal(bodyParser.isTransitive, true);
    assert.deepEqual(bodyParser.shortestChain, ['my-npm-app', 'express', 'body-parser']);

    const graph = buildDependencyGraph(discovery, lockfile, extracted);
    assert.ok(graph.directPackageNames.includes('express'));
    assert.ok(graph.transitivePackageNames.includes('qs'));
    assert.ok(graph.duplicateVersions.some((g) => g.packageName === 'qs'));
    assert.ok(
      graph.peerConflicts.some(
        (c) =>
          c.consumerName === 'legacy-ui' &&
          c.peerName === 'react' &&
          c.reason === 'incompatible',
      ),
    );
    assert.ok(graph.circularChains.length >= 1);
    assert.ok(graph.mermaidSample.startsWith('flowchart TD'));
  });

  it('discovers pnpm monorepo workspaces and parses pnpm-lock.yaml', async () => {
    const dir = mkTemp();
    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ name: 'mono-root', private: true, devDependencies: { vitest: '^2.0.0' } }),
    );
    fs.writeFileSync(
      path.join(dir, 'pnpm-workspace.yaml'),
      'packages:\n  - "packages/*"\n',
    );
    fs.mkdirSync(path.join(dir, 'packages/web'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'packages/web/package.json'),
      JSON.stringify({
        name: '@mono/web',
        version: '1.0.0',
        dependencies: { zod: '^3.24.0' },
      }),
    );
    fs.writeFileSync(
      path.join(dir, 'pnpm-lock.yaml'),
      [
        'lockfileVersion: "9.0"',
        'importers:',
        '  .:',
        '    devDependencies:',
        '      vitest:',
        '        specifier: ^2.0.0',
        '        version: 2.1.8',
        '  packages/web:',
        '    dependencies:',
        '      zod:',
        '        specifier: ^3.24.0',
        '        version: 3.24.2',
        'packages:',
        '  vitest@2.1.8:',
        '    resolution: {integrity: sha512-abc}',
        '  zod@3.24.2:',
        '    resolution: {integrity: sha512-def}',
      ].join('\n'),
    );

    const pm = await detectPackageManager(dir, { checkBinaries: false });
    assert.equal(pm.manager, 'pnpm');

    const discovery = await scanProject(dir, 'pnpm', { lockfilePath: pm.lockfilePath });
    assert.equal(discovery.workspaces.length, 2);
    assert.ok(discovery.workspaces.some((w) => w.name === '@mono/web'));

    const lockfile = parseLockfile(dir, pm);
    const extracted = extractDependencies(discovery, lockfile);
    const zod = extracted.find((d) => d.name === 'zod');
    assert.ok(zod);
    assert.equal(zod.resolvedVersion, '3.24.2');
    assert.deepEqual(zod.workspaceNames, ['@mono/web']);
  });

  it('parses Yarn Classic, Yarn Berry, and Bun lockfiles cleanly', async () => {
    // Yarn Classic
    const y1 = mkTemp();
    fs.writeFileSync(
      path.join(y1, 'package.json'),
      JSON.stringify({ name: 'y1', dependencies: { lodash: '^4.17.20' } }),
    );
    fs.writeFileSync(
      path.join(y1, 'yarn.lock'),
      [
        '# yarn lockfile v1',
        '',
        'lodash@^4.17.20:',
        '  version "4.17.21"',
        '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"',
        '  dependencies:',
        '    subdep "^1.0.0"',
        '',
        'subdep@^1.0.0:',
        '  version "1.0.3"',
      ].join('\n'),
    );
    const pmY1 = await detectPackageManager(y1, { checkBinaries: false });
    const lockY1 = parseLockfile(y1, pmY1);
    assert.equal(lockY1.entries.get('lodash@4.17.21')?.version, '4.17.21');
    assert.equal(lockY1.entries.get('subdep@1.0.3')?.version, '1.0.3');

    // Yarn Berry
    const y4 = mkTemp();
    fs.writeFileSync(
      path.join(y4, 'package.json'),
      JSON.stringify({ name: 'y4', packageManager: 'yarn@4.4.0', dependencies: { chalk: '^5.0.0' } }),
    );
    fs.writeFileSync(path.join(y4, '.yarnrc.yml'), 'nodeLinker: node-modules\n');
    fs.writeFileSync(
      path.join(y4, 'yarn.lock'),
      [
        '__metadata:',
        '  version: 8',
        '',
        '"chalk@npm:^5.0.0":',
        '  version: 5.3.0',
        '  resolution: "chalk@npm:5.3.0"',
      ].join('\n'),
    );
    const pmY4 = await detectPackageManager(y4, { checkBinaries: false });
    const lockY4 = parseLockfile(y4, pmY4);
    assert.equal(lockY4.entries.get('chalk@5.3.0')?.version, '5.3.0');

    // Bun
    const bunDir = mkTemp();
    fs.writeFileSync(
      path.join(bunDir, 'package.json'),
      JSON.stringify({ name: 'bun-app', dependencies: { hono: '^4.0.0' } }),
    );
    fs.writeFileSync(path.join(bunDir, 'bunfig.toml'), '[install]\n');
    fs.writeFileSync(
      path.join(bunDir, 'bun.lock'),
      `{\n  "lockfileVersion": 0,\n  "packages": {\n    "hono": ["hono@4.7.0", "", {}, "sha512-xyz"],\n  },\n}`,
    );
    const pmBun = await detectPackageManager(bunDir, { checkBinaries: false });
    const lockBun = parseLockfile(bunDir, pmBun);
    assert.equal(lockBun.entries.get('hono@4.7.0')?.version, '4.7.0');
  });
});
