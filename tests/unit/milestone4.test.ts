import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  AIReasoningEngine,
  analyzeProjectSourceUsage,
  discoverAlternatives,
  generateCodemodPlan,
  getDefaultConfig,
  recommendUpgrade,
} from '../../dist/index.js';
import type {
  ExtractedDependency,
  ProjectDiscoveryResult,
  ProjectEnvironmentProfile,
} from '../../dist/index.js';

function mkTemp(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'depguard-m4-'));
}

const env: ProjectEnvironmentProfile = {
  nodeEngineRange: '>=20',
  typescriptVersionRange: '^5.7.0',
  reactVersionRange: '^18.2.0',
  reactNativeVersionRange: null,
  viteVersionRange: '^6.0.0',
  nextVersionRange: null,
  angularVersionRange: null,
  browserslist: null,
  tsconfigTarget: 'ES2022',
  tsconfigModuleResolution: 'bundler',
};

describe('Milestone 4: AST Source Analyzer, Upgrade Advisor, Alternatives & AI Codemods', () => {
  it('analyzes ESM, CJS, dynamic, lazy, JSX, API calls, CSS, scripts & unused deps via TypeScript AST', async () => {
    const dir = mkTemp();
    fs.mkdirSync(path.join(dir, 'src/auth'), { recursive: true });

    fs.writeFileSync(
      path.join(dir, 'src/Board.tsx'),
      [
        `import React from 'react';`,
        `import { DragDropContext, Droppable } from 'react-beautiful-dnd';`,
        `import type { DropResult } from 'react-beautiful-dnd';`,
        `import 'bootstrap/dist/css/bootstrap.min.css';`,
        `const LazyChart = React.lazy(() => import('chart.js'));`,
        `export function Board() {`,
        `  return <DragDropContext onDragEnd={() => {}}><Droppable droppableId="1">{() => null}</Droppable></DragDropContext>;`,
        `}`,
      ].join('\n'),
    );

    fs.writeFileSync(
      path.join(dir, 'src/auth/login.cjs'),
      [
        `const faker = require('faker');`,
        `const jwt = require('jsonwebtoken');`,
        `exports.makeToken = () => jwt.sign({ id: faker.datatype.uuid() }, 'k');`,
      ].join('\n'),
    );

    fs.writeFileSync(
      path.join(dir, 'src/styles.scss'),
      `@import 'bootstrap/scss/bootstrap';\n`,
    );

    const discovery: ProjectDiscoveryResult = {
      projectRoot: dir,
      packageManager: 'npm',
      rootManifest: {
        name: 'sample-app',
        scripts: { lint: 'eslint src/' },
      },
      workspaces: [
        {
          name: 'sample-app',
          version: '1.0.0',
          path: dir,
          relativePath: '.',
          isRoot: true,
          private: true,
          manifest: {
            name: 'sample-app',
            scripts: { lint: 'eslint src/' },
          },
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
      environment: env,
      warnings: [],
    };

    const usage = await analyzeProjectSourceUsage(discovery, [
      'react-beautiful-dnd',
      'bootstrap',
      'chart.js',
      'faker',
      'jsonwebtoken',
      'eslint',
      'unused-pkg',
    ]);

    const rbd = usage.byPackage.get('react-beautiful-dnd')!;
    assert.equal(rbd.isUsed, true);
    assert.ok(rbd.importedSymbols.includes('DragDropContext'));
    assert.ok(rbd.importedSymbols.includes('DropResult'));
    assert.ok(rbd.apiUsages.includes('<DragDropContext />'));

    const chart = usage.byPackage.get('chart.js')!;
    assert.equal(chart.isUsed, true);
    assert.ok(chart.locations.some((l) => l.kind === 'lazy-import'));

    const eslint = usage.byPackage.get('eslint')!;
    assert.equal(eslint.isUsed, true);
    assert.equal(eslint.usedOnlyInDevOrBuild, true);

    const unused = usage.byPackage.get('unused-pkg')!;
    assert.equal(unused.isUsed, false);
    assert.equal(unused.potentiallyUnused, true);

    // AST codemod generation: react-beautiful-dnd -> @hello-pangea/dnd
    const rbdPlan = generateCodemodPlan({
      projectRoot: dir,
      packageName: 'react-beautiful-dnd',
      targetPackageName: '@hello-pangea/dnd',
      fromVersion: '13.1.1',
      toVersion: '17.0.0',
      usage: rbd,
    });
    assert.ok(rbdPlan);
    assert.equal(rbdPlan.patches.length, 1);
    assert.ok(rbdPlan.patches[0]!.afterCode.includes(`from '@hello-pangea/dnd'`));
    assert.ok(rbdPlan.patches[0]!.afterCode.includes('<DragDropContext'));

    // Sensitive auth file detection + faker default->named import conversion
    const fakerPlan = generateCodemodPlan({
      projectRoot: dir,
      packageName: 'faker',
      targetPackageName: '@faker-js/faker',
      fromVersion: '5.5.3',
      toVersion: '9.0.0',
      usage: usage.byPackage.get('faker'),
    });
    assert.ok(fakerPlan);
    assert.equal(fakerPlan.requiresHumanApproval, true);
    assert.ok(fakerPlan.sensitiveWarnings.some((w) => w.includes('Authentication')));
  });

  it('produces accurate upgrade decisions, peer blockers, and 10+ criterion alternative comparisons', async () => {
    const dep: ExtractedDependency = {
      id: 'react-beautiful-dnd@13.1.1',
      name: 'react-beautiful-dnd',
      declaredRange: '^13.1.1',
      resolvedVersion: '13.1.1',
      installedVersion: '13.1.1',
      installedOnDisk: true,
      missingFromLockfile: false,
      dependencyType: 'dependencies',
      isDirect: true,
      isTransitive: false,
      parentDependencies: ['app'],
      shortestChain: ['app', 'react-beautiful-dnd'],
      workspaceNames: ['app'],
      installationSource: 'registry',
      isGitOrUrl: false,
      peerDependencies: { react: '^16.8.5 || ^17.0.0' },
    };

    const identity = {
      name: 'react-beautiful-dnd',
      description: 'Beautiful and accessible drag and drop for lists with React',
      officialWebsite: null,
      npmRegistryUrl: 'https://www.npmjs.com/package/react-beautiful-dnd',
      githubRepositoryUrl: 'https://github.com/atlassian/react-beautiful-dnd',
      currentVersion: '13.1.1',
      latestVersion: '13.1.1',
      latestStableVersion: '13.1.1',
      currentReleaseDate: '2022-08-22T00:00:00.000Z',
      latestReleaseDate: '2022-08-22T00:00:00.000Z',
      initialPublicationDate: '2017-08-01T00:00:00.000Z',
      license: 'Apache-2.0',
      maintainers: ['atlassian'],
      weeklyDownloads: 900_000,
      documentationAvailable: true,
      readmeExcerpt: 'DEPRECATED',
      hasNativeDependencies: false,
      enginesNode: null,
      availableVersions: ['13.1.1'],
      deprecatedMessageByVersion: {
        '13.1.1': 'Use @hello-pangea/dnd instead',
      },
    };

    const security = {
      vulnerabilities: [],
      highestSeverity: null,
      vulnerabilityCounts: { Critical: 0, High: 0, Medium: 0, Low: 0, Informational: 0 },
      licenseRisk: 'low' as const,
      supplyChainWarnings: [],
      safetyDisclaimer: 'No known vulnerabilities found (not a guarantee of safety).',
    };

    const maintenance = {
      status: 'Archived' as const,
      lastReleaseDate: '2022-08-22T00:00:00.000Z',
      lastCommitDate: '2023-01-01T00:00:00.000Z',
      releasesLast12Months: 0,
      openIssuesCount: 400,
      maintainerCount: 1,
      repositoryArchived: true,
      eolAnnouncement: null,
      nodeCompatibilityStatus: 'unknown' as const,
      adoptionLevel: 'high' as const,
      documentationQuality: 'good' as const,
      signalsUsed: [],
      rationale: 'Archived',
    };

    const deprecation = {
      isDeprecated: true,
      scope: 'entire-package-deprecated' as const,
      npmDeprecationMessage: 'Use @hello-pangea/dnd instead',
      repoNotice: 'Repository is archived on GitHub.',
      deprecatedApisUsed: [],
      replacementHints: ['@hello-pangea/dnd'],
      usableButDiscouraged: false,
    };

    const alts = discoverAlternatives({
      packageName: 'react-beautiful-dnd',
      identity,
      security,
      maintenance,
      deprecation,
      environment: env,
    });
    assert.ok(alts.length >= 2);
    assert.equal(alts[0]!.name, '@hello-pangea/dnd');
    assert.equal(alts[0]!.compatibilityConfidence, 'verified');
    assert.ok(alts[0]!.comparisonTable.length >= 10);

    const rec = recommendUpgrade({
      dependency: dep,
      identity,
      security,
      maintenance,
      deprecation,
      github: null,
      environment: env,
      usage: undefined,
      peerConflicts: [],
      hasAlternativeAvailable: true,
    });
    assert.equal(rec.decision, 'Alternative recommended');

    // Verify Upgrade blocked when Node constraint is incompatible
    const blocked = recommendUpgrade({
      dependency: { ...dep, name: 'modern-lib', declaredRange: '^1.0.0', resolvedVersion: '1.0.0', installedVersion: '1.0.0', peerDependencies: {} },
      identity: {
        ...identity,
        name: 'modern-lib',
        latestVersion: '2.0.0',
        latestStableVersion: '2.0.0',
        enginesNode: '>=99.0.0',
        availableVersions: ['1.0.0', '2.0.0'],
        deprecatedMessageByVersion: {},
      },
      security,
      maintenance: { ...maintenance, status: 'Actively maintained', repositoryArchived: false },
      deprecation: { ...deprecation, isDeprecated: false, scope: 'none', npmDeprecationMessage: null },
      github: null,
      environment: env,
      usage: undefined,
      peerConflicts: [],
      hasAlternativeAvailable: false,
    });
    assert.equal(blocked.decision, 'Upgrade blocked');

    // AIReasoningEngine functional profile
    const ai = new AIReasoningEngine(getDefaultConfig());
    const prof = await ai.buildFunctionalProfile({
      dependency: dep,
      identity,
      usage: undefined,
    });
    assert.equal(prof.executionEnvironment, 'browser');
    assert.ok(prof.verifiedFacts.length >= 2);
  });
});
