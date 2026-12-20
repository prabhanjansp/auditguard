import type {
  AlternativeCandidate,
  AlternativeComparisonCriterion,
} from '../types/upgrade.js';
import type {
  DeprecationAnalysis,
  MaintenanceAnalysis,
  PackageIdentity,
  SecurityAnalysis,
} from '../types/intelligence.js';
import type { ProjectEnvironmentProfile } from '../types/dependency.js';

interface KnownAlternativeEntry {
  name: string;
  description: string;
  maintenanceStatus: string;
  securityStatus: string;
  license: string;
  typeScriptSupport: AlternativeCandidate['typeScriptSupport'];
  frameworkCompatibility: string;
  apiSimilarity: AlternativeCandidate['apiSimilarity'];
  migrationComplexity: AlternativeCandidate['migrationComplexity'];
  breakingChanges: string[];
  bundleBenefit: string;
  performanceNote: string;
  documentation: string;
  rationale: string;
}

const CURATED_ALTERNATIVES: Record<string, KnownAlternativeEntry[]> = {
  'react-beautiful-dnd': [
    {
      name: '@hello-pangea/dnd',
      description: 'Actively maintained community fork of react-beautiful-dnd with React 18/19 and TypeScript support.',
      maintenanceStatus: 'Actively maintained',
      securityStatus: 'No known vulnerabilities found (verify via live OSV scan)',
      license: 'Apache-2.0',
      typeScriptSupport: 'Native',
      frameworkCompatibility: 'React 18 / React 19',
      apiSimilarity: 'Drop-in / Very High',
      migrationComplexity: 'Low',
      breakingChanges: ['Package import path changes from react-beautiful-dnd to @hello-pangea/dnd; React 18 StrictMode supported.'],
      bundleBenefit: 'Similar footprint (~35kB gzipped)',
      performanceNote: 'Identical layout engine with StrictMode fixes',
      documentation: 'Comprehensive migration & API docs',
      rationale: 'Preserves DragDropContext, Droppable, and Draggable APIs with minimal code churn.',
    },
    {
      name: '@dnd-kit/core',
      description: 'Modern, modular, lightweight drag-and-drop toolkit for React.',
      maintenanceStatus: 'Actively maintained',
      securityStatus: 'No known vulnerabilities found (verify via live OSV scan)',
      license: 'MIT',
      typeScriptSupport: 'Native',
      frameworkCompatibility: 'React 17 / 18 / 19',
      apiSimilarity: 'Low',
      migrationComplexity: 'High',
      breakingChanges: ['Complete hook-based API rewrite (DndContext, useDraggable, useDroppable).'],
      bundleBenefit: 'Smaller modular bundle (~12kB core)',
      performanceNote: 'Zero DOM cloning; high performance on large lists',
      documentation: 'Extensive docs and presets',
      rationale: 'Best long-term modern architecture if rewriting drag-and-drop interactions is acceptable.',
    },
  ],
  moment: [
    {
      name: 'dayjs',
      description: 'Fast 2kB immutable date library with Moment.js-compatible API.',
      maintenanceStatus: 'Maintained',
      securityStatus: 'No known vulnerabilities found (verify via live OSV scan)',
      license: 'MIT',
      typeScriptSupport: 'Native',
      frameworkCompatibility: 'Browser & Node.js universal',
      apiSimilarity: 'High',
      migrationComplexity: 'Medium',
      breakingChanges: ['Immutable instances (unlike mutable moment objects); plugins required for timezone/duration.'],
      bundleBenefit: '~97% smaller than moment (~2.9kB vs ~290kB with locales)',
      performanceNote: 'Faster parsing and tree-shakeable plugins',
      documentation: 'Official Moment-to-Dayjs migration guide',
      rationale: 'Closest API ergonomics to moment with tiny bundle overhead.',
    },
    {
      name: 'date-fns',
      description: 'Modern functional, tree-shakeable JavaScript date utility library.',
      maintenanceStatus: 'Actively maintained',
      securityStatus: 'No known vulnerabilities found (verify via live OSV scan)',
      license: 'MIT',
      typeScriptSupport: 'Native',
      frameworkCompatibility: 'Browser & Node.js universal',
      apiSimilarity: 'Low',
      migrationComplexity: 'High',
      breakingChanges: ['Functional imports (format, addDays) replace chained moment() calls.'],
      bundleBenefit: 'Fully tree-shakeable per function',
      performanceNote: 'Native Date objects, zero wrapper allocation',
      documentation: 'Full TS API reference',
      rationale: 'Idiomatic functional utilities and active TypeScript maintenance.',
    },
  ],
  'node-sass': [
    {
      name: 'sass',
      description: 'Official Dart Sass implementation replacing deprecated LibSass/node-sass.',
      maintenanceStatus: 'Actively maintained',
      securityStatus: 'No known vulnerabilities found (verify via live OSV scan)',
      license: 'MIT',
      typeScriptSupport: 'Native',
      frameworkCompatibility: 'Node.js, Vite, Webpack, Angular, Next.js',
      apiSimilarity: 'Drop-in / Very High',
      migrationComplexity: 'Low',
      breakingChanges: ['Legacy JS API deprecated in Dart Sass 2.x; `/` division deprecated in favor of `math.div()`.'],
      bundleBenefit: 'Zero native C++ bindings (eliminates node-gyp build failures)',
      performanceNote: 'Pure JS/Dart VM execution, compatible with modern Node.js',
      documentation: 'Official Sass documentation & migrator CLI',
      rationale: 'Official drop-in replacement eliminating native C++ rebuild issues.',
    },
  ],
  request: [
    {
      name: 'undici',
      description: 'Official Node.js high-performance HTTP/1.1 & HTTP/2 client powering Node native fetch.',
      maintenanceStatus: 'Actively maintained',
      securityStatus: 'No known vulnerabilities found (verify via live OSV scan)',
      license: 'MIT',
      typeScriptSupport: 'Native',
      frameworkCompatibility: 'Node.js >= 18',
      apiSimilarity: 'Low',
      migrationComplexity: 'Medium',
      breakingChanges: ['Promise/fetch API replaces callback-based request(opts, cb).'],
      bundleBenefit: 'Minimal dependencies; built into Node.js global fetch',
      performanceNote: 'Significantly faster HTTP pooling than legacy request',
      documentation: 'Official Node.js / Undici docs',
      rationale: 'Standard modern HTTP runtime for Node.js.',
    },
  ],
  faker: [
    {
      name: '@faker-js/faker',
      description: 'Official community successor to the unmaintained faker package.',
      maintenanceStatus: 'Actively maintained',
      securityStatus: 'No known vulnerabilities found (verify via live OSV scan)',
      license: 'MIT',
      typeScriptSupport: 'Native',
      frameworkCompatibility: 'Browser & Node.js ESM/CJS',
      apiSimilarity: 'High',
      migrationComplexity: 'Low',
      breakingChanges: ['Named export `import { faker } from "@faker-js/faker"` replaces default import; some module renames (e.g. `faker.name` -> `faker.person`).'],
      bundleBenefit: 'Tree-shakeable locale bundles',
      performanceNote: 'Improved seed determinism and ESM support',
      documentation: 'Official upgrade guides v6->v9',
      rationale: 'Direct successor maintained by the Faker core team.',
    },
  ],
  tslint: [
    {
      name: 'typescript-eslint',
      description: 'Official tooling enabling ESLint to lint TypeScript codebases.',
      maintenanceStatus: 'Actively maintained',
      securityStatus: 'No known vulnerabilities found (verify via live OSV scan)',
      license: 'MIT',
      typeScriptSupport: 'Native',
      frameworkCompatibility: 'TypeScript + ESLint Flat Config',
      apiSimilarity: 'Moderate',
      migrationComplexity: 'Medium',
      breakingChanges: ['Replaces tslint.json with eslint.config.mjs / .eslintrc.'],
      bundleBenefit: 'Dev-only tooling',
      performanceNote: 'Project Service typed linting',
      documentation: 'Official typescript-eslint.io docs',
      rationale: 'TSLint has been deprecated since 2019 in favor of typescript-eslint.',
    },
  ],
};

function buildComparisonTable(
  existingName: string,
  existingMaint: MaintenanceAnalysis,
  existingSec: SecurityAnalysis,
  existingIdentity: PackageIdentity,
  alt: KnownAlternativeEntry,
): AlternativeComparisonCriterion[] {
  return [
    {
      criterion: 'Functionality equivalence',
      existingPackage: existingName,
      alternativePackage: `${alt.name} (${alt.apiSimilarity} API parity)`,
    },
    {
      criterion: 'Maintenance status',
      existingPackage: existingMaint.status,
      alternativePackage: alt.maintenanceStatus,
    },
    {
      criterion: 'Security status',
      existingPackage:
        existingSec.vulnerabilities.length > 0
          ? `${existingSec.vulnerabilities.length} advisory(ies) (${existingSec.highestSeverity})`
          : existingSec.safetyDisclaimer,
      alternativePackage: alt.securityStatus,
    },
    {
      criterion: 'API similarity',
      existingPackage: 'Existing API',
      alternativePackage: alt.apiSimilarity,
    },
    {
      criterion: 'Migration complexity',
      existingPackage: 'N/A',
      alternativePackage: alt.migrationComplexity,
    },
    {
      criterion: 'License',
      existingPackage: existingIdentity.license ?? 'Unknown',
      alternativePackage: alt.license,
    },
    {
      criterion: 'TypeScript support',
      existingPackage: 'Existing types',
      alternativePackage: alt.typeScriptSupport,
    },
    {
      criterion: 'Framework compatibility',
      existingPackage: 'Project current baseline',
      alternativePackage: alt.frameworkCompatibility,
    },
    {
      criterion: 'Bundle / Native footprint',
      existingPackage: existingIdentity.hasNativeDependencies ? 'Requires native build' : 'Baseline',
      alternativePackage: alt.bundleBenefit,
    },
    {
      criterion: 'Performance & Docs',
      existingPackage: existingMaint.documentationQuality,
      alternativePackage: `${alt.performanceNote}; ${alt.documentation}`,
    },
  ];
}

export function discoverAlternatives(params: {
  packageName: string;
  identity: PackageIdentity;
  security: SecurityAnalysis;
  maintenance: MaintenanceAnalysis;
  deprecation: DeprecationAnalysis;
  environment: ProjectEnvironmentProfile;
}): AlternativeCandidate[] {
  const { packageName, identity, security, maintenance, deprecation } = params;
  const shouldSuggest =
    deprecation.isDeprecated ||
    deprecation.usableButDiscouraged ||
    maintenance.status === 'Archived' ||
    maintenance.status === 'Unmaintained' ||
    (security.vulnerabilities.length > 0 &&
      security.vulnerabilities.every((v) => !v.fixAvailable));

  if (!shouldSuggest) {
    return [];
  }

  const candidates: AlternativeCandidate[] = [];
  const curated = CURATED_ALTERNATIVES[packageName] ?? [];

  for (const entry of curated) {
    candidates.push({
      name: entry.name,
      description: entry.description,
      maintenanceStatus: entry.maintenanceStatus,
      securityStatus: entry.securityStatus,
      license: entry.license,
      typeScriptSupport: entry.typeScriptSupport,
      frameworkCompatibility: entry.frameworkCompatibility,
      apiSimilarity: entry.apiSimilarity,
      migrationComplexity: entry.migrationComplexity,
      compatibilityConfidence: 'verified',
      breakingChanges: entry.breakingChanges,
      rationale: entry.rationale,
      comparisonTable: buildComparisonTable(
        packageName,
        maintenance,
        security,
        identity,
        entry,
      ),
      npmUrl: `https://www.npmjs.com/package/${entry.name}`,
    });
  }

  // Also add any replacement hint extracted directly from npm deprecation notice if not already listed
  for (const hint of deprecation.replacementHints) {
    if (candidates.some((c) => c.name === hint) || hint === packageName) continue;
    const stub: KnownAlternativeEntry = {
      name: hint,
      description: `Package suggested directly in ${packageName}'s deprecation notice.`,
      maintenanceStatus: 'Unknown (verify live registry)',
      securityStatus: 'Unknown (run DepGuard scan after adoption)',
      license: 'Unknown',
      typeScriptSupport: 'Unknown',
      frameworkCompatibility: 'Unknown',
      apiSimilarity: 'Moderate',
      migrationComplexity: 'Medium',
      breakingChanges: ['Review package API differences before migrating.'],
      bundleBenefit: 'Unknown',
      performanceNote: 'Unknown',
      documentation: 'Verify official npm/GitHub docs',
      rationale: `Explicitly recommended by ${packageName} maintainers.`,
    };
    candidates.push({
      name: stub.name,
      description: stub.description,
      maintenanceStatus: stub.maintenanceStatus,
      securityStatus: stub.securityStatus,
      license: stub.license,
      typeScriptSupport: stub.typeScriptSupport,
      frameworkCompatibility: stub.frameworkCompatibility,
      apiSimilarity: stub.apiSimilarity,
      migrationComplexity: stub.migrationComplexity,
      compatibilityConfidence: 'estimated',
      breakingChanges: stub.breakingChanges,
      rationale: stub.rationale,
      comparisonTable: buildComparisonTable(
        packageName,
        maintenance,
        security,
        identity,
        stub,
      ),
      npmUrl: `https://www.npmjs.com/package/${hint}`,
    });
  }

  return candidates;
}
