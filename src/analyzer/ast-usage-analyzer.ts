import fs from 'node:fs';
import path from 'node:path';
import fg from 'fast-glob';
import ts from 'typescript';
import type { ProjectDiscoveryResult } from '../types/dependency.js';
import type {
  PackageUsageSummary,
  ProjectUsageAnalysisResult,
  SourceUsageLocation,
  UsageLocationKind,
} from '../types/usage.js';
import { safeReadText } from '../security/path-guard.js';

/**
 * Normalizes a module import specifier to its npm package name.
 * Examples:
 * - "lodash/debounce" -> "lodash"
 * - "@hello-pangea/dnd/foo" -> "@hello-pangea/dnd"
 * - "./local" or "node:fs" -> null
 */
export function extractPackageNameFromSpecifier(specifier: string): string | null {
  if (
    !specifier ||
    specifier.startsWith('.') ||
    specifier.startsWith('/') ||
    specifier.startsWith('node:') ||
    specifier.startsWith('virtual:') ||
    specifier.startsWith('#')
  ) {
    return null;
  }
  if (specifier.startsWith('@')) {
    const parts = specifier.split('/');
    if (parts.length < 2) return null;
    return `${parts[0]}/${parts[1]}`;
  }
  return specifier.split('/')[0] ?? null;
}

function getScriptKind(filePath: string): ts.ScriptKind {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === '.tsx') return ts.ScriptKind.TSX;
  if (ext === '.jsx') return ts.ScriptKind.JSX;
  if (ext === '.ts' || ext === '.mts' || ext === '.cts') return ts.ScriptKind.TS;
  return ts.ScriptKind.JS;
}

function toPosix(p: string): string {
  return p.replace(/\\/g, '/');
}

function isDevOrTestFile(relPath: string): boolean {
  const lower = toPosix(relPath).toLowerCase();
  return (
    /(?:^|\/)(?:test|tests|__tests__|spec|specs|e2e|scripts)\//.test(lower) ||
    /\.(?:test|spec|e2e|stories)\.[cm]?[jt]sx?$/.test(lower) ||
    /(?:vite|webpack|jest|vitest|eslint|babel|tailwind|postcss|rollup)\.config\.[cm]?[jt]s$/.test(
      lower,
    )
  );
}

function lineAndCol(
  sourceFile: ts.SourceFile,
  pos: number,
): { line: number; column: number } {
  const lc = sourceFile.getLineAndCharacterOfPosition(pos);
  return { line: lc.line + 1, column: lc.character + 1 };
}

function snippetAtLine(text: string, lineNumber: number): string {
  const lines = text.split(/\r?\n/);
  return (lines[lineNumber - 1] ?? '').trim().slice(0, 180);
}

export const DEFAULT_AST_MAX_FILE_BYTES = 1_048_576; // 1 MB

export async function analyzeProjectSourceUsage(
  discovery: ProjectDiscoveryResult,
  trackedPackages: string[],
  ignoreDirs: string[] = ['node_modules', '.git', 'dist', 'build', 'coverage', '.depguard-backups'],
  sourceRoots?: string[],
  maxFileBytes: number = DEFAULT_AST_MAX_FILE_BYTES,
): Promise<ProjectUsageAnalysisResult> {
  const trackedSet = new Set(trackedPackages);
  const byPackage = new Map<string, PackageUsageSummary>();
  const parseWarnings: string[] = [];

  const getOrInit = (pkg: string): PackageUsageSummary => {
    let summary = byPackage.get(pkg);
    if (!summary) {
      summary = {
        packageName: pkg,
        isUsed: false,
        usedOnlyInDevOrBuild: false,
        potentiallyUnused: false,
        unusedCheckNotes: '',
        totalUsageCount: 0,
        importedSymbols: [],
        apiUsages: [],
        filesCount: 0,
        locations: [],
        executionRoles: [],
      };
      byPackage.set(pkg, summary);
    }
    return summary;
  };

  for (const pkg of trackedPackages) {
    getOrInit(pkg);
  }

  const ignoreGlobs = ignoreDirs.map((d) => `**/${d}/**`);
  const scanRoots =
    sourceRoots && sourceRoots.length > 0 ? sourceRoots : [discovery.projectRoot];
  const fileSets = await Promise.all(
    scanRoots.map((rootDir) =>
      fg(['**/*.{js,jsx,mjs,cjs,ts,tsx,mts,cts}'], {
        cwd: rootDir,
        absolute: true,
        onlyFiles: true,
        ignore: ignoreGlobs,
      }),
    ),
  );
  const sourceFiles = [...new Set(fileSets.flat())];

  const addLocation = (
    pkg: string,
    loc: SourceUsageLocation,
    role: PackageUsageSummary['executionRoles'][number],
  ) => {
    const summary = getOrInit(pkg);
    summary.isUsed = true;
    summary.totalUsageCount++;
    summary.locations.push(loc);
    for (const sym of loc.importedSymbols) {
      if (!summary.importedSymbols.includes(sym)) summary.importedSymbols.push(sym);
    }
    for (const api of loc.apiCalls) {
      if (!summary.apiUsages.includes(api)) summary.apiUsages.push(api);
    }
    if (!summary.executionRoles.includes(role)) {
      summary.executionRoles.push(role);
    }
  };

  for (const filePath of sourceFiles.sort((a, b) => a.localeCompare(b))) {
    const relPath = toPosix(path.relative(discovery.projectRoot, filePath));
    let content = '';
    try {
      const size = fs.statSync(filePath).size;
      if (size > maxFileBytes) {
        parseWarnings.push(
          `Skipped AST parse for ${relPath} (${Math.round(size / 1024)} KB exceeds ${Math.round(maxFileBytes / 1024)} KB limit).`,
        );
        continue;
      }
      content = safeReadText(discovery.projectRoot, filePath);
    } catch (err) {
      parseWarnings.push(`Unable to read ${relPath}: ${(err as Error).message}`);
      continue;
    }

    const sf = ts.createSourceFile(
      filePath,
      content,
      ts.ScriptTarget.Latest,
      true,
      getScriptKind(filePath),
    );

    const role: PackageUsageSummary['executionRoles'][number] = isDevOrTestFile(relPath)
      ? relPath.includes('.config.')
        ? 'build-config'
        : 'dev-test'
      : 'runtime';

    // Map local identifiers in this file -> npm package name
    const localBindingToPkg = new Map<string, string>();

    const recordBinding = (identName: string, pkgName: string) => {
      localBindingToPkg.set(identName, pkgName);
    };

    const visit = (node: ts.Node): void => {
      // 1. ESM ImportDeclaration
      if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
        const spec = node.moduleSpecifier.text;
        const pkg = extractPackageNameFromSpecifier(spec);
        if (pkg && (trackedSet.has(pkg) || trackedSet.size === 0)) {
          const isTypeOnly = Boolean(node.importClause?.isTypeOnly);
          const isCss = /\.(?:css|scss|sass|less)$/.test(spec);
          const symbols: string[] = [];

          if (node.importClause?.name) {
            symbols.push(node.importClause.name.text);
            recordBinding(node.importClause.name.text, pkg);
          }
          const bindings = node.importClause?.namedBindings;
          if (bindings) {
            if (ts.isNamespaceImport(bindings)) {
              symbols.push(`* as ${bindings.name.text}`);
              recordBinding(bindings.name.text, pkg);
            } else if (ts.isNamedImports(bindings)) {
              for (const el of bindings.elements) {
                const exportedName = el.propertyName?.text ?? el.name.text;
                symbols.push(exportedName);
                recordBinding(el.name.text, pkg);
              }
            }
          }

          const { line, column } = lineAndCol(sf, node.getStart(sf));
          const kind: UsageLocationKind = isCss
            ? 'css-import'
            : isTypeOnly
              ? 'type-import'
              : 'esm-import';

          addLocation(
            pkg,
            {
              filePath,
              relativePath: relPath,
              line,
              column,
              kind,
              importedSymbols: symbols.length > 0 ? symbols : [spec],
              apiCalls: [],
              snippet: snippetAtLine(content, line),
            },
            isCss ? 'styles' : role,
          );
        }
      }

      // 2. Re-exports: export { a } from 'pkg'
      if (
        ts.isExportDeclaration(node) &&
        node.moduleSpecifier &&
        ts.isStringLiteral(node.moduleSpecifier)
      ) {
        const pkg = extractPackageNameFromSpecifier(node.moduleSpecifier.text);
        if (pkg && (trackedSet.has(pkg) || trackedSet.size === 0)) {
          const symbols: string[] = [];
          if (node.exportClause && ts.isNamedExports(node.exportClause)) {
            for (const el of node.exportClause.elements) {
              symbols.push(el.propertyName?.text ?? el.name.text);
            }
          }
          const { line, column } = lineAndCol(sf, node.getStart(sf));
          addLocation(
            pkg,
            {
              filePath,
              relativePath: relPath,
              line,
              column,
              kind: 're-export',
              importedSymbols: symbols,
              apiCalls: [],
              snippet: snippetAtLine(content, line),
            },
            role,
          );
        }
      }

      // 3. CallExpressions: require('pkg'), import('pkg'), bound API calls
      if (ts.isCallExpression(node)) {
        // require('pkg')
        if (
          ts.isIdentifier(node.expression) &&
          node.expression.text === 'require' &&
          node.arguments.length >= 1 &&
          ts.isStringLiteral(node.arguments[0]!)
        ) {
          const pkg = extractPackageNameFromSpecifier(node.arguments[0]!.text);
          if (pkg && (trackedSet.has(pkg) || trackedSet.size === 0)) {
            const { line, column } = lineAndCol(sf, node.getStart(sf));
            // Check if assigned to variable: const x = require('pkg')
            if (ts.isVariableDeclaration(node.parent) && ts.isIdentifier(node.parent.name)) {
              recordBinding(node.parent.name.text, pkg);
            } else if (
              ts.isVariableDeclaration(node.parent) &&
              ts.isObjectBindingPattern(node.parent.name)
            ) {
              for (const el of node.parent.name.elements) {
                if (ts.isIdentifier(el.name)) recordBinding(el.name.text, pkg);
              }
            }
            addLocation(
              pkg,
              {
                filePath,
                relativePath: relPath,
                line,
                column,
                kind: 'commonjs-require',
                importedSymbols: [node.arguments[0]!.text],
                apiCalls: [],
                snippet: snippetAtLine(content, line),
              },
              role,
            );
          }
        }

        // Dynamic import('pkg') / React.lazy(() => import('pkg'))
        if (
          node.expression.kind === ts.SyntaxKind.ImportKeyword &&
          node.arguments.length >= 1 &&
          ts.isStringLiteral(node.arguments[0]!)
        ) {
          const pkg = extractPackageNameFromSpecifier(node.arguments[0]!.text);
          if (pkg && (trackedSet.has(pkg) || trackedSet.size === 0)) {
            const { line, column } = lineAndCol(sf, node.getStart(sf));
            const snippet = snippetAtLine(content, line);
            const isLazy = /lazy\s*\(/.test(snippet);
            addLocation(
              pkg,
              {
                filePath,
                relativePath: relPath,
                line,
                column,
                kind: isLazy ? 'lazy-import' : 'dynamic-import',
                importedSymbols: [node.arguments[0]!.text],
                apiCalls: [],
                snippet,
              },
              role,
            );
          }
        }

        // Bound identifier call: pkgFn(...) or pkg.method(...)
        if (ts.isIdentifier(node.expression)) {
          const pkg = localBindingToPkg.get(node.expression.text);
          if (pkg) {
            const { line, column } = lineAndCol(sf, node.getStart(sf));
            addLocation(
              pkg,
              {
                filePath,
                relativePath: relPath,
                line,
                column,
                kind: 'api-call',
                importedSymbols: [],
                apiCalls: [`${node.expression.text}()`],
                snippet: snippetAtLine(content, line),
              },
              role,
            );
          }
        } else if (
          ts.isPropertyAccessExpression(node.expression) &&
          ts.isIdentifier(node.expression.expression)
        ) {
          const rootIdent = node.expression.expression.text;
          const pkg = localBindingToPkg.get(rootIdent);
          if (pkg) {
            const { line, column } = lineAndCol(sf, node.getStart(sf));
            addLocation(
              pkg,
              {
                filePath,
                relativePath: relPath,
                line,
                column,
                kind: 'api-call',
                importedSymbols: [],
                apiCalls: [`${rootIdent}.${node.expression.name.text}()`],
                snippet: snippetAtLine(content, line),
              },
              role,
            );
          }
        }
      }

      // 4. JSX Component usages: <DragDropContext ...> or <Pkg.Component ...>
      if (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) {
        if (ts.isIdentifier(node.tagName)) {
          const pkg = localBindingToPkg.get(node.tagName.text);
          if (pkg) {
            const { line, column } = lineAndCol(sf, node.getStart(sf));
            addLocation(
              pkg,
              {
                filePath,
                relativePath: relPath,
                line,
                column,
                kind: 'jsx-component',
                importedSymbols: [],
                apiCalls: [`<${node.tagName.text} />`],
                snippet: snippetAtLine(content, line),
              },
              role,
            );
          }
        } else if (
          ts.isPropertyAccessExpression(node.tagName) &&
          ts.isIdentifier(node.tagName.expression)
        ) {
          const rootIdent = node.tagName.expression.text;
          const pkg = localBindingToPkg.get(rootIdent);
          if (pkg) {
            const { line, column } = lineAndCol(sf, node.getStart(sf));
            addLocation(
              pkg,
              {
                filePath,
                relativePath: relPath,
                line,
                column,
                kind: 'jsx-component',
                importedSymbols: [],
                apiCalls: [`<${rootIdent}.${node.tagName.name.text} />`],
                snippet: snippetAtLine(content, line),
              },
              role,
            );
          }
        }
      }

      ts.forEachChild(node, visit);
    };

    visit(sf);
  }

  // 5. Scan package.json scripts across all workspaces
  for (const ws of discovery.workspaces) {
    const pkgJsonPath = path.join(ws.path, 'package.json');
    const relPkgPath = toPosix(path.relative(discovery.projectRoot, pkgJsonPath)) || 'package.json';
    for (const [scriptName, scriptCmd] of Object.entries(ws.manifest.scripts ?? {})) {
      for (const pkg of trackedPackages) {
        const binBase = pkg.startsWith('@') ? pkg.split('/')[1]! : pkg;
        const rx = new RegExp(`(?:^|[\\s&|;/(])${escapeRegExp(binBase)}(?:$|[\\s&|;/)])`);
        if (rx.test(scriptCmd) || scriptCmd.includes(pkg)) {
          addLocation(
            pkg,
            {
              filePath: pkgJsonPath,
              relativePath: relPkgPath,
              line: 1,
              column: 1,
              kind: 'script-ref',
              importedSymbols: [],
              apiCalls: [`script:${scriptName}`],
              snippet: `"${scriptName}": "${scriptCmd.slice(0, 120)}"`,
            },
            'cli-script',
          );
        }
      }
    }

    // Also inspect inline config blocks inside package.json (eslintConfig, babel, jest, prettier, postcss, stylelint)
    const rawManifest = ws.manifest as Record<string, unknown>;
    const inlineConfigKeys = ['eslintConfig', 'babel', 'jest', 'prettier', 'postcss', 'stylelint'];
    for (const cfgKey of inlineConfigKeys) {
      if (rawManifest[cfgKey] === undefined) continue;
      const serialized = JSON.stringify(rawManifest[cfgKey]);
      for (const pkg of trackedPackages) {
        if (serialized.includes(pkg)) {
          addLocation(
            pkg,
            {
              filePath: pkgJsonPath,
              relativePath: relPkgPath,
              line: 1,
              column: 1,
              kind: 'config-ref',
              importedSymbols: [pkg],
              apiCalls: [],
              snippet: `package.json#${cfgKey}`,
            },
            'build-config',
          );
        }
      }
    }
  }

  // 6. Scan CSS/SCSS/LESS @import / @use references
  const styleFileSets = await Promise.all(
    scanRoots.map((rootDir) =>
      fg(['**/*.{css,scss,sass,less}'], {
        cwd: rootDir,
        absolute: true,
        ignore: ignoreGlobs,
      }),
    ),
  );
  const styleFiles = [...new Set(styleFileSets.flat())];
  for (const stylePath of styleFiles) {
    const relPath = toPosix(path.relative(discovery.projectRoot, stylePath));
    let text = '';
    try {
      if (fs.statSync(stylePath).size > maxFileBytes) {
        parseWarnings.push(`Skipped style scan for ${relPath} (exceeds file size limit).`);
        continue;
      }
      text = safeReadText(discovery.projectRoot, stylePath);
    } catch {
      continue;
    }
    const lines = text.split(/\r?\n/);
    lines.forEach((lineText, idx) => {
      const m = lineText.match(/@(?:import|use)\s+['"]~?([^'"]+)['"]/);
      if (m) {
        const pkg = extractPackageNameFromSpecifier(m[1]!);
        if (pkg && trackedSet.has(pkg)) {
          addLocation(
            pkg,
            {
              filePath: stylePath,
              relativePath: relPath,
              line: idx + 1,
              column: 1,
              kind: 'css-import',
              importedSymbols: [m[1]!],
              apiCalls: [],
              snippet: lineText.trim().slice(0, 160),
            },
            'styles',
          );
        }
      }
    });
  }

  // 7. Scan JSON config files (tsconfig types/plugins, angular.json, .babelrc, .eslintrc)
  const jsonCfgFiles = [
    ...discovery.configFiles.tsconfigPaths,
    ...discovery.configFiles.eslintConfigPaths.filter((p) => !p.endsWith('.js') && !p.endsWith('.mjs')),
    ...discovery.configFiles.babelConfigPaths.filter((p) => !p.endsWith('.js') && !p.endsWith('.cjs')),
    ...(discovery.configFiles.angularJsonPath ? [discovery.configFiles.angularJsonPath] : []),
  ];
  for (const cfgPath of jsonCfgFiles) {
    if (!fs.existsSync(cfgPath)) continue;
    const relPath = toPosix(path.relative(discovery.projectRoot, cfgPath));
    const raw = safeReadText(discovery.projectRoot, cfgPath);
    for (const pkg of trackedPackages) {
      if (raw.includes(`"${pkg}"`) || raw.includes(`'${pkg}'`)) {
        addLocation(
          pkg,
          {
            filePath: cfgPath,
            relativePath: relPath,
            line: 1,
            column: 1,
            kind: 'config-ref',
            importedSymbols: [pkg],
            apiCalls: [],
            snippet: `Referenced in ${relPath}`,
          },
          'build-config',
        );
      }
    }
  }

  // 8. Finalize filesCount, dev/build-only status, and potentiallyUnused
  for (const summary of byPackage.values()) {
    summary.filesCount = new Set(summary.locations.map((l) => l.relativePath)).size;
    if (summary.isUsed) {
      summary.usedOnlyInDevOrBuild =
        !summary.executionRoles.includes('runtime') &&
        !summary.executionRoles.includes('styles');
      summary.potentiallyUnused = false;
      summary.unusedCheckNotes = summary.usedOnlyInDevOrBuild
        ? 'Used only in dev/test/build configs or scripts.'
        : 'Actively referenced in runtime source code.';
    } else if (summary.packageName.startsWith('@types/')) {
      const target = summary.packageName.slice('@types/'.length).replace('__', '/');
      const targetUsed = byPackage.get(target)?.isUsed ?? false;
      summary.potentiallyUnused = !targetUsed;
      summary.usedOnlyInDevOrBuild = true;
      summary.unusedCheckNotes = targetUsed
        ? `TypeScript declarations supporting ${target}.`
        : 'Type declarations appear unused; verify tsconfig "types" before removing.';
    } else {
      summary.potentiallyUnused = true;
      summary.unusedCheckNotes =
        'No direct AST imports, config refs, CSS imports, or script refs detected; verify dynamic/plugin loading before uninstalling.';
    }
  }

  return {
    filesScanned: sourceFiles.length + styleFiles.length + jsonCfgFiles.length,
    parseWarnings,
    byPackage,
  };
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
