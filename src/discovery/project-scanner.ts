import fs from 'node:fs';
import path from 'node:path';
import fg from 'fast-glob';
import YAML from 'yaml';
import type { PackageManagerName } from '../types/common.js';
import type {
  ProjectConfigFiles,
  ProjectDiscoveryResult,
  ProjectEnvironmentProfile,
  RawPackageJson,
  WorkspacePackageInfo,
} from '../types/dependency.js';
import { safeReadJson, safeReadText } from '../security/path-guard.js';
import {
  stripJsonCommentsAndTrailingCommas,
  trimTrailingSlashes,
} from '../security/sanitizer.js';

function extractWorkspaceGlobs(
  projectRoot: string,
  rootManifest: RawPackageJson,
): string[] {
  const globs: string[] = [];

  if (Array.isArray(rootManifest.workspaces)) {
    globs.push(...rootManifest.workspaces);
  } else if (
    rootManifest.workspaces &&
    typeof rootManifest.workspaces === 'object' &&
    Array.isArray(rootManifest.workspaces.packages)
  ) {
    globs.push(...rootManifest.workspaces.packages);
  }

  const pnpmWsPath = path.join(projectRoot, 'pnpm-workspace.yaml');
  if (fs.existsSync(pnpmWsPath)) {
    try {
      const parsed = YAML.parse(safeReadText(projectRoot, pnpmWsPath)) as {
        packages?: unknown;
      } | null;
      if (parsed && Array.isArray(parsed.packages)) {
        for (const p of parsed.packages) {
          if (typeof p === 'string') globs.push(p);
        }
      }
    } catch {
      // handled in warnings
    }
  }

  return [...new Set(globs)];
}

async function discoverWorkspaces(
  projectRoot: string,
  rootManifest: RawPackageJson,
  ignoreDirs: string[],
): Promise<{ workspaces: WorkspacePackageInfo[]; warnings: string[] }> {
  const warnings: string[] = [];
  const rootName = rootManifest.name ?? path.basename(projectRoot);
  const workspaces: WorkspacePackageInfo[] = [
    {
      name: rootName,
      version: rootManifest.version ?? '0.0.0',
      path: projectRoot,
      relativePath: '.',
      isRoot: true,
      private: Boolean(rootManifest.private),
      manifest: rootManifest,
    },
  ];

  const globs = extractWorkspaceGlobs(projectRoot, rootManifest);
  if (globs.length === 0) {
    return { workspaces, warnings };
  }

  const positivePatterns = globs
    .filter((g) => !g.startsWith('!'))
    .map((g) => `${trimTrailingSlashes(g)}/package.json`);
  const negativePatterns = globs
    .filter((g) => g.startsWith('!'))
    .map((g) => `!${trimTrailingSlashes(g.slice(1))}/package.json`);

  if (positivePatterns.length === 0) {
    return { workspaces, warnings };
  }

  const found = await fg([...positivePatterns, ...negativePatterns], {
    cwd: projectRoot,
    absolute: true,
    onlyFiles: true,
    ignore: ignoreDirs.map((d) => `**/${d}/**`),
  });

  const seenPaths = new Set([path.resolve(projectRoot)]);
  for (const pkgFile of found.sort((a, b) => a.localeCompare(b))) {
    const wsDir = path.dirname(pkgFile);
    if (seenPaths.has(path.resolve(wsDir))) continue;
    seenPaths.add(path.resolve(wsDir));

    try {
      const manifest = safeReadJson<RawPackageJson>(projectRoot, pkgFile);
      workspaces.push({
        name: manifest.name ?? path.relative(projectRoot, wsDir).replace(/\\/g, '/'),
        version: manifest.version ?? '0.0.0',
        path: wsDir,
        relativePath: path.relative(projectRoot, wsDir).replace(/\\/g, '/') || '.',
        isRoot: false,
        private: Boolean(manifest.private),
        manifest,
      });
    } catch (err) {
      warnings.push(
        `Failed to parse workspace manifest ${path.relative(projectRoot, pkgFile)}: ${(err as Error).message}`,
      );
    }
  }

  return { workspaces, warnings };
}

function findVersionInWorkspaces(
  workspaces: WorkspacePackageInfo[],
  pkgName: string,
): string | null {
  for (const ws of workspaces) {
    const m = ws.manifest;
    const found =
      m.dependencies?.[pkgName] ??
      m.devDependencies?.[pkgName] ??
      m.peerDependencies?.[pkgName];
    if (found) return found;
  }
  return null;
}

function parseTsConfigProfile(
  projectRoot: string,
  tsconfigPaths: string[],
): { target: string | null; moduleResolution: string | null } {
  const rootTs = tsconfigPaths.find((p) => path.basename(p) === 'tsconfig.json');
  if (!rootTs) return { target: null, moduleResolution: null };
  try {
    const raw = safeReadText(projectRoot, rootTs);
    // Strip JS-style comments safely for tsconfig parsing
    const stripped = stripJsonCommentsAndTrailingCommas(raw);
    const parsed = JSON.parse(stripped) as {
      compilerOptions?: { target?: string; moduleResolution?: string };
    };
    return {
      target: parsed.compilerOptions?.target ?? null,
      moduleResolution: parsed.compilerOptions?.moduleResolution ?? null,
    };
  } catch {
    return { target: null, moduleResolution: null };
  }
}

export async function scanProject(
  projectRoot: string,
  packageManager: PackageManagerName,
  options?: { lockfilePath?: string | null; ignoreDirs?: string[] },
): Promise<ProjectDiscoveryResult> {
  const resolvedRoot = path.resolve(projectRoot);
  const rootPkgPath = path.join(resolvedRoot, 'package.json');
  if (!fs.existsSync(rootPkgPath)) {
    throw new Error(`No package.json found in ${resolvedRoot}`);
  }

  const rootManifest = safeReadJson<RawPackageJson>(resolvedRoot, rootPkgPath);
  const ignoreDirs = options?.ignoreDirs ?? [
    'node_modules',
    '.git',
    'dist',
    'build',
    'coverage',
    '.depguard-backups',
  ];

  const { workspaces, warnings } = await discoverWorkspaces(
    resolvedRoot,
    rootManifest,
    ignoreDirs,
  );

  const ignoreGlobs = ignoreDirs.map((d) => `**/${d}/**`);
  const [
    tsconfigPaths,
    viteConfigPaths,
    webpackConfigPaths,
    nextConfigPaths,
    eslintConfigPaths,
    babelConfigPaths,
    testConfigPaths,
  ] = await Promise.all([
    fg(['**/tsconfig*.json'], { cwd: resolvedRoot, absolute: true, ignore: ignoreGlobs }),
    fg(['**/vite.config.{js,ts,mjs,cjs,mts}'], { cwd: resolvedRoot, absolute: true, ignore: ignoreGlobs }),
    fg(['**/webpack.config.{js,ts,mjs,cjs}'], { cwd: resolvedRoot, absolute: true, ignore: ignoreGlobs }),
    fg(['**/next.config.{js,ts,mjs,cjs}'], { cwd: resolvedRoot, absolute: true, ignore: ignoreGlobs }),
    fg(['**/.eslintrc*', '**/eslint.config.{js,mjs,cjs,ts,mts}'], { cwd: resolvedRoot, absolute: true, ignore: ignoreGlobs }),
    fg(['**/.babelrc*', '**/babel.config.{js,cjs,mjs,json}'], { cwd: resolvedRoot, absolute: true, ignore: ignoreGlobs }),
    fg(['**/vitest.config.{js,ts,mjs,mts}', '**/jest.config.{js,ts,mjs,cjs,json}'], { cwd: resolvedRoot, absolute: true, ignore: ignoreGlobs }),
  ]);

  const ifExists = (rel: string): string | null => {
    const p = path.join(resolvedRoot, rel);
    return fs.existsSync(p) ? p : null;
  };

  const configFiles: ProjectConfigFiles = {
    packageJsonPaths: workspaces.map((w) => path.join(w.path, 'package.json')),
    lockfilePath: options?.lockfilePath ?? null,
    npmrcPath: ifExists('.npmrc'),
    yarnrcPath: ifExists('.yarnrc.yml'),
    pnpmWorkspacePath: ifExists('pnpm-workspace.yaml'),
    bunfigPath: ifExists('bunfig.toml'),
    tsconfigPaths: tsconfigPaths.sort((a, b) => a.localeCompare(b)),
    viteConfigPaths: viteConfigPaths.sort((a, b) => a.localeCompare(b)),
    webpackConfigPaths: webpackConfigPaths.sort((a, b) => a.localeCompare(b)),
    nextConfigPaths: nextConfigPaths.sort((a, b) => a.localeCompare(b)),
    angularJsonPath: ifExists('angular.json'),
    eslintConfigPaths: eslintConfigPaths.sort((a, b) => a.localeCompare(b)),
    babelConfigPaths: babelConfigPaths.sort((a, b) => a.localeCompare(b)),
    testConfigPaths: testConfigPaths.sort((a, b) => a.localeCompare(b)),
  };

  const tsProfile = parseTsConfigProfile(resolvedRoot, configFiles.tsconfigPaths);
  const browserslist = Array.isArray(rootManifest.browserslist)
    ? rootManifest.browserslist.map(String)
    : null;

  const environment: ProjectEnvironmentProfile = {
    nodeEngineRange: rootManifest.engines?.node ?? null,
    typescriptVersionRange: findVersionInWorkspaces(workspaces, 'typescript'),
    reactVersionRange: findVersionInWorkspaces(workspaces, 'react'),
    reactNativeVersionRange: findVersionInWorkspaces(workspaces, 'react-native'),
    viteVersionRange: findVersionInWorkspaces(workspaces, 'vite'),
    nextVersionRange: findVersionInWorkspaces(workspaces, 'next'),
    angularVersionRange: findVersionInWorkspaces(workspaces, '@angular/core'),
    browserslist,
    tsconfigTarget: tsProfile.target,
    tsconfigModuleResolution: tsProfile.moduleResolution,
  };

  return {
    projectRoot: resolvedRoot,
    packageManager,
    rootManifest,
    workspaces,
    configFiles,
    environment,
    warnings,
  };
}
