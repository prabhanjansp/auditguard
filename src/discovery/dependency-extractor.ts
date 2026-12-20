import fs from 'node:fs';
import path from 'node:path';
import semver from 'semver';
import type { DependencyType } from '../types/common.js';
import type {
  ExtractedDependency,
  InstallationSource,
  LockfileEntry,
  ParsedLockfile,
  ProjectDiscoveryResult,
  RawPackageJson,
} from '../types/dependency.js';
import { safeReadJson } from '../security/path-guard.js';

export function classifyInstallationSource(
  declaredRange: string | null,
  resolvedUrl?: string,
): InstallationSource {
  const val = (declaredRange ?? '').trim();
  if (val.startsWith('workspace:')) return 'workspace';
  if (
    val.startsWith('git+') ||
    val.startsWith('git://') ||
    val.startsWith('github:') ||
    val.startsWith('gitlab:') ||
    val.startsWith('bitbucket:') ||
    resolvedUrl?.startsWith('git')
  ) {
    return 'git';
  }
  if (val.startsWith('http://') || val.startsWith('https://')) return 'url';
  if (val.startsWith('file:') || val.startsWith('link:')) return 'file';
  if (val.startsWith('npm:')) return 'npm-alias';
  if (val || resolvedUrl) return 'registry';
  return 'unknown';
}

function readInstalledNodeModulesPkg(
  projectRoot: string,
  pkgName: string,
  workspacePaths: string[],
): { installedOnDisk: boolean; installedVersion: string | null; peerDependencies: Record<string, string> } {
  const candidates = [
    ...workspacePaths.map((wp) => path.join(wp, 'node_modules', pkgName, 'package.json')),
    path.join(projectRoot, 'node_modules', pkgName, 'package.json'),
  ];

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      try {
        const pkg = safeReadJson<RawPackageJson>(projectRoot, candidate);
        return {
          installedOnDisk: true,
          installedVersion: pkg.version ?? null,
          peerDependencies: pkg.peerDependencies ?? {},
        };
      } catch {
        // continue
      }
    }
  }
  return {
    installedOnDisk: false,
    installedVersion: null,
    peerDependencies: {},
  };
}

function matchLockfileEntry(
  lockfile: ParsedLockfile,
  name: string,
  declaredRange: string | null,
): LockfileEntry | null {
  if (declaredRange) {
    const exactResolvedVersion = lockfile.directSpecResolutions.get(
      `${name}@${declaredRange}`,
    );
    if (exactResolvedVersion) {
      const exact = lockfile.entries.get(`${name}@${exactResolvedVersion}`);
      if (exact) return exact;
    }
  }

  const candidates = lockfile.entriesByName.get(name) ?? [];
  if (candidates.length === 0) return null;
  if (declaredRange) {
    const matching = candidates.filter(
      (c) => semver.valid(c.version) && semver.satisfies(c.version, declaredRange),
    );
    if (matching.length > 0) return matching[0]!;
  }
  return candidates[0]!;
}

export function extractDependencies(
  discovery: ProjectDiscoveryResult,
  lockfile: ParsedLockfile,
  options?: { includeDevDependencies?: boolean; includeTransitive?: boolean },
): ExtractedDependency[] {
  const includeDev = options?.includeDevDependencies ?? true;
  const includeTransitive = options?.includeTransitive ?? true;
  const workspaceDirs = discovery.workspaces.map((w) => w.path);
  const workspaceNamesSet = new Set(discovery.workspaces.map((w) => w.name));

  const extractedMap = new Map<string, ExtractedDependency>();

  const depSections: DependencyType[] = includeDev
    ? [
        'dependencies',
        'devDependencies',
        'optionalDependencies',
        'peerDependencies',
        'bundledDependencies',
      ]
    : ['dependencies', 'optionalDependencies', 'peerDependencies', 'bundledDependencies'];

  // 1. Collect all direct dependencies across root + workspaces
  for (const ws of discovery.workspaces) {
    const bundledSet = new Set([
      ...(ws.manifest.bundledDependencies ?? []),
      ...(ws.manifest.bundleDependencies ?? []),
    ]);

    for (const depType of depSections) {
      const pairs: Array<[string, string]> =
        depType === 'bundledDependencies'
          ? [...bundledSet].map((name) => [
              name,
              ws.manifest.dependencies?.[name] ?? '*',
            ])
          : Object.entries(ws.manifest[depType] ?? {});

      for (const [pkgName, declaredRange] of pairs) {
        // Skip internal workspace packages unless tracking
        const lockEntry = matchLockfileEntry(lockfile, pkgName, declaredRange);
        const diskInfo = readInstalledNodeModulesPkg(
          discovery.projectRoot,
          pkgName,
          workspaceDirs,
        );

        const resolvedVersion =
          lockEntry?.version ?? diskInfo.installedVersion ?? null;
        const id = `${pkgName}@${resolvedVersion ?? declaredRange}`;
        const source = classifyInstallationSource(
          declaredRange,
          lockEntry?.resolved,
        );

        const existing = extractedMap.get(id);
        if (existing) {
          if (!existing.workspaceNames.includes(ws.name)) {
            existing.workspaceNames.push(ws.name);
          }
          existing.isDirect = true;
          continue;
        }

        extractedMap.set(id, {
          id,
          name: pkgName,
          declaredRange,
          resolvedVersion,
          installedVersion: diskInfo.installedVersion ?? resolvedVersion,
          installedOnDisk: diskInfo.installedOnDisk,
          missingFromLockfile:
            lockfile.format !== 'none' &&
            !lockEntry &&
            source !== 'workspace' &&
            !workspaceNamesSet.has(pkgName),
          dependencyType: depType,
          isDirect: true,
          isTransitive: false,
          parentDependencies: [ws.name],
          shortestChain: [ws.name, pkgName],
          workspaceNames: [ws.name],
          installationSource: source,
          isGitOrUrl: source === 'git' || source === 'url',
          peerDependencies:
            Object.keys(lockEntry?.peerDependencies ?? {}).length > 0
              ? lockEntry!.peerDependencies
              : diskInfo.peerDependencies,
          engines: lockEntry?.engines,
          resolvedUrl: lockEntry?.resolved,
          integrity: lockEntry?.integrity,
        });
      }
    }
  }

  // 2. Walk lockfile BFS from direct deps to collect transitive dependencies & shortest chains
  if (includeTransitive) {
    interface QueueItem {
      lockKey: string;
      chain: string[];
      inheritedDev: boolean;
    }

    const queue: QueueItem[] = [];
    const visitedChains = new Set<string>();

    for (const dep of extractedMap.values()) {
      if (dep.resolvedVersion) {
        const key = `${dep.name}@${dep.resolvedVersion}`;
        if (lockfile.entries.has(key)) {
          queue.push({
            lockKey: key,
            chain: dep.shortestChain,
            inheritedDev: dep.dependencyType === 'devDependencies',
          });
        }
      }
    }

    while (queue.length > 0) {
      const current = queue.shift()!;
      const entry = lockfile.entries.get(current.lockKey);
      if (!entry) continue;

      const allChildDeps = {
        ...entry.dependencies,
        ...entry.optionalDependencies,
      };

      for (const [childName, childRange] of Object.entries(allChildDeps)) {
        const childEntry = matchLockfileEntry(lockfile, childName, childRange);
        const childVer = childEntry?.version ?? null;
        const childId = `${childName}@${childVer ?? childRange}`;
        const childChain = [...current.chain, childName];

        const existing = extractedMap.get(childId);
        if (existing) {
          if (!existing.parentDependencies.includes(entry.key)) {
            existing.parentDependencies.push(entry.key);
          }
          if (childChain.length < existing.shortestChain.length) {
            existing.shortestChain = childChain;
          }
        } else {
          const diskInfo = readInstalledNodeModulesPkg(
            discovery.projectRoot,
            childName,
            workspaceDirs,
          );
          const depType: DependencyType =
            childEntry?.optional
              ? 'optionalDependencies'
              : current.inheritedDev || childEntry?.dev
                ? 'devDependencies'
                : 'dependencies';

          extractedMap.set(childId, {
            id: childId,
            name: childName,
            declaredRange: null,
            resolvedVersion: childVer ?? diskInfo.installedVersion,
            installedVersion: diskInfo.installedVersion ?? childVer,
            installedOnDisk: diskInfo.installedOnDisk,
            missingFromLockfile: false,
            dependencyType: depType,
            isDirect: false,
            isTransitive: true,
            parentDependencies: [entry.key],
            shortestChain: childChain,
            workspaceNames: [],
            installationSource: classifyInstallationSource(
              childRange,
              childEntry?.resolved,
            ),
            isGitOrUrl: false,
            peerDependencies:
              Object.keys(childEntry?.peerDependencies ?? {}).length > 0
                ? childEntry!.peerDependencies
                : diskInfo.peerDependencies,
            engines: childEntry?.engines,
            resolvedUrl: childEntry?.resolved,
            integrity: childEntry?.integrity,
          });
        }

        if (childEntry && !visitedChains.has(childEntry.key)) {
          visitedChains.add(childEntry.key);
          queue.push({
            lockKey: childEntry.key,
            chain: childChain,
            inheritedDev: current.inheritedDev || Boolean(childEntry.dev),
          });
        }
      }
    }

    // Also include any orphaned/unlinked lockfile entries not reachable in BFS (e.g. lockfile-only)
    for (const entry of lockfile.entries.values()) {
      if (!extractedMap.has(entry.key)) {
        if (!includeDev && entry.dev) continue;
        const diskInfo = readInstalledNodeModulesPkg(
          discovery.projectRoot,
          entry.name,
          workspaceDirs,
        );
        extractedMap.set(entry.key, {
          id: entry.key,
          name: entry.name,
          declaredRange: null,
          resolvedVersion: entry.version,
          installedVersion: diskInfo.installedVersion ?? entry.version,
          installedOnDisk: diskInfo.installedOnDisk,
          missingFromLockfile: false,
          dependencyType: entry.dev ? 'devDependencies' : 'dependencies',
          isDirect: false,
          isTransitive: true,
          parentDependencies: [],
          shortestChain: [discovery.rootManifest.name ?? 'root', entry.name],
          workspaceNames: [],
          installationSource: classifyInstallationSource(null, entry.resolved),
          isGitOrUrl: false,
          peerDependencies: entry.peerDependencies,
          engines: entry.engines,
          resolvedUrl: entry.resolved,
          integrity: entry.integrity,
        });
      }
    }
  }

  return [...extractedMap.values()].sort((a, b) => a.name.localeCompare(b.name));
}
