import fs from 'node:fs';
import path from 'node:path';
import YAML from 'yaml';
import type { LockfileEntry, ParsedLockfile } from '../types/dependency.js';
import type { PackageManagerDetectionResult } from '../pm/types.js';
import { runAllowlistedCommand } from '../security/command-guard.js';
import { safeReadText } from '../security/path-guard.js';
import { stripJsonCommentsAndTrailingCommas } from '../security/sanitizer.js';

function createEmptyParsedLockfile(
  format: ParsedLockfile['format'],
): ParsedLockfile {
  return {
    format,
    lockfileVersion: null,
    entries: new Map(),
    entriesByName: new Map(),
    directSpecResolutions: new Map(),
    warnings: [],
  };
}

function registerEntry(parsed: ParsedLockfile, entry: LockfileEntry): void {
  parsed.entries.set(entry.key, entry);
  const list = parsed.entriesByName.get(entry.name) ?? [];
  list.push(entry);
  parsed.entriesByName.set(entry.name, list);
}

/**
 * Extracts package name from a node_modules path such as
 * "node_modules/@scope/pkg/node_modules/inner" -> "inner"
 */
export function extractPackageNameFromNodeModulesPath(relPath: string): string {
  const idx = relPath.lastIndexOf('node_modules/');
  if (idx === -1) return relPath;
  return relPath.slice(idx + 'node_modules/'.length);
}

/**
 * Extracts name & version from a pnpm package key like:
 * "/lodash@4.17.21", "lodash@4.17.21", "@babel/core@7.24.0(typescript@5.5.0)",
 * or legacy "/lodash/4.17.21"
 */
export function parsePnpmPackageKey(rawKey: string): {
  name: string;
  version: string;
} | null {
  const noPeer = rawKey.split('(')[0]!.replace(/^\/+/, '');
  if (!noPeer || noPeer.startsWith('link:') || noPeer.startsWith('file:')) {
    return null;
  }

  // Modern pnpm v6/v9 style: pkg@version or @scope/pkg@version
  const atIdx = noPeer.lastIndexOf('@');
  if (atIdx > 0) {
    return {
      name: noPeer.slice(0, atIdx),
      version: noPeer.slice(atIdx + 1),
    };
  }

  // Legacy pnpm v5 style: /@scope/pkg/1.0.0 or /pkg/1.0.0
  const segments = noPeer.split('/');
  if (segments.length >= 2) {
    if (segments[0]?.startsWith('@') && segments.length >= 3) {
      return {
        name: `${segments[0]}/${segments[1]}`,
        version: segments[2]!,
      };
    }
    return {
      name: segments[0]!,
      version: segments[1]!,
    };
  }
  return null;
}

function parseNpmLockfile(rawText: string): ParsedLockfile {
  const parsed = createEmptyParsedLockfile('package-lock.json');
  const json = JSON.parse(rawText) as Record<string, unknown>;
  parsed.lockfileVersion =
    json.lockfileVersion !== undefined ? String(json.lockfileVersion) : null;

  // Lockfile v2 / v3 packages map
  if (json.packages && typeof json.packages === 'object') {
    const packages = json.packages as Record<string, Record<string, unknown>>;
    for (const [pkgPath, info] of Object.entries(packages)) {
      if (pkgPath === '' || !info || typeof info !== 'object') continue;
      if (info.link === true) continue;
      const name =
        typeof info.name === 'string'
          ? info.name
          : extractPackageNameFromNodeModulesPath(pkgPath);
      const version = typeof info.version === 'string' ? info.version : '';
      if (!name || !version) continue;

      registerEntry(parsed, {
        key: `${name}@${version}`,
        name,
        version,
        resolved: typeof info.resolved === 'string' ? info.resolved : undefined,
        integrity: typeof info.integrity === 'string' ? info.integrity : undefined,
        dev: Boolean(info.dev),
        optional: Boolean(info.optional),
        dependencies: (info.dependencies as Record<string, string>) ?? {},
        optionalDependencies:
          (info.optionalDependencies as Record<string, string>) ?? {},
        peerDependencies:
          (info.peerDependencies as Record<string, string>) ?? {},
        engines: (info.engines as Record<string, string>) ?? undefined,
      });
    }
    return parsed;
  }

  // Fallback for lockfile v1 nested `dependencies`
  const walkV1 = (deps: Record<string, Record<string, unknown>> | undefined) => {
    if (!deps) return;
    for (const [name, info] of Object.entries(deps)) {
      const version = typeof info.version === 'string' ? info.version : '';
      if (version) {
        const subDeps = info.dependencies as
          | Record<string, Record<string, unknown>>
          | undefined;
        registerEntry(parsed, {
          key: `${name}@${version}`,
          name,
          version,
          resolved: typeof info.resolved === 'string' ? info.resolved : undefined,
          integrity: typeof info.integrity === 'string' ? info.integrity : undefined,
          dev: Boolean(info.dev),
          optional: Boolean(info.optional),
          dependencies: (info.requires as Record<string, string>) ?? {},
          optionalDependencies: {},
          peerDependencies: {},
        });
        if (subDeps) walkV1(subDeps);
      }
    }
  };
  walkV1(json.dependencies as Record<string, Record<string, unknown>> | undefined);
  return parsed;
}

function parsePnpmLockfile(rawText: string): ParsedLockfile {
  const parsed = createEmptyParsedLockfile('pnpm-lock.yaml');
  const doc = YAML.parse(rawText) as Record<string, unknown> | null;
  if (!doc || typeof doc !== 'object') return parsed;

  parsed.lockfileVersion =
    doc.lockfileVersion !== undefined ? String(doc.lockfileVersion) : null;

  // Map direct importers if present
  const importers = doc.importers as Record<string, Record<string, unknown>> | undefined;
  const extractImporterDeps = (block: Record<string, unknown>) => {
    for (const section of ['dependencies', 'devDependencies', 'optionalDependencies']) {
      const secObj = block[section] as Record<string, unknown> | undefined;
      if (!secObj) continue;
      for (const [pkgName, val] of Object.entries(secObj)) {
        if (typeof val === 'string') {
          parsed.directSpecResolutions.set(
            `${pkgName}@${val}`,
            val.split('(')[0]!,
          );
        } else if (val && typeof val === 'object') {
          const obj = val as Record<string, unknown>;
          if (typeof obj.version === 'string' && typeof obj.specifier === 'string') {
            parsed.directSpecResolutions.set(
              `${pkgName}@${obj.specifier}`,
              obj.version.split('(')[0]!,
            );
          }
        }
      }
    }
  };
  if (importers) {
    for (const imp of Object.values(importers)) {
      if (imp && typeof imp === 'object') extractImporterDeps(imp);
    }
  } else {
    extractImporterDeps(doc);
  }

  const packages = doc.packages as Record<string, Record<string, unknown>> | undefined;
  const snapshots = doc.snapshots as Record<string, Record<string, unknown>> | undefined;

  if (packages) {
    for (const [rawKey, info] of Object.entries(packages)) {
      const parsedKey = parsePnpmPackageKey(rawKey);
      if (!parsedKey) continue;
      const snap = snapshots?.[rawKey] ?? info;
      const resObj = info?.resolution as Record<string, unknown> | undefined;
      registerEntry(parsed, {
        key: `${parsedKey.name}@${parsedKey.version}`,
        name: parsedKey.name,
        version: parsedKey.version,
        resolved:
          typeof resObj?.tarball === 'string' ? resObj.tarball : undefined,
        integrity:
          typeof resObj?.integrity === 'string' ? resObj.integrity : undefined,
        dev: Boolean(info?.dev),
        optional: Boolean(info?.optional),
        dependencies: (snap?.dependencies as Record<string, string>) ?? {},
        optionalDependencies:
          (snap?.optionalDependencies as Record<string, string>) ?? {},
        peerDependencies:
          (info?.peerDependencies as Record<string, string>) ?? {},
        engines: (info?.engines as Record<string, string>) ?? undefined,
      });
    }
  }

  if (snapshots && !packages) {
    for (const [rawKey, snap] of Object.entries(snapshots)) {
      const parsedKey = parsePnpmPackageKey(rawKey);
      if (!parsedKey) continue;
      registerEntry(parsed, {
        key: `${parsedKey.name}@${parsedKey.version}`,
        name: parsedKey.name,
        version: parsedKey.version,
        dependencies: (snap?.dependencies as Record<string, string>) ?? {},
        optionalDependencies:
          (snap?.optionalDependencies as Record<string, string>) ?? {},
        peerDependencies: {},
      });
    }
  }

  return parsed;
}

function splitYarnDescriptor(descriptor: string): { name: string; range: string } | null {
  const clean = descriptor.trim().replace(/^"|"$/g, '');
  const idx = clean.lastIndexOf('@');
  if (idx <= 0) return null;
  const name = clean.slice(0, idx);
  let range = clean.slice(idx + 1);
  if (range.startsWith('npm:')) range = range.slice(4);
  return { name, range };
}

function parseYarnClassicLockfile(rawText: string): ParsedLockfile {
  const parsed = createEmptyParsedLockfile('yarn-classic');
  parsed.lockfileVersion = '1';

  const lines = rawText.split(/\r?\n/);
  let currentSpecs: string[] = [];
  let currentVersion = '';
  let currentResolved: string | undefined;
  let currentIntegrity: string | undefined;
  let currentDeps: Record<string, string> = {};
  let currentOptionalDeps: Record<string, string> = {};
  let subSection: 'dependencies' | 'optionalDependencies' | null = null;

  const flushBlock = () => {
    if (currentSpecs.length === 0 || !currentVersion) return;
    const first = splitYarnDescriptor(currentSpecs[0]!);
    if (!first) return;
    registerEntry(parsed, {
      key: `${first.name}@${currentVersion}`,
      name: first.name,
      version: currentVersion,
      resolved: currentResolved,
      integrity: currentIntegrity,
      dependencies: currentDeps,
      optionalDependencies: currentOptionalDeps,
      peerDependencies: {},
    });
    for (const spec of currentSpecs) {
      const sp = splitYarnDescriptor(spec);
      if (sp) {
        parsed.directSpecResolutions.set(`${sp.name}@${sp.range}`, currentVersion);
      }
    }
  };

  for (const line of lines) {
    if (!line.trim() || line.trim().startsWith('#')) {
      if (!line.trim() && currentSpecs.length > 0) {
        flushBlock();
        currentSpecs = [];
        currentVersion = '';
        currentResolved = undefined;
        currentIntegrity = undefined;
        currentDeps = {};
        currentOptionalDeps = {};
        subSection = null;
      }
      continue;
    }

    if (!line.startsWith(' ') && line.endsWith(':')) {
      if (currentSpecs.length > 0) flushBlock();
      currentSpecs = line
        .slice(0, -1)
        .split(',')
        .map((s) => s.trim().replace(/^"|"$/g, ''));
      currentVersion = '';
      currentResolved = undefined;
      currentIntegrity = undefined;
      currentDeps = {};
      currentOptionalDeps = {};
      subSection = null;
      continue;
    }

    const indent = line.search(/\S/);
    const trimmed = line.trim();

    if (indent === 2) {
      subSection = null;
      if (trimmed.startsWith('version ')) {
        currentVersion = trimmed.slice('version '.length).replace(/^"|"$/g, '');
      } else if (trimmed.startsWith('resolved ')) {
        currentResolved = trimmed.slice('resolved '.length).replace(/^"|"$/g, '');
      } else if (trimmed.startsWith('integrity ')) {
        currentIntegrity = trimmed.slice('integrity '.length).replace(/^"|"$/g, '');
      } else if (trimmed === 'dependencies:') {
        subSection = 'dependencies';
      } else if (trimmed === 'optionalDependencies:') {
        subSection = 'optionalDependencies';
      }
    } else if (indent >= 4 && subSection) {
      const depPair = parseYarnDependencyLine(trimmed);
      if (depPair) {
        const [depName, depRange] = depPair;
        if (subSection === 'dependencies') currentDeps[depName] = depRange;
        else currentOptionalDeps[depName] = depRange;
      }
    }
  }

  flushBlock();
  return parsed;
}

function isWhitespaceChar(ch: string): boolean {
  return ch === ' ' || ch === '\t';
}

function parseYarnDependencyLine(trimmed: string): [string, string] | null {
  if (!trimmed) return null;
  let idx = 0;
  let depName = '';

  if (trimmed[0] === '"') {
    const closeQuote = trimmed.indexOf('"', 1);
    if (closeQuote <= 1) return null;
    depName = trimmed.slice(1, closeQuote);
    idx = closeQuote + 1;
  } else {
    while (idx < trimmed.length && !isWhitespaceChar(trimmed[idx]!)) idx++;
    depName = trimmed.slice(0, idx);
    if (!depName) return null;
  }

  while (idx < trimmed.length && isWhitespaceChar(trimmed[idx]!)) idx++;
  if (idx >= trimmed.length) return null;

  let depRange = trimmed.slice(idx);
  if (depRange.startsWith('"') && depRange.endsWith('"') && depRange.length >= 2) {
    depRange = depRange.slice(1, -1);
  }
  return depRange ? [depName, depRange] : null;
}

function parseYarnBerryLockfile(rawText: string): ParsedLockfile {
  const parsed = createEmptyParsedLockfile('yarn-berry');
  const doc = YAML.parse(rawText) as Record<string, unknown> | null;
  if (!doc || typeof doc !== 'object') return parsed;

  const meta = doc.__metadata as Record<string, unknown> | undefined;
  parsed.lockfileVersion = meta?.version !== undefined ? String(meta.version) : 'berry';

  for (const [keyList, val] of Object.entries(doc)) {
    if (keyList === '__metadata' || !val || typeof val !== 'object') continue;
    const entryObj = val as Record<string, unknown>;
    const version = typeof entryObj.version === 'string' ? entryObj.version : '';
    if (!version) continue;

    const specs = keyList.split(',').map((s) => s.trim());
    const first = splitYarnDescriptor(specs[0]!);
    if (!first) continue;

    const rawDeps = (entryObj.dependencies as Record<string, unknown>) ?? {};
    const deps: Record<string, string> = {};
    for (const [k, v] of Object.entries(rawDeps)) {
      deps[k] = String(v).replace(/^npm:/, '');
    }

    registerEntry(parsed, {
      key: `${first.name}@${version}`,
      name: first.name,
      version,
      resolved: typeof entryObj.resolution === 'string' ? entryObj.resolution : undefined,
      integrity: typeof entryObj.checksum === 'string' ? entryObj.checksum : undefined,
      dependencies: deps,
      optionalDependencies: {},
      peerDependencies: {},
      isWorkspaceLink:
        typeof entryObj.resolution === 'string' &&
        entryObj.resolution.includes('@workspace:'),
    });

    for (const spec of specs) {
      const sp = splitYarnDescriptor(spec);
      if (sp) {
        parsed.directSpecResolutions.set(`${sp.name}@${sp.range}`, version);
      }
    }
  }
  return parsed;
}

function parseBunTextLockfile(rawText: string): ParsedLockfile {
  const parsed = createEmptyParsedLockfile('bun.lock');
  const doc = JSON.parse(stripJsonCommentsAndTrailingCommas(rawText)) as Record<
    string,
    unknown
  >;
  parsed.lockfileVersion =
    doc.lockfileVersion !== undefined ? String(doc.lockfileVersion) : '0';

  const packages = doc.packages as Record<string, unknown> | undefined;
  if (packages && typeof packages === 'object') {
    for (const [pkgKey, tuple] of Object.entries(packages)) {
      if (!Array.isArray(tuple) || tuple.length === 0) continue;
      const spec = String(tuple[0] ?? '');
      const atIdx = spec.lastIndexOf('@');
      if (atIdx <= 0) continue;
      const name = spec.slice(0, atIdx);
      const version = spec.slice(atIdx + 1);
      const meta = (tuple[2] && typeof tuple[2] === 'object' ? tuple[2] : {}) as Record<
        string,
        unknown
      >;
      const integrity = typeof tuple[3] === 'string' ? tuple[3] : undefined;

      registerEntry(parsed, {
        key: `${name}@${version}`,
        name,
        version,
        integrity,
        dependencies: (meta.dependencies as Record<string, string>) ?? {},
        optionalDependencies:
          (meta.optionalDependencies as Record<string, string>) ?? {},
        peerDependencies:
          (meta.peerDependencies as Record<string, string>) ?? {},
      });
      parsed.directSpecResolutions.set(pkgKey, version);
    }
  }

  return parsed;
}

export function parseBunBinaryDecodedText(yarnStyleText: string): ParsedLockfile {
  const out = parseYarnClassicLockfile(yarnStyleText);
  out.format = 'bun.lockb';
  out.lockfileVersion = 'bun.lockb';
  return out;
}

export async function parseLockfileWithBunSupport(
  projectRoot: string,
  detection: PackageManagerDetectionResult,
  bunDecoder?: (projectRoot: string) => Promise<string | null>,
): Promise<ParsedLockfile> {
  if (
    detection.lockfileFormat === 'bun.lockb' &&
    detection.lockfilePath &&
    fs.existsSync(detection.lockfilePath)
  ) {
    let decodedText: string | null = null;
    if (bunDecoder) {
      decodedText = await bunDecoder(projectRoot).catch(() => null);
    } else if (detection.availableBinaries.bun) {
      try {
        const res = await runAllowlistedCommand('bun', ['bun.lockb'], {
          cwd: projectRoot,
          timeoutMs: 10_000,
        });
        if (res.passed && res.stdout.trim()) {
          decodedText = res.stdout;
        }
      } catch {
        decodedText = null;
      }
    }

    if (decodedText && decodedText.trim()) {
      return parseBunBinaryDecodedText(decodedText);
    }
  }

  return parseLockfile(projectRoot, detection);
}

export function parseLockfile(
  projectRoot: string,
  detection: PackageManagerDetectionResult,
): ParsedLockfile {
  if (!detection.lockfilePath || !detection.lockfileFormat) {
    return createEmptyParsedLockfile('none');
  }

  if (!fs.existsSync(detection.lockfilePath)) {
    return createEmptyParsedLockfile('none');
  }

  if (detection.lockfileFormat === 'bun.lockb') {
    const parsed = createEmptyParsedLockfile('bun.lockb');
    parsed.warnings.push(
      'Binary bun.lockb detected; falling back to package.json + node_modules inspection for version resolution.',
    );
    return parsed;
  }

  const rawText = safeReadText(projectRoot, detection.lockfilePath);

  switch (detection.lockfileFormat) {
    case 'package-lock.json':
    case 'npm-shrinkwrap.json': {
      const out = parseNpmLockfile(rawText);
      out.format = detection.lockfileFormat;
      return out;
    }
    case 'pnpm-lock.yaml':
      return parsePnpmLockfile(rawText);
    case 'yarn-classic':
      return parseYarnClassicLockfile(rawText);
    case 'yarn-berry':
      return parseYarnBerryLockfile(rawText);
    case 'bun.lock':
      return parseBunTextLockfile(rawText);
  }
}
