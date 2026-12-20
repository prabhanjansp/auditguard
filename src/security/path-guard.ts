import fs from 'node:fs';
import path from 'node:path';

export class PathTraversalError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PathTraversalError';
  }
}

const realpathCompat = (p: string): string =>
  typeof fs.realpathSync.native === 'function'
    ? fs.realpathSync.native(p)
    : fs.realpathSync(p);

/**
 * Ensures a candidate path stays strictly inside `rootDir` after path normalization
 * and symlink resolution for existing path prefixes.
 */
export function assertPathInsideRoot(rootDir: string, candidatePath: string): string {
  const lexicalRoot = path.resolve(rootDir);
  const resolvedRoot = fs.existsSync(lexicalRoot)
    ? realpathCompat(lexicalRoot)
    : lexicalRoot;

  const isUnderRoot = (root: string, target: string): boolean => {
    const r = process.platform === 'win32' ? root.toLowerCase() : root;
    const t = process.platform === 'win32' ? target.toLowerCase() : target;
    const rel = path.relative(r, t);
    return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
  };

  const absoluteCandidate = path.isAbsolute(candidatePath)
    ? path.resolve(candidatePath)
    : path.resolve(lexicalRoot, candidatePath);

  if (!path.isAbsolute(candidatePath) && !isUnderRoot(lexicalRoot, absoluteCandidate)) {
    throw new PathTraversalError(
      `Path escapes project root: ${candidatePath} (root: ${resolvedRoot})`,
    );
  }

  // Resolve nearest existing ancestor to catch symlinks pointing outside root
  let probe = absoluteCandidate;
  const missingSegments: string[] = [];
  while (!fs.existsSync(probe)) {
    const parent = path.dirname(probe);
    if (parent === probe) break;
    missingSegments.unshift(path.basename(probe));
    probe = parent;
  }

  const realExisting = fs.existsSync(probe) ? realpathCompat(probe) : probe;
  const realCandidate = path.resolve(realExisting, ...missingSegments);
  if (!isUnderRoot(resolvedRoot, realCandidate)) {
    throw new PathTraversalError(
      `Symlink path escapes project root: ${candidatePath} -> ${realCandidate}`,
    );
  }

  return realCandidate;
}

export function safeReadText(rootDir: string, targetPath: string): string {
  const safePath = assertPathInsideRoot(rootDir, targetPath);
  return fs.readFileSync(safePath, 'utf8');
}

export function safeReadJson<T = Record<string, unknown>>(
  rootDir: string,
  targetPath: string,
): T {
  const raw = safeReadText(rootDir, targetPath);
  return JSON.parse(raw) as T;
}

export function safeWriteText(
  rootDir: string,
  targetPath: string,
  content: string,
): string {
  const safePath = assertPathInsideRoot(rootDir, targetPath);
  fs.mkdirSync(path.dirname(safePath), { recursive: true });
  fs.writeFileSync(safePath, content, 'utf8');
  return safePath;
}
