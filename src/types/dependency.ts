import type { DependencyType, PackageManagerName } from '../types/common.js';

export interface RawPackageJson {
  name?: string;
  version?: string;
  private?: boolean;
  packageManager?: string;
  engines?: Record<string, string>;
  workspaces?: string[] | { packages?: string[] };
  scripts?: Record<string, string>;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  bundledDependencies?: string[];
  bundleDependencies?: string[];
  browserslist?: unknown;
}

export interface WorkspacePackageInfo {
  name: string;
  version: string;
  path: string;
  relativePath: string;
  isRoot: boolean;
  private: boolean;
  manifest: RawPackageJson;
}

export interface ProjectConfigFiles {
  packageJsonPaths: string[];
  lockfilePath: string | null;
  npmrcPath: string | null;
  yarnrcPath: string | null;
  pnpmWorkspacePath: string | null;
  bunfigPath: string | null;
  tsconfigPaths: string[];
  viteConfigPaths: string[];
  webpackConfigPaths: string[];
  nextConfigPaths: string[];
  angularJsonPath: string | null;
  eslintConfigPaths: string[];
  babelConfigPaths: string[];
  testConfigPaths: string[];
}

export interface ProjectEnvironmentProfile {
  nodeEngineRange: string | null;
  typescriptVersionRange: string | null;
  reactVersionRange: string | null;
  reactNativeVersionRange: string | null;
  viteVersionRange: string | null;
  nextVersionRange: string | null;
  angularVersionRange: string | null;
  browserslist: string[] | null;
  tsconfigTarget: string | null;
  tsconfigModuleResolution: string | null;
}

export interface ProjectDiscoveryResult {
  projectRoot: string;
  packageManager: PackageManagerName;
  rootManifest: RawPackageJson;
  workspaces: WorkspacePackageInfo[];
  configFiles: ProjectConfigFiles;
  environment: ProjectEnvironmentProfile;
  warnings: string[];
}

export type InstallationSource =
  | 'registry'
  | 'workspace'
  | 'git'
  | 'url'
  | 'file'
  | 'npm-alias'
  | 'unknown';

export interface LockfileEntry {
  key: string;
  name: string;
  version: string;
  resolved?: string;
  integrity?: string;
  dev?: boolean;
  optional?: boolean;
  dependencies: Record<string, string>;
  optionalDependencies: Record<string, string>;
  peerDependencies: Record<string, string>;
  engines?: Record<string, string>;
  isWorkspaceLink?: boolean;
}

export interface ParsedLockfile {
  format:
    | 'package-lock.json'
    | 'npm-shrinkwrap.json'
    | 'pnpm-lock.yaml'
    | 'yarn-classic'
    | 'yarn-berry'
    | 'bun.lock'
    | 'bun.lockb'
    | 'none';
  lockfileVersion: string | null;
  entries: Map<string, LockfileEntry>;
  entriesByName: Map<string, LockfileEntry[]>;
  directSpecResolutions: Map<string, string>;
  warnings: string[];
}

export interface ExtractedDependency {
  id: string;
  name: string;
  declaredRange: string | null;
  resolvedVersion: string | null;
  installedVersion: string | null;
  installedOnDisk: boolean;
  missingFromLockfile: boolean;
  dependencyType: DependencyType;
  isDirect: boolean;
  isTransitive: boolean;
  parentDependencies: string[];
  shortestChain: string[];
  workspaceNames: string[];
  installationSource: InstallationSource;
  isGitOrUrl: boolean;
  peerDependencies: Record<string, string>;
  engines?: Record<string, string>;
  resolvedUrl?: string;
  integrity?: string;
}

export interface DependencyGraphNode {
  id: string;
  name: string;
  version: string;
  isDirect: boolean;
  dependencyTypes: DependencyType[];
  workspaceNames: string[];
  parents: string[];
  children: string[];
  peerDependencies: Record<string, string>;
  installedOnDisk: boolean;
  installationSource: InstallationSource;
}

export interface DependencyGraphEdge {
  from: string;
  to: string;
  requestedRange: string;
  kind: DependencyType | 'transitive';
}

export interface DuplicateVersionGroup {
  packageName: string;
  versions: string[];
  nodeIds: string[];
}

export interface PeerDependencyConflict {
  consumerName: string;
  consumerVersion: string;
  peerName: string;
  requiredRange: string;
  installedVersion: string | null;
  reason: 'missing' | 'incompatible';
}

export interface DependencyGraph {
  rootId: string;
  nodes: Map<string, DependencyGraphNode>;
  edges: DependencyGraphEdge[];
  directPackageNames: string[];
  transitivePackageNames: string[];
  sharedDependencies: Array<{ name: string; dependentsCount: number; dependents: string[] }>;
  duplicateVersions: DuplicateVersionGroup[];
  circularChains: string[][];
  peerConflicts: PeerDependencyConflict[];
  mermaidSample: string;
}
