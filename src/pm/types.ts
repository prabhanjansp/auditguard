import type {
  CommandResult,
  DependencyType,
  PackageManagerName,
  RunnerName,
} from '../types/common.js';

export interface DetectionSignal {
  source:
    | 'config-override'
    | 'packageManager-field'
    | 'lockfile'
    | 'workspace-config'
    | 'rc-file'
    | 'invoking-runner'
    | 'available-binary';
  manager: PackageManagerName;
  detail: string;
  weight: number;
  filePath?: string;
}

export interface PackageManagerConflict {
  managers: PackageManagerName[];
  reason: string;
  signals: DetectionSignal[];
}

export interface PackageManagerDetectionResult {
  manager: PackageManagerName | null;
  runner: RunnerName;
  lockfilePath: string | null;
  lockfileFormat:
    | 'package-lock.json'
    | 'npm-shrinkwrap.json'
    | 'pnpm-lock.yaml'
    | 'yarn-classic'
    | 'yarn-berry'
    | 'bun.lock'
    | 'bun.lockb'
    | null;
  declaredVersion: string | null;
  availableBinaries: Record<PackageManagerName, boolean>;
  confidence: 'high' | 'medium' | 'low' | 'conflict' | 'none';
  signals: DetectionSignal[];
  conflicts: PackageManagerConflict[];
}

export interface InstallPackageOptions {
  projectRoot: string;
  packageName: string;
  targetVersion: string;
  dependencyType: DependencyType;
  ignoreLifecycleScripts: boolean;
  workspaceName?: string;
  dryRun?: boolean;
}

export interface UninstallPackageOptions {
  projectRoot: string;
  packageName: string;
  ignoreLifecycleScripts: boolean;
  workspaceName?: string;
}

export interface RawAuditAdvisory {
  packageName: string;
  title: string;
  severity: string;
  url?: string;
  cve?: string;
  ghsa?: string;
  range?: string;
  patchedVersions?: string;
}

export interface PackageManagerAdapter {
  readonly name: PackageManagerName;
  readonly binary: 'npm' | 'pnpm' | 'yarn' | 'bun';
  readonly lockfileNames: string[];
  installPackage(options: InstallPackageOptions): Promise<CommandResult>;
  uninstallPackage(options: UninstallPackageOptions): Promise<CommandResult>;
  verifyFrozenLockfile(projectRoot: string): Promise<CommandResult>;
  runAudit(projectRoot: string): Promise<RawAuditAdvisory[]>;
  checkBinaryAvailable(): Promise<boolean>;
}
