export type PackageManagerName =
  | 'npm'
  | 'pnpm'
  | 'yarn-classic'
  | 'yarn-berry'
  | 'bun';

export type RunnerName = 'npx' | 'pnpm dlx' | 'yarn dlx' | 'bunx' | 'direct';

export type DependencyType =
  | 'dependencies'
  | 'devDependencies'
  | 'optionalDependencies'
  | 'peerDependencies'
  | 'bundledDependencies';

export type Severity =
  | 'Critical'
  | 'High'
  | 'Medium'
  | 'Low'
  | 'Informational';

export type NonSecurityFindingKind =
  | 'Deprecated'
  | 'Unmaintained'
  | 'Outdated'
  | 'PeerConflict'
  | 'UnusedCandidate'
  | 'None';

export type MaintenanceStatus =
  | 'Actively maintained'
  | 'Maintained'
  | 'Low activity'
  | 'Unmaintained'
  | 'Archived'
  | 'Unknown';

export type DeprecationScope =
  | 'entire-package-deprecated'
  | 'version-deprecated'
  | 'api-deprecated'
  | 'discouraged'
  | 'none';

export type UpgradeType =
  | 'Patch'
  | 'Minor'
  | 'Major'
  | 'Security patch'
  | 'No safe upgrade available';

export type UpgradeDecision =
  | 'Upgrade recommended'
  | 'Upgrade available with code changes'
  | 'Upgrade available without code changes'
  | 'Alternative recommended'
  | 'No upgrade required'
  | 'Upgrade blocked'
  | 'Manual investigation required';

export type MigrationComplexity = 'Trivial' | 'Low' | 'Medium' | 'High' | 'Unknown';

export type ReachabilityStatus =
  | 'reachable'
  | 'potentially-reachable'
  | 'unreachable-in-source'
  | 'dev-or-build-only'
  | 'unknown';

export type SelectionCategory = 'critical' | 'high' | 'medium-low' | 'all';

export interface CommandResult {
  command: string;
  args: string[];
  exitCode: number;
  stdout: string;
  stderr: string;
  durationMs: number;
  passed: boolean;
}
