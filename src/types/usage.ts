export type UsageLocationKind =
  | 'esm-import'
  | 'type-import'
  | 'commonjs-require'
  | 'dynamic-import'
  | 'lazy-import'
  | 're-export'
  | 'jsx-component'
  | 'api-call'
  | 'config-ref'
  | 'script-ref'
  | 'css-import';

export interface SourceUsageLocation {
  filePath: string;
  relativePath: string;
  line: number;
  column: number;
  kind: UsageLocationKind;
  importedSymbols: string[];
  apiCalls: string[];
  snippet: string;
}

export interface PackageUsageSummary {
  packageName: string;
  isUsed: boolean;
  usedOnlyInDevOrBuild: boolean;
  potentiallyUnused: boolean;
  unusedCheckNotes: string;
  totalUsageCount: number;
  importedSymbols: string[];
  apiUsages: string[];
  filesCount: number;
  locations: SourceUsageLocation[];
  executionRoles: Array<'runtime' | 'dev-test' | 'build-config' | 'styles' | 'cli-script'>;
}

export interface ProjectUsageAnalysisResult {
  filesScanned: number;
  parseWarnings: string[];
  byPackage: Map<string, PackageUsageSummary>;
}
