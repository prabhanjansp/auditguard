import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { AIReasoningEngine, type AIProvider } from '../ai/reasoning-engine.js';
import { analyzeProjectSourceUsage } from '../analyzer/ast-usage-analyzer.js';
import { loadConfig } from '../config/config-manager.js';
import { loadProjectDotEnv } from '../config/env-loader.js';
import { buildDependencyGraph } from '../discovery/dependency-graph.js';
import { extractDependencies } from '../discovery/dependency-extractor.js';
import { scanProject } from '../discovery/project-scanner.js';
import {
  createIntelligenceClients,
  investigatePackages,
} from '../intelligence/package-intelligence.js';
import { getPackageManagerAdapter } from '../pm/bun-adapter.js';
import {
  detectPackageManager,
  PackageManagerConflictError,
} from '../pm/detector.js';
import { parseLockfileWithBunSupport } from '../pm/lockfile-parsers.js';
import { generateAuditHtmlReport } from '../report/audit-html-generator.js';
import { assertPathInsideRoot, safeWriteText } from '../security/path-guard.js';
import { DepGuardDatabase } from '../storage/database.js';
import { DepGuardRepository } from '../storage/repositories.js';
import type { Severity } from '../types/common.js';
import type { PackageManagerPreference } from '../types/config.js';
import type { AuditReport, AuditReportSummary } from '../types/report.js';

export interface RunScanOptions {
  projectRoot?: string;
  pmOverride?: PackageManagerPreference;
  noAi?: boolean;
  offline?: boolean;
  inMemoryDb?: boolean;
  concurrency?: number;
  includeDev?: boolean;
  includeTransitive?: boolean;
  workspaceFilter?: string;
  severityFilter?: Severity;
  outputHtmlPath?: string;
  skipWriteReport?: boolean;
  fetchImpl?: typeof fetch;
  aiProvider?: AIProvider;
  runLocalAudit?: boolean;
  abortSignal?: AbortSignal;
  onProgress?: (event: {
    phase: string;
    message: string;
    completed?: number;
    total?: number;
    currentPackage?: string;
  }) => void;
}

export async function runAuditScan(
  options: RunScanOptions = {},
): Promise<AuditReport> {
  const rawRoot = path.resolve(options.projectRoot ?? process.cwd());
  const projectRoot = fs.existsSync(rawRoot)
    ? (fs.realpathSync.native ?? fs.realpathSync)(rawRoot)
    : rawRoot;
  loadProjectDotEnv(projectRoot);
  if (options.abortSignal?.aborted) {
    throw new Error('Scan cancelled.');
  }
  const baseConfigLoaded = loadConfig(projectRoot);
  if (baseConfigLoaded.config.ai.apiKeyEnvVar) {
    loadProjectDotEnv(projectRoot, [baseConfigLoaded.config.ai.apiKeyEnvVar]);
  }
  const { config } = loadConfig(projectRoot, {
    ...(options.pmOverride ? { packageManager: options.pmOverride } : {}),
    ...(options.noAi
      ? {
          ai: {
            ...baseConfigLoaded.config.ai,
            enabled: false,
            provider: 'none',
            allowSourceUpload: false,
          },
        }
      : {}),
    ...(options.concurrency
      ? {
          scan: {
            ...baseConfigLoaded.config.scan,
            concurrency: options.concurrency,
          },
        }
      : {}),
  });

  if (options.includeDev !== undefined) {
    config.scan.includeDevDependencies = options.includeDev;
  }
  if (options.includeTransitive !== undefined) {
    config.scan.includeTransitive = options.includeTransitive;
  }

  options.onProgress?.({
    phase: 'pm-detection',
    message: 'Detecting package manager and lockfile format...',
  });

  const pmDetection = await detectPackageManager(projectRoot, {
    preference: config.packageManager,
  });

  if (pmDetection.conflicts.length > 0 || !pmDetection.manager) {
    throw new PackageManagerConflictError(pmDetection);
  }

  options.onProgress?.({
    phase: 'discovery',
    message: `Scanning manifests, workspaces & ${pmDetection.lockfileFormat ?? 'dependencies'}...`,
  });

  const discovery = await scanProject(projectRoot, pmDetection.manager, {
    lockfilePath: pmDetection.lockfilePath,
    ignoreDirs: config.scan.ignoreDirs,
  });

  if (options.workspaceFilter) {
    const filteredWs = discovery.workspaces.filter(
      (w) =>
        w.name === options.workspaceFilter ||
        w.relativePath === options.workspaceFilter,
    );
    if (filteredWs.length === 0) {
      throw new Error(`Workspace "${options.workspaceFilter}" not found in ${projectRoot}.`);
    }
    discovery.workspaces = filteredWs;
    discovery.configFiles.packageJsonPaths = filteredWs.map((w) =>
      path.join(w.path, 'package.json'),
    );
  }

  const lockfile = await parseLockfileWithBunSupport(projectRoot, pmDetection);
  const extracted = extractDependencies(discovery, lockfile, {
    includeDevDependencies: config.scan.includeDevDependencies,
    includeTransitive: config.scan.includeTransitive,
  });
  const graph = buildDependencyGraph(discovery, lockfile, extracted);

  options.onProgress?.({
    phase: 'ast-analysis',
    message: 'Analyzing TypeScript & JavaScript AST source usage...',
  });

  const allPkgNames = [...new Set(extracted.map((d) => d.name))];
  const workspaceRoots = options.workspaceFilter
    ? discovery.workspaces.map((w) => w.path)
    : undefined;
  const usageResult = await analyzeProjectSourceUsage(
    discovery,
    allPkgNames,
    config.scan.ignoreDirs,
    workspaceRoots,
  );

  const db = new DepGuardDatabase({
    projectRoot,
    inMemory: options.inMemoryDb ?? false,
  });

  try {
    const repo = new DepGuardRepository(db);
    const clients = createIntelligenceClients(config, repo, {
      offline: options.offline,
      fetchImpl: options.fetchImpl,
    });
    const aiEngine = new AIReasoningEngine(config, options.aiProvider, {
      fetchImpl: options.fetchImpl,
      repo,
    });
    if (options.abortSignal?.aborted) {
      throw new Error('Scan cancelled.');
    }

    const pmAdapter = getPackageManagerAdapter(pmDetection.manager);
    const shouldRunLocalAudit =
      options.runLocalAudit ?? (!options.offline && !options.fetchImpl);
    const pmAdvisories = shouldRunLocalAudit
      ? await pmAdapter.runAudit(projectRoot).catch(() => [])
      : [];

    options.onProgress?.({
      phase: 'intelligence',
      message: `Investigating ${extracted.length} dependency(ies) across npm, OSV, GitHub & deps.dev...`,
      completed: 0,
      total: extracted.length,
    });

    const packages = await investigatePackages({
      projectRoot,
      dependencies: extracted,
      graph,
      environment: discovery.environment,
      usageByPkg: usageResult.byPackage,
      pmAdvisories,
      config,
      clients,
      aiEngine,
      onProgress: (info) =>
        options.onProgress?.({
          phase: 'intelligence',
          message: `Analyzing ${info.currentPackage} (${info.completed}/${info.total})`,
          completed: info.completed,
          total: info.total,
          currentPackage: info.currentPackage,
        }),
    });

    const countVulns = (sev: Severity) =>
      packages.reduce((sum, p) => sum + p.security.vulnerabilityCounts[sev], 0);

    const summary: AuditReportSummary = {
      totalDependencies: packages.length,
      directDependencies: packages.filter((p) => p.dependency.isDirect).length,
      transitiveDependencies: packages.filter((p) => p.dependency.isTransitive).length,
      criticalVulnerabilities: countVulns('Critical'),
      highVulnerabilities: countVulns('High'),
      mediumVulnerabilities: countVulns('Medium'),
      lowVulnerabilities: countVulns('Low'),
      informationalVulnerabilities: countVulns('Informational'),
      deprecatedPackages: packages.filter((p) => p.deprecation.isDeprecated).length,
      outdatedPackages: packages.filter(
        (p) =>
          p.upgrade.installedVersion &&
          p.upgrade.latestVersion &&
          p.upgrade.installedVersion !== p.upgrade.latestVersion,
      ).length,
      upgradeablePackages: packages.filter((p) => p.isUpgradeEligible).length,
      manualMigrationPackages: packages.filter(
        (p) =>
          p.upgrade.decision === 'Manual investigation required' ||
          p.upgrade.decision === 'Upgrade available with code changes' ||
          p.upgrade.decision === 'Alternative recommended',
      ).length,
      blockedPackages: packages.filter((p) => p.upgrade.decision === 'Upgrade blocked')
        .length,
      unusedCandidatePackages: packages.filter(
        (p) => p.dependency.isDirect && p.usage.potentiallyUnused,
      ).length,
      peerConflictsCount: graph.peerConflicts.length,
      duplicatePackagesCount: graph.duplicateVersions.length,
      circularChainsCount: graph.circularChains.length,
    };

    const scanId = `scan_${new Date().toISOString().replace(/[:.]/g, '-')}_${crypto.randomBytes(3).toString('hex')}`;
    const dateStamp = new Date().toISOString().slice(0, 10);
    const defaultReportRel = path.join(
      config.report.outputDir,
      `dependency-audit-${dateStamp}.html`,
    );
    const targetReportPath = options.outputHtmlPath
      ? assertPathInsideRoot(projectRoot, options.outputHtmlPath)
      : assertPathInsideRoot(projectRoot, defaultReportRel);

    const nodeLookup = new Map(packages.map((p) => [p.dependency.id, p]));
    const report: AuditReport = {
      scanId,
      generatedAt: new Date().toISOString(),
      projectRoot,
      projectName: discovery.rootManifest.name ?? path.basename(projectRoot),
      packageManager: pmDetection.manager,
      runner: pmDetection.runner,
      lockfileFormat: pmDetection.lockfileFormat,
      workspaces: discovery.workspaces.map((w) => ({
        name: w.name,
        version: w.version,
        relativePath: w.relativePath,
        isRoot: w.isRoot,
      })),
      configFiles: discovery.configFiles,
      environment: discovery.environment,
      summary,
      packages,
      graph: {
        rootId: graph.rootId,
        nodes: [...graph.nodes.values()].map((n) => {
          const pkgRec = nodeLookup.get(n.id);
          return {
            id: n.id,
            name: n.name,
            version: n.version,
            isDirect: n.isDirect,
            severity: pkgRec?.securitySeverity ?? null,
            nonSecurityFinding: pkgRec?.nonSecurityFinding ?? 'None',
          };
        }),
        edges: graph.edges.map((e) => ({
          from: e.from,
          to: e.to,
          kind: e.kind,
        })),
        duplicateVersions: graph.duplicateVersions,
        circularChains: graph.circularChains,
        peerConflicts: graph.peerConflicts,
        mermaidSample: graph.mermaidSample,
      },
      warnings: [
        ...discovery.warnings,
        ...lockfile.warnings,
        ...usageResult.parseWarnings,
      ],
      reportHtmlPath: options.skipWriteReport ? null : targetReportPath,
    };

    if (!options.skipWriteReport) {
      const reportForHtml = options.severityFilter
        ? {
            ...report,
            packages: report.packages.filter(
              (p) => p.securitySeverity === options.severityFilter,
            ),
          }
        : report;
      const html = generateAuditHtmlReport(reportForHtml);
      fs.mkdirSync(path.dirname(targetReportPath), { recursive: true });
      safeWriteText(projectRoot, targetReportPath, html);
    }

    repo.saveScan({
      id: report.scanId,
      projectRoot: report.projectRoot,
      packageManager: report.packageManager,
      createdAt: report.generatedAt,
      totalPackages: report.summary.totalDependencies,
      directCount: report.summary.directDependencies,
      transitiveCount: report.summary.transitiveDependencies,
      summary: report.summary,
      metadata: {
        projectName: report.projectName,
        runner: report.runner,
        lockfileFormat: report.lockfileFormat,
        workspaces: report.workspaces,
        configFiles: report.configFiles,
        environment: report.environment,
        graph: report.graph,
        warnings: report.warnings,
      },
      reportPath: report.reportHtmlPath,
      packages: report.packages.map((p) => ({
        name: p.dependency.name,
        installedVersion: p.upgrade.installedVersion,
        latestVersion: p.upgrade.latestVersion,
        depType: p.dependency.dependencyType,
        isDirect: p.dependency.isDirect,
        severity: p.securitySeverity,
        upgradeDecision: p.upgrade.decision,
        overallHealthScore:
          typeof p.healthScore.overallHealthScore === 'number'
            ? p.healthScore.overallHealthScore
            : null,
        analysis: p,
        vulnerabilities: p.security.vulnerabilities.map((v) => ({
          vulnId: v.id,
          cveId: v.cveId,
          ghsaId: v.ghsaId,
          severity: v.severity,
          cvssScore: v.cvssScore,
          patchedVersion: v.patchedVersion,
          reachability: v.reachability,
          raw: v,
        })),
      })),
    });

    return report;
  } finally {
    db.close();
  }
}
