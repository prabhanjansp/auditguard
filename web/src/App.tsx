import { Fragment, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Cpu,
  GitBranch,
  Layers,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type {
  AIProviderDescriptor,
  AIProviderKind,
  DashboardPackageRecord,
  DashboardReport,
  HealthResponse,
  MigrationExecuteResponse,
  MigrationPreviewResponse,
  SelectionCategory,
} from './types';

function matchesCategory(
  pkg: DashboardPackageRecord,
  category: SelectionCategory,
): boolean {
  if (!pkg.isUpgradeEligible) return false;
  if (category === 'all') return true;
  if (category === 'critical') return pkg.findingBucket === 'Critical';
  if (category === 'high') return pkg.findingBucket === 'High';
  if (category === 'medium-low') {
    return (
      pkg.findingBucket === 'Medium' ||
      pkg.findingBucket === 'Low' ||
      pkg.findingBucket === 'NonSecurity'
    );
  }
  return false;
}

const BUCKET_ORDER: DashboardPackageRecord['findingBucket'][] = [
  'Critical',
  'High',
  'Medium',
  'Low',
  'NonSecurity',
  'Healthy',
];

const BUCKET_TITLES: Record<DashboardPackageRecord['findingBucket'], string> = {
  Critical: 'Critical Security Findings',
  High: 'High Security Findings',
  Medium: 'Medium Security Findings',
  Low: 'Low Security Findings',
  NonSecurity: 'Maintenance & Non-Security Upgrade Findings',
  Healthy: 'Clean / Up-to-Date Packages',
};

export function App() {
  const [report, setReport] = useState<DashboardReport | null>(null);
  const [csrfToken, setCsrfToken] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [expandedPkg, setExpandedPkg] = useState<string | null>(null);

  // AI provider settings
  const [providers, setProviders] = useState<AIProviderDescriptor[]>([]);
  const [selectedProvider, setSelectedProvider] = useState<AIProviderKind>('groq');
  const [activeProvider, setActiveProvider] = useState<string>('local-fallback');
  const [aiModel, setAiModel] = useState('');
  const [aiSavedNotice, setAiSavedNotice] = useState<string | null>(null);

  // Phase 11 Multi-select checkbox cards state
  const [selectedCategories, setSelectedCategories] = useState<SelectionCategory[]>([]);
  const [manualIncluded, setManualIncluded] = useState<string[]>([]);
  const [manualExcluded, setManualExcluded] = useState<string[]>([]);
  const [preview, setPreview] = useState<MigrationPreviewResponse | null>(null);
  const [confirmChecked, setConfirmChecked] = useState(false);
  const [allowSensitiveChecked, setAllowSensitiveChecked] = useState(false);
  const [migrationStatus, setMigrationStatus] = useState<string | null>(null);
  const [migrationResult, setMigrationResult] = useState<MigrationExecuteResponse | null>(null);
  const [rescanning, setRescanning] = useState(false);
  const [events, setEvents] = useState<string[]>([]);

  useEffect(() => {
    Promise.all([
      fetch('/api/health').then((r) => r.json() as Promise<HealthResponse>),
      fetch('/api/scans/latest').then((r) => r.json() as Promise<{ report: DashboardReport | null }>),
    ])
      .then(([health, scan]) => {
        setCsrfToken(health.sessionToken ?? '');
        if (health.ai) {
          setProviders(health.ai.providers);
          setSelectedProvider(health.ai.configuredProvider);
          setActiveProvider(health.ai.activeProvider);
          setAiModel(health.ai.model ?? '');
        }
        if (scan.report) {
          setReport(scan.report);
        } else {
          setError('No scan report found yet. Run `depguard scan` first.');
        }
      })
      .catch((err: Error) => setError(err.message))
      .finally(() => setLoading(false));

    const es = new EventSource('/api/events');
    es.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data) as { type: string; message?: string };
        if (msg.message) {
          setEvents((prev) => [...prev.slice(-10), `[${msg.type}] ${msg.message}`]);
        }
      } catch {
        // ignore keepalive
      }
    };
    return () => es.close();
  }, []);

  const selectionSummary = useMemo(() => {
    if (!report) {
      return {
        selectedNames: new Set<string>(),
        affected: 0,
        securityFixes: 0,
        deprecationFixes: 0,
        codeChanges: 0,
        blocked: 0,
        manual: 0,
      };
    }

    const eligible = report.packages.filter((p) => p.isUpgradeEligible);
    const eligibleNames = [...new Set(eligible.map((p) => p.dependency.name))];
    const selectedNames = new Set<string>();

    if (selectedCategories.includes('all')) {
      for (const p of eligible) selectedNames.add(p.dependency.name);
    } else {
      for (const p of eligible) {
        if (selectedCategories.some((c) => matchesCategory(p, c))) {
          selectedNames.add(p.dependency.name);
        }
      }
    }

    for (const inc of manualIncluded) {
      if (eligibleNames.includes(inc)) selectedNames.add(inc);
    }
    for (const exc of manualExcluded) {
      selectedNames.delete(exc);
    }

    const unique = new Map<string, DashboardPackageRecord>();
    for (const p of eligible) {
      if (selectedNames.has(p.dependency.name) && !unique.has(p.dependency.name)) {
        unique.set(p.dependency.name, p);
      }
    }
    const vals = [...unique.values()];

    return {
      selectedNames,
      affected: selectedNames.size,
      securityFixes: vals.filter((p) => p.security.vulnerabilities.length > 0).length,
      deprecationFixes: vals.filter((p) => p.deprecation.isDeprecated).length,
      codeChanges: vals.filter(
        (p) => p.upgrade.requiresCodeChanges || Boolean(p.migrationPlan?.patches.length),
      ).length,
      blocked: report.summary.blockedPackages,
      manual: report.summary.manualMigrationPackages,
    };
  }, [report, selectedCategories, manualIncluded, manualExcluded]);

  const healthBreakdown = useMemo(() => {
    if (!report) return { healthy: 0, moderate: 0, risky: 0, unknown: 0 };
    let healthy = 0;
    let moderate = 0;
    let risky = 0;
    let unknown = 0;
    for (const p of report.packages) {
      const s = p.healthScore.overallHealthScore;
      if (s === 'Unknown') unknown++;
      else if (s >= 75) healthy++;
      else if (s >= 50) moderate++;
      else risky++;
    }
    return { healthy, moderate, risky, unknown };
  }, [report]);

  const currentProviderInfo = providers.find((p) => p.id === selectedProvider);

  const handleSaveAiProvider = async () => {
    setAiSavedNotice(null);
    const res = await fetch('/api/config/ai', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-depguard-token': csrfToken,
      },
      body: JSON.stringify({
        provider: selectedProvider,
        model: aiModel || currentProviderInfo?.defaultModel,
      }),
    });
    const data = (await res.json()) as {
      activeProvider?: string;
      providers?: AIProviderDescriptor[];
      error?: string;
    };
    if (data.error) {
      setAiSavedNotice(`Error: ${data.error}`);
      return;
    }
    if (data.providers) setProviders(data.providers);
    if (data.activeProvider) setActiveProvider(data.activeProvider);
    setAiSavedNotice(
      `Saved "${selectedProvider}" (active runtime: ${data.activeProvider}). Re-run \`depguard scan\` to apply to new summaries.`,
    );
  };

  const toggleCategory = (cat: SelectionCategory) => {
    setPreview(null);
    setConfirmChecked(false);
    setAllowSensitiveChecked(false);
    setSelectedCategories((prev) =>
      prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat],
    );
  };

  const toggleIndividualPackage = (pkgName: string) => {
    setPreview(null);
    setConfirmChecked(false);
    const isCurrentlySelected = selectionSummary.selectedNames.has(pkgName);
    if (isCurrentlySelected) {
      setManualIncluded((prev) => prev.filter((p) => p !== pkgName));
      setManualExcluded((prev) => (prev.includes(pkgName) ? prev : [...prev, pkgName]));
    } else {
      setManualExcluded((prev) => prev.filter((p) => p !== pkgName));
      setManualIncluded((prev) => (prev.includes(pkgName) ? prev : [...prev, pkgName]));
    }
  };

  const handleReviewChanges = async () => {
    if (!report) return;
    const res = await fetch('/api/migrations/preview', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-depguard-token': csrfToken,
      },
      body: JSON.stringify({
        scanId: report.scanId,
        categories: selectedCategories,
        includedPackages: manualIncluded,
        excludedPackages: manualExcluded,
      }),
    });
    const data = (await res.json()) as MigrationPreviewResponse;
    setPreview(data);
  };

  const handleStartMigration = async () => {
    if (!report || !confirmChecked) return;
    setMigrationStatus('Executing approved updates and validation checks...');
    const res = await fetch('/api/migrations/execute', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-depguard-token': csrfToken,
      },
      body: JSON.stringify({
        scanId: report.scanId,
        categories: selectedCategories,
        includedPackages: manualIncluded,
        excludedPackages: manualExcluded,
        approved: true,
        dryRun: false,
        allowSensitiveChanges: allowSensitiveChecked,
      }),
    });
    const data = (await res.json()) as MigrationExecuteResponse;
    setMigrationResult(data);
    setMigrationStatus(
      data.error
        ? `Migration error: ${data.error}`
        : `Migration ${data.migrationId} finished: ${data.status}`,
    );
  };

  const handleRollback = async () => {
    const rawId = migrationResult?.migrationId;
    if (!rawId || !/^[a-zA-Z0-9_-]{1,128}$/.test(rawId)) {
      if (rawId) setMigrationStatus('Rollback aborted: invalid migration ID format.');
      return;
    }
    const res = await fetch('/api/migrations/rollback', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-depguard-token': csrfToken,
      },
      body: JSON.stringify({ migrationId: rawId }),
    });
    const data = (await res.json()) as { restoredFiles?: string[]; error?: string };
    setMigrationStatus(
      data.error
        ? `Rollback failed: ${data.error}`
        : `Rolled back ${data.restoredFiles?.length ?? 0} file(s).`,
    );
  };

  const handleRescan = async () => {
    setRescanning(true);
    setMigrationStatus(null);
    try {
      const res = await fetch('/api/scans/run', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-depguard-token': csrfToken,
        },
        body: JSON.stringify({}),
      });
      const data = (await res.json()) as { report?: DashboardReport; error?: string };
      if (data.report) {
        setReport(data.report);
        setPreview(null);
        setConfirmChecked(false);
        setAllowSensitiveChecked(false);
      } else if (data.error) {
        setMigrationStatus(`Re-scan error: ${data.error}`);
      }
    } finally {
      setRescanning(false);
    }
  };

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center text-slate-300">
        Loading DepGuard AI dashboard...
      </div>
    );
  }

  if (error || !report) {
    return (
      <div className="min-h-screen flex items-center justify-center p-6">
        <div className="max-w-lg bg-slate-900 border border-slate-800 rounded-xl p-6">
          <h1 className="text-xl font-bold text-red-400">DepGuard AI Dashboard</h1>
          <p className="text-slate-300 mt-2">{error ?? 'No scan loaded.'}</p>
        </div>
      </div>
    );
  }

  const filteredPackages = report.packages.filter((p) =>
    !search.trim()
      ? true
      : p.dependency.name.toLowerCase().includes(search.trim().toLowerCase()),
  );

  const maxBar = Math.max(
    1,
    report.summary.criticalVulnerabilities,
    report.summary.highVulnerabilities,
    report.summary.mediumVulnerabilities,
    report.summary.lowVulnerabilities,
    report.summary.deprecatedPackages,
  );
  const totalPkgs = Math.max(1, report.packages.length);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 py-8 space-y-6">
        {/* Header */}
        <header className="flex flex-wrap justify-between items-center gap-4 border-b border-slate-800 pb-5">
          <div>
            <div className="flex items-center gap-2 text-sky-400 font-semibold text-xs uppercase tracking-wider">
              <ShieldCheck className="w-4 h-4" /> AuditGuard Local Dashboard
            </div>
            <h1 className="text-2xl font-bold mt-1">{report.projectName}</h1>
            <p className="text-slate-400 text-xs mt-1">
              PM: <code className="text-slate-200">{report.packageManager}</code> · Lockfile:{' '}
              <code className="text-slate-200">{report.lockfileFormat ?? 'none'}</code> · Scan:{' '}
              <code className="text-slate-300">{report.scanId}</code>
            </p>
          </div>
          <div className="text-xs text-slate-400 text-right space-y-1.5">
            <div>Generated {new Date(report.generatedAt).toLocaleString()}</div>
            <div className="text-slate-300">
              AI Runtime: <code className="text-sky-400">{activeProvider}</code>
            </div>
            <button
              type="button"
              disabled={rescanning}
              onClick={handleRescan}
              className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200 font-medium inline-flex items-center gap-1.5"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${rescanning ? 'animate-spin' : ''}`} />
              {rescanning ? 'Scanning...' : 'Re-scan Project'}
            </button>
          </div>
        </header>

        {/* Simple KPI Cards */}
        <section className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 gap-3">
          {[
            ['Total Deps', report.summary.totalDependencies, 'text-white'],
            ['Direct', report.summary.directDependencies, 'text-sky-300'],
            ['Transitive', report.summary.transitiveDependencies, 'text-slate-300'],
            ['Critical', report.summary.criticalVulnerabilities, 'text-red-400'],
            ['High', report.summary.highVulnerabilities, 'text-orange-400'],
            ['Medium + Low', report.summary.mediumVulnerabilities + report.summary.lowVulnerabilities, 'text-amber-300'],
            ['Deprecated', report.summary.deprecatedPackages, 'text-violet-400'],
            ['Outdated', report.summary.outdatedPackages, 'text-amber-200'],
            ['Upgradeable', report.summary.upgradeablePackages, 'text-emerald-400'],
            ['Manual Migration', report.summary.manualMigrationPackages, 'text-pink-300'],
            ['Peer Conflicts', report.summary.peerConflictsCount, 'text-yellow-400'],
            ['Duplicates', report.summary.duplicatePackagesCount, 'text-cyan-300'],
          ].map(([label, val, color]) => (
            <div key={String(label)} className="bg-slate-900 border border-slate-800 rounded-xl p-3.5">
              <div className="text-[11px] uppercase tracking-wider text-slate-400">{label}</div>
              <div className={`text-xl font-bold mt-1 ${color}`}>{val}</div>
            </div>
          ))}
        </section>

        {/* Simple Tailwind Charts & AI Provider Settings */}
        <section className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          {/* Severity Bars */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <h2 className="text-sm font-semibold text-slate-200">Severity &amp; Deprecation</h2>
            {[
              ['Critical', report.summary.criticalVulnerabilities, 'bg-red-500'],
              ['High', report.summary.highVulnerabilities, 'bg-orange-500'],
              ['Medium', report.summary.mediumVulnerabilities, 'bg-amber-500'],
              ['Low', report.summary.lowVulnerabilities, 'bg-blue-500'],
              ['Deprecated', report.summary.deprecatedPackages, 'bg-violet-500'],
            ].map(([label, val, barColor]) => (
              <div key={String(label)} className="space-y-1">
                <div className="flex justify-between text-xs text-slate-300">
                  <span>{label}</span>
                  <span className="font-mono">{val}</span>
                </div>
                <div className="h-2 bg-slate-800 rounded-full overflow-hidden">
                  <div
                    className={`h-full ${barColor}`}
                    style={{ width: `${Math.round((Number(val) / maxBar) * 100)}%` }}
                  />
                </div>
              </div>
            ))}
          </div>

          {/* Health & Graph Summary */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <h2 className="text-sm font-semibold text-slate-200">Package Health &amp; Graph</h2>
            {[
              ['Healthy (75+)', healthBreakdown.healthy, 'bg-emerald-500'],
              ['Moderate (50-74)', healthBreakdown.moderate, 'bg-amber-500'],
              ['At Risk (<50)', healthBreakdown.risky, 'bg-red-500'],
              ['Unknown Telemetry', healthBreakdown.unknown, 'bg-slate-500'],
            ].map(([label, val, barColor]) => (
              <div key={String(label)} className="space-y-1">
                <div className="flex justify-between text-xs text-slate-300">
                  <span>{label}</span>
                  <span className="font-mono">{val}</span>
                </div>
                <div className="h-2 bg-slate-800 rounded-full overflow-hidden">
                  <div
                    className={`h-full ${barColor}`}
                    style={{ width: `${Math.round((Number(val) / totalPkgs) * 100)}%` }}
                  />
                </div>
              </div>
            ))}
            <div className="pt-2 border-t border-slate-800 flex flex-wrap gap-3 text-xs text-slate-400">
              <span className="inline-flex items-center gap-1">
                <Layers className="w-3.5 h-3.5" /> {report.graph.nodes.length} nodes
              </span>
              <span className="inline-flex items-center gap-1">
                <GitBranch className="w-3.5 h-3.5" /> {report.graph.edges.length} edges
              </span>
              <span>{report.summary.circularChainsCount} cycle(s)</span>
            </div>
          </div>

          {/* Simple AI Provider Selector (supports Groq, OpenAI, Anthropic, Gemini, etc.) */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-200 inline-flex items-center gap-1.5">
                <Cpu className="w-4 h-4 text-sky-400" /> AI Model Provider
              </h2>
              {currentProviderInfo?.requiresApiKey && (
                <span
                  className={`text-[11px] px-2 py-0.5 rounded-full border ${
                    currentProviderInfo.keyConfigured
                      ? 'bg-emerald-950/60 text-emerald-300 border-emerald-700'
                      : 'bg-amber-950/60 text-amber-300 border-amber-700'
                  }`}
                >
                  {currentProviderInfo.keyConfigured
                    ? `${currentProviderInfo.defaultEnvVar} detected`
                    : `Set ${currentProviderInfo.defaultEnvVar} in .env`}
                </span>
              )}
            </div>
            <select
              value={selectedProvider}
              onChange={(e) => {
                const next = e.target.value as AIProviderKind;
                setSelectedProvider(next);
                const info = providers.find((p) => p.id === next);
                if (info) setAiModel(info.defaultModel);
              }}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-100"
            >
              {providers.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label}
                </option>
              ))}
            </select>
            <input
              type="text"
              value={aiModel}
              onChange={(e) => setAiModel(e.target.value)}
              placeholder="Model name (e.g. llama-3.3-70b-versatile)"
              className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-100"
            />
            <button
              type="button"
              onClick={handleSaveAiProvider}
              className="w-full py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium"
            >
              Save AI Provider Config
            </button>
            {aiSavedNotice && (
              <p className="text-[11px] text-sky-300">{aiSavedNotice}</p>
            )}
          </div>
        </section>

        {/* Phase 11 Interactive Multi-Select Upgrade Panel */}
        <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div>
            <h2 className="text-lg font-bold">Review and select dependency upgrades</h2>
            <p className="text-slate-400 text-xs mt-1">
              Choose which severity categories you want DepGuard AI to remediate.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            {(
              [
                ['critical', 'Only Critical', 'Upgrade eligible Critical findings'],
                ['high', 'Only High', 'Upgrade eligible High findings'],
                ['medium-low', 'Medium + Low', 'Upgrade Medium, Low & maintenance findings'],
                ['all', 'All', 'Union of all eligible upgrades without duplicates'],
              ] as Array<[SelectionCategory, string, string]>
            ).map(([value, title, desc]) => {
              const checked = selectedCategories.includes(value);
              const inputId = `upgrade-category-${value}`;
              return (
                <label
                  key={value}
                  htmlFor={inputId}
                  className={`flex items-start gap-2.5 p-3.5 rounded-xl border cursor-pointer transition ${
                    checked
                      ? 'border-sky-500 bg-sky-950/30'
                      : 'border-slate-800 bg-slate-950/50 hover:border-slate-700'
                  }`}
                >
                  <input
                    id={inputId}
                    type="checkbox"
                    checked={checked}
                    aria-label={title}
                    onChange={() => toggleCategory(value)}
                    className="mt-0.5 h-4 w-4 accent-sky-500"
                  />
                  <span className="block">
                    <span className="block font-semibold text-sm">{title}</span>
                    <span className="block text-xs text-slate-400 mt-0.5">{desc}</span>
                  </span>
                </label>
              );
            })}
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 bg-slate-950/60 border border-slate-800 rounded-lg p-3.5 text-xs">
            <div><span className="text-slate-400 block">Packages affected</span><strong className="text-base text-sky-400">{selectionSummary.affected}</strong></div>
            <div><span className="text-slate-400 block">Security fixes</span><strong className="text-base text-emerald-400">{selectionSummary.securityFixes}</strong></div>
            <div><span className="text-slate-400 block">Deprecation fixes</span><strong className="text-base text-violet-400">{selectionSummary.deprecationFixes}</strong></div>
            <div><span className="text-slate-400 block">Code changes</span><strong className="text-base text-amber-300">{selectionSummary.codeChanges}</strong></div>
            <div><span className="text-slate-400 block">Blocked</span><strong className="text-base text-red-400">{selectionSummary.blocked}</strong></div>
            <div><span className="text-slate-400 block">Manual intervention</span><strong className="text-base text-pink-300">{selectionSummary.manual}</strong></div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={() => {
                setSelectedCategories(['all']);
                setManualIncluded([]);
                setManualExcluded([]);
                setPreview(null);
              }}
              className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium"
            >
              Select all eligible packages
            </button>
            <button
              type="button"
              onClick={() => {
                setSelectedCategories([]);
                setManualIncluded([]);
                setManualExcluded([]);
                setPreview(null);
                setConfirmChecked(false);
              }}
              className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium"
            >
              Deselect all
            </button>
            <button
              type="button"
              disabled={selectionSummary.affected === 0}
              onClick={handleReviewChanges}
              className="px-4 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-xs font-semibold"
            >
              Review changes
            </button>
            {migrationResult?.migrationId && (
              <button
                type="button"
                onClick={handleRollback}
                className="px-3 py-1.5 rounded-lg bg-rose-900/60 hover:bg-rose-800/70 border border-rose-700 text-xs font-medium inline-flex items-center gap-1"
              >
                <RotateCcw className="w-3.5 h-3.5" /> Rollback migration
              </button>
            )}
          </div>

          {preview && (
            <div className="border border-sky-800/60 bg-slate-950 rounded-xl p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-sky-300">
                  Dry-Run Migration Preview ({preview.items.length} package(s))
                </h3>
                {preview.hasSensitiveChanges && (
                  <span className="text-xs px-2 py-0.5 rounded-full bg-amber-950 text-amber-300 border border-amber-700">
                    Sensitive files detected
                  </span>
                )}
              </div>
              <div className="space-y-2.5">
                {preview.items.map((item) => (
                  <div key={item.packageName} className="bg-slate-900 border border-slate-800 rounded-lg p-3 text-xs space-y-1.5">
                    <div className="flex flex-wrap justify-between gap-2">
                      <strong>{item.packageName} → {item.targetPackageName}@{item.toVersion ?? 'latest'}</strong>
                      <span className="text-slate-400">{item.fromVersion ?? '?'} → {item.toVersion ?? 'latest'} ({item.dependencyType})</span>
                    </div>
                    {item.patches.map((patch) => (
                      <div key={patch.relativePath} className="space-y-1">
                        <div className="text-amber-300">File: <code>{patch.relativePath}</code> ({patch.risk} risk)</div>
                        <pre className="bg-slate-950 border border-slate-800 rounded p-2 overflow-x-auto text-[11px]">{patch.unifiedDiff}</pre>
                      </div>
                    ))}
                  </div>
                ))}
              </div>
              {preview.hasSensitiveChanges && (
                <label className="flex items-center gap-2 text-xs text-amber-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={allowSensitiveChecked}
                    onChange={(e) => setAllowSensitiveChecked(e.target.checked)}
                    className="h-4 w-4 accent-amber-500"
                  />
                  Explicitly allow modifying sensitive/human-review files shown above.
                </label>
              )}
              <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={confirmChecked}
                  onChange={(e) => setConfirmChecked(e.target.checked)}
                  className="h-4 w-4 accent-emerald-500"
                />
                I confirm these package updates, lockfile updates, and AST code diffs with pre-migration backup.
              </label>
              <button
                type="button"
                disabled={!confirmChecked || (preview.hasSensitiveChanges && !allowSensitiveChecked)}
                onClick={handleStartMigration}
                className="px-4 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-xs font-semibold inline-flex items-center gap-1.5"
              >
                <Play className="w-3.5 h-3.5" /> Start migration
              </button>
            </div>
          )}

          {migrationStatus && (
            <div className="text-xs bg-slate-950 border border-slate-700 rounded-lg p-3 text-sky-300 flex flex-wrap justify-between gap-2">
              <span>{migrationStatus}</span>
              {migrationResult?.migrationId && migrationResult.reportHtmlPath && (
                <a
                  href={`/api/migrations/${migrationResult.migrationId}/report`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-emerald-400 underline font-semibold"
                >
                  Open Final Migration Report
                </a>
              )}
            </div>
          )}

          {migrationResult && migrationResult.validationResults.length > 0 && (
            <div className="border border-slate-800 bg-slate-950 rounded-lg p-3 text-xs space-y-2">
              <div className="font-semibold text-slate-200">Post-Migration Validation Results</div>
              <table className="w-full text-left">
                <thead className="text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-1.5">Check</th>
                    <th className="py-1.5">Command</th>
                    <th className="py-1.5">Status</th>
                    <th className="py-1.5">Duration</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-900">
                  {migrationResult.validationResults.map((v, idx) => (
                    <tr key={idx}>
                      <td className="py-1.5">{v.checkName}</td>
                      <td className="py-1.5 font-mono text-slate-400">{v.command}</td>
                      <td className={`py-1.5 font-semibold ${v.passed ? 'text-emerald-400' : 'text-red-400'}`}>
                        {v.passed ? 'PASS' : 'FAIL'} (exit {v.exitCode})
                      </td>
                      <td className="py-1.5">{v.durationMs} ms</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {events.length > 0 && (
            <div className="text-[11px] bg-slate-950 border border-slate-800 rounded-lg p-2.5 space-y-0.5 font-mono text-slate-400">
              {events.map((line, i) => (
                <div key={i}>{line}</div>
              ))}
            </div>
          )}
        </section>

        {/* Search */}
        <section className="relative w-full sm:w-80">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
          <input
            type="search"
            placeholder="Search packages..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-sm focus:outline-none focus:border-sky-500"
          />
        </section>

        {/* Grouped Audit Tables */}
        {BUCKET_ORDER.map((bucket) => {
          const items = filteredPackages.filter((p) => p.findingBucket === bucket);
          if (items.length === 0) return null;
          return (
            <section key={bucket} className="space-y-2.5">
              <h2 className="text-base font-bold flex items-center gap-2">
                {bucket === 'Critical' || bucket === 'High' ? (
                  <ShieldAlert className="w-4 h-4 text-red-400" />
                ) : bucket === 'NonSecurity' ? (
                  <AlertTriangle className="w-4 h-4 text-violet-400" />
                ) : (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                )}
                {BUCKET_TITLES[bucket]}
                <span className="text-xs px-2 py-0.5 rounded-full bg-slate-800 text-slate-300">
                  {items.length}
                </span>
              </h2>
              <div className="overflow-x-auto border border-slate-800 rounded-xl bg-slate-900">
                <table className="w-full text-left text-sm">
                  <thead className="bg-slate-950/70 text-slate-400 text-xs uppercase">
                    <tr>
                      <th className="p-3 w-8">Select</th>
                      <th className="p-3">Severity</th>
                      <th className="p-3">Package name</th>
                      <th className="p-3">Installed</th>
                      <th className="p-3">Latest</th>
                      <th className="p-3">Deprecated</th>
                      <th className="p-3">Upgradeable</th>
                      <th className="p-3">Security</th>
                      <th className="p-3">Recommendation</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800">
                    {items.map((pkg) => {
                      const isExpanded = expandedPkg === pkg.dependency.id;
                      const isSelected = selectionSummary.selectedNames.has(pkg.dependency.name);
                      return (
                        <Fragment key={pkg.dependency.id}>
                          <tr className="hover:bg-slate-800/40 transition">
                            <td className="p-3">
                              <input
                                type="checkbox"
                                disabled={!pkg.isUpgradeEligible}
                                checked={isSelected}
                                onChange={() => toggleIndividualPackage(pkg.dependency.name)}
                                className="h-4 w-4 accent-sky-500 disabled:opacity-30"
                              />
                            </td>
                            <td className="p-3 text-xs font-semibold">
                              {pkg.securitySeverity ??
                                (pkg.nonSecurityFinding !== 'None' ? pkg.nonSecurityFinding : 'Clean')}
                            </td>
                            <td className="p-3">
                              <button
                                type="button"
                                onClick={() => setExpandedPkg(isExpanded ? null : pkg.dependency.id)}
                                className="font-semibold text-sky-400 hover:underline inline-flex items-center gap-1"
                              >
                                {isExpanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                                {pkg.dependency.name}
                              </button>
                              <div className="text-[11px] text-slate-400">
                                {pkg.dependency.isDirect ? 'Direct' : 'Transitive'} · {pkg.maintenance.status} · Health: {String(pkg.healthScore.overallHealthScore)}
                              </div>
                            </td>
                            <td className="p-3 font-mono text-xs">{pkg.upgrade.installedVersion ?? 'unknown'}</td>
                            <td className="p-3 font-mono text-xs">{pkg.upgrade.latestVersion ?? 'unknown'}</td>
                            <td className="p-3 text-xs">{pkg.deprecation.isDeprecated ? 'Yes' : 'No'}</td>
                            <td className="p-3 text-xs">
                              {pkg.isUpgradeEligible ? `Yes (${pkg.upgrade.recommendedTargetVersion ?? 'alt'})` : 'No'}
                            </td>
                            <td className="p-3 text-xs">
                              {pkg.security.vulnerabilities.length > 0
                                ? `${pkg.security.vulnerabilities.length} issue(s)`
                                : '0 known'}
                            </td>
                            <td className="p-3 text-xs">
                              <div className="font-medium">{pkg.upgrade.decision}</div>
                              <div className="text-slate-400">Complexity: {pkg.upgrade.complexity}</div>
                            </td>
                          </tr>
                          {isExpanded && (
                            <tr className="bg-slate-950/80">
                              <td colSpan={9} className="p-4 text-xs space-y-4">
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                                  <div>
                                    <h4 className="font-semibold text-sky-300 mb-1">Package Intelligence</h4>
                                    <p className="text-slate-300">{pkg.functionalProfile.purpose}</p>
                                    <p className="text-slate-400 mt-1">
                                      {pkg.functionalProfile.howItWorks} ({pkg.functionalProfile.executionEnvironment} · {pkg.functionalProfile.source})
                                    </p>
                                  </div>
                                  <div>
                                    <h4 className="font-semibold text-sky-300 mb-1">Maintenance &amp; Upgrade Rationale</h4>
                                    <p className="text-slate-300">{pkg.upgrade.decisionReason}</p>
                                    <p className="text-slate-400 mt-1">{pkg.maintenance.rationale}</p>
                                  </div>
                                </div>

                                {/* Vulnerabilities & Supply-Chain Warnings */}
                                <div className="space-y-1.5">
                                  <h4 className="font-semibold text-sky-300">
                                    Security Advisories &amp; Supply Chain
                                  </h4>
                                  {pkg.security.vulnerabilities.length === 0 ? (
                                    <p className="text-slate-400">{pkg.security.safetyDisclaimer}</p>
                                  ) : (
                                    <ul className="space-y-1 text-slate-300">
                                      {pkg.security.vulnerabilities.map((v, vIdx) => (
                                        <li key={vIdx} className="bg-slate-900 border border-slate-800 rounded p-2">
                                          <strong className="text-red-300">
                                            [{v.severity}] {v.cveId ?? v.ghsaId ?? v.id}
                                          </strong>
                                          {v.cvssScore !== null ? ` (CVSS ${v.cvssScore})` : ''} — {v.title}
                                          <div className="text-slate-400 mt-0.5">
                                            Reachability: {v.reachability} ({v.reachabilityReason}) · Patched: {v.patchedVersion ?? 'None listed'}
                                            {v.sources?.length ? ` · Feeds: ${v.sources.join(', ')}` : ''}
                                          </div>
                                        </li>
                                      ))}
                                    </ul>
                                  )}
                                  {pkg.security.supplyChainWarnings && pkg.security.supplyChainWarnings.length > 0 && (
                                    <ul className="list-disc pl-5 text-amber-300 space-y-0.5">
                                      {pkg.security.supplyChainWarnings.map((w, wIdx) => (
                                        <li key={wIdx}>{w}</li>
                                      ))}
                                    </ul>
                                  )}
                                </div>

                                {/* 10-Dimension Health Summary */}
                                <div>
                                  <h4 className="font-semibold text-sky-300 mb-1.5">
                                    Health Dimensions (Overall: {String(pkg.healthScore.overallHealthScore)})
                                  </h4>
                                  <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
                                    {pkg.healthScore.dimensions.map((d) => (
                                      <div key={d.name} className="bg-slate-900 border border-slate-800 rounded p-2">
                                        <div className="text-[11px] text-slate-400">{d.name}</div>
                                        <div className="font-bold text-slate-100">{String(d.score)}</div>
                                      </div>
                                    ))}
                                  </div>
                                </div>

                                {pkg.usage.locations.length > 0 && (
                                  <div>
                                    <h4 className="font-semibold text-sky-300 mb-1">
                                      AST Source Usages ({pkg.usage.filesCount} file(s))
                                    </h4>
                                    <ul className="list-disc pl-5 space-y-0.5 text-slate-300 font-mono">
                                      {pkg.usage.locations.slice(0, 8).map((l, idx) => (
                                        <li key={idx}>{l.relativePath}:{l.line} [{l.kind}] — {l.snippet}</li>
                                      ))}
                                    </ul>
                                  </div>
                                )}

                                {pkg.alternatives.length > 0 && (
                                  <div className="space-y-2">
                                    <h4 className="font-semibold text-sky-300">
                                      Alternative Packages ({pkg.alternatives[0]!.name} — {pkg.alternatives[0]!.compatibilityConfidence})
                                    </h4>
                                    <p className="text-slate-300">{pkg.alternatives[0]!.rationale}</p>
                                    <div className="overflow-x-auto border border-slate-800 rounded">
                                      <table className="w-full text-left text-[11px]">
                                        <thead className="bg-slate-900 text-slate-400">
                                          <tr>
                                            <th className="p-2">Criteria</th>
                                            <th className="p-2">{pkg.dependency.name}</th>
                                            <th className="p-2">{pkg.alternatives[0]!.name}</th>
                                          </tr>
                                        </thead>
                                        <tbody className="divide-y divide-slate-800">
                                          {pkg.alternatives[0]!.comparisonTable.map((row) => (
                                            <tr key={row.criterion}>
                                              <td className="p-2 text-slate-400">{row.criterion}</td>
                                              <td className="p-2">{row.existingPackage}</td>
                                              <td className="p-2 text-emerald-300">{row.alternativePackage}</td>
                                            </tr>
                                          ))}
                                        </tbody>
                                      </table>
                                    </div>
                                  </div>
                                )}

                                {pkg.migrationPlan && pkg.migrationPlan.patches.length > 0 && (
                                  <div className="space-y-1.5">
                                    <h4 className="font-semibold text-sky-300">Code Migration Preview</h4>
                                    {pkg.migrationPlan.patches.map((patch) => (
                                      <div key={patch.relativePath} className="space-y-1">
                                        <div className="text-amber-300">
                                          <code>{patch.relativePath}</code> ({patch.risk} risk) — {patch.explanation}
                                        </div>
                                        <pre className="bg-slate-900 border border-slate-800 rounded p-2 overflow-x-auto text-[11px]">
                                          {patch.unifiedDiff}
                                        </pre>
                                      </div>
                                    ))}
                                  </div>
                                )}
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </section>
          );
        })}
      </div>
    </div>
  );
}
