import type { SelectionCategory } from '../types/common.js';
import type { AuditedPackageRecord } from '../types/report.js';

export interface SelectionSummary {
  selectedCategories: SelectionCategory[];
  selectedPackageNames: string[];
  eligiblePackageNames: string[];
  excludedPackageNames: string[];
  packagesAffectedCount: number;
  securityFixesCount: number;
  deprecationFixesCount: number;
  upgradesRequiringCodeChangesCount: number;
  blockedUpgradesCount: number;
  manualInterventionCount: number;
}

export function packageMatchesCategory(
  pkg: AuditedPackageRecord,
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

/**
 * Computes the deduplicated union of eligible packages across the developer's
 * multi-select checkbox cards (Only Critical, Only High, Medium + Low, All),
 * plus any explicit per-package inclusions or exclusions.
 */
export function computeUpgradeSelection(
  packages: AuditedPackageRecord[],
  options: {
    selectedCategories: SelectionCategory[];
    manuallyIncluded?: string[];
    manuallyExcluded?: string[];
  },
): SelectionSummary {
  const categories = [...new Set(options.selectedCategories)];
  const excludedSet = new Set(options.manuallyExcluded ?? []);
  const includedSet = new Set(options.manuallyIncluded ?? []);

  const eligiblePkgs = packages.filter((p) => p.isUpgradeEligible);
  const eligiblePackageNames = [...new Set(eligiblePkgs.map((p) => p.dependency.name))];

  const selectedSet = new Set<string>();

  if (categories.includes('all')) {
    for (const pkg of eligiblePkgs) {
      selectedSet.add(pkg.dependency.name);
    }
  } else {
    for (const pkg of eligiblePkgs) {
      if (categories.some((cat) => packageMatchesCategory(pkg, cat))) {
        selectedSet.add(pkg.dependency.name);
      }
    }
  }

  for (const inc of includedSet) {
    if (eligiblePackageNames.includes(inc)) {
      selectedSet.add(inc);
    }
  }
  for (const exc of excludedSet) {
    selectedSet.delete(exc);
  }

  const selectedPackageNames = [...selectedSet].sort((a, b) => a.localeCompare(b));
  const selectedRecords = eligiblePkgs.filter((p) =>
    selectedSet.has(p.dependency.name),
  );

  // Deduplicate by package name when counting impacts
  const uniqueSelected = new Map<string, AuditedPackageRecord>();
  for (const rec of selectedRecords) {
    if (!uniqueSelected.has(rec.dependency.name)) {
      uniqueSelected.set(rec.dependency.name, rec);
    }
  }

  const uniqueVals = [...uniqueSelected.values()];
  const securityFixesCount = uniqueVals.filter(
    (p) => p.security.vulnerabilities.length > 0,
  ).length;
  const deprecationFixesCount = uniqueVals.filter(
    (p) => p.deprecation.isDeprecated || p.deprecation.usableButDiscouraged,
  ).length;
  const upgradesRequiringCodeChangesCount = uniqueVals.filter(
    (p) => p.upgrade.requiresCodeChanges || Boolean(p.migrationPlan?.patches.length),
  ).length;

  const blockedUpgradesCount = packages.filter(
    (p) => p.upgrade.decision === 'Upgrade blocked',
  ).length;
  const manualInterventionCount = packages.filter(
    (p) =>
      p.upgrade.decision === 'Manual investigation required' ||
      Boolean(p.migrationPlan?.requiresHumanApproval),
  ).length;

  return {
    selectedCategories: categories,
    selectedPackageNames,
    eligiblePackageNames,
    excludedPackageNames: [...excludedSet].sort((a, b) => a.localeCompare(b)),
    packagesAffectedCount: selectedPackageNames.length,
    securityFixesCount,
    deprecationFixesCount,
    upgradesRequiringCodeChangesCount,
    blockedUpgradesCount,
    manualInterventionCount,
  };
}
