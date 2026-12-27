import type { Severity } from '../types/common.js';
import type { AuditReport } from '../types/report.js';

const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';

function severityToSarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'Critical' || severity === 'High') return 'error';
  if (severity === 'Medium') return 'warning';
  return 'note';
}

function defaultCvssForSeverity(severity: Severity): string {
  switch (severity) {
    case 'Critical':
      return '9.5';
    case 'High':
      return '7.5';
    case 'Medium':
      return '5.0';
    case 'Low':
      return '2.5';
    case 'Informational':
      return '0.0';
  }
}

export interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        informationUri: string;
        version: string;
        rules: Array<Record<string, unknown>>;
      };
    };
    results: Array<Record<string, unknown>>;
  }>;
}

/**
 * Generates a SARIF v2.1.0 document compatible with GitHub Security Code Scanning
 * and CI/CD SAST aggregators, pinning reachable AST call sites when available.
 */
export function generateSarifReport(
  report: AuditReport,
  toolVersion = '0.1.7',
): SarifLog {
  const rulesMap = new Map<string, Record<string, unknown>>();
  const results: Array<Record<string, unknown>> = [];

  for (const pkg of report.packages) {
    for (const vuln of pkg.security.vulnerabilities) {
      const ruleId = vuln.cveId ?? vuln.ghsaId ?? vuln.id;
      const cvssStr =
        vuln.cvssScore !== null
          ? vuln.cvssScore.toFixed(1)
          : defaultCvssForSeverity(vuln.severity);

      if (!rulesMap.has(ruleId)) {
        rulesMap.set(ruleId, {
          id: ruleId,
          name: vuln.title.slice(0, 80),
          shortDescription: {
            text: `${pkg.dependency.name}: ${vuln.title}`,
          },
          fullDescription: {
            text: vuln.description || vuln.title,
          },
          helpUri: pkg.identity.npmRegistryUrl,
          properties: {
            tags: ['security', 'dependencies', pkg.dependency.name],
            'security-severity': cvssStr,
            precision: vuln.reachability === 'reachable' ? 'high' : 'medium',
          },
        });
      }

      const firstUsage = pkg.usage.locations[0];
      const artifactUri = firstUsage?.relativePath || 'package.json';
      const startLine = firstUsage?.line && firstUsage.line > 0 ? firstUsage.line : 1;
      const startColumn =
        firstUsage?.column && firstUsage.column > 0 ? firstUsage.column : 1;

      const patchNote = vuln.patchedVersion
        ? ` Upgrade to >= ${vuln.patchedVersion}.`
        : ' No patched release published yet; evaluate alternatives or mitigations.';

      results.push({
        ruleId,
        level: severityToSarifLevel(vuln.severity),
        message: {
          text: `${vuln.severity} vulnerability ${ruleId} in ${pkg.dependency.name}@${vuln.installedVersion ?? 'unknown'} (${vuln.reachability}).${patchNote}`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: {
                uri: artifactUri.replace(/\\/g, '/'),
                uriBaseId: '%SRCROOT%',
              },
              region: {
                startLine,
                startColumn,
              },
            },
          },
        ],
        properties: {
          packageName: pkg.dependency.name,
          installedVersion: vuln.installedVersion,
          patchedVersion: vuln.patchedVersion,
          reachability: vuln.reachability,
          isDirect: vuln.isDirect,
          dependencyChain: vuln.dependencyChain,
        },
      });
    }
  }

  return {
    $schema: SARIF_SCHEMA,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'AuditGuard',
            informationUri: 'https://github.com/prabhanjansp/auditguard',
            version: toolVersion,
            rules: [...rulesMap.values()],
          },
        },
        results,
      },
    ],
  };
}
