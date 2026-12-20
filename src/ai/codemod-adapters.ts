import fs from 'node:fs';
import path from 'node:path';
import ts from 'typescript';
import type {
  CodeMigrationPatch,
  MigrationRecommendationPlan,
} from '../types/upgrade.js';
import type { PackageUsageSummary } from '../types/usage.js';
import { safeReadText } from '../security/path-guard.js';

const SENSITIVE_PATH_OR_CONTENT_PATTERNS: Array<[RegExp, string]> = [
  [/auth|login|session|jwt|oauth|token|password/i, 'Authentication / session handling'],
  [/payment|stripe|billing|checkout|invoice|charge/i, 'Payment processing'],
  [/prisma|mongoose|sequelize|drizzle|typeorm|sql|database|db\//i, 'Database access'],
  [/crypto|cipher|decrypt|encrypt|sanitize|csp|helmet|permission|rbac/i, 'Security-sensitive functionality'],
  [/\/index\.[cm]?[jt]sx?$|public-api|exports/i, 'Public API surface'],
];

export function detectSensitivityReasons(
  relativePath: string,
  codeSnippet: string,
): string[] {
  const reasons: string[] = [];
  for (const [rx, label] of SENSITIVE_PATH_OR_CONTENT_PATTERNS) {
    if (rx.test(relativePath) || rx.test(codeSnippet)) {
      reasons.push(label);
    }
  }
  return [...new Set(reasons)];
}

export function createSimpleUnifiedDiff(
  relativePath: string,
  beforeText: string,
  afterText: string,
): string {
  const beforeLines = beforeText.split(/\r?\n/);
  const afterLines = afterText.split(/\r?\n/);
  const out = [`--- a/${relativePath}`, `+++ b/${relativePath}`];

  const maxLen = Math.max(beforeLines.length, afterLines.length);
  for (let i = 0; i < maxLen; i++) {
    const b = beforeLines[i];
    const a = afterLines[i];
    if (b === a) {
      if (b !== undefined) out.push(` ${b}`);
    } else {
      if (b !== undefined) out.push(`-${b}`);
      if (a !== undefined) out.push(`+${a}`);
    }
  }
  return out.join('\n');
}

interface TextEdit {
  start: number;
  end: number;
  replacement: string;
}

function applyTextEdits(source: string, edits: TextEdit[]): string {
  const sorted = [...edits].sort((a, b) => b.start - a.start);
  let out = source;
  for (const e of sorted) {
    out = out.slice(0, e.start) + e.replacement + out.slice(e.end);
  }
  return out;
}

/**
 * Uses TypeScript Compiler API AST to rewrite module import/require specifiers
 * cleanly without touching unrelated comments, strings, or formatting.
 */
function rewritePackageImportsAst(
  filePath: string,
  sourceText: string,
  fromPackage: string,
  toPackage: string,
  opts?: { convertDefaultImportToNamed?: string },
): { updatedText: string; changed: boolean } {
  const sf = ts.createSourceFile(
    filePath,
    sourceText,
    ts.ScriptTarget.Latest,
    true,
  );
  const edits: TextEdit[] = [];

  const visit = (node: ts.Node) => {
    if (
      ts.isImportDeclaration(node) &&
      ts.isStringLiteral(node.moduleSpecifier)
    ) {
      const spec = node.moduleSpecifier.text;
      if (spec === fromPackage || spec.startsWith(`${fromPackage}/`)) {
        const suffix = spec.slice(fromPackage.length);
        const quote = sourceText[node.moduleSpecifier.getStart(sf)] ?? "'";
        edits.push({
          start: node.moduleSpecifier.getStart(sf),
          end: node.moduleSpecifier.getEnd(),
          replacement: `${quote}${toPackage}${suffix}${quote}`,
        });

        // Optional conversion e.g. `import faker from 'faker'` -> `import { faker } from '@faker-js/faker'`
        if (
          opts?.convertDefaultImportToNamed &&
          node.importClause?.name &&
          !node.importClause.namedBindings
        ) {
          const localName = node.importClause.name.text;
          const exported = opts.convertDefaultImportToNamed;
          const replacementClause =
            localName === exported
              ? `{ ${exported} }`
              : `{ ${exported} as ${localName} }`;
          edits.push({
            start: node.importClause.getStart(sf),
            end: node.importClause.getEnd(),
            replacement: replacementClause,
          });
        }
      }
    }

    if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === 'require' &&
      node.arguments.length >= 1 &&
      ts.isStringLiteral(node.arguments[0]!)
    ) {
      const arg = node.arguments[0]!;
      const spec = arg.text;
      if (spec === fromPackage || spec.startsWith(`${fromPackage}/`)) {
        const suffix = spec.slice(fromPackage.length);
        const quote = sourceText[arg.getStart(sf)] ?? "'";
        edits.push({
          start: arg.getStart(sf),
          end: arg.getEnd(),
          replacement: `${quote}${toPackage}${suffix}${quote}`,
        });
      }
    }

    ts.forEachChild(node, visit);
  };

  visit(sf);
  if (edits.length === 0) return { updatedText: sourceText, changed: false };
  return { updatedText: applyTextEdits(sourceText, edits), changed: true };
}

export function generateCodemodPlan(params: {
  projectRoot: string;
  packageName: string;
  targetPackageName: string;
  fromVersion: string | null;
  toVersion: string | null;
  usage: PackageUsageSummary | undefined;
}): MigrationRecommendationPlan | null {
  const { projectRoot, packageName, targetPackageName, fromVersion, toVersion, usage } =
    params;

  if (!usage || usage.locations.length === 0) {
    return null;
  }

  const uniqueFiles = [...new Set(usage.locations.map((l) => l.filePath))];
  const patches: CodeMigrationPatch[] = [];
  const sensitiveWarnings: string[] = [];

  const isReactDnd =
    packageName === 'react-beautiful-dnd' &&
    targetPackageName === '@hello-pangea/dnd';
  const isFaker =
    packageName === 'faker' && targetPackageName === '@faker-js/faker';
  const isNodeSass =
    packageName === 'node-sass' && targetPackageName === 'sass';
  const isMomentToDayjs =
    packageName === 'moment' && targetPackageName === 'dayjs';

  if (packageName !== targetPackageName && !isReactDnd && !isFaker && !isNodeSass && !isMomentToDayjs) {
    return null;
  }

  for (const filePath of uniqueFiles) {
    if (!fs.existsSync(filePath)) continue;
    if (!/\.[cm]?[jt]sx?$/.test(filePath)) continue;

    const relPath = path.relative(projectRoot, filePath).replace(/\\/g, '/');
    const beforeCode = safeReadText(projectRoot, filePath);

    let result: { updatedText: string; changed: boolean } = {
      updatedText: beforeCode,
      changed: false,
    };
    let explanation = '';
    let risk: CodeMigrationPatch['risk'] = 'Low';

    if (isReactDnd) {
      result = rewritePackageImportsAst(
        filePath,
        beforeCode,
        'react-beautiful-dnd',
        '@hello-pangea/dnd',
      );
      explanation =
        'Migrates react-beautiful-dnd imports to @hello-pangea/dnd while preserving DragDropContext, Droppable, and Draggable JSX props.';
      risk = 'Medium';
    } else if (isFaker) {
      result = rewritePackageImportsAst(
        filePath,
        beforeCode,
        'faker',
        '@faker-js/faker',
        { convertDefaultImportToNamed: 'faker' },
      );
      explanation =
        'Migrates deprecated faker package imports to named { faker } export from @faker-js/faker.';
      risk = 'Low';
    } else if (isNodeSass) {
      result = rewritePackageImportsAst(filePath, beforeCode, 'node-sass', 'sass');
      explanation = 'Replaces node-sass imports with official Dart Sass (sass).';
      risk = 'Low';
    } else if (isMomentToDayjs) {
      result = rewritePackageImportsAst(filePath, beforeCode, 'moment', 'dayjs');
      explanation =
        'Updates moment import specifier to dayjs. Review date mutability and plugin calls (e.g. .tz, .duration) manually.';
      risk = 'High';
    }

    if (!result.changed) continue;

    const sensitivity = detectSensitivityReasons(relPath, beforeCode);
    const requiresHumanApproval = risk !== 'Low' || sensitivity.length > 0;
    if (sensitivity.length > 0) {
      sensitiveWarnings.push(
        `${relPath}: touches ${sensitivity.join(', ')} — explicit human review required.`,
      );
    }

    patches.push({
      filePath,
      relativePath: relPath,
      beforeCode,
      afterCode: result.updatedText,
      unifiedDiff: createSimpleUnifiedDiff(relPath, beforeCode, result.updatedText),
      explanation,
      risk,
      requiresHumanApproval,
      approvalReasons: [
        ...(risk !== 'Low' ? [`${risk} migration risk adapter`] : []),
        ...sensitivity,
      ],
    });
  }

  return {
    packageName,
    targetPackageName,
    fromVersion,
    toVersion,
    currentImplementationSummary: `Uses ${packageName} (${usage.importedSymbols.join(', ') || 'module import'}) across ${usage.filesCount} file(s).`,
    newPackageApiSummary: `${targetPackageName}@${toVersion ?? 'latest'} API surface.`,
    breakingChanges: isReactDnd
      ? ['Verify React StrictMode behavior and any custom type imports from react-beautiful-dnd.']
      : isMomentToDayjs
        ? ['Day.js instances are immutable; chained mutations like d.add(1, "day") require assignment.']
        : [],
    patches,
    validationInstructions: [
      'Run TypeScript typecheck (tsc --noEmit)',
      'Run linter and unit/component tests',
      'Verify drag-and-drop / date behavior in integration tests',
    ],
    overallRisk: patches.some((p) => p.risk === 'High')
      ? 'High'
      : patches.some((p) => p.risk === 'Medium')
        ? 'Medium'
        : 'Low',
    requiresHumanApproval:
      patches.some((p) => p.requiresHumanApproval) || sensitiveWarnings.length > 0,
    sensitiveWarnings,
    source: 'adapter+ast',
  };
}
