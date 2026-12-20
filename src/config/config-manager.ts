import fs from 'node:fs';
import path from 'node:path';
import { DepGuardConfigSchema, type DepGuardConfig } from '../types/config.js';
import { safeReadText, safeWriteText } from '../security/path-guard.js';

export const CONFIG_FILENAME = '.depguardrc.json';

export class ConfigValidationError extends Error {
  public readonly issues: string[];

  constructor(message: string, issues: string[] = []) {
    super(message);
    this.name = 'ConfigValidationError';
    this.issues = issues;
  }
}

export function getDefaultConfig(): DepGuardConfig {
  return DepGuardConfigSchema.parse({});
}

export function validateConfig(raw: unknown): DepGuardConfig {
  const result = DepGuardConfigSchema.safeParse(raw);
  if (!result.success) {
    const issues = result.error.issues.map(
      (issue) => `${issue.path.join('.') || '<root>'}: ${issue.message}`,
    );
    throw new ConfigValidationError(
      `Invalid ${CONFIG_FILENAME} configuration:\n- ${issues.join('\n- ')}`,
      issues,
    );
  }
  return result.data;
}

export function loadConfig(
  projectRoot: string,
  overrides?: Partial<DepGuardConfig>,
): { config: DepGuardConfig; configPath: string | null; exists: boolean } {
  const candidate = path.join(projectRoot, CONFIG_FILENAME);
  let fileConfig: Record<string, unknown> = {};
  let exists = false;

  if (fs.existsSync(candidate)) {
    exists = true;
    const rawText = safeReadText(projectRoot, candidate);
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch (err) {
      throw new ConfigValidationError(
        `Failed to parse ${CONFIG_FILENAME} as JSON: ${(err as Error).message}`,
      );
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new ConfigValidationError(`${CONFIG_FILENAME} must contain a JSON object.`);
    }
    fileConfig = parsed as Record<string, unknown>;
  }

  const merged = deepMerge(fileConfig, overrides ?? {});
  const config = validateConfig(merged);
  return {
    config,
    configPath: exists ? candidate : null,
    exists,
  };
}

export function saveConfig(projectRoot: string, config: DepGuardConfig): string {
  const validated = validateConfig(config);
  const target = path.join(projectRoot, CONFIG_FILENAME);
  return safeWriteText(projectRoot, target, `${JSON.stringify(validated, null, 2)}\n`);
}

function deepMerge(
  base: Record<string, unknown>,
  override: Record<string, unknown>,
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...base };
  for (const [key, val] of Object.entries(override)) {
    if (val === undefined) continue;
    const existing = out[key];
    if (
      val &&
      typeof val === 'object' &&
      !Array.isArray(val) &&
      existing &&
      typeof existing === 'object' &&
      !Array.isArray(existing)
    ) {
      out[key] = deepMerge(
        existing as Record<string, unknown>,
        val as Record<string, unknown>,
      );
    } else {
      out[key] = val;
    }
  }
  return out;
}
