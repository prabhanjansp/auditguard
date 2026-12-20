import path from 'node:path';
import {
  CONFIG_FILENAME,
  loadConfig,
  saveConfig,
  validateConfig,
} from '../../config/config-manager.js';

export function runConfigShow(cwd = process.cwd()): Record<string, unknown> {
  const { config, configPath, exists } = loadConfig(path.resolve(cwd));
  return {
    exists,
    configPath: configPath ?? path.join(path.resolve(cwd), CONFIG_FILENAME),
    config,
  };
}

export function runConfigValidate(cwd = process.cwd()): {
  valid: boolean;
  configPath: string | null;
} {
  const { configPath } = loadConfig(path.resolve(cwd));
  return { valid: true, configPath };
}

export function runConfigGet(keyPath: string, cwd = process.cwd()): unknown {
  const { config } = loadConfig(path.resolve(cwd));
  const parts = keyPath.split('.').filter(Boolean);
  let cursor: unknown = config;
  for (const part of parts) {
    if (!cursor || typeof cursor !== 'object' || !(part in cursor)) {
      return undefined;
    }
    cursor = (cursor as Record<string, unknown>)[part];
  }
  return cursor;
}

export function runConfigSet(
  keyPath: string,
  rawValue: string,
  cwd = process.cwd(),
): string {
  const resolved = path.resolve(cwd);
  const { config } = loadConfig(resolved);
  const clone = structuredClone(config) as Record<string, unknown>;
  const parts = keyPath.split('.').filter(Boolean);
  if (parts.length === 0) {
    throw new Error('Configuration key path cannot be empty.');
  }

  let parsedValue: unknown = rawValue;
  if (rawValue === 'true') parsedValue = true;
  else if (rawValue === 'false') parsedValue = false;
  else if (/^-?\d+(\.\d+)?$/.test(rawValue)) parsedValue = Number(rawValue);
  else if (rawValue.startsWith('[') || rawValue.startsWith('{')) {
    parsedValue = JSON.parse(rawValue);
  }

  let cursor: Record<string, unknown> = clone;
  for (let i = 0; i < parts.length - 1; i++) {
    const key = parts[i]!;
    if (!cursor[key] || typeof cursor[key] !== 'object') {
      cursor[key] = {};
    }
    cursor = cursor[key] as Record<string, unknown>;
  }
  cursor[parts[parts.length - 1]!] = parsedValue;

  const validated = validateConfig(clone);
  return saveConfig(resolved, validated);
}
