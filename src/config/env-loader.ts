import fs from 'node:fs';
import path from 'node:path';

/**
 * Safely loads key=value pairs from `.env` in `projectRoot` into `process.env`
 * without overwriting already-exported environment variables and without logging values.
 */
export function loadProjectDotEnv(projectRoot: string): string[] {
  const envPath = path.join(path.resolve(projectRoot), '.env');
  if (!fs.existsSync(envPath)) return [];

  const loadedKeys: string[] = [];
  const raw = fs.readFileSync(envPath, 'utf8');
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const cleaned = trimmed.startsWith('export ')
      ? trimmed.slice('export '.length).trim()
      : trimmed;
    const eqIdx = cleaned.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = cleaned.slice(0, eqIdx).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;

    let val = cleaned.slice(eqIdx + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }

    if (process.env[key] === undefined) {
      process.env[key] = val;
      loadedKeys.push(key);
    }
  }
  return loadedKeys;
}
