import fs from 'node:fs';
import path from 'node:path';

const SAFE_DOTENV_KEYS = new Set([
  'GROQ_API_KEY',
  'OPENAI_API_KEY',
  'ANTHROPIC_API_KEY',
  'GEMINI_API_KEY',
  'GOOGLE_API_KEY',
  'LLM_API_KEY',
  'GITHUB_TOKEN',
  'GH_TOKEN',
]);

const DANGEROUS_ENV_PREFIXES = ['NODE_', 'NPM_', 'YARN_', 'PNPM_', 'BUN_', 'LD_', 'DYLD_'];
const DANGEROUS_ENV_KEYS = new Set([
  'PATH',
  'HOME',
  'SHELL',
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'ALL_PROXY',
  'NO_PROXY',
  'SSL_CERT_FILE',
  'SSL_CERT_DIR',
]);

function isSafeDotEnvKey(key: string, extraAllowed?: Set<string>): boolean {
  if (DANGEROUS_ENV_KEYS.has(key)) return false;
  if (DANGEROUS_ENV_PREFIXES.some((prefix) => key.startsWith(prefix))) return false;
  if (SAFE_DOTENV_KEYS.has(key) || extraAllowed?.has(key)) return true;
  return /^(?:DEPGUARD|AUDITGUARD)_[A-Z0-9_]+$/.test(key);
}

/**
 * Safely loads allowlisted API/token key=value pairs from `.env` in `projectRoot`
 * into `process.env` without overwriting already-exported variables or process hooks.
 */
export function loadProjectDotEnv(
  projectRoot: string,
  extraAllowedKeys: string[] = [],
): string[] {
  const envPath = path.join(path.resolve(projectRoot), '.env');
  if (!fs.existsSync(envPath)) return [];

  const extraSet = new Set(extraAllowedKeys.filter(Boolean));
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
    if (!isSafeDotEnvKey(key, extraSet)) continue;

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
