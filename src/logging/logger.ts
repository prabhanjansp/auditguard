const SECRET_PATTERNS: Array<[RegExp, string]> = [
  [/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDACTED]'],
  [/Basic\s+[A-Za-z0-9+/=]+/gi, 'Basic [REDACTED]'],
  [/\bghp_[A-Za-z0-9]{20,}\b/g, 'ghp_[REDACTED]'],
  [/\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, 'github_pat_[REDACTED]'],
  [/\bnpm_[A-Za-z0-9]{20,}\b/g, 'npm_[REDACTED]'],
  [/\bgsk_[A-Za-z0-9_-]{16,}\b/g, 'gsk_[REDACTED]'],
  [/\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}\b/g, 'sk-[REDACTED]'],
  [/\bAIza[0-9A-Za-z_-]{20,}\b/g, 'AIza[REDACTED]'],
  [/(https?:\/\/)([^:@/\s]+):([^@/\s]+)@/gi, '$1[REDACTED]:[REDACTED]@'],
  [/(_authToken\s*=\s*)([^\s]+)/gi, '$1[REDACTED]'],
];

/**
 * Redacts credentials, tokens, and authorization headers from arbitrary text.
 */
export function redactSecrets(input: string): string {
  let output = input;
  for (const [pattern, replacement] of SECRET_PATTERNS) {
    output = output.replace(pattern, replacement);
  }
  return output;
}

export function sanitizeMeta(value: unknown): unknown {
  if (typeof value === 'string') {
    return redactSecrets(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeMeta(item));
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      if (/token|secret|password|apikey|api_key|authorization/i.test(k)) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = sanitizeMeta(v);
      }
    }
    return out;
  }
  return value;
}

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

export interface LogEntry {
  timestamp: string;
  level: LogLevel;
  message: string;
  context?: unknown;
}

export class Logger {
  private readonly jsonMode: boolean;
  private readonly minLevel: LogLevel;
  private readonly silent: boolean;
  private readonly entries: LogEntry[] = [];

  private static readonly LEVEL_WEIGHT: Record<LogLevel, number> = {
    debug: 0,
    info: 1,
    warn: 2,
    error: 3,
  };

  constructor(opts?: { json?: boolean; level?: LogLevel; silent?: boolean }) {
    this.jsonMode = opts?.json ?? false;
    this.minLevel = opts?.level ?? 'info';
    this.silent = opts?.silent ?? false;
  }

  public debug(message: string, context?: unknown): void {
    this.log('debug', message, context);
  }

  public info(message: string, context?: unknown): void {
    this.log('info', message, context);
  }

  public warn(message: string, context?: unknown): void {
    this.log('warn', message, context);
  }

  public error(message: string, context?: unknown): void {
    this.log('error', message, context);
  }

  public getEntries(): ReadonlyArray<LogEntry> {
    return this.entries;
  }

  private log(level: LogLevel, message: string, context?: unknown): void {
    const cleanMsg = redactSecrets(message);
    const cleanCtx = context !== undefined ? sanitizeMeta(context) : undefined;
    const entry: LogEntry = {
      timestamp: new Date().toISOString(),
      level,
      message: cleanMsg,
      ...(cleanCtx !== undefined ? { context: cleanCtx } : {}),
    };
    this.entries.push(entry);

    if (
      this.silent ||
      Logger.LEVEL_WEIGHT[level] < Logger.LEVEL_WEIGHT[this.minLevel]
    ) {
      return;
    }

    const writer = level === 'error' || level === 'warn' ? console.error : console.log;
    if (this.jsonMode) {
      writer(JSON.stringify(entry));
      return;
    }
    const prefix = `[depguard:${level}]`;
    if (cleanCtx !== undefined) {
      writer(`${prefix} ${cleanMsg}`, cleanCtx);
    } else {
      writer(`${prefix} ${cleanMsg}`);
    }
  }
}
