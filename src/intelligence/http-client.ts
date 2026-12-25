import fs from 'node:fs';

function readPackageVersion(): string {
  try {
    const pkgPath = new URL('../../package.json', import.meta.url);
    const parsed = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { version?: string };
    return parsed.version || '0.1.0';
  } catch {
    return '0.1.0';
  }
}

export type FetchLike = (
  input: string | URL,
  init?: RequestInit,
) => Promise<Response>;

export interface ResilientHttpOptions {
  timeoutMs?: number;
  maxRetries?: number;
  offline?: boolean;
  fetchImpl?: FetchLike;
  headers?: Record<string, string>;
}

const RETRYABLE_STATUS = new Set([408, 425, 429, 500, 502, 503, 504]);

export async function runWithConcurrency<T, R>(
  items: T[],
  concurrency: number,
  worker: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const limit = Math.max(1, concurrency);
  const results = new Array<R>(items.length);
  let nextIdx = 0;

  const runner = async (): Promise<void> => {
    while (nextIdx < items.length) {
      const idx = nextIdx++;
      results[idx] = await worker(items[idx]!, idx);
    }
  };

  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, () => runner()),
  );
  return results;
}

export class ResilientHttpClient {
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly offline: boolean;
  private readonly fetchImpl: FetchLike;
  private readonly defaultHeaders: Record<string, string>;

  constructor(options: ResilientHttpOptions = {}) {
    this.timeoutMs = options.timeoutMs ?? 10_000;
    this.maxRetries = options.maxRetries ?? 2;
    this.offline = options.offline ?? false;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.defaultHeaders = {
      'user-agent': `depguard-ai/${readPackageVersion()}`,
      accept: 'application/json',
      ...options.headers,
    };
  }

  public isOffline(): boolean {
    return this.offline;
  }

  public async getJson<T>(
    url: string,
    extraHeaders?: Record<string, string>,
  ): Promise<T | null> {
    if (this.offline) return null;
    return this.requestJson<T>(url, {
      method: 'GET',
      headers: { ...this.defaultHeaders, ...extraHeaders },
    });
  }

  public async postJson<T>(
    url: string,
    body: unknown,
    extraHeaders?: Record<string, string>,
  ): Promise<T | null> {
    if (this.offline) return null;
    return this.requestJson<T>(url, {
      method: 'POST',
      headers: {
        ...this.defaultHeaders,
        'content-type': 'application/json',
        ...extraHeaders,
      },
      body: JSON.stringify(body),
    });
  }

  private async requestJson<T>(
    url: string,
    init: RequestInit,
  ): Promise<T | null> {
    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);

      try {
        const res = await this.fetchImpl(url, {
          ...init,
          signal: controller.signal,
        });
        clearTimeout(timer);

        if (res.ok) {
          return (await res.json()) as T;
        }

        if (!RETRYABLE_STATUS.has(res.status) || attempt === this.maxRetries) {
          return null;
        }

        const retryAfter = res.headers.get('retry-after');
        const delayMs = retryAfter
          ? Math.min(Number.parseInt(retryAfter, 10) * 1000 || 500, 5000)
          : Math.min(250 * 2 ** attempt + Math.floor(Math.random() * 100), 4000);
        await new Promise((r) => setTimeout(r, delayMs));
      } catch {
        clearTimeout(timer);
        if (attempt === this.maxRetries) return null;
        const delayMs = 200 * 2 ** attempt;
        await new Promise((r) => setTimeout(r, delayMs));
      }
    }
    return null;
  }
}
