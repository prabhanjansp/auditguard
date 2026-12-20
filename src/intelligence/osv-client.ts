import type { DepGuardRepository } from '../storage/repositories.js';
import type { ResilientHttpClient } from './http-client.js';
import { sanitizeExternalText, sanitizeUrl } from '../security/sanitizer.js';

export interface OsvRawVulnerability {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  severity?: Array<{ type?: string; score?: string }>;
  affected?: Array<{
    package?: { name?: string; ecosystem?: string };
    ranges?: Array<{
      type?: string;
      events?: Array<{ introduced?: string; fixed?: string }>;
    }>;
  }>;
  references?: Array<{ type?: string; url?: string }>;
  database_specific?: { severity?: string };
}

export interface OsvQueryTarget {
  name: string;
  version: string;
}

export class OsvClient {
  private readonly http: ResilientHttpClient;
  private readonly repo?: DepGuardRepository;
  private readonly cacheTtlMinutes: number;

  constructor(
    http: ResilientHttpClient,
    repo?: DepGuardRepository,
    cacheTtlMinutes = 60,
  ) {
    this.http = http;
    this.repo = repo;
    this.cacheTtlMinutes = cacheTtlMinutes;
  }

  public async queryBatch(
    targets: OsvQueryTarget[],
  ): Promise<Map<string, OsvRawVulnerability[]>> {
    const out = new Map<string, OsvRawVulnerability[]>();
    if (targets.length === 0) return out;

    const uncached: OsvQueryTarget[] = [];
    for (const target of targets) {
      const key = `${target.name}@${target.version}`;
      const cacheKey = `osv:pkg:${key}`;
      const cached = this.repo?.getCachedIntel<OsvRawVulnerability[]>(
        cacheKey,
        this.http.isOffline(),
      );
      if (cached) {
        out.set(key, cached);
      } else {
        uncached.push(target);
      }
    }

    if (uncached.length === 0 || this.http.isOffline()) {
      return out;
    }

    // Batch query in chunks of 200
    for (let i = 0; i < uncached.length; i += 200) {
      const chunk = uncached.slice(i, i + 200);
      const batchResp = await this.http.postJson<{
        results?: Array<{ vulns?: Array<{ id: string }> }>;
      }>('https://api.osv.dev/v1/querybatch', {
        queries: chunk.map((t) => ({
          package: { name: t.name, ecosystem: 'npm' },
          version: t.version,
        })),
      });

      if (!batchResp?.results) continue;

      const vulnCache = new Map<string, OsvRawVulnerability | null>();
      for (let idx = 0; idx < chunk.length; idx++) {
        const target = chunk[idx]!;
        const key = `${target.name}@${target.version}`;
        const rawList = batchResp.results[idx]?.vulns ?? [];
        const fullVulns: OsvRawVulnerability[] = [];

        for (const stub of rawList) {
          if (!stub.id) continue;
          let detail = vulnCache.get(stub.id);
          if (detail === undefined) {
            const vCacheKey = `osv:vuln:${stub.id}`;
            detail =
              this.repo?.getCachedIntel<OsvRawVulnerability>(
                vCacheKey,
                this.http.isOffline(),
              ) ?? null;
            if (!detail) {
              detail = await this.http.getJson<OsvRawVulnerability>(
                `https://api.osv.dev/v1/vulns/${encodeURIComponent(stub.id)}`,
              );
              if (detail) {
                this.repo?.setCachedIntel(
                  vCacheKey,
                  'osv-vuln',
                  detail,
                  this.cacheTtlMinutes * 6,
                );
              }
            }
            vulnCache.set(stub.id, detail);
          }

          if (detail) {
            fullVulns.push({
              ...detail,
              summary: sanitizeExternalText(detail.summary ?? '', 300),
              details: sanitizeExternalText(detail.details ?? '', 1000),
              references: (detail.references ?? []).map((r) => ({
                type: r.type,
                url: sanitizeUrl(r.url) ?? undefined,
              })),
            });
          }
        }

        out.set(key, fullVulns);
        this.repo?.setCachedIntel(
          `osv:pkg:${key}`,
          'osv-batch',
          fullVulns,
          this.cacheTtlMinutes,
        );
      }
    }

    return out;
  }
}
