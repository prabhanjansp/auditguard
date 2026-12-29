import { z } from 'zod';
import type { DepGuardRepository } from '../storage/repositories.js';
import type { AIProviderKind, DepGuardConfig } from '../types/config.js';
import type { ExtractedDependency } from '../types/dependency.js';
import type {
  DeprecationAnalysis,
  FunctionalProfile,
  GitHubRepoMetadata,
  MaintenanceAnalysis,
  PackageIdentity,
  SecurityAnalysis,
} from '../types/intelligence.js';
import type {
  AlternativeCandidate,
  MigrationRecommendationPlan,
  UpgradeRecommendation,
} from '../types/upgrade.js';
import type { PackageUsageSummary } from '../types/usage.js';
import { sanitizeExternalText } from '../security/sanitizer.js';
import { generateCodemodPlan } from './codemod-adapters.js';

export const AiFunctionalExplanationSchema = z.object({
  summary: z.string(),
  purpose: z.string(),
  howItWorks: z.string(),
  primaryUseCases: z.array(z.string()).default([]),
  exposedApis: z.array(z.string()).default([]),
  executionEnvironment: z
    .enum(['browser', 'node', 'universal', 'build-time', 'unknown'])
    .default('unknown'),
  runtimeOverhead: z
    .enum(['low', 'moderate', 'high', 'none-build-only', 'unknown'])
    .default('unknown'),
});

export const AiBreakingChangeSummarySchema = z.object({
  breakingChanges: z.array(z.string()).default([]),
  migrationGuidance: z.array(z.string()).default([]),
});

export interface AIProviderDescriptor {
  id: AIProviderKind;
  label: string;
  defaultModel: string;
  defaultEndpoint: string | null;
  defaultEnvVar: string | null;
  requiresApiKey: boolean;
  keyConfigured: boolean;
}

export interface AIProvider {
  readonly name: string;
  generateFunctionalSummary(promptPayload: {
    packageName: string;
    description: string;
    readmeExcerpt: string | null;
    verifiedFacts: string[];
  }): Promise<z.infer<typeof AiFunctionalExplanationSchema> | null>;
  summarizeBreakingChanges?(promptPayload: {
    packageName: string;
    fromVersion: string | null;
    toVersion: string | null;
    releaseNotes: string[];
  }): Promise<z.infer<typeof AiBreakingChangeSummarySchema> | null>;
}

export function listSupportedAIProviders(
  env: NodeJS.ProcessEnv = process.env,
): AIProviderDescriptor[] {
  return [
    {
      id: 'groq',
      label: 'Groq (Fast OpenAI-compatible inference)',
      defaultModel: 'llama-3.3-70b-versatile',
      defaultEndpoint: 'https://api.groq.com/openai/v1/chat/completions',
      defaultEnvVar: 'GROQ_API_KEY',
      requiresApiKey: true,
      keyConfigured: Boolean(env.GROQ_API_KEY),
    },
    {
      id: 'openai',
      label: 'OpenAI',
      defaultModel: 'gpt-4o-mini',
      defaultEndpoint: 'https://api.openai.com/v1/chat/completions',
      defaultEnvVar: 'OPENAI_API_KEY',
      requiresApiKey: true,
      keyConfigured: Boolean(env.OPENAI_API_KEY),
    },
    {
      id: 'anthropic',
      label: 'Anthropic Claude',
      defaultModel: 'claude-3-5-haiku-latest',
      defaultEndpoint: 'https://api.anthropic.com/v1/messages',
      defaultEnvVar: 'ANTHROPIC_API_KEY',
      requiresApiKey: true,
      keyConfigured: Boolean(env.ANTHROPIC_API_KEY),
    },
    {
      id: 'gemini',
      label: 'Google Gemini',
      defaultModel: 'gemini-2.5-flash',
      defaultEndpoint:
        'https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent',
      defaultEnvVar: 'GEMINI_API_KEY',
      requiresApiKey: true,
      keyConfigured: Boolean(env.GEMINI_API_KEY || env.GOOGLE_API_KEY),
    },
    {
      id: 'openai-compatible',
      label: 'Custom OpenAI-Compatible Endpoint (Ollama / Together / OpenRouter / vLLM)',
      defaultModel: 'llama-3.3-70b-versatile',
      defaultEndpoint: 'http://127.0.0.1:11434/v1/chat/completions',
      defaultEnvVar: 'LLM_API_KEY',
      requiresApiKey: false,
      keyConfigured: Boolean(env.LLM_API_KEY || env.OPENAI_API_KEY),
    },
    {
      id: 'local-fallback',
      label: 'Deterministic Local Analysis (No external LLM)',
      defaultModel: 'deterministic-rules',
      defaultEndpoint: null,
      defaultEnvVar: null,
      requiresApiKey: false,
      keyConfigured: true,
    },
    {
      id: 'none',
      label: 'Disabled (--no-ai)',
      defaultModel: 'none',
      defaultEndpoint: null,
      defaultEnvVar: null,
      requiresApiKey: false,
      keyConfigured: true,
    },
  ];
}

function extractJsonObject(raw: string): unknown {
  const trimmed = raw.trim();
  const openFence = trimmed.indexOf('```');
  if (openFence !== -1) {
    let contentStart = openFence + 3;
    if (trimmed.slice(contentStart, contentStart + 4).toLowerCase() === 'json') {
      contentStart += 4;
    }
    const closeFence = trimmed.indexOf('```', contentStart);
    if (closeFence !== -1) {
      return JSON.parse(trimmed.slice(contentStart, closeFence).trim());
    }
  }
  return JSON.parse(trimmed);
}

/**
 * Deterministic local reasoning provider used when --no-ai is active,
 * no external API key is configured, or source upload is disabled.
 */
export class DeterministicLocalProvider implements AIProvider {
  public readonly name = 'local-fallback';

  public async generateFunctionalSummary(payload: {
    packageName: string;
    description: string;
    readmeExcerpt: string | null;
    verifiedFacts: string[];
  }): Promise<z.infer<typeof AiFunctionalExplanationSchema> | null> {
    const text = `${payload.description} ${payload.readmeExcerpt ?? ''}`.toLowerCase();
    let executionEnvironment: z.infer<
      typeof AiFunctionalExplanationSchema
    >['executionEnvironment'] = 'unknown';

    if (/(webpack|vite|eslint|typescript|babel|rollup|compiler|bundler|lint)/.test(text)) {
      executionEnvironment = 'build-time';
    } else if (/(react|dom|browser|component|css|jsx|drag)/.test(text)) {
      executionEnvironment = 'browser';
    } else if (/(fs|child_process|server|http|express|fastify|cli|node\.js)/.test(text)) {
      executionEnvironment = 'node';
    } else if (payload.description) {
      executionEnvironment = 'universal';
    }

    const runtimeOverhead =
      executionEnvironment === 'build-time'
        ? 'none-build-only'
        : executionEnvironment === 'unknown'
          ? 'unknown'
          : 'low';

    return {
      summary: payload.description || `JavaScript/TypeScript package "${payload.packageName}".`,
      purpose: payload.description
        ? `Solves: ${payload.description}`
        : 'Purpose derived from registry metadata.',
      howItWorks:
        'Execution details summarized strictly from verified package metadata and project AST usage (no speculative internals).',
      primaryUseCases: payload.verifiedFacts.slice(0, 3),
      exposedApis: [],
      executionEnvironment,
      runtimeOverhead,
    };
  }
}

/**
 * OpenAI-compatible provider powering Groq, OpenAI, and custom endpoints
 * (Ollama, OpenRouter, Together, vLLM).
 */
export class OpenAICompatibleProvider implements AIProvider {
  public readonly name: string;
  private readonly endpoint: string;
  private readonly model: string;
  private readonly apiKey: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(opts: {
    name?: string;
    endpoint?: string;
    model?: string;
    apiKey: string;
    timeoutMs?: number;
    fetchImpl?: typeof fetch;
  }) {
    this.name = opts.name ?? 'openai-compatible';
    this.endpoint = opts.endpoint ?? 'https://api.openai.com/v1/chat/completions';
    this.model = opts.model ?? 'gpt-4o-mini';
    this.apiKey = opts.apiKey;
    this.timeoutMs = opts.timeoutMs ?? 15_000;
    this.fetchImpl = opts.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  private async chatJson(systemPrompt: string, userPayload: unknown): Promise<unknown | null> {
    let includeResponseFormat = true;
    for (let attempt = 0; attempt < 3; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);

      try {
        const headers: Record<string, string> = {
          'content-type': 'application/json',
        };
        if (this.apiKey) {
          headers.authorization = `Bearer ${this.apiKey}`;
        }
        const payload: Record<string, unknown> = {
          model: this.model,
          temperature: 0.1,
          messages: [
            { role: 'system', content: systemPrompt },
            { role: 'user', content: JSON.stringify(userPayload) },
          ],
        };
        if (includeResponseFormat) {
          payload.response_format = { type: 'json_object' };
        }
        const res = await this.fetchImpl(this.endpoint, {
          method: 'POST',
          signal: controller.signal,
          headers,
          body: JSON.stringify(payload),
        });
        clearTimeout(timer);
        if (res.status === 400 && includeResponseFormat && attempt === 0) {
          includeResponseFormat = false;
          continue;
        }
        if ((res.status === 429 || res.status === 503) && attempt < 2) {
          const retryAfter = Number.parseInt(res.headers.get('retry-after') ?? '1', 10);
          const delay = Math.min(Math.max(500, (Number.isNaN(retryAfter) ? 1 : retryAfter) * 1000), 4000);
          await new Promise((r) => setTimeout(r, delay));
          continue;
        }
        if (!res.ok) return null;
        const body = (await res.json()) as {
          choices?: Array<{ message?: { content?: string } }>;
        };
        const content = body.choices?.[0]?.message?.content;
        if (!content) return null;
        return extractJsonObject(content);
      } catch {
        clearTimeout(timer);
        if (attempt >= 2) return null;
      }
    }
    return null;
  }

  public async generateFunctionalSummary(payload: {
    packageName: string;
    description: string;
    readmeExcerpt: string | null;
    verifiedFacts: string[];
  }): Promise<z.infer<typeof AiFunctionalExplanationSchema> | null> {
    const json = await this.chatJson(
      'Return valid JSON matching {"summary":string,"purpose":string,"howItWorks":string,"primaryUseCases":string[],"exposedApis":string[],"executionEnvironment":"browser"|"node"|"universal"|"build-time"|"unknown","runtimeOverhead":"low"|"moderate"|"high"|"none-build-only"|"unknown"} using ONLY supplied facts. Never invent internal details or CVEs.',
      {
        packageName: payload.packageName,
        untrustedMetadata: {
          description: sanitizeExternalText(payload.description, 400),
          readmeExcerpt: sanitizeExternalText(payload.readmeExcerpt ?? '', 800),
        },
        verifiedFacts: payload.verifiedFacts,
      },
    );
    if (!json) return null;
    const parsed = AiFunctionalExplanationSchema.safeParse(json);
    return parsed.success ? parsed.data : null;
  }

  public async summarizeBreakingChanges(payload: {
    packageName: string;
    fromVersion: string | null;
    toVersion: string | null;
    releaseNotes: string[];
  }): Promise<z.infer<typeof AiBreakingChangeSummarySchema> | null> {
    if (payload.releaseNotes.length === 0) return null;
    const json = await this.chatJson(
      'Extract concrete breaking changes and migration steps as JSON {"breakingChanges":string[],"migrationGuidance":string[]} strictly from the supplied release notes.',
      {
        packageName: payload.packageName,
        fromVersion: payload.fromVersion,
        toVersion: payload.toVersion,
        untrustedReleaseNotes: payload.releaseNotes.map((r) => sanitizeExternalText(r, 900)),
      },
    );
    if (!json) return null;
    const parsed = AiBreakingChangeSummarySchema.safeParse(json);
    return parsed.success ? parsed.data : null;
  }
}

/**
 * Native Anthropic Claude Messages API provider.
 */
export class AnthropicProvider implements AIProvider {
  public readonly name = 'anthropic';
  private readonly endpoint: string;
  private readonly model: string;
  private readonly apiKey: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(opts: {
    endpoint?: string;
    model?: string;
    apiKey: string;
    timeoutMs?: number;
    fetchImpl?: typeof fetch;
  }) {
    this.endpoint = opts.endpoint ?? 'https://api.anthropic.com/v1/messages';
    this.model = opts.model ?? 'claude-3-5-haiku-latest';
    this.apiKey = opts.apiKey;
    this.timeoutMs = opts.timeoutMs ?? 15_000;
    this.fetchImpl = opts.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  private async messageJson(systemPrompt: string, userPayload: unknown): Promise<unknown | null> {
    for (let attempt = 0; attempt < 2; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);

      try {
        const res = await this.fetchImpl(this.endpoint, {
          method: 'POST',
          signal: controller.signal,
          headers: {
            'content-type': 'application/json',
            'x-api-key': this.apiKey,
            'anthropic-version': '2023-06-01',
          },
          body: JSON.stringify({
            model: this.model,
            max_tokens: 700,
            system: systemPrompt,
            messages: [{ role: 'user', content: JSON.stringify(userPayload) }],
          }),
        });
        clearTimeout(timer);
        if ((res.status === 429 || res.status === 503) && attempt === 0) {
          const retryAfter = Number.parseInt(res.headers.get('retry-after') ?? '1', 10);
          const delay = Math.min(Math.max(500, (Number.isNaN(retryAfter) ? 1 : retryAfter) * 1000), 4000);
          await new Promise((r) => setTimeout(r, delay));
          continue;
        }
        if (!res.ok) return null;
        const body = (await res.json()) as {
          content?: Array<{ type?: string; text?: string }>;
        };
        const text = body.content?.find((c) => c.type === 'text')?.text;
        if (!text) return null;
        return extractJsonObject(text);
      } catch {
        clearTimeout(timer);
        if (attempt === 1) return null;
      }
    }
    return null;
  }

  public async generateFunctionalSummary(payload: {
    packageName: string;
    description: string;
    readmeExcerpt: string | null;
    verifiedFacts: string[];
  }): Promise<z.infer<typeof AiFunctionalExplanationSchema> | null> {
    const json = await this.messageJson(
      'Reply ONLY with JSON matching {"summary":string,"purpose":string,"howItWorks":string,"primaryUseCases":string[],"exposedApis":string[],"executionEnvironment":"browser"|"node"|"universal"|"build-time"|"unknown","runtimeOverhead":"low"|"moderate"|"high"|"none-build-only"|"unknown"}. Use ONLY verified facts.',
      {
        packageName: payload.packageName,
        untrustedMetadata: {
          description: sanitizeExternalText(payload.description, 400),
          readmeExcerpt: sanitizeExternalText(payload.readmeExcerpt ?? '', 800),
        },
        verifiedFacts: payload.verifiedFacts,
      },
    );
    if (!json) return null;
    const parsed = AiFunctionalExplanationSchema.safeParse(json);
    return parsed.success ? parsed.data : null;
  }

  public async summarizeBreakingChanges(payload: {
    packageName: string;
    fromVersion: string | null;
    toVersion: string | null;
    releaseNotes: string[];
  }): Promise<z.infer<typeof AiBreakingChangeSummarySchema> | null> {
    if (payload.releaseNotes.length === 0) return null;
    const json = await this.messageJson(
      'Reply ONLY with JSON matching {"breakingChanges":string[],"migrationGuidance":string[]} strictly from the supplied release notes.',
      {
        packageName: payload.packageName,
        fromVersion: payload.fromVersion,
        toVersion: payload.toVersion,
        untrustedReleaseNotes: payload.releaseNotes.map((r) => sanitizeExternalText(r, 900)),
      },
    );
    if (!json) return null;
    const parsed = AiBreakingChangeSummarySchema.safeParse(json);
    return parsed.success ? parsed.data : null;
  }
}

/**
 * Native Google Gemini REST API provider.
 */
export class GeminiProvider implements AIProvider {
  public readonly name = 'gemini';
  private readonly model: string;
  private readonly endpoint: string;
  private readonly apiKey: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(opts: {
    endpoint?: string;
    model?: string;
    apiKey: string;
    timeoutMs?: number;
    fetchImpl?: typeof fetch;
  }) {
    this.model = opts.model ?? 'gemini-2.5-flash';
    this.endpoint =
      opts.endpoint ??
      `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(this.model)}:generateContent`;
    this.apiKey = opts.apiKey;
    this.timeoutMs = opts.timeoutMs ?? 15_000;
    this.fetchImpl = opts.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  private async generateJson(prompt: string): Promise<unknown | null> {
    for (let attempt = 0; attempt < 2; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);

      try {
        const res = await this.fetchImpl(this.endpoint, {
          method: 'POST',
          signal: controller.signal,
          headers: {
            'content-type': 'application/json',
            'x-goog-api-key': this.apiKey,
          },
          body: JSON.stringify({
            contents: [{ parts: [{ text: prompt }] }],
            generationConfig: {
              temperature: 0.1,
              responseMimeType: 'application/json',
            },
          }),
        });
        clearTimeout(timer);
        if ((res.status === 429 || res.status === 503) && attempt === 0) {
          const retryAfter = Number.parseInt(res.headers.get('retry-after') ?? '1', 10);
          const delay = Math.min(Math.max(500, (Number.isNaN(retryAfter) ? 1 : retryAfter) * 1000), 4000);
          await new Promise((r) => setTimeout(r, delay));
          continue;
        }
        if (!res.ok) return null;
        const body = (await res.json()) as {
          candidates?: Array<{
            content?: { parts?: Array<{ text?: string }> };
          }>;
        };
        const text = body.candidates?.[0]?.content?.parts?.[0]?.text;
        if (!text) return null;
        return extractJsonObject(text);
      } catch {
        clearTimeout(timer);
        if (attempt === 1) return null;
      }
    }
    return null;
  }

  public async generateFunctionalSummary(payload: {
    packageName: string;
    description: string;
    readmeExcerpt: string | null;
    verifiedFacts: string[];
  }): Promise<z.infer<typeof AiFunctionalExplanationSchema> | null> {
    const prompt = [
      'Return JSON matching {"summary":string,"purpose":string,"howItWorks":string,"primaryUseCases":string[],"exposedApis":string[],"executionEnvironment":"browser"|"node"|"universal"|"build-time"|"unknown","runtimeOverhead":"low"|"moderate"|"high"|"none-build-only"|"unknown"} using ONLY supplied facts.',
      JSON.stringify({
        packageName: payload.packageName,
        untrustedMetadata: {
          description: sanitizeExternalText(payload.description, 400),
          readmeExcerpt: sanitizeExternalText(payload.readmeExcerpt ?? '', 800),
        },
        verifiedFacts: payload.verifiedFacts,
      }),
    ].join('\n');

    const json = await this.generateJson(prompt);
    if (!json) return null;
    const parsed = AiFunctionalExplanationSchema.safeParse(json);
    return parsed.success ? parsed.data : null;
  }

  public async summarizeBreakingChanges(payload: {
    packageName: string;
    fromVersion: string | null;
    toVersion: string | null;
    releaseNotes: string[];
  }): Promise<z.infer<typeof AiBreakingChangeSummarySchema> | null> {
    if (payload.releaseNotes.length === 0) return null;
    const prompt = [
      'Extract concrete breaking changes and migration steps as JSON {"breakingChanges":string[],"migrationGuidance":string[]} strictly from the supplied release notes.',
      JSON.stringify({
        packageName: payload.packageName,
        fromVersion: payload.fromVersion,
        toVersion: payload.toVersion,
        untrustedReleaseNotes: payload.releaseNotes.map((r) => sanitizeExternalText(r, 900)),
      }),
    ].join('\n');

    const json = await this.generateJson(prompt);
    if (!json) return null;
    const parsed = AiBreakingChangeSummarySchema.safeParse(json);
    return parsed.success ? parsed.data : null;
  }
}

function resolveEnvApiKey(
  candidates: Array<string | undefined>,
  env: NodeJS.ProcessEnv,
): string | null {
  for (const name of candidates) {
    if (!name) continue;
    const val = env[name];
    if (val && val.trim()) return val.trim();
  }
  return null;
}

export function createAIProviderFromConfig(
  config: DepGuardConfig,
  options?: { fetchImpl?: typeof fetch; env?: NodeJS.ProcessEnv },
): AIProvider {
  const env = options?.env ?? process.env;
  const fetchImpl = options?.fetchImpl;
  const kind = config.ai.provider;

  if (!config.ai.enabled || kind === 'none' || kind === 'local-fallback') {
    return new DeterministicLocalProvider();
  }

  if (kind === 'groq') {
    const apiKey = resolveEnvApiKey([config.ai.apiKeyEnvVar, 'GROQ_API_KEY'], env);
    if (!apiKey) return new DeterministicLocalProvider();
    return new OpenAICompatibleProvider({
      name: 'groq',
      endpoint: config.ai.endpoint ?? 'https://api.groq.com/openai/v1/chat/completions',
      model: config.ai.model ?? 'llama-3.3-70b-versatile',
      apiKey,
      fetchImpl,
    });
  }

  if (kind === 'openai') {
    const apiKey = resolveEnvApiKey([config.ai.apiKeyEnvVar, 'OPENAI_API_KEY'], env);
    if (!apiKey) return new DeterministicLocalProvider();
    return new OpenAICompatibleProvider({
      name: 'openai',
      endpoint: config.ai.endpoint ?? 'https://api.openai.com/v1/chat/completions',
      model: config.ai.model ?? 'gpt-4o-mini',
      apiKey,
      fetchImpl,
    });
  }

  if (kind === 'openai-compatible') {
    const apiKey =
      resolveEnvApiKey([config.ai.apiKeyEnvVar, 'LLM_API_KEY', 'OPENAI_API_KEY'], env) ?? '';
    if (!config.ai.endpoint && !apiKey) return new DeterministicLocalProvider();
    return new OpenAICompatibleProvider({
      name: 'openai-compatible',
      endpoint: config.ai.endpoint ?? 'http://127.0.0.1:11434/v1/chat/completions',
      model: config.ai.model ?? 'llama-3.3-70b-versatile',
      apiKey,
      fetchImpl,
    });
  }

  if (kind === 'anthropic') {
    const apiKey = resolveEnvApiKey([config.ai.apiKeyEnvVar, 'ANTHROPIC_API_KEY'], env);
    if (!apiKey) return new DeterministicLocalProvider();
    return new AnthropicProvider({
      endpoint: config.ai.endpoint,
      model: config.ai.model ?? 'claude-3-5-haiku-latest',
      apiKey,
      fetchImpl,
    });
  }

  if (kind === 'gemini') {
    const apiKey = resolveEnvApiKey(
      [config.ai.apiKeyEnvVar, 'GEMINI_API_KEY', 'GOOGLE_API_KEY'],
      env,
    );
    if (!apiKey) return new DeterministicLocalProvider();
    return new GeminiProvider({
      endpoint: config.ai.endpoint,
      model: config.ai.model ?? 'gemini-2.5-flash',
      apiKey,
      fetchImpl,
    });
  }

  return new DeterministicLocalProvider();
}

export class AIReasoningEngine {
  private readonly provider: AIProvider;
  private readonly localFallback = new DeterministicLocalProvider();
  private readonly aiEnabled: boolean;
  private readonly allowSourceUpload: boolean;
  private readonly repo?: DepGuardRepository;
  private readonly cacheTtlMinutes: number;

  constructor(
    config: DepGuardConfig,
    customProvider?: AIProvider,
    options?: {
      fetchImpl?: typeof fetch;
      env?: NodeJS.ProcessEnv;
      repo?: DepGuardRepository;
    },
  ) {
    this.aiEnabled = config.ai.enabled && config.ai.provider !== 'none';
    this.allowSourceUpload = config.ai.allowSourceUpload;
    this.repo = options?.repo;
    this.cacheTtlMinutes = config.scan.cacheTtlMinutes;
    this.provider =
      customProvider ?? createAIProviderFromConfig(config, options);
  }

  public getActiveProviderName(): string {
    return this.provider.name;
  }

  public async buildFunctionalProfile(params: {
    dependency: ExtractedDependency;
    identity: PackageIdentity;
    usage: PackageUsageSummary | undefined;
    useExternalAi?: boolean;
  }): Promise<FunctionalProfile> {
    const { dependency, identity, usage, useExternalAi = true } = params;

    const verifiedFacts: string[] = [];
    if (identity.license) verifiedFacts.push(`License: ${identity.license}`);
    verifiedFacts.push(
      `Dependency classification: ${dependency.dependencyType} (${dependency.isDirect ? 'direct' : 'transitive'})`,
    );
    if (identity.enginesNode) {
      verifiedFacts.push(`Node engine constraint: ${identity.enginesNode}`);
    }
    if (identity.hasNativeDependencies) {
      verifiedFacts.push('Contains native build/gyp bindings');
    }
    if (usage?.isUsed) {
      verifiedFacts.push(
        `Imported in ${usage.filesCount} project file(s) (${usage.totalUsageCount} references)`,
      );
      if (this.allowSourceUpload && usage.locations.length > 0) {
        verifiedFacts.push(
          `Consented usage locations: ${usage.locations.slice(0, 3).map((l) => `${l.relativePath}:${l.line}`).join(', ')}`,
        );
      }
    }

    const canCallExternal =
      this.aiEnabled &&
      this.provider.name !== 'local-fallback' &&
      useExternalAi;

    let aiOut: z.infer<typeof AiFunctionalExplanationSchema> | null = null;
    let usedExternalAi = false;

    if (canCallExternal) {
      const cacheKey = `ai:func:${this.provider.name}:${dependency.name}@${identity.currentVersion ?? 'latest'}`;
      const cached = this.repo?.getCachedIntel<
        z.infer<typeof AiFunctionalExplanationSchema>
      >(cacheKey);
      if (cached) {
        aiOut = cached;
        usedExternalAi = true;
      } else {
        aiOut = await this.provider.generateFunctionalSummary({
          packageName: dependency.name,
          description: identity.description,
          readmeExcerpt: identity.readmeExcerpt,
          verifiedFacts,
        });
        if (aiOut) {
          usedExternalAi = true;
          this.repo?.setCachedIntel(
            cacheKey,
            `ai:${this.provider.name}`,
            aiOut,
            this.cacheTtlMinutes,
          );
        }
      }
    }

    if (!aiOut && this.aiEnabled) {
      aiOut = await this.localFallback.generateFunctionalSummary({
        packageName: dependency.name,
        description: identity.description,
        readmeExcerpt: identity.readmeExcerpt,
        verifiedFacts,
      });
    }

    const isBuildOnly =
      dependency.dependencyType === 'devDependencies' ||
      Boolean(usage?.usedOnlyInDevOrBuild);

    const execEnv = isBuildOnly
      ? 'build-time'
      : aiOut?.executionEnvironment ?? 'unknown';

    return {
      summary:
        aiOut?.summary ??
        (identity.description || `Package ${dependency.name}`),
      purpose:
        aiOut?.purpose ??
        (identity.description || 'Utility or library dependency in project tree.'),
      howItWorks:
        aiOut?.howItWorks ??
        'Behavior derived from verified manifest, lockfile, and AST usage inspection.',
      primaryUseCases:
        aiOut?.primaryUseCases.length ? aiOut.primaryUseCases : verifiedFacts,
      exposedApis:
        usage?.importedSymbols.length
          ? usage.importedSymbols
          : aiOut?.exposedApis ?? [],
      executionEnvironment: execEnv,
      runtimeOverhead: isBuildOnly
        ? 'none-build-only'
        : aiOut?.runtimeOverhead ?? 'unknown',
      requiresSpecialConfig: Boolean(
        usage?.executionRoles.includes('build-config') ||
          identity.hasNativeDependencies,
      ),
      verifiedFacts,
      aiGeneratedExplanations:
        usedExternalAi
          ? [aiOut?.summary ?? '', aiOut?.purpose ?? ''].filter(Boolean)
          : [],
      source: usedExternalAi ? 'verified+ai' : 'verified+heuristic',
    };
  }

  public async buildMigrationPlan(params: {
    projectRoot: string;
    dependency: ExtractedDependency;
    upgrade: UpgradeRecommendation;
    alternatives: AlternativeCandidate[];
    usage: PackageUsageSummary | undefined;
    security: SecurityAnalysis;
    maintenance: MaintenanceAnalysis;
    deprecation: DeprecationAnalysis;
    github: GitHubRepoMetadata | null;
  }): Promise<MigrationRecommendationPlan | null> {
    const { projectRoot, dependency, upgrade, alternatives, usage, github } = params;

    if (
      upgrade.decision === 'No upgrade required' ||
      upgrade.decision === 'Upgrade blocked'
    ) {
      return null;
    }

    if (upgrade.decision === 'Alternative recommended' && alternatives.length > 0) {
      const topAlt = alternatives[0]!;
      const codemod = generateCodemodPlan({
        projectRoot,
        packageName: dependency.name,
        targetPackageName: topAlt.name,
        fromVersion: dependency.resolvedVersion,
        toVersion: 'latest',
        usage,
      });
      if (codemod) return codemod;
    }

    if (upgrade.requiresCodeChanges || (usage?.isUsed && upgrade.breakingChanges.length > 0)) {
      const sensitiveWarnings = (usage?.locations ?? [])
        .map((loc) => `${loc.relativePath}:${loc.line}`)
        .slice(0, 5);

      let breakingChanges = [...upgrade.breakingChanges];
      let validationInstructions = [...upgrade.migrationInstructions];

      if (
        this.aiEnabled &&
        this.provider.summarizeBreakingChanges &&
        github?.releaseNotesSummary.length
      ) {
        const brkKey = `ai:brk:${this.provider.name}:${dependency.name}:${upgrade.installedVersion ?? '?'}->${upgrade.recommendedTargetVersion ?? 'latest'}`;
        let aiNotes = this.repo?.getCachedIntel<
          z.infer<typeof AiBreakingChangeSummarySchema>
        >(brkKey);
        if (!aiNotes) {
          aiNotes = await this.provider.summarizeBreakingChanges({
            packageName: dependency.name,
            fromVersion: upgrade.installedVersion,
            toVersion: upgrade.recommendedTargetVersion,
            releaseNotes: github.releaseNotesSummary.map(
              (r) => `${r.tag}: ${r.body}`,
            ),
          });
          if (aiNotes) {
            this.repo?.setCachedIntel(
              brkKey,
              `ai:${this.provider.name}`,
              aiNotes,
              this.cacheTtlMinutes,
            );
          }
        }
        if (aiNotes) {
          breakingChanges = [
            ...new Set([...breakingChanges, ...aiNotes.breakingChanges]),
          ].slice(0, 10);
          validationInstructions = [
            ...new Set([
              ...validationInstructions,
              ...aiNotes.migrationGuidance,
            ]),
          ].slice(0, 10);
        }
      }

      return {
        packageName: dependency.name,
        targetPackageName: dependency.name,
        fromVersion: upgrade.installedVersion,
        toVersion: upgrade.recommendedTargetVersion,
        currentImplementationSummary: `Uses ${dependency.name} symbols [${usage?.importedSymbols.join(', ') || 'default'}] in ${usage?.filesCount ?? 0} file(s).`,
        newPackageApiSummary: `${dependency.name}@${upgrade.recommendedTargetVersion ?? 'latest'}`,
        breakingChanges,
        patches: [],
        validationInstructions,
        overallRisk: upgrade.complexity === 'High' ? 'High' : 'Medium',
        requiresHumanApproval: true,
        sensitiveWarnings: sensitiveWarnings.map(
          (w) => `Review API compatibility at ${w} before finalizing upgrade.`,
        ),
        source:
          this.provider.name !== 'local-fallback'
            ? 'ai+ast'
            : 'manual-guidance',
      };
    }

    return null;
  }
}
