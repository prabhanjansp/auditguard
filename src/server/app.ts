import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import fastify, { type FastifyInstance } from 'fastify';
import { z } from 'zod';
import {
  createAIProviderFromConfig,
  listSupportedAIProviders,
} from '../ai/reasoning-engine.js';
import { loadConfig, saveConfig } from '../config/config-manager.js';
import { loadProjectDotEnv } from '../config/env-loader.js';
import { assertPathInsideRoot, safeReadText } from '../security/path-guard.js';
import { DepGuardDatabase } from '../storage/database.js';
import {
  DepGuardRepository,
  rehydrateAuditReport,
} from '../storage/repositories.js';
import { AIProviderKindSchema } from '../types/config.js';
import type { SelectionCategory } from '../types/common.js';
import type {
  MigrationExecutionResult,
  MigrationPreview,
} from '../types/migration.js';
import type { AuditReport } from '../types/report.js';

const PreviewRequestSchema = z.object({
  scanId: z.string().min(1),
  categories: z.array(z.enum(['critical', 'high', 'medium-low', 'all'])).default([]),
  includedPackages: z.array(z.string()).default([]),
  excludedPackages: z.array(z.string()).default([]),
});

const ExecuteRequestSchema = PreviewRequestSchema.extend({
  dryRun: z.boolean().default(false),
  approved: z.boolean(),
  allowSensitiveChanges: z.boolean().default(false),
});

const SAFE_MIGRATION_ID_REGEX = /^[a-zA-Z0-9_-]{1,128}$/;

const UpdateAiConfigSchema = z.object({
  provider: AIProviderKindSchema,
  model: z.string().optional(),
  endpoint: z.string().url().optional().or(z.literal('')),
  apiKeyEnvVar: z.string().optional(),
  allowSourceUpload: z.boolean().optional(),
});

const RollbackRequestSchema = z.object({
  migrationId: z.string().regex(SAFE_MIGRATION_ID_REGEX),
});

export interface ServerHandlers {
  onPreviewMigration?: (params: {
    report: AuditReport;
    categories: SelectionCategory[];
    includedPackages: string[];
    excludedPackages: string[];
  }) => Promise<MigrationPreview>;
  onExecuteMigration?: (params: {
    report: AuditReport;
    categories: SelectionCategory[];
    includedPackages: string[];
    excludedPackages: string[];
    dryRun: boolean;
    approved: boolean;
    allowSensitiveChanges: boolean;
    emitEvent: (type: string, message: string, payload?: unknown) => void;
  }) => Promise<MigrationExecutionResult>;
  onRollbackMigration?: (params: {
    migrationId: string;
    projectRoot: string;
  }) => Promise<{ restoredFiles: string[] }>;
  onRescan?: (params: {
    projectRoot: string;
    offline?: boolean;
    emitEvent: (type: string, message: string, payload?: unknown) => void;
  }) => Promise<AuditReport>;
}

export interface CreateDashboardServerOptions {
  projectRoot: string;
  latestReport?: AuditReport | null;
  inMemoryDb?: boolean;
  handlers?: ServerHandlers;
}

export async function createDashboardServer(
  options: CreateDashboardServerOptions,
): Promise<{
  app: FastifyInstance;
  sessionToken: string;
  emitEvent: (type: string, message: string, payload?: unknown) => void;
}> {
  loadProjectDotEnv(options.projectRoot);
  const app = fastify({ logger: false });
  const sessionToken = crypto.randomBytes(24).toString('hex');
  const sseClients = new Set<(chunk: string) => void>();
  const migrationHtmlReports = new Map<string, string>();

  const emitEvent = (type: string, message: string, payload?: unknown) => {
    const data = JSON.stringify({
      type,
      message,
      payload,
      timestamp: new Date().toISOString(),
    });
    for (const send of sseClients) {
      send(`data: ${data}\n\n`);
    }
  };

  let activeReport: AuditReport | null = options.latestReport ?? null;
  const loadLatestReport = (): AuditReport | null => {
    if (activeReport) return activeReport;
    const db = new DepGuardDatabase({
      projectRoot: options.projectRoot,
      inMemory: options.inMemoryDb ?? false,
    });
    try {
      const repo = new DepGuardRepository(db);
      const latest = repo.getLatestScan();
      if (!latest) return null;
      activeReport = rehydrateAuditReport(latest);
      return activeReport;
    } finally {
      db.close();
    }
  };

  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const webDistDir = path.resolve(__dirname, '../web');
  if (fs.existsSync(webDistDir)) {
    const mimeTypes: Record<string, string> = {
      '.html': 'text/html; charset=utf-8',
      '.js': 'application/javascript; charset=utf-8',
      '.css': 'text/css; charset=utf-8',
      '.svg': 'image/svg+xml',
      '.json': 'application/json; charset=utf-8',
      '.png': 'image/png',
      '.ico': 'image/x-icon',
    };

    const sendStaticAsset = (relAssetPath: string, reply: { code: (s: number) => any; header: (k: string, v: string) => any; type: (t: string) => any; send: (b: unknown) => any }) => {
      try {
        const cleanRel = relAssetPath.replace(/^\/+/, '') || 'index.html';
        const safeFile = assertPathInsideRoot(webDistDir, cleanRel);
        if (!fs.existsSync(safeFile) || !fs.statSync(safeFile).isFile()) {
          return reply.code(404).send({ error: 'Asset not found.' });
        }
        const ext = path.extname(safeFile).toLowerCase();
        reply.header('X-Content-Type-Options', 'nosniff');
        return reply
          .type(mimeTypes[ext] ?? 'application/octet-stream')
          .send(fs.readFileSync(safeFile));
      } catch {
        return reply.code(403).send({ error: 'Invalid asset path.' });
      }
    };

    app.get('/', async (_req, reply) => sendStaticAsset('index.html', reply));
    app.get('/index.html', async (_req, reply) => sendStaticAsset('index.html', reply));
    app.get('/assets/*', async (req, reply) => {
      const wildcard = (req.params as { '*': string })['*'] ?? '';
      return sendStaticAsset(`assets/${wildcard}`, reply);
    });
  }

  const requireToken = (headerToken: unknown): boolean => {
    if (typeof headerToken !== 'string') return false;
    const provided = Buffer.from(headerToken, 'utf8');
    const expected = Buffer.from(sessionToken, 'utf8');
    return (
      provided.length === expected.length &&
      crypto.timingSafeEqual(provided, expected)
    );
  };

  const isLoopbackHost = (rawHost: unknown): boolean => {
    if (typeof rawHost !== 'string' || !rawHost.trim()) return false;
    const hostOnly = rawHost
      .trim()
      .toLowerCase()
      .replace(/:\d+$/, '');
    return (
      hostOnly === '127.0.0.1' ||
      hostOnly === 'localhost' ||
      hostOnly === '[::1]' ||
      hostOnly === '::1'
    );
  };

  const isLoopbackOrigin = (rawOrigin: unknown): boolean => {
    if (typeof rawOrigin !== 'string' || !rawOrigin.trim()) return true;
    try {
      const u = new URL(rawOrigin);
      return (
        (u.protocol === 'http:' || u.protocol === 'https:') &&
        isLoopbackHost(u.hostname)
      );
    } catch {
      return false;
    }
  };

  // Defend against DNS rebinding and cross-origin token theft
  app.addHook('onRequest', async (request, reply) => {
    if (!isLoopbackHost(request.headers.host)) {
      return reply
        .code(403)
        .send({ error: 'Rejected non-loopback Host header.' });
    }
    if (!isLoopbackOrigin(request.headers.origin)) {
      return reply
        .code(403)
        .send({ error: 'Rejected non-loopback Origin header.' });
    }
  });

  app.get('/api/health', async () => {
    const { config } = loadConfig(options.projectRoot);
    const activeProvider = createAIProviderFromConfig(config);
    return {
      status: 'ok',
      projectRoot: options.projectRoot,
      sessionToken,
      ai: {
        configuredProvider: config.ai.provider,
        activeProvider: activeProvider.name,
        model: config.ai.model ?? null,
        apiKeyEnvVar: config.ai.apiKeyEnvVar ?? null,
        allowSourceUpload: config.ai.allowSourceUpload,
        providers: listSupportedAIProviders(),
      },
    };
  });

  app.post('/api/config/ai', async (request, reply) => {
    if (!requireToken(request.headers['x-depguard-token'])) {
      return reply.code(403).send({ error: 'Invalid or missing x-depguard-token' });
    }
    const parsed = UpdateAiConfigSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: parsed.error.message });
    }
    const { config } = loadConfig(options.projectRoot);
    const desc = listSupportedAIProviders().find(
      (p) => p.id === parsed.data.provider,
    );
    config.ai.provider = parsed.data.provider;
    config.ai.enabled = parsed.data.provider !== 'none';
    config.ai.model = parsed.data.model?.trim() || desc?.defaultModel;
    config.ai.endpoint = parsed.data.endpoint?.trim() || undefined;
    config.ai.apiKeyEnvVar =
      parsed.data.apiKeyEnvVar?.trim() || desc?.defaultEnvVar || undefined;
    if (parsed.data.allowSourceUpload !== undefined) {
      config.ai.allowSourceUpload = parsed.data.allowSourceUpload;
    }

    saveConfig(options.projectRoot, config);
    const active = createAIProviderFromConfig(config);
    return {
      saved: true,
      configuredProvider: config.ai.provider,
      activeProvider: active.name,
      model: config.ai.model ?? null,
      providers: listSupportedAIProviders(),
    };
  });

  app.get('/api/scans/latest', async () => ({
    report: loadLatestReport(),
  }));

  app.post('/api/scans/run', async (request, reply) => {
    if (!requireToken(request.headers['x-depguard-token'])) {
      return reply.code(403).send({ error: 'Invalid or missing x-depguard-token' });
    }
    if (!options.handlers?.onRescan) {
      return reply.code(501).send({ error: 'Rescan handler not attached.' });
    }
    const body = (request.body ?? {}) as { offline?: boolean };
    const updated = await options.handlers.onRescan({
      projectRoot: options.projectRoot,
      offline: Boolean(body.offline),
      emitEvent,
    });
    activeReport = updated;
    return { report: updated };
  });

  app.get('/api/scans', async () => {
    const db = new DepGuardDatabase({
      projectRoot: options.projectRoot,
      inMemory: options.inMemoryDb ?? false,
    });
    try {
      const repo = new DepGuardRepository(db);
      return { scans: repo.listScans(25) };
    } finally {
      db.close();
    }
  });

  app.get('/api/events', async (request, reply) => {
    reply.raw.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
    });
    const send = (chunk: string) => {
      reply.raw.write(chunk);
    };
    sseClients.add(send);
    send(`data: ${JSON.stringify({ type: 'connected', message: 'SSE stream ready' })}\n\n`);
    request.raw.on('close', () => {
      sseClients.delete(send);
    });
    return reply;
  });

  app.post('/api/migrations/preview', async (request, reply) => {
    if (!requireToken(request.headers['x-depguard-token'])) {
      return reply.code(403).send({ error: 'Invalid or missing x-depguard-token' });
    }
    const parsed = PreviewRequestSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: parsed.error.message });
    }
    const report = loadLatestReport();
    if (!report) {
      return reply.code(404).send({ error: 'No audit scan found.' });
    }
    if (!options.handlers?.onPreviewMigration) {
      return reply.code(501).send({ error: 'Migration preview handler not attached.' });
    }
    const preview = await options.handlers.onPreviewMigration({
      report,
      categories: parsed.data.categories,
      includedPackages: parsed.data.includedPackages,
      excludedPackages: parsed.data.excludedPackages,
    });
    return preview;
  });

  app.post('/api/migrations/execute', async (request, reply) => {
    if (!requireToken(request.headers['x-depguard-token'])) {
      return reply.code(403).send({ error: 'Invalid or missing x-depguard-token' });
    }
    const parsed = ExecuteRequestSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: parsed.error.message });
    }
    if (!parsed.data.approved && !parsed.data.dryRun) {
      return reply
        .code(400)
        .send({ error: 'Explicit developer approval is required before executing migration.' });
    }
    const report = loadLatestReport();
    if (!report) {
      return reply.code(404).send({ error: 'No audit scan found.' });
    }
    if (!options.handlers?.onExecuteMigration) {
      return reply.code(501).send({ error: 'Migration execution handler not attached.' });
    }
    const result = await options.handlers.onExecuteMigration({
      report,
      categories: parsed.data.categories,
      includedPackages: parsed.data.includedPackages,
      excludedPackages: parsed.data.excludedPackages,
      dryRun: parsed.data.dryRun,
      approved: parsed.data.approved,
      allowSensitiveChanges: parsed.data.allowSensitiveChanges,
      emitEvent,
    });
    if (result.reportHtmlPath) {
      migrationHtmlReports.set(result.migrationId, result.reportHtmlPath);
    }
    return result;
  });

  app.get('/api/migrations/:id/report', async (request, reply) => {
    const params = request.params as { id: string };
    const reportPath = migrationHtmlReports.get(params.id);
    if (!reportPath) {
      return reply.code(404).send({ error: 'Migration report not found.' });
    }
    const safePath = assertPathInsideRoot(options.projectRoot, reportPath);
    const html = safeReadText(options.projectRoot, safePath);
    return reply.type('text/html; charset=utf-8').send(html);
  });

  const executeRollbackById = async (
    rawToken: unknown,
    migrationId: string,
    reply: { code: (status: number) => { send: (body: unknown) => unknown } },
  ) => {
    if (!requireToken(rawToken)) {
      return reply.code(403).send({ error: 'Invalid or missing x-depguard-token' });
    }
    if (!SAFE_MIGRATION_ID_REGEX.test(migrationId)) {
      return reply.code(400).send({ error: 'Invalid migration ID format.' });
    }
    if (!options.handlers?.onRollbackMigration) {
      return reply.code(501).send({ error: 'Rollback handler not attached.' });
    }
    return options.handlers.onRollbackMigration({
      migrationId,
      projectRoot: options.projectRoot,
    });
  };

  app.post('/api/migrations/rollback', async (request, reply) => {
    const parsed = RollbackRequestSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: parsed.error.message });
    }
    return executeRollbackById(
      request.headers['x-depguard-token'],
      parsed.data.migrationId,
      reply,
    );
  });

  app.post('/api/migrations/:id/rollback', async (request, reply) => {
    const params = request.params as { id: string };
    return executeRollbackById(
      request.headers['x-depguard-token'],
      params.id,
      reply,
    );
  });

  return { app, sessionToken, emitEvent };
}
