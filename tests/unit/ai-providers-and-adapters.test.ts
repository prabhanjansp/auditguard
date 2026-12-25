import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  AIReasoningEngine,
  createAIProviderFromConfig,
  createDashboardServer,
  DepGuardDatabase,
  DepGuardRepository,
  getDefaultConfig,
  listSupportedAIProviders,
  loadProjectDotEnv,
  rehydrateAuditReport,
  runAuditScan,
} from '../../dist/index.js';

function mkTemp(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'depguard-ai-test-'));
}

describe('Multi-Provider AI (Groq, OpenAI, Anthropic, Gemini, Compatible) & SQLite Rehydration', () => {
  it('supports Groq, OpenAI, Anthropic, Gemini, OpenAI-Compatible, local-fallback & none providers', async () => {
    const calls: Array<{ url: string; headers: Record<string, string>; body: unknown }> = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const headers = (init?.headers ?? {}) as Record<string, string>;
      const body = init?.body ? JSON.parse(String(init.body)) : null;
      calls.push({ url, headers, body });

      const sampleJson = JSON.stringify({
        summary: 'Validated summary',
        purpose: 'Solves dependency tasks',
        howItWorks: 'Verified behavior',
        primaryUseCases: ['CLI'],
        exposedApis: ['run'],
        executionEnvironment: 'node',
        runtimeOverhead: 'low',
      });

      if (url.includes('anthropic.com')) {
        const userText = String(
          (body as { messages?: Array<{ content?: string }> })?.messages?.[0]?.content ?? '',
        );
        const isBreaking = userText.includes('untrustedReleaseNotes');
        return new Response(
          JSON.stringify({
            content: [
              {
                type: 'text',
                text: isBreaking
                  ? JSON.stringify({
                      breakingChanges: ['Removed legacy API'],
                      migrationGuidance: ['Update import call'],
                    })
                  : sampleJson,
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (url.includes('generativelanguage.googleapis.com')) {
        const promptText = String(
          (body as { contents?: Array<{ parts?: Array<{ text?: string }> }> })?.contents?.[0]?.parts?.[0]?.text ?? '',
        );
        const isBreaking = promptText.includes('untrustedReleaseNotes');
        return new Response(
          JSON.stringify({
            candidates: [
              {
                content: {
                  parts: [
                    {
                      text: isBreaking
                        ? JSON.stringify({
                            breakingChanges: ['Dropped Node 16'],
                            migrationGuidance: ['Upgrade runtime'],
                          })
                        : sampleJson,
                    },
                  ],
                },
              },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({ choices: [{ message: { content: sampleJson } }] }),
        { status: 200 },
      );
    };

    const env = {
      GROQ_API_KEY: 'gsk_test_groq_123',
      OPENAI_API_KEY: 'sk-test-openai',
      ANTHROPIC_API_KEY: 'sk-ant-test',
      GEMINI_API_KEY: 'AIzaTestGeminiKey',
      LLM_API_KEY: 'custom_key',
    } as unknown as NodeJS.ProcessEnv;

    const providersList = listSupportedAIProviders(env);
    assert.ok(providersList.some((p) => p.id === 'groq' && p.keyConfigured));
    assert.ok(providersList.some((p) => p.id === 'openai' && p.keyConfigured));
    assert.ok(providersList.some((p) => p.id === 'anthropic' && p.keyConfigured));
    assert.ok(providersList.some((p) => p.id === 'gemini' && p.keyConfigured));

    const payload = {
      packageName: 'zod',
      description: 'Schema validation',
      readmeExcerpt: null,
      verifiedFacts: ['License: MIT'],
    };

    // 1. Groq
    const groqCfg = getDefaultConfig();
    groqCfg.ai.provider = 'groq';
    const groqProvider = createAIProviderFromConfig(groqCfg, { fetchImpl: mockFetch, env });
    assert.equal(groqProvider.name, 'groq');
    const groqRes = await groqProvider.generateFunctionalSummary(payload);
    assert.equal(groqRes?.summary, 'Validated summary');
    assert.ok(calls[0]!.url.includes('api.groq.com/openai/v1/chat/completions'));
    assert.equal(calls[0]!.headers.authorization, 'Bearer gsk_test_groq_123');
    assert.equal(
      (calls[0]!.body as { model: string }).model,
      'llama-3.3-70b-versatile',
    );

    // 2. OpenAI
    const oaiCfg = getDefaultConfig();
    oaiCfg.ai.provider = 'openai';
    const oaiProvider = createAIProviderFromConfig(oaiCfg, { fetchImpl: mockFetch, env });
    await oaiProvider.generateFunctionalSummary(payload);
    assert.ok(calls[1]!.url.includes('api.openai.com/v1/chat/completions'));

    // 3. Anthropic
    const antCfg = getDefaultConfig();
    antCfg.ai.provider = 'anthropic';
    const antProvider = createAIProviderFromConfig(antCfg, { fetchImpl: mockFetch, env });
    assert.equal(antProvider.name, 'anthropic');
    const antRes = await antProvider.generateFunctionalSummary(payload);
    assert.equal(antRes?.summary, 'Validated summary');
    assert.equal(calls[2]!.headers['x-api-key'], 'sk-ant-test');
    const antBrk = await antProvider.summarizeBreakingChanges?.({
      packageName: 'zod',
      fromVersion: '3.0.0',
      toVersion: '4.0.0',
      releaseNotes: ['BREAKING CHANGE: Removed legacy API'],
    });
    assert.deepEqual(antBrk?.breakingChanges, ['Removed legacy API']);

    // 4. Gemini
    const gemCfg = getDefaultConfig();
    gemCfg.ai.provider = 'gemini';
    const gemProvider = createAIProviderFromConfig(gemCfg, { fetchImpl: mockFetch, env });
    assert.equal(gemProvider.name, 'gemini');
    const gemRes = await gemProvider.generateFunctionalSummary(payload);
    assert.equal(gemRes?.summary, 'Validated summary');
    assert.equal(calls.find((c) => c.url.includes('generativelanguage'))?.headers['x-goog-api-key'], 'AIzaTestGeminiKey');
    const gemBrk = await gemProvider.summarizeBreakingChanges?.({
      packageName: 'zod',
      fromVersion: '3.0.0',
      toVersion: '4.0.0',
      releaseNotes: ['Dropped Node 16'],
    });
    assert.deepEqual(gemBrk?.breakingChanges, ['Dropped Node 16']);

    // 5. Fallback when key is missing
    const missingCfg = getDefaultConfig();
    missingCfg.ai.provider = 'groq';
    const fallbackEngine = new AIReasoningEngine(missingCfg, undefined, { env: {} });
    assert.equal(fallbackEngine.getActiveProviderName(), 'local-fallback');
  });

  it('loads .env keys safely, persists full dependency graph in SQLite & supports /api/config/ai', async () => {
    const dir = mkTemp();
    fs.writeFileSync(
      path.join(dir, '.env'),
      'DEPGUARD_TEST_KEY="secret_val"\n',
    );
    const loadedKeys = loadProjectDotEnv(dir);
    assert.ok(loadedKeys.includes('DEPGUARD_TEST_KEY'));
    assert.equal(process.env.DEPGUARD_TEST_KEY, 'secret_val');
    delete process.env.DEPGUARD_TEST_KEY;

    fs.writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ name: 'graph-db-app', dependencies: { zod: '^3.24.2' } }),
    );
    fs.writeFileSync(
      path.join(dir, 'package-lock.json'),
      JSON.stringify({
        name: 'graph-db-app',
        lockfileVersion: 3,
        packages: {
          '': { name: 'graph-db-app', version: '1.0.0' },
          'node_modules/zod': { version: '3.24.2' },
        },
      }),
    );

    const report = await runAuditScan({ projectRoot: dir, offline: true });
    assert.ok(report.graph.nodes.length >= 2);
    assert.ok(report.graph.edges.length >= 1);

    const db = new DepGuardDatabase({ projectRoot: dir });
    const repo = new DepGuardRepository(db);
    const latest = repo.getLatestScan();
    assert.ok(latest);
    const rehydrated = rehydrateAuditReport(latest);
    assert.equal(rehydrated.graph.nodes.length, report.graph.nodes.length);
    assert.equal(rehydrated.graph.edges.length, report.graph.edges.length);
    db.close();

    // Test dashboard AI config endpoint
    const { app, sessionToken } = await createDashboardServer({
      projectRoot: dir,
      latestReport: report,
    });
    const saveRes = await app.inject({
      method: 'POST',
      url: '/api/config/ai',
      headers: { 'x-depguard-token': sessionToken },
      payload: { provider: 'groq', model: 'llama-3.3-70b-versatile' },
    });
    assert.equal(saveRes.statusCode, 200);
    assert.equal(saveRes.json().configuredProvider, 'groq');
    await app.close();
  });
});
