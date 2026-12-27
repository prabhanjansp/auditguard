import { z } from 'zod';

export const PackageManagerConfigSchema = z.enum([
  'auto',
  'npm',
  'pnpm',
  'yarn-classic',
  'yarn-berry',
  'bun',
]);

export const AIProviderKindSchema = z.enum([
  'local-fallback',
  'groq',
  'openai',
  'openai-compatible',
  'anthropic',
  'gemini',
  'none',
]);

export const SeverityLevelSchema = z.enum([
  'critical',
  'high',
  'medium',
  'low',
  'informational',
]);

export const DepGuardConfigSchema = z.object({
  packageManager: PackageManagerConfigSchema.default('auto'),
  ai: z
    .object({
      enabled: z.boolean().default(true),
      provider: AIProviderKindSchema.default('local-fallback'),
      model: z.string().optional(),
      endpoint: z.string().url().optional(),
      apiKeyEnvVar: z.string().optional(),
      allowSourceUpload: z.boolean().default(false),
    })
    .prefault({}),
  scan: z
    .object({
      includeDevDependencies: z.boolean().default(true),
      includeTransitive: z.boolean().default(true),
      concurrency: z.number().int().min(1).max(32).default(5),
      cacheTtlMinutes: z.number().int().min(0).max(10080).default(360),
      requestTimeoutMs: z.number().int().min(500).max(120000).default(10000),
      ignoreDirs: z
        .array(z.string())
        .default(['node_modules', '.git', 'dist', 'build', 'coverage', '.next', '.nuxt', '.depguard-backups']),
    })
    .prefault({}),
  security: z
    .object({
      includeInformational: z.boolean().default(true),
      ignoreLifecycleScripts: z.boolean().default(true),
      failOnSeverity: SeverityLevelSchema.optional(),
    })
    .prefault({}),
  migration: z
    .object({
      requireApproval: z.boolean().default(true),
      dryRunByDefault: z.boolean().default(true),
      createBackup: z.boolean().default(true),
      runTests: z.boolean().default(true),
      allowSensitiveAutoApply: z.boolean().default(false),
    })
    .prefault({}),
  report: z
    .object({
      format: z.enum(['html', 'json', 'sarif']).default('html'),
      outputDir: z.string().default('depguard-reports'),
      openAfterScan: z.boolean().default(false),
    })
    .prefault({}),
});

export type DepGuardConfig = z.infer<typeof DepGuardConfigSchema>;
export type PackageManagerPreference = z.infer<typeof PackageManagerConfigSchema>;
export type AIProviderKind = z.infer<typeof AIProviderKindSchema>;
export type ConfigSeverityLevel = z.infer<typeof SeverityLevelSchema>;
