import fs from 'node:fs';
import path from 'node:path';
import {
  CONFIG_FILENAME,
  getDefaultConfig,
  loadConfig,
  saveConfig,
} from '../../config/config-manager.js';
import { loadProjectDotEnv } from '../../config/env-loader.js';
import { detectPackageManager } from '../../pm/detector.js';
import { Logger } from '../../logging/logger.js';
import type {
  AIProviderKind,
  PackageManagerPreference,
} from '../../types/config.js';

export interface InitOptions {
  cwd?: string;
  yes?: boolean;
  pm?: PackageManagerPreference;
  aiProvider?: AIProviderKind;
  aiModel?: string;
  force?: boolean;
}

export async function runInitCommand(options: InitOptions = {}): Promise<{
  configPath: string;
  detectedManager: string | null;
  aiProvider: AIProviderKind;
}> {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  loadProjectDotEnv(cwd);
  const logger = new Logger();
  const target = path.join(cwd, CONFIG_FILENAME);

  if (fs.existsSync(target) && !options.force) {
    const existing = loadConfig(cwd);
    logger.info(`${CONFIG_FILENAME} already exists and is valid.`, {
      configPath: existing.configPath,
    });
    return {
      configPath: target,
      detectedManager: existing.config.packageManager,
      aiProvider: existing.config.ai.provider,
    };
  }

  const detection = await detectPackageManager(cwd, {
    preference: options.pm ?? 'auto',
  });

  const defaults = getDefaultConfig();
  if (options.pm) {
    defaults.packageManager = options.pm;
  }

  if (options.aiProvider) {
    defaults.ai.provider = options.aiProvider;
  } else if (process.env.GROQ_API_KEY) {
    defaults.ai.provider = 'groq';
    defaults.ai.apiKeyEnvVar = 'GROQ_API_KEY';
  } else if (process.env.OPENAI_API_KEY) {
    defaults.ai.provider = 'openai';
    defaults.ai.apiKeyEnvVar = 'OPENAI_API_KEY';
  } else if (process.env.ANTHROPIC_API_KEY) {
    defaults.ai.provider = 'anthropic';
    defaults.ai.apiKeyEnvVar = 'ANTHROPIC_API_KEY';
  } else if (process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY) {
    defaults.ai.provider = 'gemini';
    defaults.ai.apiKeyEnvVar = process.env.GEMINI_API_KEY
      ? 'GEMINI_API_KEY'
      : 'GOOGLE_API_KEY';
  }

  if (options.aiModel) {
    defaults.ai.model = options.aiModel;
  }

  const savedPath = saveConfig(cwd, defaults);
  logger.info(`Initialized DepGuard AI configuration at ${savedPath}`, {
    aiProvider: defaults.ai.provider,
  });
  if (detection.conflicts.length > 0) {
    logger.warn(
      `Detected conflicting package manager signals: ${detection.conflicts
        .map((c) => c.reason)
        .join('; ')}. Update "packageManager" in ${CONFIG_FILENAME} to resolve.`,
    );
  } else {
    logger.info(
      `Detected package manager: ${detection.manager ?? 'unknown'} (confidence: ${detection.confidence}, runner: ${detection.runner})`,
    );
  }

  return {
    configPath: savedPath,
    detectedManager: detection.manager,
    aiProvider: defaults.ai.provider,
  };
}
