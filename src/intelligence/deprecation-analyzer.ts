import type { DeprecationScope } from '../types/common.js';
import type {
  DeprecationAnalysis,
  GitHubRepoMetadata,
  PackageIdentity,
} from '../types/intelligence.js';

function extractReplacementHints(text: string): string[] {
  const hints = new Set<string>();
  const patterns = [
    /(?:use|migrate to|replaced by|superseded by|switch to|try)\s+[`"']?(@?[a-z0-9-~][a-z0-9-._~]*(?:\/[a-z0-9-._~]+)?)[`"']?/gi,
    /instead use\s+[`"']?(@?[a-z0-9-~][a-z0-9-._~]*(?:\/[a-z0-9-._~]+)?)[`"']?/gi,
  ];
  for (const rx of patterns) {
    let m: RegExpExecArray | null;
    while ((m = rx.exec(text)) !== null) {
      const candidate = m[1]!;
      if (!['the', 'a', 'an', 'this', 'that', 'native'].includes(candidate.toLowerCase())) {
        hints.add(candidate);
      }
    }
  }
  return [...hints];
}

export function analyzeDeprecation(params: {
  identity: PackageIdentity;
  github: GitHubRepoMetadata | null;
  installedVersion: string | null;
  deprecatedApisUsed?: string[];
}): DeprecationAnalysis {
  const { identity, github, installedVersion, deprecatedApisUsed = [] } = params;

  const installedDepMsg = installedVersion
    ? identity.deprecatedMessageByVersion[installedVersion] ?? null
    : null;
  const latestDepMsg = identity.latestVersion
    ? identity.deprecatedMessageByVersion[identity.latestVersion] ?? null
    : null;

  const allVersionsDeprecated =
    identity.availableVersions.length > 0 &&
    identity.availableVersions
      .slice(-5)
      .every((v) => Boolean(identity.deprecatedMessageByVersion[v]));

  let repoNotice: string | null = null;
  if (github?.archived) {
    repoNotice = 'Repository is archived on GitHub.';
  } else if (identity.readmeExcerpt) {
    const m = identity.readmeExcerpt.match(
      /(?:^|\n)([^\n]*(?:DEPRECATED|no longer maintained|end of life)[^\n]*)/i,
    );
    if (m) repoNotice = m[1]!.trim();
  }

  let scope: DeprecationScope = 'none';
  let isDeprecated = false;
  let usableButDiscouraged = false;

  if (allVersionsDeprecated || (latestDepMsg && installedDepMsg)) {
    scope = 'entire-package-deprecated';
    isDeprecated = true;
  } else if (installedDepMsg) {
    scope = 'version-deprecated';
    isDeprecated = true;
  } else if (deprecatedApisUsed.length > 0) {
    scope = 'api-deprecated';
    isDeprecated = true;
  } else if (repoNotice) {
    scope = github?.archived ? 'entire-package-deprecated' : 'discouraged';
    isDeprecated = Boolean(github?.archived);
    usableButDiscouraged = !github?.archived;
  }

  const combinedText = [installedDepMsg, latestDepMsg, repoNotice]
    .filter(Boolean)
    .join(' ');
  const replacementHints = extractReplacementHints(combinedText);

  return {
    isDeprecated,
    scope,
    npmDeprecationMessage: installedDepMsg ?? latestDepMsg ?? null,
    repoNotice,
    deprecatedApisUsed,
    replacementHints,
    usableButDiscouraged,
  };
}
