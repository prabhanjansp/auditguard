# AuditGuard (DepGuard AI)

**Intelligent Dependency Audit & Automated Package Migration Agent for JavaScript and TypeScript**

**AuditGuard** is a security-first, architecture-driven dependency auditing, ecosystem intelligence, and automated package migration assistant for real-world JavaScript and TypeScript repositories. Rather than acting as a shallow `npm audit` wrapper, AuditGuard detects your exact package manager, reconciles manifests, lockfiles, and `node_modules`, constructs a full transitive dependency graph, queries authoritative vulnerability and ecosystem feeds, inspects AST-level source code usage via the TypeScript Compiler API, scores 10 health dimensions without hiding missing telemetry, presents interactive multi-select upgrade recommendations, applies developer-approved package and AST code migrations, verifies lockfile integrity, and runs project validation suites with instant rollback support.

**Core Engineering Principle:**
> Never confuse an available upgrade with a safe upgrade. An upgrade is considered successful only after deterministic dependency resolution, compatibility verification, AST migration review, lockfile consistency checks, and the project's configured tests and builds pass.

---

## Table of Contents

1. [Problem Statement](#1-problem-statement)
2. [Features](#2-features)
3. [System Architecture & Diagrams](#3-system-architecture--diagrams)
4. [Static HTML Report vs. Local Interactive Dashboard](#4-static-html-report-vs-local-interactive-dashboard)
5. [Installation & How to Run (`npm link` vs Alias vs Direct)](#5-installation--how-to-run-npm-link-vs-alias-vs-direct)
6. [Supported Package Managers & Runners](#6-supported-package-managers--runners)
7. [AI Providers & API Key Model (Groq, OpenAI, Anthropic, Gemini, Local)](#7-ai-providers--api-key-model-groq-openai-anthropic-gemini-local)
8. [CLI Commands Reference](#8-cli-commands-reference)
9. [Configuration (`.depguardrc.json`)](#9-configuration-depguardrcjson)
10. [Package Health Scoring & Security Classification](#10-package-health-scoring--security-classification)
11. [Migration & Validation Workflow](#11-migration-workflow)
12. [Security Model](#12-security-model)
13. [Development Setup & Testing](#13-development-setup--testing)
14. [Known Limitations & Roadmap](#14-known-limitations--roadmap)
15. [Documentation & Runbook Index](#15-documentation--runbook-index)

---

## 1. Problem Statement

Traditional dependency scanners report vulnerability lists without knowing:
- Whether a vulnerable or deprecated package is actually imported or reachable in source code.
- Whether upgrading breaks React, Next.js, Vite, TypeScript, Node.js `engines`, or peer dependencies.
- Whether a package is archived or unmaintained and what verified alternatives exist.
- How to migrate consumer code safely without generating conflicting lockfiles or breaking builds.

---

## 2. Features

- **Package Manager Detection & Preservation**: Detects `npm`, `pnpm`, `Yarn Classic`, `Yarn Berry`, and `Bun` plus `npx`, `pnpm dlx`, `yarn dlx`, and `bunx`; refuses to guess on conflicting signals and never creates a second lockfile.
- **Monorepo & Transitive Graph Discovery**: Discovers workspaces (`package.json#workspaces`, `pnpm-workspace.yaml`), reconciles manifests vs lockfiles vs `node_modules`, and maps shortest dependency chains, shared dependencies, duplicate versions, circular chains, and peer conflicts.
- **Multi-Feed Package & Security Intelligence**: Queries npm Registry (including SLSA `dist.attestations` provenance and install scripts), OSV.dev (`querybatch`), GitHub API & GitHub Advisories (`GHSA`), deps.dev (OpenSSF Scorecard), and local PM audit with SQLite caching (`node:sqlite`), exponential backoff, and `--offline` support.
- **Deterministic CVSS & Honest 10-Dimension Health Scoring**: Maps severity strictly via CVSS v3/v4 and advisory feeds (never AI intuition), labels zero-CVE packages *"No known vulnerabilities found (not a guarantee of safety)"*, keeps missing data as `Unknown`, and separates security alerts from maintenance scores.
- **TypeScript Compiler API AST Usage & Codemods**: Scans `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs` for ESM imports, type-only imports, CommonJS `require`, dynamic/lazy `import()`, JSX components, API calls, CSS `@import`/`@use`, `package.json` `scripts`, and inline config blocks (`eslintConfig`, `babel`, `jest`, `prettier`, `postcss`, `stylelint`).
- **Standalone HTML Reports & Local React Dashboard**: Produces XSS-safe reports (`depguard-reports/dependency-audit-YYYY-MM-DD.html` and `migration-report-<id>.html`) and serves a Fastify + React + Tailwind dashboard featuring multi-select checkbox cards (`Only Critical`, `Only High`, `Medium + Low`, `All`).
- **Automated Migration, Validation & Rollback**: Creates `.depguard-backups/` checkpoints, runs allowlisted PM commands (`shell: false`, `--ignore-scripts`), applies AST codemods with sensitive-file approval gates, uninstalls replaced packages, runs frozen-lockfile verification, executes project validation scripts (`typecheck`, `lint`, `test`, `build`) plus post-migration security audit, and supports `depguard rollback`.

---

## 3. System Architecture & Diagrams

### End-to-End Architecture

```mermaid
flowchart TB
    Dev["Developer / CI"] -->|"CLI or Local Dashboard"| CLI["CLI (src/cli/index.ts)"]
    CLI --> PM["PM Detector & Lockfile Parsers"]
    PM --> Disc["Project & Workspace Discovery"]
    Disc --> Graph["Dependency Graph Engine"]
    Disc --> AST["TS Compiler API AST Usage Analyzer"]
    Graph --> Intel["Package & Security Intelligence (npm, OSV, GitHub, deps.dev, PM Audit)"]
    Intel --> Score["10-Dimension Health Scorer & Upgrade Advisor"]
    AST --> Score
    Score --> Alt["Alternative Package Discovery Engine"]
    Alt --> AI["AI Reasoning & AST Codemods (Groq / OpenAI / Anthropic / Gemini / Local Fallback)"]
    AI --> Static["Standalone HTML Audit Report (Read-Only)"]
    AI --> Server["Local Fastify + React Tailwind Dashboard (127.0.0.1)"]
    Server -->|"Multi-select Approval Gate"| Backup["Pre-Migration Backup (.depguard-backups)"]
    Backup --> Migrate["Allowlisted PM Adapter + AST Patcher"]
    Migrate --> Lock["Frozen Lockfile Verification"]
    Lock --> Val["Validation Suite + Post-Migration Security Audit"]
    Val -->|"Pass"| Final["Final Migration HTML Report + SQLite History"]
    Val -->|"Fail"| Rollback["Baseline Diff + Rollback Manager"]
```

### Scan vs. Migration Flow

```mermaid
sequenceDiagram
    actor Dev as Developer
    participant CLI as depguard CLI
    participant Core as Discovery + AST + Intel
    participant DB as SQLite (.depguard/depguard.db)
    participant HTML as Standalone HTML Report
    participant UI as Local Dashboard (Fastify + React)
    participant Mig as Migration + Validation Engine

    Dev->>CLI: auditguard scan --open
    CLI->>Core: Detect PM, build graph, parse AST, query OSV/npm/GH/deps.dev
    Core->>DB: Cache intelligence & save scan + graph metadata
    Core->>HTML: Write depguard-reports/dependency-audit-YYYY-MM-DD.html
    CLI->>UI: Launch 127.0.0.1:4848 with session CSRF token
    Dev->>UI: Select checkboxes (Critical / High / Medium+Low / All)
    Dev->>UI: Click "Review changes" -> inspect dry-run diffs
    Dev->>UI: Confirm & click "Start migration"
    UI->>Mig: Backup -> PM install/uninstall (--ignore-scripts) -> AST patches -> Frozen check -> Tests
    Mig-->>UI: Validation results + Final Migration HTML Report link (or Rollback button)
```

---

## 4. Static HTML Report vs. Local Interactive Dashboard

Understanding these two interfaces avoids confusion after running a scan:

| Artifact / Surface | How to Open | Capabilities | Why |
|---|---|---|---|
| **Static HTML Audit Report** (`depguard-reports/dependency-audit-YYYY-MM-DD.html`) | Automatically written on `depguard scan`; open directly in any browser | Read-only KPIs, SVG charts, graph, severity tables, expandable package details, alternatives, AST diffs, and checkbox preview printing the matching `depguard upgrade` command | A `file://` HTML report cannot—and must not—run shell installs or mutate repository files when opened or shared |
| **Live Local Dashboard** (`http://127.0.0.1:4848`) | `depguard scan --open` or `depguard report --open` | Everything above **plus** live **AI Provider switcher**, **Re-scan Project**, **Review changes** dry-run preview, **Start migration**, live SSE progress, **Validation Results**, **Final Migration Report**, and **Rollback** | Served by local Fastify with loopback `Host`/`Origin` checks and per-session `x-depguard-token` CSRF protection |

---

## 5. Installation & How to Run (`npm link` vs Alias vs Direct)

**Prerequisites:** Node.js `>= 22.0.0` (built-in `node:sqlite` & `node:test`).

### Option A — Published npm Package (`npx` / `dlx` / `bunx` / global)

```bash
npx auditguard scan --open
pnpm dlx auditguard scan --open
yarn dlx auditguard scan --open
bunx auditguard scan --open

# Or install globally:
npm install -g auditguard
auditguard scan --open
```

*(Both `auditguard` and `depguard` CLI aliases are supported.)*

### Option B — From Local Source Build

```bash
npm install
npm run build
npm link   # Run ONCE to expose `auditguard` globally from local source
```

Or add an alias in `~/.zshrc`:
```bash
alias auditguard="node /path/to/repo/dist/cli/index.js"
```

---

## 6. Supported Package Managers & Runners

| Package Manager | Manifest | Lockfile | Ephemeral Runner | Frozen Verification Command |
|---|---|---|---|---|
| **npm** | `package.json` | `package-lock.json` / `npm-shrinkwrap.json` | `npx` | `npm ci --dry-run --ignore-scripts` |
| **pnpm** | `package.json` | `pnpm-lock.yaml` (`pnpm-workspace.yaml`) | `pnpm dlx` | `pnpm install --frozen-lockfile --ignore-scripts` |
| **Yarn Classic** | `package.json` | `yarn.lock` (v1) | `yarn dlx` | `yarn install --frozen-lockfile --ignore-scripts` |
| **Yarn Berry** | `package.json` | `yarn.lock` (`__metadata`, `.yarnrc.yml`) | `yarn dlx` | `yarn install --immutable` |
| **Bun** | `package.json` | `bun.lock` / `bun.lockb` (`bunfig.toml`) | `bunx` | `bun install --frozen-lockfile --ignore-scripts` |

---

## 7. AI Providers & API Key Model (Groq, OpenAI, Anthropic, Gemini, Local)

### Do you need an API key?
- **To develop or build DepGuard AI:** **No.**
- **To generate HTML reports, scan CVEs, score health, analyze AST usage, or run upgrades/migrations:** **No.** Everything deterministic runs with zero API key via `local-fallback`.
- **When you DO provide an API key (optional):** Used strictly for:
  1. Richer LLM-written package explanations (`generateFunctionalSummary`).
  2. LLM extraction of breaking changes and migration steps from GitHub release notes (`summarizeBreakingChanges`).
- **Rate-limit protection:** External LLM calls run **only on direct dependencies and flagged packages** (CVEs, deprecated, unmaintained, archived, or code-change upgrades) and cache responses in SQLite so large transitive trees do not hit API rate limits.

### Supported Providers (`depguard ai-providers`)

| Provider ID | Default Model | Env Variable | Notes |
|---|---|---|---|
| `groq` | `llama-3.3-70b-versatile` | `GROQ_API_KEY` | Fast OpenAI-compatible inference (`api.groq.com`) |
| `openai` | `gpt-4o-mini` | `OPENAI_API_KEY` | Official OpenAI Chat Completions |
| `anthropic` | `claude-3-5-haiku-latest` | `ANTHROPIC_API_KEY` | Native Anthropic Messages API |
| `gemini` | `gemini-2.5-flash` | `GEMINI_API_KEY` / `GOOGLE_API_KEY` | Native Google Gemini REST API |
| `openai-compatible` | `llama-3.3-70b-versatile` | `LLM_API_KEY` | Custom `endpoint` (Ollama, OpenRouter, Together, vLLM) |
| `local-fallback` | `deterministic-rules` | *(none)* | Offline rule-based explanations |
| `none` | `none` | *(none)* | Disables AI layer (`--no-ai`) |

Configure Groq in a target repository via `.env` (see [.env.example](file:///Users/prabhanjansp/Documents/pachage_audit_project/.env.example)) or shell export:
```bash
export GROQ_API_KEY="gsk_your_key"
auditguard init --ai-provider groq
auditguard doctor
```

---

## 8. CLI Commands Reference

```bash
auditguard init [--yes] [--force] [--pm <manager>] [--ai-provider <provider>] [--ai-model <model>] [--cwd <dir>]
auditguard scan [--severity <level>] [--format html|json] [--no-ai] [--offline] [--workspace <name>] [--open] [--out <path>] [--concurrency <n>] [--pm <manager>] [--no-db] [--cwd <dir>]
auditguard report [--open] [--scan-id <id>] [--cwd <dir>]
auditguard upgrade [--dry-run] [--severity <categories>] [--packages <csv>] [--interactive] [--yes] [--allow-sensitive] [--offline] [--cwd <dir>]
auditguard history [--limit <n>] [--json] [--cwd <dir>]
auditguard rollback [--migration-id <id>] [--latest] [--cwd <dir>]
auditguard doctor [--json] [--cwd <dir>]
auditguard config show | validate | get <key> | set <key> <value> [--cwd <dir>]
auditguard ai-providers [--cwd <dir>]
auditguard --help
auditguard --version
```

---

## 9. Configuration (`.depguardrc.json`)

Validated with Zod ([config.ts](file:///Users/prabhanjansp/Documents/pachage_audit_project/src/types/config.ts)):

```json
{
  "packageManager": "auto",
  "ai": {
    "enabled": true,
    "provider": "groq",
    "model": "llama-3.3-70b-versatile",
    "apiKeyEnvVar": "GROQ_API_KEY",
    "allowSourceUpload": false
  },
  "scan": {
    "includeDevDependencies": true,
    "includeTransitive": true,
    "concurrency": 5,
    "cacheTtlMinutes": 360,
    "requestTimeoutMs": 10000
  },
  "security": {
    "includeInformational": true,
    "ignoreLifecycleScripts": true
  },
  "migration": {
    "requireApproval": true,
    "dryRunByDefault": true,
    "createBackup": true,
    "runTests": true,
    "allowSensitiveAutoApply": false
  },
  "report": {
    "format": "html",
    "outputDir": "depguard-reports",
    "openAfterScan": false
  }
}
```

---

## 10. Package Health Scoring & Security Classification

- **Deterministic Security Severity**: Derived from CVSS v3.1 scores (`>=9.0` Critical, `7.0–8.9` High, `4.0–6.9` Medium, `0.1–3.9` Low, `0` Informational) or authoritative OSV/GHSA/PM severity labels. Zero-CVE packages display *"No known vulnerabilities found (not a guarantee of safety)"*.
- **Separation of Concerns**: Outdated or deprecated packages without vulnerabilities appear under **Maintenance & Non-Security Upgrade Findings**, never inflated into Critical security alerts.
- **10-Dimension Health Score (`0–100` or `Unknown`)**: Security, Maintenance, Deprecation, Version freshness, Compatibility, Ecosystem adoption, License risk, Documentation quality, Repository health, Dependency stability. Missing telemetry stays `Unknown` rather than defaulting to healthy.

---

## 11. Migration Workflow

1. **Multi-Select Categories**: Pick any combination of `Only Critical`, `Only High`, `Medium + Low`, or `All` in the dashboard (or `--severity` in CLI). DepGuard computes the deduplicated union.
2. **Dry-Run Preview**: Review target versions, unified AST code diffs, and sensitive-file flags (`auth`, `payment`, `db`, `security`, `public API`).
3. **Backup & Approval**: Explicit approval triggers `.depguard-backups/<migrationId>/` saving manifests, lockfile, Git status, and target source files.
4. **Update + AST Patch + Uninstall**: Installs updates via allowlisted PM adapters (`shell: false`, `--ignore-scripts`), applies AST codemods, and uninstalls superseded packages when migrating to alternatives.
5. **Lockfile & Validation**: Ensures zero secondary lockfiles were created, runs frozen lockfile verification, executes project scripts (`typecheck`, `lint`, `test`, `build`), runs a post-migration security audit, and generates `depguard-reports/migration-report-<migrationId>.html`.
6. **Rollback**: Any failed validation marks status `Failed` (never `Successful`) and offers `depguard rollback`.

---

## 12. Security Model

- Zero shell interpolation (`execa` with `shell: false` + allowlisted binaries + npm package name validation).
- `--ignore-scripts` enforced by default on package installs/uninstalls.
- Path traversal & symlink containment (`assertPathInsideRoot` via `realpathSync`).
- Strict HTML escaping (`escapeHtml`, `safeJsonForHtmlScript`) & URL protocol validation (`http:`/`https:` only).
- Secret redaction in logs (`redactSecrets`) & `.env` gitignored.
- Fastify binds to `127.0.0.1` with DNS-rebinding `Host`/`Origin` verification and per-session `x-depguard-token` CSRF check.
- Explicit `ai.allowSourceUpload` consent gate before sending source file paths/snippets to LLMs.

---

## 13. Development Setup & Testing

```bash
npm run build       # Compiles TypeScript core (tsc) and React Tailwind UI (vite build)
npm run typecheck   # Runs strict tsc --noEmit across core and web/
npm test            # Runs all 22 automated unit, integration, and E2E tests
npm pack --dry-run  # Inspects npm distribution tarball contents
```

---

## 14. Known Limitations & License

- **Binary `bun.lockb`**: Decoded via `package.json` + `node_modules` reconciliation with a warning unless Bun's text `bun.lock` is present.
- **Curated AST Codemod Adapters**: Automated AST rewrites currently handle import/require rewrites and curated adapters (`react-beautiful-dnd` → `@hello-pangea/dnd`, `faker` → `@faker-js/faker`, `node-sass` → `sass`, `moment` → `dayjs`); complex semantic refactors flag `requiresHumanApproval`.
- **GitHub Unauthenticated Rate Limits**: Set optional `GITHUB_TOKEN` or use SQLite cache / `--offline` for large trees.

Licensed under [MIT](file:///Users/prabhanjansp/Documents/pachage_audit_project/LICENSE).
