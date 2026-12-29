# AuditGuard (`DepGuard AI`)

[![npm version](https://img.shields.io/npm/v/auditguard?color=0ea5e9&label=npm)](https://www.npmjs.com/package/auditguard)
[![Node.js >= 22](https://img.shields.io/badge/node-%3E%3D22.0.0-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![Quality gate status](https://sonarcloud.io/api/project_badges/measure?project=prabhanjansp_auditguard&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=prabhanjansp_auditguard)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

**Intelligent Dependency Audit, Package Ecosystem Health & Automated AST Migration CLI for JavaScript and TypeScript.**

**npm Package:** https://www.npmjs.com/package/auditguard · **GitHub:** https://github.com/prabhanjansp/auditguard · **Project Site:** https://prabhanjansp.github.io/auditguard/

> **Core Engineering Principle:** Never confuse an *available* upgrade with a *safe* upgrade. AuditGuard validates dependency graphs, AST source usage, peer/framework constraints, frozen lockfiles, and project tests before any migration is declared successful—with instant one-command rollback if anything breaks.

---

## Try It in 30 Seconds (No Global Install Needed)

Run AuditGuard directly on any JavaScript or TypeScript project using Node.js **22+** (supports both `auditguard` and `depguard` commands):

```bash
# Run an audit and launch the interactive local dashboard (recommended)
npx auditguard@latest scan --open
```

Want a standalone HTML report without launching the local server?

```bash
npx auditguard@latest scan
```

---

## Quick Navigation

- [Installation Guide](#installation-guide)
- [Interactive Setup: Choose Your Workflow](#interactive-setup-choose-your-workflow)
- [Static HTML Report vs. Live Dashboard](#static-html-report-vs-live-dashboard)
- [CLI Command Explorer](#cli-command-explorer)
- [AI Providers & Optional API Keys](#ai-providers--optional-api-keys)
- [Architecture & Flow Diagrams](#architecture--flow-diagrams)
- [Configuration (`.depguardrc.json`)](#configuration-depguardrcjson)
- [Security, Health Scoring & Migration Safety](#security-health-scoring--migration-safety)
- [Troubleshooting & FAQ](#troubleshooting--faq)
- [Development & Testing](#development--testing)

---

## Installation Guide

### Prerequisites

- **Node.js `>= 22.0.0`** (uses built-in `node:sqlite` and `node:test`)
- Verify your Node version first:

```bash
node -v
```

### Choose How to Install

| Method | Best For | Install Command | Run Command |
|---|---|---|---|
| **Ephemeral (`npx` / `dlx` / `bunx`)** | Quick one-off audits without modifying global state | *(no install required)* | `npx auditguard@latest scan --open` |
| **Global CLI** | Frequent audits across multiple repositories | `npm install -g auditguard` | `auditguard scan --open` |
| **Project DevDependency** | Team standardization, scripts, and CI pipelines | `npm install -D auditguard` | `npx auditguard scan` |
| **Local Source Build** | Contributing or customizing AuditGuard locally | `npm install && npm run build && npm link` | `auditguard scan --open` |

<details>
<summary><strong>Expand Package Manager Specific Install Commands (npm, pnpm, Yarn, Bun, Source)</strong></summary>

#### 1. Zero-Install Runners (Always Latest Version)

```bash
# npm
npx auditguard@latest scan --open

# pnpm
pnpm dlx auditguard@latest scan --open

# Yarn
yarn dlx auditguard@latest scan --open

# Bun
bunx auditguard@latest scan --open
```

#### 2. Global Installation

```bash
# npm
npm install -g auditguard

# pnpm
pnpm add -g auditguard

# Yarn Classic
yarn global add auditguard

# Bun
bun add -g auditguard
```

Verify installation:

```bash
auditguard --version
auditguard doctor
```

#### 3. Project DevDependency (Recommended for Teams)

```bash
# npm
npm install -D auditguard

# pnpm
pnpm add -D auditguard

# Yarn
yarn add -D auditguard

# Bun
bun add -D auditguard
```

Add convenience scripts to your project's `package.json`:

```json
{
  "scripts": {
    "audit:deps": "auditguard scan",
    "audit:ui": "auditguard scan --open"
  }
}
```

#### 4. Install From Local Source Checkout

```bash
git clone https://github.com/prabhanjansp/auditguard.git
cd auditguard
npm install
npm run build
npm link
```

Verify the linked binary works from any project directory:

```bash
auditguard --help
```

*(Or add a shell alias instead of `npm link`: `alias auditguard="node /path/to/auditguard/dist/cli/index.js"`)*

</details>

---

## Interactive Setup: Choose Your Workflow

Click any scenario below to expand exact copy-paste commands:

<details open>
<summary><strong>Scenario A — Quick Security + Deprecation HTML Audit (Zero Config)</strong></summary>

1. Navigate to your JS/TS repository root:
   ```bash
   cd your-project
   ```
2. Run a full scan:
   ```bash
   npx auditguard@latest scan
   ```
3. Open the generated standalone HTML report:
   ```text
   depguard-reports/dependency-audit-YYYY-MM-DD.html
   ```

</details>

<details>
<summary><strong>Scenario B — Interactive Upgrade Review & Automated Migration (Local Dashboard)</strong></summary>

1. Initialize configuration (optional, creates `.depguardrc.json`):
   ```bash
   npx auditguard@latest init
   ```
2. Run scan and open the local React + Tailwind dashboard (`http://127.0.0.1:4848`):
   ```bash
   npx auditguard@latest scan --open
   ```
3. In the dashboard under **Review and select dependency upgrades**:
   - Use multi-select checkbox cards: **Only Critical**, **Only High**, **Medium + Low**, or **All** (selections compute a deduplicated union).
   - Click **Review changes** to inspect dry-run target versions, AST code diffs, and sensitive-file warnings.
   - Click **Start migration** to execute pre-migration backups, `--ignore-scripts` PM updates, AST codemods, frozen-lockfile checks, project validation scripts, and final HTML migration reporting.

</details>

<details>
<summary><strong>Scenario C — Enable AI Release-Note & Codemod Explanations (Groq / OpenAI / Anthropic / Gemini)</strong></summary>

AuditGuard works **100% offline/locally with zero API keys** (`local-fallback`). Adding an API key enhances package functional summaries and release-note breaking-change analysis for direct/flagged packages only:

```bash
# 1. Copy example env or export your key (Groq shown)
export GROQ_API_KEY="gsk_your_api_key_here"

# 2. Configure AuditGuard in your project
npx auditguard@latest init --ai-provider groq

# 3. Verify connectivity & environment setup
npx auditguard@latest doctor

# 4. Run scan with live dashboard
npx auditguard@latest scan --open
```

</details>

<details>
<summary><strong>Scenario D — Strict CI / Offline / JSON Automation</strong></summary>

```bash
# Deterministic offline scan using SQLite cache, no external LLM calls
npx auditguard@latest scan --no-ai --offline --format json --out audit-result.json

# Dry-run Critical upgrades via CLI without prompts
npx auditguard@latest upgrade --severity critical --dry-run
```

</details>

---

## Why AuditGuard Instead of `npm audit`?

| Capability | Standard `npm audit` | AuditGuard |
|---|---|---|
| Package managers | Single PM only | Auto-detects `npm`, `pnpm`, `Yarn Classic`, `Yarn Berry`, `Bun` (+ monorepos) without guessing |
| Lockfile protection | Can overwrite/desync | Preserves exact PM & lockfile format; verifies frozen lockfile post-migration |
| Vulnerability feeds | npm audit only | Queries OSV (`querybatch`), GitHub Advisories (`GHSA`), npm registry, deps.dev & local PM audit |
| Source reachability | No source awareness | TypeScript Compiler API AST scan (ESM, CJS, dynamic `import()`, JSX, CSS, scripts, inline configs) |
| Alternative discovery | None | Multi-criteria comparison matrix (maintenance, license, TypeScript, bundle/API migration effort) |
| Automated migration | Unsafe `--force` bumps | Multi-select approval gate -> `.depguard-backups/` -> AST codemods -> project test suite -> rollback |

---

## Static HTML Report vs. Live Dashboard

To prevent untrusted files from running shell commands automatically, AuditGuard separates static viewing from live execution:

| Surface | Trigger | Capabilities | Security Boundary |
|---|---|---|---|
| **Static HTML Audit Report**<br>(`depguard-reports/dependency-audit-YYYY-MM-DD.html`) | Automatic on every `scan` | Read-only KPIs, SVG health/severity charts, dependency graph, expandable package research, alternatives, AST diff previews, and interactive checkbox planner that builds the matching CLI upgrade command | Runs from `file://`; strictly sanitized (`escapeHtml` / `safeJsonForHtmlScript`), zero network or shell execution |
| **Live Local Dashboard**<br>(`http://127.0.0.1:4848`) | `auditguard scan --open` or `auditguard report --open` | Full interactive triage, live **AI provider switcher**, **Re-scan**, **Review changes** dry-run diffs, **Start migration**, SSE live progress, validation logs, final migration HTML report, and **Rollback** | Loopback-only (`127.0.0.1`), DNS-rebinding `Host`/`Origin` validation, per-session `x-depguard-token` CSRF guard |

---

## CLI Command Explorer

<details open>
<summary><strong>Core Commands & Flags Reference</strong></summary>

| Command | Purpose | Key Flags |
|---|---|---|
| `auditguard init` | Create `.depguardrc.json` and inspect environment | `-y, --yes`, `--force`, `--pm <manager>`, `--ai-provider <provider>`, `--ai-model <model>`, `--cwd <dir>` |
| `auditguard scan` | Discover project, graph, AST usage, intelligence & report | `--severity <level>`, `--fail-on <level>`, `--format <html\|json\|sarif>`, `--no-ai`, `--offline`, `--workspace <name>`, `--open`, `--out <path>`, `--concurrency <n>`, `--pm <manager>`, `--no-db`, `--cwd <dir>` |
| `auditguard report` | Inspect latest saved report or launch live dashboard | `--open`, `--scan-id <id>`, `--cwd <dir>` |
| `auditguard upgrade` | Preview or execute approved package & AST upgrades | `--dry-run`, `--severity <categories>`, `--packages <csv>`, `--interactive`, `--yes`, `--allow-sensitive`, `--offline`, `--cwd <dir>` |
| `auditguard history` | View recorded migrations and validation outcomes | `--limit <n>`, `--json`, `--cwd <dir>` |
| `auditguard rollback` | Restore manifests, lockfile & modified files from backup | `--migration-id <id>`, `--latest`, `--sync`, `--cwd <dir>` |
| `auditguard doctor` | Verify Node.js, Git, PM binaries, config & API key status | `--json`, `--cwd <dir>` |
| `auditguard config` | Inspect or update `.depguardrc.json` | `show`, `validate`, `get <key>`, `set <key> <value>` (`--cwd <dir>`) |
| `auditguard ai-providers` | List supported AI providers, models & active env vars | `--cwd <dir>` |

</details>

<details>
<summary><strong>Supported Package Managers & Lockfiles</strong></summary>

| Package Manager | Manifest | Lockfile / Config | Runner | Frozen Verification Command |
|---|---|---|---|---|
| **npm** | `package.json` | `package-lock.json` / `npm-shrinkwrap.json` | `npx` | `npm ci --dry-run --ignore-scripts` |
| **pnpm** | `package.json` | `pnpm-lock.yaml`, `pnpm-workspace.yaml` | `pnpm dlx` | `pnpm install --frozen-lockfile --ignore-scripts` |
| **Yarn Classic** | `package.json` | `yarn.lock` (v1) | `yarn dlx` | `yarn install --frozen-lockfile --ignore-scripts` |
| **Yarn Berry** | `package.json` | `yarn.lock` (`__metadata`), `.yarnrc.yml` | `yarn dlx` | `yarn install --immutable` |
| **Bun** | `package.json` | `bun.lock` / `bun.lockb`, `bunfig.toml` | `bunx` | `bun install --frozen-lockfile --ignore-scripts` |

*If conflicting lockfiles or `packageManager` mismatches are detected, AuditGuard halts cleanly and prompts instead of guessing or creating a second lockfile.*

</details>

---

## AI Providers & Optional API Keys

AuditGuard **does not require any API key** to scan vulnerabilities, analyze AST usage, compute health scores, generate HTML reports, or apply upgrades. An LLM key is completely optional and enhances natural-language explanations and breaking-change release note summaries (cached in `.depguard/depguard.db` and restricted to direct/flagged packages).

<details>
<summary><strong>Supported Providers & Environment Variables (<code>.env.example</code>)</strong></summary>

| Provider ID | Default Model | Env Variable | Notes |
|---|---|---|---|
| `local-fallback` *(default)* | `deterministic-rules` | *(none)* | Runs completely locally without external AI APIs |
| `groq` | `llama-3.3-70b-versatile` | `GROQ_API_KEY` | Fast OpenAI-compatible inference (`api.groq.com`) |
| `openai` | `gpt-4o-mini` | `OPENAI_API_KEY` | OpenAI Chat Completions |
| `anthropic` | `claude-3-5-haiku-latest` | `ANTHROPIC_API_KEY` | Native Anthropic Messages API |
| `gemini` | `gemini-2.5-flash` | `GEMINI_API_KEY` / `GOOGLE_API_KEY` | Google Gemini REST API |
| `openai-compatible` | `llama-3.3-70b-versatile` | `LLM_API_KEY` | Custom endpoint (Ollama, OpenRouter, Together, vLLM) |
| `none` | `none` | *(none)* | Disables AI layer (`--no-ai`) |

See [.env.example](./.env.example) for a ready-to-copy environment template (optional `GITHUB_TOKEN` increases GitHub API & Advisory rate limits).

</details>

---

## Architecture & Flow Diagrams

<details>
<summary><strong>View System Architecture & Scan/Migration Sequence Diagrams (Mermaid)</strong></summary>

### High-Level Component Architecture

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

### Interactive Scan-to-Rollback Workflow

```mermaid
sequenceDiagram
    actor Dev as Developer
    participant CLI as auditguard CLI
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
    Dev->>UI: Select checkboxes (Only Critical / Only High / Medium+Low / All)
    Dev->>UI: Click "Review changes" -> inspect dry-run diffs
    Dev->>UI: Confirm & click "Start migration"
    UI->>Mig: Backup -> PM install/uninstall (--ignore-scripts) -> AST patches -> Frozen check -> Tests
    Mig-->>UI: Validation results + Final Migration HTML Report link (or Rollback button)
```

</details>

---

## Configuration (`.depguardrc.json`)

Generate `.depguardrc.json` automatically with `auditguard init`, or copy [.depguardrc.json.example](./.depguardrc.json.example). All settings are strictly validated with Zod.

<details>
<summary><strong>Expand Full <code>.depguardrc.json</code> Example & Field Reference</strong></summary>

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

- Set `"ai.provider": "local-fallback"` if you want zero external LLM calls by default.
- `"ai.allowSourceUpload": false` prevents uploading local source code snippets to an LLM without explicit approval.
- `"security.ignoreLifecycleScripts": true` passes `--ignore-scripts` during automated installs.

</details>

---

## Security, Health Scoring & Migration Safety

<details>
<summary><strong>Deterministic Scoring, Security Controls & Migration Lifecycle</strong></summary>

### Deterministic Security & 10-Dimension Health Scoring
- **CVSS & Advisory Severity**: Mapped deterministically from CVSS v3.1 (`>=9.0` Critical, `7.0–8.9` High, `4.0–6.9` Medium, `0.1–3.9` Low, `0` Informational) and official OSV/GHSA advisories—never guessed by an LLM.
- **No False Comfort**: Zero-CVE packages display *"No known vulnerabilities found (not a guarantee of safety)"*.
- **Honest Telemetry**: Outdated non-vulnerable packages appear under **Maintenance & Non-Security Upgrade Findings**. Missing signals stay `Unknown` rather than inflating health scores.
- **10 Scored Dimensions**: Security, Maintenance, Deprecation, Version freshness, Compatibility, Ecosystem adoption, License risk, Documentation quality, Repository health, and Dependency stability.
- **Smart Telemetry & Monorepo Scoping**: `--workspace` scopes AST (`ESM`/`CJS`/`JSX` + member tags like `<Pkg.Component />`) and CSS scans directly to the selected workspace; skips external registry calls for local/workspace/git dependencies and trims SQLite packument caches.

### 6-Step Migration Safety Gate
1. **Multi-Select Category Union**: Choose any combination of `Only Critical`, `Only High`, `Medium + Low`, or `All`.
2. **Dry-Run AST Diff Preview**: Inspect exact AST rewrites and sensitive-file flags (`auth`, `payment`, `db`, `security`, public APIs).
3. **Checkpoint Backup**: Saves manifests, lockfile, Git status, and target files into `.depguard-backups/<migrationId>/`.
4. **Allowlisted Execution**: Runs PM adapters via `execa(..., { shell: false })` with `--ignore-scripts`, leading-`-` package/workspace flag guards, and safe non-root workspace resolution.
5. **Lockfile & Test Validation**: Verifies no conflicting lockfiles were created, runs frozen lockfile checks, project scripts (`typecheck`, `lint`, `test`, `build`), and post-migration security audit.
6. **Final Report & Rollback**: Generates `depguard-reports/migration-report-<migrationId>.html`. Failed validations never mark `Successful` and offer instant `auditguard rollback`.

### Hardened Security & Supply-Chain Controls
- **Zero Known Runtime CVEs**: Validated with Zod v4 (`>=4.6.7`) and served via native path-guarded static routes (`X-Content-Type-Options: nosniff`) without `@fastify/static`/`glob`.
- **Loopback & CSRF Defense**: Rejects missing/non-loopback `Host` and `Origin` headers and verifies `x-depguard-token` using `crypto.timingSafeEqual`.
- **Strict Injection & Traversal Guards**: Blocks leading `-`, `.`, and `_` in package/workspace names and enforces `assertPathInsideRoot` across manifests, backups, HTML reports, static assets, and `--format json --out` paths.
- **Secret & Environment Isolation**: `.env` loading restricts keys to safe AI/GitHub token allowlists (blocking `NODE_*`, `NPM_*`, `YARN_*`, and proxy overrides), while logger redaction strips `gsk_`, `ghp_`, `github_pat_`, `npm_`, `sk-`, `AIza`, `Bearer`, and basic-auth tokens.
- **Full AI Provider Parity**: `Groq`, `OpenAI`, `Anthropic`, `Gemini`, and OpenAI-compatible endpoints (`Ollama`/`OpenRouter`/`vLLM` with automatic `response_format` fallback) support both package summaries and release-note breaking-change extraction with `429`/`503` retries.

</details>

---

## Troubleshooting & FAQ

<details>
<summary><strong>Common Questions & Fixes</strong></summary>

- **`npx auditguard` fails with `could not determine executable to run`?**
  Run `npx auditguard@latest scan --open` so `npm` fetches the newest published manifest rather than a cached older tag.
- **Node version error or missing `node:sqlite`?**
  AuditGuard requires Node.js `>= 22.0.0`. Upgrade Node (via `nvm install 22`, `fnm`, or nodejs.org) and confirm `node -v`.
- **Static HTML report doesn't execute upgrades directly?**
  By design, static HTML reports (`file://`) are read-only so opening or sharing a report cannot run commands on a machine. Launch the live interactive dashboard via `auditguard scan --open` (or `auditguard report --open`) to review diffs and start migrations.
- **Do I need a Groq / OpenAI / Gemini API key?**
  No. Scanning, CVE correlation, AST usage analysis, HTML reports, and migrations work out of the box with `local-fallback`.
- **Conflicting lockfiles error?**
  If a repo accidentally contains two lockfiles (e.g., `package-lock.json` and `yarn.lock`), AuditGuard stops safely. Specify `--pm npm` (or remove the unintended lockfile) rather than letting a tool guess.

</details>

---

## Development & Testing

```bash
git clone https://github.com/prabhanjansp/auditguard.git
cd auditguard
npm install
npm run build        # Compiles TypeScript core (tsc) and React + Tailwind dashboard (Vite)
npm run typecheck    # Strict tsc --noEmit verification for core and web/
npm test             # Runs all 22 unit, integration, and E2E tests (node --test)
npm pack --dry-run   # Verifies npm tarball contents cleanly
```

---

## Known Limitations & License

- **Binary `bun.lockb`**: Decoded natively via `bun bun.lockb` when `bun` is installed on PATH; falls back cleanly to `package.json` + `node_modules` reconciliation with a warning if `bun` is absent or text `bun.lock` is not used.
- **AST Codemod Adapters**: Automatically rewrites standard ESM/CJS imports and curated migrations (`react-beautiful-dnd` → `@hello-pangea/dnd`, `faker` → `@faker-js/faker`, `node-sass` → `sass`, `moment` → `dayjs`); complex semantic rewrites pause for human review.
- **GitHub API Rate Limits**: Unauthenticated requests can be rate-limited on large monorepos; set optional `GITHUB_TOKEN` or use SQLite caching / `--offline`.

Released under the [MIT License](./LICENSE).
