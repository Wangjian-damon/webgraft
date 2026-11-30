<p align="right"><strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a></p>

# WebGraft (`webgraft`)

[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg)](./LICENSE)
[![Node >= 22](https://img.shields.io/badge/Node-%3E%3D22-60a5fa.svg)](#quick-start)
[![Runtime Browser](https://img.shields.io/badge/Runtime%20Chrome-0MB-a78bfa.svg)](#verified-benchmarks--real-world-blind-tests)
[![Tests](https://img.shields.io/badge/Tests-7%2F7%20passing-22c55e.svg)](#quick-start)

> **Zero new dashboard. Stay inside Claude Code, Cursor, Antigravity, or OpenClaw — and talk directly to any legacy ERP or internal admin portal at 100× pure-HTTP speed.**
> **WebGraft** is an invisible multi-app MCP bridge (`~/.webgraft/apps/`) that compiles internal web apps via **JS bundle AST + optional repo/OpenAPI**, routes natural language cleanly, separates **`run_read` (auto-allow)** from **`run_write` (native chat approval + Post-Write Read-Back verification)**, and **auto-heals in milliseconds via Bundle-Diff** when portals upgrade.

---

## Why WebGraft?

| Approach | Examples | What Breaks in Production |
|---|---|---|
| **Browser Agents** | Browser Use, Stagehand, Skyvern | Boot & drive full Chromium DOM every call (**5–20s**, 600MB RAM, burns VLM/LLM tokens at scale) |
| **Static HAR Converters** | AnythingMCP, `har-mcp` | Only discover the 3 endpoints you manually clicked; shatter on CSRF rotation, auth expiry, or app upgrades |
| **Site-Owner Protocols** | WebMCP | Require the legacy ERP / SaaS vendor to rewrite their frontend (99% never will) |
| **WebGraft** | **`npx webgraft`** | **Fuses JS Bundle AST + Optional Repo/OpenAPI + Inherited User Auth → Pure HTTP (<2ms local / <150ms remote) + Bundle-Diff Self-Heal (0 UI clicks!)** |

---

## Verified Benchmarks & Real-World Blind Tests

### 1. Enterprise ERP Benchmark (`npm run bench` & `npm run demo`)
Same 3-step authenticated ERP workflow (REST list + POST search + GraphQL query) with `HttpOnly` Cookie + rotating CSRF + dual-role RBAC:

| Metric | Measured Result |
|---|---|
| One-time compile + Chrome CDP session capture | **1,090 ms** (10 capabilities across 3 chunks, incl. unclicked hidden APIs) |
| Headless Chrome DOM workflow *(excl. LLM wait)* | **585.6 ms avg** |
| **WebGraft Pure-HTTP MCP (0 Chrome, \$0 LLM)** | **1.68 ms avg (348.5× faster)** |
| **Breaking Portal Upgrade (`v1 → v2`: URL moved + param `keyword → searchTerm`)** | **Self-healed in 5.8 ms** via Bundle-Diff AST (0 UI clicks) |
| Progressive MCP Context Footprint | **3 meta-tools (~242 tokens total)** — stays `<400` tokens even for 300-endpoint ERPs |

### 2. Cold Blind Tests on Live Production Web Apps (`npm run blind-test`, zero source code)

| Live Production Target | Bundler / Stack | Real APIs Discovered | False Positives | Elapsed |
|---|---|---|---|---|
| `preview.pro.ant.design` | Webpack 5 + Umi + React | **25 APIs** (36 chunks, 38 vendor skipped) | **0** | 7.8s |
| `panjiachen.github.io/vue-element-admin` | Webpack 4 + Vue CLI (inline map) | **14 APIs** (76 lazy chunks auto-discovered) | **0** | 5.8s |
| `www.vben.pro` | Vite 6 + Rolldown + Vue 3 | **41 CRUD APIs** (100 concurrent chunks) | **0** | 2.2s |
| `app.cal.com/auth/login` | Next.js App Router | **6 APIs** (static `.md`/`/_head` filtered) | **0** | 3.1s |

---

## Architecture

```mermaid
flowchart LR
  S1["1. Live JS Bundles<br/>(Webpack 4/5, Vite, Next.js)"] --> IR
  S2["2. Optional Source Repo / OpenAPI<br/>(TS, TSX, Vue SFC, Swagger)"] --> IR
  S3["3. Inherited Human Auth Session<br/>(CDP Headed SSO / --attach 9222)"] --> IR

  IR["Unified Capability Graph IR<br/>capabilities.json (Zero Secrets)<br/>REST · GraphQL · tRPC · READ/WRITE"] --> CLI["Typed CLI"]
  IR --> MCP["Ultra-Thin 3-Tool MCP<br/>(~242 tokens)"]
  IR --> EXEC["Pure-HTTP Runtime (<150ms)<br/>+ Write Dry-Run Gate + RBAC"]
  EXEC -- "404 / Schema Drift" --> HEAL["Bundle-Diff Self-Heal<br/>Re-parse updated bundle & patch IR"]
  HEAL --> EXEC
```

---

## Quick Start

Requires **Node.js >= 22** (uses native `fetch` & `WebSocket` CDP; single core dependency `oxc-parser`).

```bash
# 1. Watch the Zero-UI Chat Experience demo (connect_app -> run_read -> native run_write approval -> read-back proof -> v2 self-heal)
npm run demo:chat

# 2. Install WebGraft ONCE into your AI coding agent (Claude Code / Cursor / Antigravity / OpenClaw)
claude mcp add webgraft -- npx -y webgraft mcp
#    Recommended harness permissions:
#    • Always Allow:  connect_app, list_apps, match_intent, describe_capability, run_read
#    • Ask Every Time: run_write   (native host Allow/Deny dialog right inside chat!)
#    (For headless Slack/Feishu/OpenClaw bots without IDE prompts, pass --strict-tickets)

# 3. Then just chat inside your Agent — zero new UI!
#    "Connect to our internal ERP at https://erp.company.internal"
#    "List pending Acme orders and check US-WEST warehouse stock"
#    "Approve order ORD-1001" -> native in-chat approval -> 1ms Post-Write Read-Back verification!

# 4. Optional standalone CLI commands
npx webgraft connect https://erp.company.internal --name acme-erp --headed --verify
npx webgraft apps
npx webgraft ask "list pending orders for Acme" --execute
```

---

## Security & Honest Execution Boundaries

- **Authorized-First & Local-First**: Built for first-party internal tools, legacy ERPs, admin portals, and authorized user workflows. Auth cookies, JWTs, and CSRF tokens live strictly in `.webgraft/session.json` (`0600`, gitignored) and are **never** written into `capabilities.json`.
- **Inherited Human RBAC**: Agents execute with the logged-in user's real session — zero privilege escalation (handles both standard HTTP `401/403` and enterprise `HTTP 200` JSON error envelopes).
- **Mandatory Write Safety Gate**: `READ` & `READ_POST` execute directly; `WRITE` capabilities default to `dryRun: true` preview until explicitly confirmed (`confirm: true`).
- **3-Tier Execution Honesty**:
  - **Tier 1 (`pure-http`)**: Direct Node `fetch()` — zero Chrome, millisecond execution (~80% of standard REST/GraphQL/tRPC apps).
  - **Tier 2 (`page-fetch`)**: In-page `fetch()` via CDP (`--mode page-fetch`) for `SameSite`/`HttpOnly`/corporate proxy quirks — still zero DOM clicks.
  - **Tier 3 (JS-signed/encrypted endpoints)**: Honestly surfaced rather than silently failing.

## License

[MIT](./LICENSE)
