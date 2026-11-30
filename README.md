<p align="right"><strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a></p>

# WebGraft (`webgraft`)

[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg)](./LICENSE)
[![Node >= 22](https://img.shields.io/badge/Node-%3E%3D22-60a5fa.svg)](#quick-start)
[![Runtime Browser](https://img.shields.io/badge/Runtime%20Chrome-0MB-a78bfa.svg)](#verified-benchmarks--real-world-blind-tests)
[![Tests](https://img.shields.io/badge/Tests-6%2F6%20passing-22c55e.svg)](#quick-start)

> **Don't boot Chrome 10,000 times a day — talk to your legacy ERP or admin portal in plain language.**
> **WebGraft** converts your internal tools, legacy ERPs, and admin portals into a **100× faster, verified, pure-HTTP MCP server & CLI** — with **bilingual natural-language intent routing**, **cryptographic out-of-band human approval for sensitive writes**, **inherited human RBAC**, and **Bundle-Diff Self-Healing**.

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
# 1. Run the 20-second interactive Show HN demo (speed race + RBAC + v1->v2 self-heal)
npm run demo

# 2. One-command compile any authorized web app (opens Chrome for SSO/MFA login + safe READ verify)
npx webgraft compile https://admin.your-company.internal --headed --verify

#    Or attach directly to an already-logged-in Chrome tab (--remote-debugging-port=9222)
npx webgraft compile https://admin.your-company.internal --attach 9222

#    Or analyze a local dist/ folder + optional source repo & OpenAPI spec
npx webgraft compile ./dist --repo ./src --openapi ./openapi.json

# 3. Generate AI Agent SKILL.md + Claude Code / Cursor MCP config
npx webgraft init --name acme-erp --ir capabilities.json --session .webgraft/session.json

# 4. Ask in plain language (zero API knowledge needed — English or Chinese!)
npx webgraft ask "list pending orders for Acme" --execute
npx webgraft ask "Check stock levels in US-WEST warehouse" --execute

# 5. Human-in-the-loop approval for sensitive WRITE / DANGEROUS_WRITE actions
npx webgraft approvals --pending
npx webgraft approve <ticketId>
npx webgraft approve-ui          # Opens localhost-only (127.0.0.1) one-click approval console

# 6. Diff two releases or start the ultra-thin MCP server (4 meta-tools + CAPABILITIES.md resource)
npx webgraft diff capabilities-v1.json capabilities-v2.json
npx webgraft mcp --ir capabilities.json --session .webgraft/session.json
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
