<p align="right"><strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a></p>

# WebGraft (`webgraft`)

[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg)](./LICENSE)
[![CI](https://github.com/Wangjian-damon/webgraft/actions/workflows/ci.yml/badge.svg)](https://github.com/Wangjian-damon/webgraft/actions/workflows/ci.yml)
[![Node >= 22](https://img.shields.io/badge/Node-%3E%3D22-60a5fa.svg)](#try-it-in-10-seconds)
[![Runtime Chrome](https://img.shields.io/badge/Runtime%20Chrome-0MB-a78bfa.svg)](#honest-benchmarks--live-site-blind-tests)
[![MCP Surface](https://img.shields.io/badge/MCP-8%20Tools%20(~1.1k%20tok)-38bdf8.svg)](#connect-to-claude-code--cursor--common-workflows)
[![Dependencies](https://img.shields.io/badge/Runtime%20Deps-1%20(oxc--parser)-22c55e.svg)](#try-it-in-10-seconds)

> **No API? No WebMCP? Compile any web app's live JS bundle into a pure-HTTP MCP server for Claude Code, Cursor & AI Agents — `0MB` Chrome at runtime, fail-closed OS confirmation, and millisecond Bundle-Diff self-healing.**

<p align="center">
  <img src="./docs/assets/webgraft-demo.gif" alt="WebGraft: Pure-HTTP MCP vs Browser DOM Agent, Fail-Closed OS Confirmation, and Millisecond Bundle-Diff Self-Heal" width="100%" />
</p>

WebGraft parses a web app's frontend JS bundles (`oxc-parser` AST) — optionally fused with local source, OpenAPI, or DevTools HAR — inherits your logged-in session & role boundaries, and exposes **8 ultra-lean MCP tools (`~1,100` tokens total, even across 10 apps and 500 endpoints)**. Read operations run as direct Node `fetch()` calls in milliseconds with zero browser memory; mutating writes require unforgeable native OS confirmation (or SHA-256 parameter-bound tickets) plus Post-Write Read-Back verification; and when a web app silently deploys breaking API renames, WebGraft re-parses the new JS bundle and self-heals in milliseconds.

---

## Try It in 10 Seconds

Requires **Node.js >= 22** (1 runtime dependency: `oxc-parser`).

```bash
# 1. Run a 1-second local live sandbox (0 Chrome, 0 clone, 100% real execution):
#    Compiles ESM chunks -> runs pure-HTTP REST+GraphQL -> tests RBAC & write gates -> self-heals a live v1->v2 break
npx webgraft demo

# 2. Or compile a real public production SPA right now (123 APIs discovered in ~3s):
npx webgraft analyze https://vue.ruoyi.vip

# 3. Plug into Claude Code / Cursor / any MCP client:
claude mcp add webgraft -- npx -y webgraft mcp
```

---

## Why WebGraft?

| Approach | Examples | What Breaks in Practice |
|---|---|---|
| **Browser / DOM Agents** | Browser Use, Stagehand, Playwright MCP | Launches & drives Chromium every step (hundreds of MB RAM, burns vision/DOM tokens, fragile CSS selectors) |
| **Static HAR Converters** | AnythingMCP, `har-mcp` | Only sees the handful of requests you clicked; breaks on CSRF rotation, session expiry, or deploys |
| **Site-Owner Protocols** | WebMCP (`navigator.modelContext`) | Requires every SaaS / internal portal / legacy ERP team to rewrite their frontend (99% never will) |
| **WebGraft** | **`npx webgraft`** | **Compiles live JS Bundle AST + inherits your session & RBAC → pure-HTTP MCP (`0MB` Chrome) + fail-closed human confirmation + Bundle-Diff self-heal** |

---

## How It Works

```mermaid
flowchart LR
  S1["Live JS Bundles<br/>(Webpack 4/5, Vite, Next.js)"] --> IR
  S2["Optional Repo / OpenAPI / HAR<br/>(TS, Vue SFC, Swagger, HAR 1.2)"] --> IR
  S3["Your Real Browser Session<br/>(CDP Headed SSO / --attach 9222)"] --> IR

  IR["Permission-Scoped Capability Graph<br/>~/.webgraft/apps/ (Zero Secrets in IR)"] --> MCP["8-Tool MCP Bridge (~1,100 tok)<br/>Claude Code · Cursor · CLI"]
  MCP --> GATE["3-Layer Safety Gate<br/>Pre-Flight · Fail-Closed OS Modal · Read-Back"]
  GATE --> EXEC["Pure-HTTP Runtime (0MB Chrome)<br/>REST · GraphQL · tRPC · Forms · Workflows"]
  EXEC -- "404 / Param Rename" --> HEAL["Bundle-Diff Self-Heal (~8–13ms)<br/>Re-parse JS chunks & remap params"]
  HEAL --> EXEC
```

### Four Things That Make It Usable on Real Apps (Including Enterprise Portals & ERPs)

1. **JS Bundle AST Compiler + Cross-File TS Linker (`oxc-parser`)**
   - Discovers lazy Webpack/Vite/Next.js/Rspack chunks without clicking every menu; resolves barrel re-exports, `@/` aliases, shared `axios.create({ baseURL })`, `fetch`/`ofetch`/`ky`, GraphQL fragments, tRPC, legacy single-URL OA RPCs, and frontend RBAC `permissionGates`.
2. **Permission-Scoped Personal Capability Graph & Unblock Advisor**
   - Inherits your real session (`HttpOnly` cookies, Bearer/JWT in `localStorage`, custom headers, rotating CSRF, multi-hop SSO/MFA) and prunes `403` boundaries automatically.
   - Before acting, `match_intent` answers *"can my account complete this?"* — if blocked by permissions (`BLOCKED_PERMISSION`), it refuses with **0 popups**, pulls safe read-only context, and suggests concrete next steps (e.g., a pre-filled handover note for an admin).
3. **3-Layer Fail-Closed Safety Gate**
   - **Gate 1 (Pre-Flight)**: Deterministic `<0.1ms` schema, required-param, and enum check before touching the network. `run_read` physically blocks all writes (`READ_ONLY_TOOL_VIOLATION`).
   - **Gate 2 (Unforgeable Human Confirmation)**: `run_write` and `run_workflow` pop a clean **native desktop confirmation dialog** (macOS / Windows, default button `Cancel`, 55s auto-deny) that an LLM cannot bypass even if the MCP host auto-approves tool calls — falling back to single-use SHA-256 origin- and parameter-bound tickets (`--strict-tickets`) in headless/SSH/CI environments.
   - **Gate 3 (Post-Write Read-Back)**: Automatically fetches the updated parent record and reports verified `before → after` field diffs.
4. **Bundle-Diff Self-Healing & Composite Workflows**
   - When an app silently ships breaking endpoint moves or parameter renames (`/api/v1/orders` → `/api/v2/orders`, `keyword` → `searchTerm`), WebGraft catches `404`/`400`, re-fetches live chunks, diffs the AST graph, remaps params, and retries in **~8–13ms** (never silently self-healing an already-approved write onto a drifted URL).
   - Multi-step flows (e.g. OA approvals with hidden `formToken`s) can be recorded into a **Composite Workflow** (`run_workflow`) that runs pre-flight reads silently and collapses writes into **1** human confirmation.

---

## Honest Benchmarks & Live Site Blind Tests

### 1. Apples-to-Apples Runtime Benchmark (`npm run bench`)
Same 3-step authenticated workflow (REST list + POST search + GraphQL query, `HttpOnly` cookie + rotating CSRF, **excluding LLM wait time**):

| Metric | Measured Result | Notes |
|---|---|---|
| Warm logged-in Browser DOM (3 sequential ops) | **34.2 ms avg** | Reused tab, no launch cost |
| **WebGraft Pure-HTTP Sequential (apples-to-apples)** | **2.61 ms avg (13.1× faster)** | `0MB` Chrome, `$0` vision tokens |
| **WebGraft Pure-HTTP Parallel (`Promise.all`)** | **1.35 ms avg (25.3× faster)** | Independent reads batched |
| Cold Browser launch + login + 3 DOM ops | **601.0 ms avg (~230× vs pure-HTTP)** | Reported separately for fairness |
| Breaking `v1 → v2` deploy (`URL + param rename`) | **~8–13 ms self-heal** | Live chunk re-fetch + `oxc-parser` diff |
| 1.2 MB minified bundle stress test (`npm run eval`) | **~132–250 ms (`FP=0`)** | 800 ms CI budget |

### 2. Cold Blind Tests on 7 Live Public Production Apps (`npm run blind-test`, zero source code)

Full field report with real-world friction notes: [`docs/field-validation.md`](./docs/field-validation.md).

| Live Production Target | Stack / Bundler | APIs Discovered | Unresolved Dynamic-Prefix | Endpoint False Positives | Elapsed |
|---|---|---:|---:|---:|---:|
| `preview.pro.ant.design` | Webpack 5 + Umi + React | **25** | 0 | **0** | 6.2s |
| `panjiachen.github.io/vue-element-admin` | Webpack 4 + Vue CLI | **14** | 0 | **0** | 7.4s |
| `www.vben.pro` | Vite 6 + Rolldown + Vue 3 | **41** | 0 | **0** | 4.2s |
| `app.cal.com/auth/login` | Next.js App Router | **6** | 3 | **0** | 5.7s |
| `vue.ruoyi.vip` | Spring Boot + Vite + Vue 3 | **123** | 0 | **0** | 3.1s |
| `demo.gin-vue-admin.com` | Go Gin + Vite + Vue 3 | **149** | 0 | **0** | 4.4s |
| `pro.arco.design` | Arco Design Pro | **1** | 5 | **0** | 1.9s |
| **Total (7 Live Stacks)** | Webpack 4/5 · Vite 6 · Next.js | **359** | **8** | **0** | **1.9s–7.4s** |

> **Honest scope note**: `0` false positives measures **endpoint discovery** (real API paths vs vendor/static noise). On heavily dynamic apps (like `pro.arco.design` or `cal.com`), cold static scans cannot know runtime gateway origins — WebGraft surfaces those honestly in `ir.unresolved` and closes them automatically once live traffic is captured. Cold heuristic `safety` / `safetyAxes` classifications are advisory only; unverified cold scans (`evidenceTier: "discovered"`) are blocked from execution until authenticated.

---

## Connect to Claude Code / Cursor & Common Workflows

### Inside Your AI Agent (Zero New UI)

```bash
claude mcp add webgraft -- npx -y webgraft mcp
npx webgraft init   # optional: scaffolds project Agent Skill (.agents/skills/webgraft-bridge/SKILL.md) + MCP snippet
```

Then just ask naturally:
- `"Connect to https://app.company.internal"` *(pops an auto-closing Chrome window only when login is required)*
- `"Approve Initech's pending order"` *(auto-locates ID → pops native OS confirmation card → verifies `before → after` state)*
- `"Refund order ORD-1002"` *(if out of your role boundary, blocks with 0 popups and drafts a handover note for an admin)*

### Standalone CLI (SSO, Existing Chrome, Offline HAR, Multi-Host & Workflows)

```bash
# Authenticate via headed SSO/MFA/QR or attach to an already logged-in Chrome (--remote-debugging-port=9222)
npx webgraft connect https://app.company.internal --name my-app --headed --verify
npx webgraft connect https://app.company.internal --name my-app --attach 9222 --verify

# Offline deterministic HAR 1.2 import (DevTools Network -> Preserve log -> Save all as HAR with content)
npx webgraft import har ./session.har --name my-app --base-url https://app.company.internal

# Multi-host portal + SSO + sub-app discovery with RBAC permission-key recall audit
npx webgraft analyze --site ./site-profile.json --check-permissions ./expected-perms.json --out ./cold.json
npx webgraft validate ./cold.json --strict

# Record a multi-step browser flow into a single-approval Composite Workflow
npx webgraft record my-app --attach 9222 --goal "Submit leave request"
npx webgraft run-workflow <workflowId> --app my-app

# Environment & Chrome CDP diagnostics
npx webgraft doctor
```

Every compiled capability carries 4-tier `evidenceTier` (`discovered` → `authenticated_reachable` → `pruned_403` → `runtime_verified`) and auditable 3-axis `safetyAxes` (`httpSemantics`, `dataSensitivity`, `blastRadius`). See [`docs/reference.md`](./docs/reference.md) for full `site-profile.json` schemas, HAR hygiene rules, CLI reference, security invariants, and `WebGraft-Bench v5` (`npm run eval`).

---

## What It Can — and Cannot — Do

- **Tier 1 (`pure-http`) — Best fit**: Standard REST, GraphQL, tRPC, form-urlencoded, multipart uploads, cookie/JWT/CSRF/SSO authenticated apps → direct Node `fetch()`, `0MB` Chrome.
- **Tier 2 (`page-fetch`) — Automatic fallback**: Apps with `SameSite` quirks or lightweight browser-context signing → falls back to a warm pooled browser page `fetch()` (still zero DOM clicking).
- **Tier 3 (Heavy JS anti-bot / obfuscated payload encryption) — Honest limit**: Sites using aggressive anti-bot VM obfuscation (e.g. dynamic hardware-fingerprinted signatures or CAPTCHAs) are **not** magically cracked; WebGraft surfaces the failure transparently instead of pretending to succeed.
- **Strict local-first security**: Session secrets live solely in `~/.webgraft/apps/<appId>/session.json` (`0600`) and never enter `capabilities.json` or Git.

## License

[MIT](./LICENSE)
