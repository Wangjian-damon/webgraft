<p align="right"><strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a></p>

# WebGraft (`webgraft`)

[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg)](./LICENSE)
[![Node >= 22](https://img.shields.io/badge/Node-%3E%3D22-60a5fa.svg)](#quick-start)
[![Runtime Browser](https://img.shields.io/badge/Runtime%20Chrome-0MB-a78bfa.svg)](#verified-benchmarks--real-world-blind-tests)
[![Tests](https://img.shields.io/badge/Tests-58%2F58%20passing-22c55e.svg)](#quick-start)
[![CI](https://github.com/Wangjian-damon/webgraft/actions/workflows/ci.yml/badge.svg)](https://github.com/Wangjian-damon/webgraft/actions/workflows/ci.yml)
[![Dependencies](https://img.shields.io/badge/Dependencies-1%20(oxc--parser)-38bdf8.svg)](#quick-start)

> **Turn the fragmented internal portals & legacy ERPs you have access to into an invisible, permission-scoped Personal Capability Graph inside your AI Agent — 100×–350× faster pure-HTTP execution, fail-closed human confirmation, and zero new dashboards.**

<p align="center">
  <img src="./docs/assets/webgraft-demo.gif" alt="WebGraft vs Browser Agent: 200x+ Pure-HTTP speed, Fail-Closed OS Approval Modal, and 12ms Bundle-Diff Self-Heal" width="100%" />
</p>

**WebGraft** lives silently inside **Claude Code, Cursor, Antigravity, DSH, or OpenClaw** via an ultra-lean **7-tool MCP bridge (`~1,100` tokens)**. It compiles authorized web apps from **live JS bundles (`oxc-parser` AST) + optional repo/OpenAPI/HAR + inherited user session**, maps your **exact role & permission boundary**, evaluates **whether a task can be completed (and what you can do next if blocked)**, enforces **fail-closed native OS human confirmation (EN/ZH) + Post-Write Read-Back verification**, and **auto-heals in milliseconds via Bundle-Diff** when portals silently upgrade.

---

## Why WebGraft?

| Approach | Examples | What Breaks in Real Enterprise Use |
|---|---|---|
| **Browser / DOM Agents** | Browser Use, Stagehand, Playwright MCP | Boot & drive full Chromium DOM every step (**5–20s**, 600MB RAM, burns VLM/LLM tokens, fragile selectors) |
| **Static HAR Converters** | AnythingMCP, `har-mcp` | Only capture the 3 endpoints you clicked; shatter on CSRF rotation, auth expiry, or app upgrades |
| **Site-Owner Protocols** | WebMCP | Require legacy ERP / internal SaaS teams to rewrite their frontend (99% never will) |
| **WebGraft** | **`npx webgraft`** | **Compiles JS Bundle AST + Inherited RBAC → Permission-Scoped Personal Capability Graph + Pure HTTP (<2ms local / <150ms remote) + Fail-Closed Confirmation + Bundle-Diff Self-Heal** |

---

## Core Capabilities

1. **Permission-Scoped Personal Capability Graph & Task Feasibility Advisor**
   - Automatically captures your logged-in identity, role, and permissions (`/session`, `/me`, `/login`, custom auth headers `Cookie` / `Bearer` / `X-Token` / `X-Access-Token`) and prunes `403` boundaries on the fly.
   - Keeps the capability graph **internal** so users never have to memorize admin menus — instead, for every natural-language request, WebGraft tells the Agent:
     - **Can it be completed?** (`CAN_COMPLETE_NOW`, `AUTO_RESOLVE_THEN_ACT`, `NEEDS_CONFIRMATION`) with logical execution steps & auto-resolution of missing entity IDs;
     - **If blocked by permissions (`BLOCKED_PERMISSION`)**, blocks **before** popping any dialog, points to a safe read-only `prepAction` to pull facts, and gives concrete **"what you can do next"** unblock options (e.g., ready-to-send handover summary for an `admin` colleague).
2. **3-Layer Quality Gates & Fail-Closed Unforgeable Human Confirmation**
   - **Gate 1 (Pre-Flight)**: Deterministic `<0.1ms` schema, required-param, enum, and type check before touching the network.
   - **Gate 2 (Fail-Closed Human Confirmation on `run_write`)**:
     - Pops a clean, jargon-free **native desktop confirmation modal** (macOS / Windows — default button is always `Cancel`, 55s timeout auto-denies) that the AI cannot forge or bypass even if the Agent host auto-approves MCP calls.
     - Automatically fails closed to **SHA-256 parameter-bound single-use cryptographic tickets** (`--strict-tickets`) in headless / SSH / CI / chat-bot environments.
   - **Gate 3 (Post-Write Read-Back Verification)**: Automatically locates the exact parent `GET` detail endpoint (ignoring `/logs` or `/invoice` sub-resources), verifies the persisted write, and computes field-level `before → after` receipts.
3. **Pure Business Outcome Delivery (Zero Scripts, Zero Plumbing)**
   - Ships with an Agent skill (`skills/webgraft/SKILL.md`) that keeps the assistant focused on **what was accomplished, verified before → after effect, and where to view it** — never dumping `.mjs` scripts, HTTP paths, or raw JSON.
4. **Bundle-Diff Self-Healing & Runtime Unresolved-Prefix Closure**
   - When an ERP silently ships breaking `v1 → v2` endpoint moves or parameter renames (`/api/v1/orders` → `/api/v2/orders`, `keyword` → `searchTerm`), WebGraft catches `404`/`400`, re-fetches live chunks, diffs the AST capability graph, remaps renamed parameters, persists the updated IR, and retries in **~6–13ms** with 0 UI clicks.
   - When cold static scans encounter dynamic gateway prefixes (`/${env}/api/v1/resource-ql`), WebGraft surfaces them honestly in `ir.unresolved` and **automatically resolves + cascades them** (`runtime-direct` + `runtime-prefix-cascade`) the moment live traffic is captured.
5. **Real Enterprise Auth, Protocols & Domain-Agnostic Routing (v0.3–v0.5)**
   - **Multi-hop SSO / OAuth / MFA Guard**: Never closes headed login windows prematurely on intermediate IdP/MFA cookies; captures `localStorage` / `sessionStorage` JWTs (incl. Pinia/Vuex stores) and cross-origin sibling API gateways (`admin.corp.com` → `api.corp.com`).
   - **Non-JSON Enterprise Protocols + Pooled Tier-2 Fallback**: Native `application/x-www-form-urlencoded`, `multipart/form-data` file uploads, safe binary/CSV attachment exports, and automatic fallback to a **warm pooled browser page context** when endpoints enforce frontend `x-sign`/WAF checks.
   - **Domain-Agnostic BM25 Router + Compact LLM Index**: Routes arbitrary non-ERP domains (call centers, helpdesks, HR, finance, DevOps) in `<1ms` and surfaces a compact domain-grouped `compactIndex` whenever semantic LLM judgment is needed.
   - **Zero-Dependency Raw CDP + Dynamic Script AST Harvesting**: Handles `>5MB` local CDP frames without Undici inflate caps, survives `about:srcdoc` micro-frontend iframes with automatic page-level fallback, and harvests lazy JS sub-app chunks & lowcode page-schemas live.
6. **Hub-Ready Discovery Contracts (`schemaVersion: "0.7.0"`)**
   - **Frontend RBAC `permissionGates` + Recall Audit (`--check-permissions`)**: Extracts permission gates (calls, React/minified component props such as `buttonKey`/`permissionKey` with `customPath`, Vue `<template>` & render directives, route `meta`, homogeneous permission constant tables) with `{ chunk, source, span }` provenance and audits them against an expected key list (reporting both `exact` and normalized separator/case matches plus explicit `missed[]`).
   - **Capability-Graph Join Keys & Honest `unresolved`**: Every capability carries `host`, `resolvedPathTemplate`, `systemKeyHint`, `systemKeyCandidates`, and `prefixCandidates`; unresolved dynamic prefixes (e.g. ``/${systemKey}-proxy/acf-ql``) stay explicit with `expr / chunk / span / reason` and strict per-origin closure isolation.
   - **4-Tier `evidenceTier` & Non-Overclaiming Cold Scans**: Grades every capability as `discovered` → `authenticated_reachable` → `pruned_403` → `runtime_verified`. Cold scans (`authCaptured: false`) never claim capabilities are actionable and explicitly mark unverified high-risk writes as non-executable. Note: `authenticated_reachable` requires an authenticated session **and** running `--verify` (`verify: true` in MCP).
   - **Auditable 3-Axis `safetyAxes`**: Splits safety into `httpSemantics`, `dataSensitivity`, `blastRadius`, and `requiresHuman` with traceable `rules[]` (heuristic/advisory only — human approval & backend RBAC remain the gate).
   - **Offline Deterministic HAR 1.2 Import (`webgraft import har` / MCP `harvest_app mode="har"`)**: Imports DevTools HAR files deterministically (filtering `OPTIONS`/3xx/third-party noise, redacting sensitive body examples, normalizing UUID/ObjectId/ULID/enterprise prefix IDs onto static templates, grading 2xx as `runtime_verified`, 403 as `pruned_403`, 401/5xx as `discovered`). Offline by default — pass `--verify` to probe remaining READ endpoints.
   - **Multi-Host `--site` Profiles & Manifest-Aware `diff`**: Scans multiple hosts in one run (with per-host `timeoutMs`/`retries`, graceful `unreachable` isolation, and per-host `elapsedMs` in `runManifest.hosts[]`) and explains added/removed/moved endpoints, evidenceTier shifts, and permission-gate deltas across runs.
7. **Cross-File ES/TS Compiler, Security Hardening & Closed-World Evaluation (`v0.7.0`)**
   - **Single-Parse Cross-File Module Linker**: Resolves barrel re-exports (`export * from`), `@/` path aliases, shared `axios.create({ baseURL })` clients, bare URL-first calls (`request`/`$fetch`/`ofetch`/`ky`), ambient `.d.ts` `declare namespace` types, TS utility types (`Partial`/`Required`/`Pick`/`Omit`/`Readonly`), GraphQL `fragment` interpolation, `Array.join('/')` / `new URL()`, Vite 5/6 base64url chunk hash maps, and lexical-scope minified constants — while skipping `*.test.*` / `*.spec.*` files in `--repo` scans.
   - **Production Security & Runtime Invariants**: Sandboxed MCP file I/O (`FS_SANDBOX_VIOLATION`), atomic origin-bound approval tickets, post-approval WRITE drift guard, RFC 6265 cross-host cookie isolation, fail-closed CDP `--attach`, and HTTP `200` `text/html` SSO login page detection (`AUTH_EXPIRED`).
   - **WebGraft-Bench v4 (`npm run eval`)**: Built-in offline L1–L4 closed-world benchmark (10 Dev + 6 Held-Out Lockbox stacks, 8 Security Red-Team tests, 4 Chaos tests, 4 Self-Heal tests, 467-capability bilingual routing, and 1.2 MB minified scale stress).

---

## Verified Benchmarks & Real-World Blind Tests

### 1. Apples-to-Apples ERP Runtime Benchmark (`npm run bench`) & WebGraft-Bench v4 (`npm run eval`)
Same 3-step authenticated ERP workflow (REST list + POST search + GraphQL query) with `HttpOnly` Cookie + rotating CSRF + dual-role RBAC (`operator` vs `admin`):

| Metric | Measured Result |
|---|---|
| Warm Browser DOM workflow *(same session, sequential, excl. LLM wait)* | **34.2 ms avg** |
| **WebGraft Pure-HTTP Sequential (apples-to-apples, 0 Chrome)** | **2.61 ms avg (13.1× faster)** |
| **WebGraft Pure-HTTP Parallel (`Promise.all`)** | **1.35 ms avg (25.3× faster)** |
| Cold Browser startup + DOM workflow *(unamortized launch)* | **601.0 ms avg (230× vs pure-HTTP)** |
| **Breaking Portal Upgrade (`v1 → v2`: URL moved + `keyword → searchTerm`)** | **Self-healed in ~12.5 ms** via Bundle-Diff AST (0 UI clicks) |
| **WebGraft-Bench v4 (`npm run eval`, `$0` LLM, `~1.5s`)** | **Dev `1.000` (10/10) · Held-Out `1.000` (6/6) · Security `8/8` · Chaos `4/4` · Self-Heal `4/4` · L4 1.2 MB Stress `F1=1.000` (`FP=0`, `247 ms`)** |
| **Real OSS Repo Field Checks (`--repo`)** | **`RuoYi-Vue3` (77 files, 129 ms): 130 APIs (incl. 10/10 `proxy.download` exports) + 48 `v-hasPermi` gates · `ant-design-pro` (145 files, 296 ms): 28 APIs + ambient `.d.ts` & `Partial<T>` schemas** |
| Global Multi-App MCP Schema Footprint | **7 tools (~1,100 tokens total)** — stays constant even across 10 portals & 500 endpoints |

### 2. Cold Blind Tests on 7 Live Production Web Apps (`npm run blind-test`, zero source code)

Full field report with honest friction notes: [`docs/field-validation.md`](./docs/field-validation.md).

| Live Production Target | Bundler / Stack | Real APIs Discovered | Unresolved Dynamic-Prefix | Endpoint False Positives | Elapsed |
|---|---|---|---:|---:|---|
| `preview.pro.ant.design` | Webpack 5 + Umi + React | **25 APIs** (36 chunks, 38 vendor skipped) | 0 | **0** | 6.2s |
| `panjiachen.github.io/vue-element-admin` | Webpack 4 + Vue CLI (inline map) | **14 APIs** (76 lazy chunks) | 0 | **0** | 7.4s |
| `www.vben.pro` | Vite 6 + Rolldown + Vue 3 | **41 CRUD APIs** (100 chunks) | 0 | **0** | 4.2s |
| `app.cal.com/auth/login` | Next.js App Router | **6 APIs** (static `.md`/`/_head` filtered) | 3 | **0** | 5.7s |
| `vue.ruoyi.vip` | Spring Boot + Vite + Vue 3 (RuoYi) | **123 APIs** (2 `GET` write-conflicts caught) | 0 | **0** | 3.1s |
| `demo.gin-vue-admin.com` | Go Gin + Vite + Vue 3 (GVA) | **149 APIs** (2 `GET` write-conflicts caught) | 0 | **0** | 4.4s |
| `pro.arco.design` | ByteDance Arco Design Pro | **1 API** | 5 | **0** | 1.9s |
| **Total (7 Stacks)** | Webpack 4/5 · Vite 6 · Next.js | **359 Real APIs** | **8** | **0** | **1.9s–7.4s** |

> **Scope of "0 False Positives" & Cold-Extraction Safety Boundary**: `0` applies strictly to **API endpoint discovery** (separating real business endpoints from vendor/static noise). In unauthenticated cold static extraction (`webgraft analyze`), heuristic `safety` tiers (`READ` / `READ_POST` / `WRITE` / `DANGEROUS_WRITE`) are **advisory only** and must **never** be treated as a standalone unattended write-safety gate. WebGraft surfaces `safetyConflict`, `safetyEvidence`, `schemaCompleteness`, `unresolved` dynamic-prefix paths, and explicit `authHints` (`authCaptured: false` until login) — and fails closed on `GET` + mutating-verb conflicts and unknown `POST` endpoints.

---

## Architecture

```mermaid
flowchart LR
  S1["1. Live JS Bundles<br/>(Webpack 4/5, Vite, Next.js)"] --> IR
  S2["2. Optional Source Repo / OpenAPI<br/>(TS, TSX, Vue SFC, Swagger)"] --> IR
  S3["3. Inherited Human Auth & Role<br/>(CDP Headed SSO / --attach 9222)"] --> IR

  IR["Role-Scoped Personal Capability Graph<br/>~/.webgraft/apps/ (Zero Secrets in IR)"] --> MCP["Ultra-Thin 7-Tool MCP<br/>(~1,100 tokens) + Agent Skill"]
  IR --> CLI["Standalone CLI"]
  MCP --> PLAN["Task Feasibility &<br/>Unblock Advisor"]
  PLAN --> GATE["3-Layer Quality Gate<br/>Pre-Flight · Fail-Closed Modal · Read-Back"]
  GATE --> EXEC["Pure-HTTP Runtime (<150ms)<br/>+ Outcome Receipt + Audit Log"]
  EXEC -- "404 / Schema Drift" --> HEAL["Bundle-Diff Self-Heal<br/>Re-parse chunks & patch IR (~6ms)"]
  HEAL --> EXEC
```

---

## Quick Start

Requires **Node.js >= 22** (uses native `fetch` + zero-dependency raw RFC 6455 CDP WebSocket; single runtime dependency `oxc-parser`).

### 1. Connect inside Claude Code / Cursor / DSH / OpenClaw (Zero New UI)

```bash
# Add WebGraft MCP server once
claude mcp add webgraft -- npx -y webgraft mcp

# Optional: generate project-level Agent Skill (.agents/skills/webgraft-bridge/SKILL.md) + MCP snippet
npx webgraft init
```

Then just talk naturally in your AI Agent:
- `"Connect to our internal ERP at https://erp.company.internal"` *(pops an auto-closing Chrome login window only if auth is required)*
- `"Approve Initech's pending order"` *(auto-locates the order → pops fail-closed confirmation card → verifies persisted state → delivers clean before/after outcome)*
- `"Refund order ORD-1002"` *(if your role lacks permission, blocks with 0 popups, pulls order facts, and drafts a ready-to-send handover message for an admin)*

### 2. Standalone CLI (Great for Enterprise Intranet / Existing Chrome SSO)

```bash
# Option A: Compile + open Chrome to log in via corporate SSO/MFA/QR + verify READ endpoints
npx webgraft connect https://erp.company.internal --name my-erp --headed --verify

# Option B: Attach to your already logged-in Chrome (started with --remote-debugging-port=9222)
npx webgraft connect https://erp.company.internal --name my-erp --attach 9222 --verify

# Inspect compiled capabilities & playbooks (stored under ~/.webgraft/apps/<name>/)
npx webgraft apps
npx webgraft ask "list pending orders" --execute

# Discovery Workflows (Multi-Host Site Profile, Permission Audit, HAR Import, Manifest Diff)
# 1) Multi-host site scan with per-host timeout/retries & expected permission-key audit:
npx webgraft analyze --site ./site-profile.json --check-permissions ./expected-perms.json --out ./cold.json

# 2) Incremental live harvest from logged-in Chrome (with --page-level fallback & diff vs cold scan):
npx webgraft harvest my-erp --attach 9222 --wait-ms 20000 --diff ./cold.json --verify

# 3) Deterministic offline HAR 1.2 import (DevTools Network -> Preserve log -> refresh home/bootstrap page & browse pages incl. 2xx + 403 -> Save all as HAR with content):
npx webgraft import har ./portal-session.har --name my-erp --base-url https://erp.company.internal --diff ./cold.json
#    (Add --verify to also live-probe uncaptured READ endpoints for authenticated_reachable;
#     if the HAR omits home/identity response bodies, output flags principalCaptured=false + principalNote)
#    MCP equivalent: harvest_app({ mode: "har", harPath: "/abs/path/to/portal-session.har", diffFromPath: "/abs/path/to/cold.json" })

# 4) Verify any generated IR strictly against the v0.7.0 contract (structural, cold-scan & secret-redaction invariants):
npx webgraft validate ./cold.json --strict

# 5) Run offline closed-world WebGraft-Bench v4 evaluation suite:
npm run eval

# Run the local interactive demo without touching any real system
npm run demo:chat
```

Example `site-profile.json`:
```json
{
  "name": "corp-portal-suite",
  "timeoutMs": 12000,
  "retries": 1,
  "hosts": [
    { "url": "https://portal.company.internal", "role": "portal" },
    { "url": "https://login.company.internal", "role": "auth", "timeoutMs": 8000 },
    { "url": "https://space.company.internal", "role": "subsystem", "systemKey": "space" }
  ],
  "prefixes": { "systemKey": "space-proxy" },
  "expectedPermissions": "./expected-perms.json"
}
```

- **`prefixes` resolution semantics**: Top-level `prefixes` (and CLI `--prefix k=v`) only resolve entries in `unresolved` that have a dynamic `prefixTemplate` (e.g. `/:systemKey-proxy/acf-ql`). Matching order is: (1) exact template key (`"/:systemKey-proxy": "/space-proxy"`), (2) template variable name (`"systemKey": "space"` or `"space-proxy"`), (3) wildcard fallback (`"*": "/default-proxy"`). Static capabilities without dynamic prefixes are unchanged, and applied mappings are recorded in `target.resolvedPrefixes`.

> **HAR Sensitive-Data Hygiene & Principal Capture**: HAR files contain live cookies and auth tokens. Process `.har` files **locally only**, never commit them to Git, delete exported `.har` files after import, and remove `~/.webgraft/apps/<appId>/session.json` (`0600`) whenever you want to clear stored sessions. To populate `principal` (username, roles, menus, authorized systems), enable **Preserve log**, refresh the portal home/bootstrap endpoint (e.g. `/api/v1/home` or `/me`), and export with **Save all as HAR with content**.

---

## Security & Honest Execution Boundaries

- **Local-First & Strict Secret Isolation**: Session cookies, Bearer tokens, custom auth headers, and CSRF tokens live strictly in `~/.webgraft/apps/<appId>/session.json` (`0600`) and are **never** written into `capabilities.json` or Git.
- **Inherited Human RBAC + 403 Self-Pruning**: Executes strictly under the employee's real authenticated session — zero privilege escalation (handles both standard HTTP `401/403` and enterprise HTTP `200` JSON error envelopes).
- **Hard Read/Write Tool Separation & Fail-Closed Confirmation**: `run_read` physically refuses any `WRITE` or `DANGEROUS_WRITE` capability (`READ_ONLY_TOOL_VIOLATION`). `run_write` enforces fail-closed native OS confirmation by default, falling back to single-use SHA-256 parameter-bound tickets (`--strict-tickets`) in headless environments.
- **3-Tier Execution Honesty**:
  - **Tier 1 (`pure-http`)**: Direct Node `fetch()` — zero Chrome, millisecond execution.
  - **Tier 2 (`page-fetch`)**: In-page `fetch()` via CDP (`--mode page-fetch`) for `SameSite`/proxy quirks — still zero DOM clicks.
  - **Tier 3 (Frontend-signed / encrypted payloads)**: Honestly surfaced rather than silently pretending to succeed.

## License

[MIT](./LICENSE)
