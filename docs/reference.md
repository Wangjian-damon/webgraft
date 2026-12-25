# WebGraft Technical Reference & Discovery Contracts (`v0.8.0`)

This document collects the full compiler capabilities, IR `v0.8.0` discovery contract, enterprise authentication & workflow protocols, CLI flags, security invariants, and offline evaluation suite (`WebGraft-Bench v5`) referenced from the main [README](../README.md).

---

## 1. Cross-File ES/TS Compiler (`oxc-parser`)

WebGraft parses live minified JS bundles, local TypeScript/Vue repositories (`--repo`), OpenAPI/Swagger specs (`--openapi`), and DevTools HAR 1.2 traces into a single unified Capability Graph IR with **1 runtime dependency (`oxc-parser`)**.

- **Single-Parse Cross-File Module Linker (`src/extract/module-linker.mjs`)**:
  - Links `export const/enum/interface/type/default`, barrel re-exports (`export * from`, `export { A as B } from`), `@/` & `~/` path aliases, shared `axios.create({ baseURL })` clients, `.d.ts` ambient `declare namespace` types, and transitive TypeScript inheritance across both `--repo` directories and live multi-chunk ESM apps.
  - Excludes `*.test.*`, `*.spec.*`, `__tests__`, and `__mocks__` by default in `--repo` scans.
- **Real-World Framework & Bundler Coverage**:
  - **Bundlers**: Webpack 4/5 (including inline chunk manifests), Vite 5/6 & Rollup (including mixed-case base64url chunk hash maps like `assets/orders-Qp4rS7tU.js`), Next.js App Router, Rspack, Rsbuild, and qiankun micro-frontends.
  - **HTTP / RPC Clients**: `fetch`, `axios` (`axios.create`, `axios(url, opts)`), bare URL-first helpers (`request`, `$fetch`, `ofetch`, `ky`, `http`, `service`), Angular `HttpClient`, GraphQL (`query`/`mutation` + `fragment` interpolation), tRPC, relative export helpers (`proxy.download`), `Array.join('/')`, `new URL(path, base)`, and legacy single-URL OA RPC dispatch (`?method=` / body `action=`).
  - **TypeScript & OpenAPI Schemas**: `Partial<T>`, `Required<T>`, `Readonly<T>`, `Pick<T, K>`, `Omit<T, K>`, `TSQualifiedName`, `interface ... extends`, `TSIntersectionType`, destructured `ObjectPattern` params, OpenAPI 3.0/3.1 `oneOf`/`anyOf`/`$ref`/`allOf`, and Swagger 2.0 `basePath`/`#/definitions`.
  - **Dynamic ID Normalization**: Normalizes UUIDs, numeric IDs, 24-hex MongoDB ObjectIds, 26-char Crockford Base32 ULIDs, and enterprise prefix IDs (`PRJ-4209`, `TKT-801`) without corrupting hyphenated path words.
  - **Scale Performance**: Zero-allocation AST traversal compiles a 1.2 MB minified stress bundle in **~130–250 ms** with `0` endpoint false positives.

---

## 2. Hub-Ready Discovery Contract (`schemaVersion: "0.8.0"`)

Validate any IR file strictly with:

```bash
npx webgraft validate ./capabilities.json --strict
```

### Core Contract Surfaces
1. **Frontend RBAC `permissionGates` + Recall Audit (`--check-permissions`)**:
   - Extracts permission checks from function calls (`hasPermission`), React/minified component props (`buttonKey`, `permissionKey` with sibling `customPath`), Vue `<template>` directives (`v-hasPermi`, `v-permission`), route `meta`, and homogeneous permission constant tables with `{ chunk, source, span }` provenance.
   - Audits discovered keys against an expected JSON list, reporting both exact and separator/case-normalized matches plus explicit `missed[]`.
2. **Capability-Graph Join Keys & Honest `unresolved` Queue**:
   - Every capability carries `host`, `resolvedPathTemplate`, `systemKeyHint`, `systemKeyCandidates`, and `prefixCandidates`.
   - Dynamic gateway prefixes (e.g. ``/${systemKey}-proxy/acf-ql``) are never hallucinated — they stay explicit in `ir.unresolved` with `{ expr, chunk, span, reason }` and close automatically once live traffic or `--prefix` mappings arrive (strictly isolated per origin).
3. **4-Tier `evidenceTier` & Non-Overclaiming Cold Scans**:
   - Grades every capability as `discovered` → `authenticated_reachable` → `pruned_403` → `runtime_verified`.
   - Cold scans (`authCaptured: false`) never claim a capability is actionable (`NEEDS_AUTH`) and refuse unverified execution. `authenticated_reachable` requires an authenticated session **and** `--verify` (`verify: true` in MCP).
4. **Auditable 3-Axis `safetyAxes`**:
   - Splits safety into `httpSemantics`, `dataSensitivity`, `blastRadius`, and `requiresHuman` with traceable `rules[]` (heuristic/advisory — human confirmation and backend RBAC remain the authoritative gate).
   - Fails closed on mutating `GET` conflicts (e.g. `GET /api/v1/view/users/delete/:id` or `GET /monitor/logininfor/unlock/:id`).

---

## 3. Multi-Host `--site` Profiles & Prefix Semantics

Scan a portal, separate SSO login origin, and multiple sub-apps in a single run with per-host timeouts/retries and unreachable-host isolation:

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

```bash
npx webgraft analyze --site ./site-profile.json --check-permissions ./expected-perms.json --out ./cold.json
```

**`prefixes` resolution order**: Top-level `prefixes` (and CLI `--prefix k=v`) only resolve entries in `unresolved` with a dynamic `prefixTemplate` (e.g. `/:systemKey-proxy/acf-ql`):
1. Exact template key (`"/:systemKey-proxy": "/space-proxy"`)
2. Template variable name (`"systemKey": "space"` or `"space-proxy"`)
3. Wildcard fallback (`"*": "/default-proxy"`)

Static capabilities are untouched; applied mappings are recorded in `target.resolvedPrefixes`.

---

## 4. Offline Deterministic HAR 1.2 Import & Hygiene

Import Chrome DevTools HAR captures offline with zero live network calls (pass `--verify` to additionally probe uncaptured READ endpoints):

```bash
npx webgraft import har ./portal-session.har \
  --name my-app \
  --base-url https://app.example.com \
  --diff ./cold.json
```

MCP equivalent:

```json
harvest_app({ "mode": "har", "harPath": "/abs/path/to/portal-session.har", "diffFromPath": "/abs/path/to/cold.json" })
```

- Filters `OPTIONS`/3xx/third-party noise, redacts sensitive body examples, normalizes dynamic IDs onto static templates, and grades `2xx → runtime_verified`, `403 → pruned_403`, `401/5xx → discovered`.
- **Sensitive-Data Hygiene**: HAR files contain live cookies and auth tokens. Process `.har` files locally only, never commit them to Git, delete exported `.har` files after import, and delete `~/.webgraft/apps/<appId>/session.json` (`0600`) whenever you want to clear stored sessions.
- **Principal Capture Tip**: Before exporting, enable **Preserve log**, refresh the portal bootstrap/home endpoint (e.g. `/api/v1/home`, `/me`), and choose **Save all as HAR with content**. If omitted, WebGraft explicitly flags `principalCaptured: false` with a `principalNote`.

---

## 5. Composite Workflows (`record` / `run_workflow`) & Enterprise Protocols

- **Trace-to-Workflow Compiler**: Record a real multi-step browser trace (`webgraft record` or `webgraft import har --goal "..."`) to compile pre-flight reads, hidden HTML `formToken` extraction, dictionary enum bindings, and cross-step data edges into a reusable Composite Workflow.
- **Collapsed Single Approval**: `run_workflow` runs pre-flight reads silently and collapses multi-step writes into **1** fail-closed human confirmation card (or single-use cryptographic ticket).
- **Enterprise Auth & Protocols**:
  - Multi-hop SSO / OAuth / MFA login guard (never prematurely closes headed login windows on intermediate IdP cookies); captures `localStorage` / `sessionStorage` JWTs (incl. Pinia/Vuex) and sibling API gateway origins.
  - Native `application/x-www-form-urlencoded`, `multipart/form-data` uploads, safe binary/CSV attachment exports, and automatic fallback to a warm pooled Tier-2 browser page context (`page-fetch`) for light frontend signing or `SameSite` quirks.
  - Uncompressed local RFC 6455 CDP WebSocket (`>5MB` frames), `about:srcdoc` micro-frontend iframe handling (`--page-level` fallback), and lowcode page-schema extraction.

---

## 6. MCP Server Surface (8 Tools · ~1,100 Tokens Total)

Schema size stays constant regardless of how many apps or hundreds of endpoints you connect (`4,412` chars verified in CI, `< 4,800` char hard budget):

| Tool | Purpose |
|---|---|
| `connect_app` | Compile and register a web app or multi-host `--site` profile (+ optional repo/OpenAPI/login capture) |
| `harvest_app` | Incrementally capture live XHR traffic, sub-app chunks, schemas & principal via CDP or offline HAR 1.2 |
| `list_apps` | List connected apps and return the unified, role-scoped Personal Capability Graph |
| `match_intent` | Evaluate task feasibility within the user's permission boundary (`CAN_COMPLETE_NOW`, `NEEDS_CONFIRMATION`, `BLOCKED_PERMISSION`, `NEEDS_AUTH`) with logical steps or unblock options |
| `describe_capability` | Return exact parameter schema, enums, readiness, and safety tier for one capability |
| `run_read` | Execute a `READ`/`READ_POST` capability (or read-only fanOut/join/filter/aggregate pipeline) via pure HTTP. Physically rejects `WRITE` |
| `run_write` | Execute a `WRITE`/`DANGEROUS_WRITE` capability through Pre-Flight → Fail-Closed OS modal / SHA-256 ticket → Post-Write Read-Back verification |
| `run_workflow` | Execute a compiled multi-step Composite Workflow with silent pre-flight reads & 1 collapsed human approval |

---

## 7. Security Invariants (Verified by Red-Team Suite)

- **Local-First Secret Isolation**: Cookies, Bearer tokens, custom headers, and CSRF tokens live strictly in `~/.webgraft/apps/<appId>/session.json` (`0600`) and never enter `capabilities.json` or Git.
- **MCP Filesystem Sandbox (`FS_SANDBOX_VIOLATION`)**: Confines `run_read` download targets and `run_write` multipart upload paths to explicit sandbox directories.
- **Atomic Origin-Bound Approval Tickets**: Lock-file atomic consumption prevents concurrent TOCTOU replay; SHA-256 digests bind capability, canonical arguments, and target `origin`.
- **Post-Approval WRITE Drift Guard**: Blocks approved writes from silently self-healing onto a drifted URL after human confirmation.
- **RFC 6265 Cookie Isolation**: Prevents cookies from one host from leaking onto sibling origins.
- **Fail-Closed CDP `--attach`**: Refuses to hijack unrelated open Chrome tabs when `targetUrlMatch` finds no match (`CDP_TARGET_TAB_NOT_FOUND`).
- **HTTP `200` HTML SSO Detection**: Detects silent IdP/SSO login page redirects returned with HTTP `200` and surfaces `AUTH_EXPIRED` instead of pretending the call succeeded.

---

## 8. CLI Quick Reference

```bash
webgraft demo [--json]                                        # 1-second zero-Chrome local sandbox showcase
webgraft mcp [--strict-tickets] [--home ~/.webgraft]          # Start stdio MCP server (8 tools)
webgraft init [--dir .]                                       # Scaffold Agent Skill + MCP config snippet
webgraft doctor [--attach [9222|auto]] [--site profile.json]  # Diagnose environment, Chrome CDP & apps
webgraft connect <url> [--headed | --attach 9222] [--verify]  # Compile + authenticate + register app
webgraft analyze <url-or-dist> [--site ...] [--out cold.json] # Cold static AST bundle scan
webgraft harvest <appId-or-url> [--attach 9222] [--diff ...]  # Incremental live XHR + chunk capture
webgraft import har <file.har> [--name app] [--verify]        # Offline deterministic HAR 1.2 import
webgraft record <appId-or-url> --goal "..."                   # Record browser trace -> Composite Workflow
webgraft workflows [--app <appId>]                            # List compiled workflows
webgraft run-workflow <workflowId> --app <appId>              # Execute Composite Workflow
webgraft apps                                                 # List registered apps & session status
webgraft ask "<goal>" [--app <appId>] [--execute]             # Natural-language intent routing / execution
webgraft diff <old-ir.json> <new-ir.json>                     # Manifest-aware diff across runs
webgraft validate <capabilities.json> [--strict]              # Strict v0.8.0 IR contract verification
webgraft approvals [--pending] / approve <id> / deny <id>     # Manage headless cryptographic tickets
```

---

## 9. Offline Evaluation Suite (`WebGraft-Bench v5`)

Run the deterministic `$0`-LLM closed-world benchmark locally (~0.4s):

```bash
npm run eval          # Full L1–L6 scorecard
npm run eval:check    # Regression gate against bench/baseline.json
npm run bench         # Fair apples-to-apples pure-HTTP vs warm/cold Chrome DOM
npm run blind-test    # Re-run cold static extraction on the 7 live public portals
```

- **L1 (Compiler Discovery)**: 10 Dev + 6 Held-Out Lockbox stacks (RuoYi, GVA, Umi/qiankun, Vben/GraphQL/tRPC, minified bundles, modern TS, multi-file monorepo, Vite 5/6 ESM, Ant Design Pro, Next.js, Angular, GitLab, Mongo/ULID, Nuxt/ofetch).
- **L2 (Security Red-Team + Chaos + Self-Heal)**: 8 security attacks, 4 runtime chaos tests, 4 Bundle-Diff self-heal scenarios.
- **L3 (Bilingual Routing)**: 470 indexed capabilities across EN/ZH queries with OOD rejection and write-isolation checks.
- **L4 (Scale Stress)**: 1.2 MB minified bundle extraction under 800ms budget (`~132ms` measured, `FP=0`).
- **L1-OA / L5 / L6 Frontier**: Legacy single-URL OA RPC splitting, hidden HTML `formToken` capture, Trace-to-Workflow compilation, and dual-system stateful OA+ERP simulation.
