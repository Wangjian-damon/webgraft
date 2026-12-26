# Changelog

All notable changes to `webgraft` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.8.1] - 2026-12-26

Real-world production field hardening validated across Grafana Play, Immich, Vikunja, Gin-Vue-Admin, RuoYi, Gitea, Arco Design Pro, and Vben Admin 5.8 (see [docs/field-validation.md](./docs/field-validation.md)).

### Added
- **Zero-Auth First-Party Static Asset CDN Discovery (`src/extract/bundle-loader.mjs`, `src/core/workflows.mjs`, `bin/cli.mjs`)**: Automatically follows first-party CDN bundle origins declared in entry HTML (`grafana-assets.grafana.net`, `lf-cdn-tos.bytescm.com`) by default (opt-out via `--allow-cross-origin=false`), with strict safe-header allowlisting (`user-agent`, `accept`, `accept-language`), telemetry/public-CDN blocking, bounded 5-hop manual redirect validation, and post-redirect relative chunk & ESM module resolution (`play.grafana.org`: `2 → 732` APIs).
- **`oazapfts` OpenAPI SDK & SvelteKit Support (`src/extract/ast-extractor.mjs`)**: Extracts `fetchJson`/`fetchText`/`fetchBlob` calls, unwraps `o.json`/`o.form`/`o.multipart` option builders, binds lexically scoped `baseUrl` clients, extracts query schemas from template-literal query-string helpers, and discovers SvelteKit `/_app/immutable/` and Next.js `/_next/static/chunks/` preload arrays (`demo.immich.app`: `0 → 365` APIs, `170` with schemas).
- **OpenAPI `{param}` Path Normalization**: Normalizes `/{id}` / `/{bot}` placeholders in `@hey-api/openapi-ts` and `openapi-fetch` bundles into `:id` / `:bot` path parameters without altering query strings (`try.vikunja.io`: `102 → 208` APIs).
- **Lexical, Webpack & Cross-Chunk Call-Site + Form/Rules Schema Recovery (`src/extract/callsite-schema.mjs`, `src/extract/module-linker.mjs`)**: Recovers body/query/path schemas and `required` flags from direct object literals, spread-config wrappers (`{ url, ...e }`), destructured DTO params, Vue 2 Options API `data()`/`rules` (`required: !0`), Vue 3 `ref()`/`reactive()` + `rules`, React `useState()`, Webpack 4/5 intra-chunk exports (including Terser `SequenceExpression` requires & numeric module IDs), and cross-chunk ESM call sites keyed by exact `Function` AST node (`demo.gin-vue-admin.com`: `4 → 76` schemas; `try.vikunja.io`: `0 → 139` schemas; `vue.ruoyi.vip`: `52 → 68` schemas).
- **Minified Vue 2 & Vue 3 Permission Directives (`src/extract/permission-gates.mjs`)**: Extracts compiled Vue 2 `{ directives: [{ name, rawName, value }] }` (including modifiers) and lexically scoped Vue 3 `resolveDirective`/`_resolveDirective`/`withDirectives` (including Rollup `$1` suffixes and inline minified calls; `vue.ruoyi.vip`: `5 → 89` live permission gates).

### Fixed
- **RTK Query & Generic Callback Safety Classification (`src/ir/safety.mjs`)**: Prevents generic callback symbol names (`query`, `fetcher`, `handler`) from downgrading mutating `POST`s to `READ_POST` or suppressing GET write conflicts / `pay*` RPC actions; expands unambiguous write/dangerous verbs (`rotate`, `reload`, `provision`, `regenerate`, `suspend`, `impersonate`, etc.) without false-positive noun collisions.
- **Minified Lexical Scope & Prototype-Key Safety (`src/extract/ast-extractor.mjs`, `src/extract/callsite-schema.mjs`)**: Eliminates cross-function bleed of minified local variables, dynamic URL templates, `CatchClause` params, and `clientBaseUrls` (`demo.gitea.com`: `13` corrupted unresolved paths → `2` clean); guards against `__proto__`/`prototype`/`constructor` keys and computed non-literal keys; excludes search/query/filter objects from edit-form validation `rules` so optional `GET` filters pass `validatePreFlight`.
- **Hex-Prefixed Vendor Filtering & Smart Chunk Priority (`src/extract/bundle-loader.mjs`)**: Strips leading Vite/GVA build-hash prefixes when classifying vendor/high-priority chunks and deprioritizes utility/i18n/icon chunks (`www.vben.pro`: `42` APIs in 100 chunks).
- **CDP Teardown & CI Stability (`src/cdp/browser.mjs`, `.github/workflows/ci.yml`, `test/`)**: Kills orphaned Chrome process trees & closes stdio pipes on launch timeout/early-exit, adds CI job timeouts, and scales CI-only performance test budgets.
- **Chunk Cache Invalidation (`src/extract/chunk-cache.mjs`)**: Bumps `CHUNK_CACHE_SCHEMA_VERSION` to `v1-0.8.1` so upgrading automatically invalidates stale `v0.8.0` cached AST extractions while `validateIrContract` remains backward-compatible with `0.8.0` IR files.

## [0.8.0] - 2026-12-25

### Added
- **Standalone Zero-Chrome Sandbox (`npx webgraft demo`)**: 1-second local live showcase (`src/runtime/demo.mjs`, supports `--json`) that runs real `oxc-parser` AST compilation, parallel pure-HTTP REST+GraphQL reads, RBAC `BLOCKED_PERMISSION`, `READ_ONLY_TOOL_VIOLATION`, fail-closed single-use SHA-256 approval tickets + Post-Write Read-Back verification, and live `v1 -> v2` Bundle-Diff self-healing with zero Chrome and zero external fixtures.
- **Trace-to-Workflow Compiler & Composite Workflows (`run_workflow`, `webgraft record` / `workflows` / `run-workflow`)**: Compiles multi-step browser/HAR traces into Composite Workflows with silent pre-flight reads, hidden HTML `formToken` extraction, dictionary enum grounding, session token bindings, and collapsed single human confirmation across multiple writes.
- **Legacy OA Single-URL RPC Splitting & Pinning**: Distinguishes distinct RPC actions multiplexed over a single endpoint (`?method=` / body `action=`) with per-action safety classification and callable readiness.
- **Chrome 146 Auto-Connect, Remote CDP & Diagnostics (`webgraft doctor`, `--attach auto`, `--browser-url`)**: Automatically discovers `DevToolsActivePort` and direct Chrome 146 WebSocket endpoints (`src/cdp/discovery.mjs`), plus a full environment/session/CDP/site diagnostic CLI (`src/runtime/doctor.mjs`).
- **100× Scale Compiler & Runtime Pipelines**: Content-addressed per-chunk AST cache (`src/extract/chunk-cache.mjs`), parallel AST worker (`src/extract/ast-worker.mjs`), response-shape dynamic path collapsing (`src/runtime/path-collapse.mjs`), and read-only batch `fanOut`/`join`/`filter`/`project`/`aggregate` pipelines (`src/runtime/read-pipeline.mjs`).
- **WebGraft-Bench v5 Frontier Suites & CI Regression Gate (`npm run eval:check`)**: Added L1-OA, L5 Trace-to-Workflow, and L6-Sim stateful dual-system OA+ERP evaluation suites enforced on every CI run.
- **Developer-First Documentation & Technical Reference**: Repositioned [README.md](./README.md) & [README.zh-CN.md](./README.zh-CN.md) with 10-second onboarding, honest warm vs cold benchmarks, refreshed `v0.8.0` demo GIF/MP4, and deep technical reference in [docs/reference.md](./docs/reference.md).

### Security
- **Deep Secret Leak Scanner & Reverse Credential Tainting (`src/ir/secret-scan.mjs`)**: Scans nested IR structures, URLs, and HAR examples for leaked credentials (`validate --session`) and scrubs known session tokens from recorded paths.
- **OA & Workflow Hardening**: Enforced WHATWG control-char URL smuggling rejection, backslash step path rejection, cross-origin redirect header isolation, QR/SSO HTML login redirect detection, approval ticket creation audit logs, and strict fail-closed cold-scan workflow refusal.

## [0.7.0] - 2026-12-18

### Security
- **MCP Filesystem Sandbox Hardening (P0-1)**: Confined MCP `run_read` `saveToPath` and `run_write` multipart `filePath` to explicit sandbox directories, blocking arbitrary local file write and local secret exfiltration (`FS_SANDBOX_VIOLATION`).
- **Post-Approval WRITE Drift Guard & Safe Self-Heal (P0-2)**: Blocked post-approval `WRITE`/`DANGEROUS_WRITE` endpoints from silently self-healing onto a drifted URL after human confirmation; hardened `healCapabilityFromBundleDiff` against ambiguous multi-param positional swaps and added per-capability `origin` awareness for multi-host drift.
- **Atomic Origin-Bound Approval Tickets (P0-3)**: Replaced read-modify-write ticket consumption with atomic lock-file consumption (preventing concurrent TOCTOU replay) and cryptographically bound approval digests to target `origin`.
- **Cross-Host Cookie Isolation (P0-4)**: Enforced RFC 6265 domain/path cookie scoping in pure-HTTP execution so cookies from one host never leak to sibling origins.
- **Fail-Closed Mutating GET Classification (P0-5)**: Prevented leading read verbs (e.g. `/api/v1/view/users/delete/:id`, `/api/v1/check/revoke/:id`) from downgrading mutating GET conflicts to `READ`.
- **Fail-Closed CDP `--attach` (P0-6)**: Refused to hijack unrelated Chrome tabs when `targetUrlMatch` finds no matching open tab (`CDP_TARGET_TAB_NOT_FOUND`).

### Added
- **Single-Parse Cross-File ES Module & TypeScript Linker (`src/extract/module-linker.mjs`)**: Links cross-file `export const/enum/interface/type/default`, barrel `export * from` / `export { A as B } from`, `@/` & `~/` path aliases, shared `axios.create({ baseURL })` clients, `.d.ts` ambient `declare namespace` types, and transitive TS inheritance across both `--repo` directories (`analyzeLocalDirectory`) and live multi-chunk ESM apps (`analyzeLiveUrl`).
- **Real-World OSS Framework Support (Validated on `ant-design-pro` & `RuoYi-Vue3`)**:
  - Bare URL-first HTTP calls: `request(url, opts?)`, `request<T>(url, opts?)`, `$fetch`, `ofetch`, `ky`, `axios(url, opts?)`, `http`, `service`.
  - TypeScript utility types (`Partial<T>`, `Required<T>`, `Readonly<T>`, `Pick<T, K>`, `Omit<T, K>`), `TSQualifiedName` (`API.LoginParams`), `TSTypeAliasDeclaration`, `interface ... extends`, `TSIntersectionType`, destructured `ObjectPattern` params, and nullable unions (`number | null`, `boolean | undefined`).
  - Relative export/download calls (`proxy.download("system/user/export", ...)`), 1-arg semantic path-param wrappers (`parseStrEmpty(userId)` → `:userId`), `Array.join('/')`, `new URL(path, base)`, and GraphQL `fragment` template interpolation with authoritative `!` required preservation.
  - Vite 5/6 & Rollup mixed-case base64url chunk hash maps (`assets/orders-Qp4rS7tU.js`) and hoisted chunk hash/name maps.
- **Real-World Entity ID & Runtime Auth Hardening**:
  - Normalized 24-hex MongoDB ObjectIds, 26-char Crockford Base32 ULIDs (upper/lower), and general enterprise prefix IDs (`PRJ-4209`, `TKT-801`) in `canonicalEndpointKey` without corrupting hyphenated path words.
  - Added HTTP `200` `text/html` SSO/login redirect detection in `detectResponseAnomaly` (classifying IdP login forms/redirects as `AUTH_EXPIRED` instead of silent `ok: true`).
  - Added OpenAPI `oneOf`/`anyOf` union property merging (with intersection-based `required`), OpenAPI 3.1 nullable scalars, `$ref`/`allOf`, Swagger 2.0 `basePath`/`#/definitions`, multipart schemas, and honest `schemaCompleteness`.
- **WebGraft-Bench v1→v4 Closed-World Evaluation Harness (`npm run eval`)**: Offline, `$0`-LLM L1–L4 benchmark suite (10 Dev + 6 Held-Out Lockbox stacks, 8 Security Red-Team tests, 4 Runtime Chaos tests, 4 Self-Heal tests, 467-capability bilingual L3 routing, and 1.2 MB minified bundle L4 scale stress) plus apples-to-apples fair `scripts/benchmark.mjs`.

### Fixed
- Lexical scope isolation (`fnStack`) prevents colliding minified short constants across sibling functions/closures from corrupting endpoint paths.
- Prevented raw `fetch()` calls from inheriting unrelated `axios.create({ baseURL })` file-level defaults, and prevented `axios.create` consumers with static URLs from being misclassified as wrapper functions.
- Eliminated `permissionGates` `constant-table` false-positive floods from mixed non-permission constant bags while preserving homogeneous minified permission tables and Vue `<template>` directives (`v-hasPermi`, `v-permission`).
- Fixed post-redirect `finalPageUrl` origin handling, inline script `bundleHash`, `truncatedChunks` accounting, and `--repo` default exclusion of `*.test.*`/`*.spec.*`/`__tests__`/`__mocks__`.
- Fixed intent router write-action orthogonality, past-participle/history-log READ disambiguation, numeric BM25 token noise, and `start`/`stop`/`submit`/`escalate` RBAC alignment.
- Replaced `Object.entries()` with zero-allocation `for...in` traversal in `walkAst`, cutting 1.2 MB minified bundle extraction latency by >2.3× (`557 ms → 247 ms`).

## [0.6.0] - 2026-12-17
- Hub-ready IR contract (`schemaVersion: "0.6.0"`), executable `validate --strict`, AST `permissionGates` + `--check-permissions` audit, join keys & `${systemKey}-proxy` unresolved provenance, 4-tier `evidenceTier`, 3-axis `safetyAxes`, deterministic offline HAR 1.2 import (`import har`), multi-host `--site` profiles, manifest-aware `diff`, D3 `about:srcdoc` hardening, and 4-gate CI (`lint:check`, `typecheck`, `test`, `test:pack`).

## [0.5.1] - 2026-12-16
- Uncompressed local CDP WebSocket (`>5MB`), disconnect fail-fast & `--page-level` fallback, qiankun Fetch JS AST harvesting, lowcode page-schema dataSource extraction, and Rsbuild chunk discovery.

## [0.5.0] - 2026-12-15
- Zero-race iframe capture, runtime dynamic script AST harvesting, `harvest` CLI, multi-entry `extraUrls`, and semantic action-conflict precision.

## [0.4.0] - 2026-12-14
- P0 write-intent safety isolation, BM25=0 ambiguity guard, ACF/home principal & business glossary, anchored unresolved cascade, safe `BLOCKED_PERMISSION`, and protocol metadata backfill.

## [0.3.0] - 2026-12-13
- Enterprise SSO/MFA & storage auth, runtime unresolved-prefix closure, form/multipart/binary protocols, pooled Tier-2 fallback, domain-agnostic BM25 router, and 7-portal field validation.

## [0.2.0] - 2026-12-12
- Ground-truth AST extraction, fail-closed safety conflicts, EN/ZH native approval i18n, and CI.
