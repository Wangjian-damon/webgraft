# Changelog

All notable changes to `webgraft` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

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
