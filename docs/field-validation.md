# WebGraft Live Production Field Validation Report (Rounds 1–3)

> **Date**: 2026-12-01 (Round 1) · Updated 2026-12-26 (Rounds 2–3)  
> **Mode**: Cold static bundle compilation (`node scripts/blind-test.mjs`, zero backend source code, zero manual UI clicking, zero hardcoded site adapters)  
> **Scope of "0 Endpoint False Positives"**: Refers strictly to separating real business API endpoints from vendor libraries, router objects, and static assets. Cold heuristic `safety` tiers remain advisory until authenticated session capture + read-only verification.

---

## Summary Scorecard (7 Live Production Web Portals)

| # | Live Production Target | Bundler / Stack | Chunks Scanned | Resolved APIs | Unresolved Dynamic-Prefix | Safety Conflicts Caught | Endpoint False Positives | Elapsed |
|---|---|---|---|---:|---:|---:|---:|---:|
| 1 | `https://preview.pro.ant.design/` | Webpack 5 + Umi + React | 36 (38 vendor skipped) | **25** | 0 | 0 | **0** | 6.2s |
| 2 | `https://panjiachen.github.io/vue-element-admin/` | Webpack 4 + Vue CLI (inline map) | 76 (3 vendor skipped) | **14** | 0 | 0 | **0** | 7.4s |
| 3 | `https://www.vben.pro/` | Vite 6 + Rolldown + Vue 3 | 100 (10 vendor skipped) | **41** | 0 | 0 | **0** | 4.2s |
| 4 | `https://app.cal.com/auth/login` | Next.js App Router | 63 | **6** | 3 | 0 | **0** | 5.7s |
| 5 | `https://vue.ruoyi.vip/` | Spring Boot + Vite + Vue 3 (RuoYi) | 68 (2 vendor skipped) | **123** | 0 | **2*** | **0** | 3.1s |
| 6 | `https://demo.gin-vue-admin.com/` | Go Gin + Vite + Vue 3 (GVA) | 100 | **149** | 0 | **2** | **0** | 4.4s |
| 7 | `https://pro.arco.design/` | ByteDance Arco Design Pro | 3 | **1** | 5 | 0 | **0** | 1.9s |
| **Total** | **7 Heterogeneous Production Stacks** | Webpack 4/5, Vite 6/Rolldown, Next.js | **446 chunks** | **359** | **8** | **4** | **0** | **1.9s–7.4s** |

*\*Including `GET /monitor/logininfor/unlock/:param0` caught during this field validation run and added to fail-closed `GET_CONFLICT_WRITE_VERBS` in v0.3.0.*

---

## Honest Engineering Findings (What Worked vs Real Friction Found)

### What Worked Cleanly Out of the Box
1. **Large Enterprise Admin Portals (100+ endpoints)**: Both **RuoYi** (123 endpoints in 3.1s) and **Gin-Vue-Admin** (149 endpoints in 4.4s) compiled cleanly across lazy-loaded modules with zero vendor noise, automatically extracting static auth hints (`authorization`, `x-token`) and gateway prefixes (`/prod-api`, `/api`).
2. **Honest Dynamic-Prefix Accounting**: On both **Cal.com** (`/:origin/v1/credits`, `/:origin/v1/generation`, `/:origin/v1/report`) and **Arco Design Pro** (`/:Oo/admin/api/notice/list`, `/:domain/v1/user/webid/:param0/update`), WebGraft refused to hallucinate missing prefixes and surfaced all 8 paths cleanly in `ir.unresolved` — ready for automatic runtime closure (`runtime-direct` + `runtime-prefix-cascade`) once a session is captured.
3. **Fail-Closed Safety Conflict Detection**: Real portals genuinely ship mutating `GET` endpoints (e.g. RuoYi's `GET /monitor/logininfor/unlock/:id` and GVA's mutating `GET` actions). Field validation directly exposed `unlock`/`lock`/`clean`/`clear`, which are now enforced fail-closed in `src/ir/schema.mjs`.

### Real-World Friction & How v0.3.0 Addresses It
1. **Cross-Chunk `baseURL` Split (`vue-element-admin`, `RuoYi`, `Gin-Vue-Admin`)**:
   - *Observation*: When `axios.create({ baseURL: '/prod-api' })` lives in `request.js` while business modules live in separate lazy chunks, WebGraft records `/prod-api` in `target.apiBaseUrls` but keeps lazy-chunk paths un-prefixed during cold static scans to avoid corrupting multi-gateway endpoints (such as `/qiniu/upload/token`).
   - *v0.3.0 Mitigation*: Live runtime capture (`webgraft connect --headed` / `--attach 9222`) reconciles concrete prefixes and cascades learned gateway prefixes across unresolved paths automatically.
2. **Low Static Body Schema Completeness on Minified Wrappers**:
   - *Observation*: Minified JS wrappers (`request({ url, method: 'post', data })`) frequently pass opaque `data` identifiers from UI form state, leaving `schemaCompleteness: "none"` in cold static scans (e.g. 143/149 on Gin-Vue-Admin, 71/123 on RuoYi).
   - *v0.3.0 Mitigation*: Gate 1 emits explicit `MISSING_BODY_SCHEMA` warnings propagated into Gate 2 approval modals/tickets, while optional `--repo` / `--openapi` fusion and runtime CDP capture upgrade schema completeness automatically.
3. **Non-JSON Enterprise Payloads & Frontend Signing**:
   - *v0.3.0 Mitigation*: Added first-class `application/x-www-form-urlencoded`, `multipart/form-data` file uploads, safe binary/CSV attachment handling, multi-hop SSO/MFA + `localStorage` JWT capture, and automatic pooled Tier-2 `page-fetch` fallback (verified end-to-end against `fixtures/heterogeneous-portal/server.mjs`).

---

## Reproducing This Report

```bash
# Round 1 (7 portals) + Round 2 (Grafana Play & Gitea) + Round 3 (Immich & Vikunja)
node scripts/blind-test.mjs \
  https://preview.pro.ant.design/ \
  https://panjiachen.github.io/vue-element-admin/ \
  https://www.vben.pro/ \
  https://app.cal.com/auth/login \
  https://vue.ruoyi.vip/ \
  https://demo.gin-vue-admin.com/ \
  https://pro.arco.design/ \
  https://play.grafana.org/ \
  https://demo.gitea.com/ \
  https://demo.immich.app/ \
  https://try.vikunja.io/
```

---

## Round 2 Live Field Hardening (2026-12-25 · Grafana Play, RuoYi, Gitea & Arco)

Running cold + pure-HTTP live field probes against additional heterogeneous production stacks exposed 4 real-world compiler/safety gaps that were fixed and locked with regression tests (`test/real-world-field-v08.test.mjs`):

| Live Target | Before Fix | After Fix | Real-World Root Cause Fixed |
|---|---|---|---|
| `https://play.grafana.org/` | `0` CDN chunks · **`2` APIs** · `POST /access-control/roles` & `POST /api/user/auth-tokens/rotate` misclassified as `READ_POST` | **`100` chunks · `732` real APIs** · `18` perm gates · `POST /access-control/roles → WRITE`, `POST /admin/ldap/reload → WRITE`, `POST /api/user/auth-tokens/rotate → DANGEROUS_WRITE` · **5/5 public READ endpoints executed live via pure HTTP** (`283–649ms` WAN, `0MB` Chrome; `/api/org/invites` cleanly flagged `401/403`) | First-party static asset CDN auto-discovery (`grafana-assets.grafana.net`, strict zero-auth header stripping, telemetry/vendor CDNs still blocked); RTK Query `builder.mutation({ query: ... })` generic callback name no longer downgrades mutating `POST`s to `READ_POST`; added `rotate`, `reload`, `provision`, `regenerate`, `suspend`, `impersonate`, etc. |
| `https://vue.ruoyi.vip/` | `67` chunks · `133` APIs · **`5` permission gates** | `67` chunks · `133` APIs · **`89` live permission gates** (`1.77s`, zero source code) | Minified Vue 2 render calls (`a("el-button", { directives: [{ name: "hasPermi", value: [...] }] })`) and minified Vue 3 `resolveDirective`/`withDirectives` bindings |
| `https://demo.gitea.com/` | `13` corrupted unresolved paths (e.g. `/:param0/commits/:param1:h5/repo/search`) | **`2` clean dynamic unresolved paths** (`0` cross-function corruptions) | Function-local dynamic URL templates and 1–2 char minified variables (`e`, `r`, `n`) no longer bleed across sibling functions |
| `https://pro.arco.design/` | `0` chunks (CDN blocked) | **`1` first-party CDN bundle** (`lf-cdn-tos.bytescm.com`), `1` static API + `5` honest unresolved paths (`0.96s`) | First-party CDN discovery skips `unpkg.byted-static.com` and `collect-autotrack.js` telemetry while compiling the app's own CDN entry bundle |

---

## Round 3 Live Field Hardening (2026-12-26 · Immich, Vikunja, Gin-Vue-Admin, RuoYi & Vben 5.8)

Targeting modern OpenAPI SDK bundles (`oazapfts`, `@hey-api/openapi-ts`) and the #1 real-world friction from Round 1 (**minified wrapper `schemaCompleteness: "none"`**), Round 3 added `oazapfts` HTTP/body/query-builder extraction, OpenAPI `{param}` path normalization, lexical/Webpack/cross-chunk call-site & Vue/React form+rules schema propagation, and hex-prefixed vendor filtering (`test/real-world-field-round3-v081.test.mjs`):

| Live Target | Before Round 3 | After Round 3 | Real-World Root Cause Fixed |
|---|---|---|---|
| `https://demo.immich.app/` (SvelteKit + `oazapfts`) | `0` APIs · `0` schemas | **`365` real REST APIs** · **`170` with schemas** (`63` query, `122` path, cross-chunk DTO body e.g. `PUT /api/albums/assets [albumIds,assetIds]`) · live pure-HTTP `GET /api/server/config` (`200`, `343ms`) & `GET /api/server/features` (`200`, `425ms`), `GET /api/albums` cleanly returns `401` | Added `fetchJson`/`fetchText`/`fetchBlob`, `o.json`/`o.form`/`o.multipart` option unwrapping, minified `baseUrl` client binding, template trailing query-string helper extraction, and SvelteKit `/_app/immutable/` preload chunk discovery |
| `https://try.vikunja.io/` (Vite + `@hey-api/openapi-ts`) | `102` APIs · **`0` schemas** (`102/102 none`) | **`208` real REST APIs (+104%)** · **`139` with schemas** (`35` body e.g. `POST /api/v2/login [username,password,totp_passcode,long_token]`, `34` query, `106` path) · live pure-HTTP `GET /api/v2/info` (`200`, `368ms`) | Normalized OpenAPI `{param}` path placeholders (`/{id}` → `/:id`) and added spread-config (`{ url, ...e }`) intra- & cross-chunk call-site `{ body, query, path }` schema propagation |
| `https://demo.gin-vue-admin.com/` (Vite + Vue 3) | `65` APIs (60 chunks) · **`4` schemas** (`143/149 none` in Round 1) | **`150` APIs** (100 chunks; `84` in 60 chunks) · **`76` with schemas** (**`59` body schemas** e.g. `POST /authority/createAuthority [authorityId,authorityName,parentId]`, **`24` query schemas** — **12× increase**) | Cross-chunk ESM call-site propagation from Vue 3 `ref()`/`reactive()` forms + `rules`, plus hex-prefixed vendor filtering (`087AC4D233B64EB0vue-router...`) |
| `https://vue.ruoyi.vip/` (Webpack 4 + Vue 2) | `133` APIs · `89` perm gates · `52` schemas (`7` query) | `133` APIs · `89` perm gates · **`68` schemas** (`11` body, **`16` query** e.g. `GET /monitor/job/list [pageNum,pageSize,jobName,jobGroup,status]`) | Webpack 4 intra-chunk `n.d` export linking + Terser `SequenceExpression` require unwrapping + Vue 2 `data()`/`rules` (`required: !0`) propagation |
| `https://www.vben.pro/` (Vite 6 + Rolldown + Vben 5.8) | `1` API (under 60 chunks) | **`42` APIs** (`18` schemas) under default `100`-chunk budget | Deprioritized utility/i18n/icon/theme chunks (`score=2`) while boosting `sdk`/`client`/`core`/`routes` chunks (`score=100`) |
