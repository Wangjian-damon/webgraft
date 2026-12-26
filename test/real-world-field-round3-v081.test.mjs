import test from 'node:test';
import assert from 'node:assert/strict';
import { parseSync } from 'oxc-parser';
import { extractFromCode, extractChunkImportsFromProgram } from '../src/extract/ast-extractor.mjs';
import { extractFromModuleGraph } from '../src/extract/module-linker.mjs';
import { isVendorFilename, chunkPriorityScore } from '../src/extract/bundle-loader.mjs';
import { mergeCapabilities } from '../src/ir/schema.mjs';
import { classifySafetyDetailed } from '../src/ir/safety.mjs';
import { validatePreFlight } from '../src/runtime/executor.mjs';

test('Round 3 Fix 1 (Immich oazapfts SDK): extracts fetchJson/fetchText/fetchBlob, o.json/form/multipart, baseUrl client, trailing qs builder & cross-chunk DTO schemas', () => {
  const sdkCode = `
    var m = { headers: {}, baseUrl: '/api' }, h = u(m);
    export function getActivities({ albumId: e, assetId: t, level: n, $type: r, userId: i }, s) {
      return h.ok(h.fetchJson(\`/activities\${a(o({ albumId: e, assetId: t, level: n, type: r, userId: i }))}\`, { ...s }));
    }
    export function createActivity({ activityCreateDto: e }, t) {
      return h.ok(h.fetchJson('/activities', h.json({ ...t, method: 'POST', body: e })));
    }
    export function uploadAsset({ assetMediaCreateDto: e }, t) {
      return h.ok(h.fetchJson('/assets', h.multipart({ ...t, method: 'POST', body: e })));
    }
    export function submitForm({ payload: e }, t) {
      return h.ok(h.fetchBlob('/reports/export', h.form({ ...t, method: 'POST', body: e })));
    }
    export function deleteActivity({ id: e }, t) {
      return h.ok(h.fetchText(\`/activities/\${encodeURIComponent(e)}\`, { ...t, method: 'DELETE' }));
    }
    const __vite__mapDeps = () => ["/_app/immutable/chunks/DTM0uV3n.js", "/_app/immutable/nodes/0.2C2cZQwQ.js"];
  `;
  const callerCode = `
    import { createActivity } from './sdk.js';
    export function onAddComment(albumId, comment) {
      return createActivity({ activityCreateDto: { albumId, comment, type: 'comment' } });
    }
  `;

  const linked = extractFromModuleGraph([
    { filename: 'chunks/sdk.js', code: sdkCode },
    { filename: 'chunks/album-page.js', code: callerCode }
  ]);
  const sdkExtracted = linked.find((r) => r.filename === 'chunks/sdk.js')?.extracted;
  assert.ok(sdkExtracted, 'Expected sdk.js extraction result');
  assert.ok(
    sdkExtracted.chunkImports.includes('/_app/immutable/chunks/DTM0uV3n.js'),
    'Must discover SvelteKit /_app/immutable/ chunks from __vite__mapDeps'
  );

  const ir = mergeCapabilities(sdkExtracted.capabilities, { baseUrl: 'https://demo.immich.app' });
  const getAct = ir.capabilities.find((c) => c.method === 'GET' && c.pathTemplate === '/api/activities');
  assert.ok(getAct, 'Must bind oazapfts baseUrl /api and strip trailing query builder from /api/activities');
  assert.deepEqual(
    Object.keys(getAct.queryParams || {}).sort(),
    ['albumId', 'assetId', 'level', 'type', 'userId'],
    'Must extract queryParams from template-literal query-string helper'
  );

  const postAct = ir.capabilities.find((c) => c.method === 'POST' && c.pathTemplate === '/api/activities');
  assert.ok(postAct, 'Must extract POST /api/activities from h.fetchJson(..., h.json({...}))');
  assert.equal(postAct.contentType, 'application/json');
  assert.deepEqual(
    Object.keys(postAct.bodyParams || {}).sort(),
    ['albumId', 'comment', 'type'],
    'Must recover cross-chunk destructured DTO bodyParams from caller'
  );

  const uploadCap = ir.capabilities.find((c) => c.method === 'POST' && c.pathTemplate === '/api/assets');
  assert.ok(uploadCap);
  assert.equal(uploadCap.contentType, 'multipart/form-data');

  const formCap = ir.capabilities.find((c) => c.method === 'POST' && c.pathTemplate === '/api/reports/export');
  assert.ok(formCap);
  assert.equal(formCap.contentType, 'application/x-www-form-urlencoded');

  const delAct = ir.capabilities.find((c) => c.method === 'DELETE' && c.pathTemplate === '/api/activities/:param0');
  assert.ok(delAct, 'Must extract DELETE /api/activities/:param0 from h.fetchText');
  assert.equal(delAct.safety, 'DANGEROUS_WRITE');
});

test('Round 3 Fix 2 (Vikunja @hey-api/openapi-ts): normalizes OpenAPI {param} paths and propagates config-spread body/query schemas across chunks', () => {
  const sdkCode = `
    export const j4 = (e) => (e.client ?? Y).post({ url: '/api/v2/login', ...e, headers: { 'Content-Type': 'application/json', ...e.headers } });
    export const listUsers = (e) => (e?.client ?? Y).get({ url: '/api/v2/admin/users', ...e });
    export const deleteBot = (e) => (e.client ?? Y).delete({ url: '/api/v2/user/bots/{bot}', ...e });
    export const updateOwner = (e) => (e.client ?? Y).patch({ url: '/api/v2/admin/projects/{id}/owner', ...e });
    export const searchRaw = (e) => (e.client ?? Y).get({ url: '/api/v2/search?filter={raw}', ...e });
  `;
  const pageCode = `
    import { j4, listUsers, updateOwner } from './sdk.js';
    export function doLogin(u, p, totp) {
      return j4({ body: { username: u, password: p, totp_passcode: totp, long_token: true } });
    }
    export function fetchUsers(q) {
      return listUsers({ query: { q, page: 1, per_page: 50 } });
    }
    export function changeOwner(id, ownerId) {
      return updateOwner({ path: { id }, body: { owner_id: ownerId } });
    }
  `;

  const linked = extractFromModuleGraph([
    { filename: 'assets/sdk.js', code: sdkCode },
    { filename: 'assets/login-page.js', code: pageCode }
  ]);
  const sdkExtracted = linked.find((r) => r.filename === 'assets/sdk.js')?.extracted;
  const ir = mergeCapabilities(sdkExtracted.capabilities, { baseUrl: 'https://try.vikunja.io' });

  const login = ir.capabilities.find((c) => c.method === 'POST' && c.pathTemplate === '/api/v2/login');
  assert.ok(login);
  assert.deepEqual(Object.keys(login.bodyParams || {}).sort(), ['long_token', 'password', 'totp_passcode', 'username']);
  assert.equal(login.bodyParams.long_token.type, 'boolean');

  const users = ir.capabilities.find((c) => c.method === 'GET' && c.pathTemplate === '/api/v2/admin/users');
  assert.ok(users);
  assert.deepEqual(Object.keys(users.queryParams || {}).sort(), ['page', 'per_page', 'q']);

  const delBot = ir.capabilities.find((c) => c.method === 'DELETE' && c.pathTemplate === '/api/v2/user/bots/:bot');
  assert.ok(delBot, 'Must normalize OpenAPI {bot} to :bot');
  assert.ok(delBot.pathParams?.bot, 'Must populate pathParams.bot');

  const owner = ir.capabilities.find((c) => c.method === 'PATCH' && c.pathTemplate === '/api/v2/admin/projects/:id/owner');
  assert.ok(owner, 'Must normalize OpenAPI {id} to :id');
  assert.ok(owner.pathParams?.id);
  assert.deepEqual(Object.keys(owner.bodyParams || {}), ['owner_id']);

  const rawSearch = ir.capabilities.find((c) => c.pathTemplate === '/api/v2/search');
  assert.ok(rawSearch, 'Query-string braces MUST NOT corrupt path normalization');
  assert.equal(rawSearch.queryParams?.filter?.example, '{raw}');
});

test('Round 3 Fix 3 (RuoYi Webpack 4 + GVA Vue 3 + React Form/Rules): recovers body/query schemas & required flags with strict module isolation', () => {
  // 1. RuoYi Webpack 4 intra-chunk with Terser SequenceExpression require & Vue 2 data()/rules
  const ruoyiChunk = `
    (window["webpackJsonp"] = window["webpackJsonp"] || []).push([["chunk-test"], {
      "4b72": function(e, t, n) {
        "use strict";
        n.d(t, "e", function() { return r; });
        n.d(t, "i", function() { return o; });
        var a = n("b775");
        function r(e) { return Object(a["a"])({ url: "/tool/gen/db/list", method: "get", params: e }); }
        function o(e) { return Object(a["a"])({ url: "/tool/gen", method: "put", data: e }); }
      },
      "6f72": function(e, t, n) {
        "use strict";
        var r = (n("a15b"), n("d81d"), n("4b72"));
        var comp = {
          data: function() {
            return {
              queryParams: { pageNum: 1, pageSize: 10, tableName: void 0 },
              form: { tableId: void 0, tableName: void 0, className: void 0 },
              rules: {
                tableName: [{ required: !0, message: "请输入表名", trigger: "blur" }],
                className: [{ required: true, message: "请输入类名" }]
              }
            };
          },
          methods: {
            getList: function() { Object(r["e"])(this.queryParams); },
            submitForm: function() { Object(r["i"])(this.form); }
          }
        };
      },
      "9999": function(e, t, n) {
        "use strict";
        var a = n("b775");
        // Unrelated module with same minified local name r MUST NOT receive 4b72 schemas!
        function r(e) { return Object(a["a"])({ url: "/other/unrelated", method: "get", params: e }); }
        return r;
      }
    }]);
  `;
  const ruoyiExt = extractFromCode(ruoyiChunk, 'chunk-test.js');
  const ruoyiIr = mergeCapabilities(ruoyiExt.capabilities, { baseUrl: 'https://vue.ruoyi.vip' });

  const dbList = ruoyiIr.capabilities.find((c) => c.pathTemplate === '/tool/gen/db/list');
  assert.ok(dbList);
  assert.deepEqual(Object.keys(dbList.queryParams || {}).sort(), ['pageNum', 'pageSize', 'tableName']);
  assert.equal(dbList.queryParams.tableName.required, false, 'Edit-form rules MUST NOT mark optional GET queryParams as required');
  const preflight = validatePreFlight(dbList, { pageNum: 1, pageSize: 10 });
  assert.equal(preflight.passed, true, 'validatePreFlight must allow omitting optional search filter tableName on GET list');
  assert.equal(preflight.violations.length, 0);

  const genPut = ruoyiIr.capabilities.find((c) => c.method === 'PUT' && c.pathTemplate === '/tool/gen');
  assert.ok(genPut);
  assert.deepEqual(Object.keys(genPut.bodyParams || {}).sort(), ['className', 'tableId', 'tableName']);
  assert.equal(genPut.bodyParams.tableName.required, true, 'Terser required:!0 from sibling rules MUST mark field required');
  assert.equal(genPut.bodyParams.className.required, true);
  assert.equal(genPut.bodyParams.tableId.required, false);

  const unrelated = ruoyiIr.capabilities.find((c) => c.pathTemplate === '/other/unrelated');
  assert.ok(unrelated);
  assert.deepEqual(Object.keys(unrelated.queryParams || {}), [], 'Unrelated Webpack module function `r` MUST NOT inherit 4b72 call sites');

  // 2. GVA Vite Vue 3 cross-chunk ref()/reactive() + rules + React useState
  const gvaApi = `
    export const createAuthority = (data) => service({ url: '/authority/createAuthority', method: 'post', data });
    export const createTask = (payload) => axios.post('/api/tasks', payload);
  `;
  const gvaPage = `
    import { createAuthority, createTask } from './api.js';
    export function setupPage() {
      const form = ref({ authorityId: 0, authorityName: '', parentId: 0 });
      const rules = reactive({ authorityName: [{ required: true }] });
      const [taskForm, setTaskForm] = useState({ title: '', priority: 1 });
      const submit = () => {
        createAuthority(form.value);
        createTask(taskForm);
      };
      return { submit, rules };
    }
  `;
  const gvaLinked = extractFromModuleGraph([
    { filename: 'assets/api.js', code: gvaApi },
    { filename: 'assets/page.js', code: gvaPage }
  ]);
  const gvaIr = mergeCapabilities(
    gvaLinked.find((r) => r.filename === 'assets/api.js').extracted.capabilities,
    { baseUrl: 'https://demo.gin-vue-admin.com' }
  );
  const authCap = gvaIr.capabilities.find((c) => c.pathTemplate === '/authority/createAuthority');
  assert.ok(authCap);
  assert.deepEqual(Object.keys(authCap.bodyParams || {}).sort(), ['authorityId', 'authorityName', 'parentId']);
  assert.equal(authCap.bodyParams.authorityName.required, true);
  assert.equal(authCap.bodyParams.authorityId.type, 'number');

  const taskCap = gvaIr.capabilities.find((c) => c.pathTemplate === '/api/tasks');
  assert.ok(taskCap);
  assert.deepEqual(Object.keys(taskCap.bodyParams || {}).sort(), ['priority', 'title']);
});

test('Round 3 Fix 4 (GVA Hex-Prefixed Vendor Filter & Safety Generic Callback + RPC ActionKey)', () => {
  assert.equal(isVendorFilename('/assets/087AC4D233B64EB0vue-router.Bk02opT1.js'), true);
  assert.equal(isVendorFilename('/assets/087AC4D233B64EB0vue.runtime.esm-bundler.VgeTh_2k.js'), true);
  assert.equal(isVendorFilename('/assets/087AC4D233B64EB0asyncToGenerator.DWn56nxc.js'), true);
  assert.equal(isVendorFilename('/assets/087AC4D233B64EB0user.D_Vz81l8.js'), false);
  assert.equal(isVendorFilename('/assets/087AC4D233B64EB0customer.AbCd1234.js'), false);

  // Generic callback `symbolName: 'query'` paired with mutating RPC actionKey MUST NOT suppress GET write conflict or downgrade payOrder
  const getConflict = classifySafetyDetailed({
    method: 'GET',
    pathTemplate: '/oa/api.do',
    symbolName: 'query',
    actionKey: 'method=updateProfile'
  });
  assert.equal(getConflict.safety, 'WRITE');
  assert.equal(getConflict.safetyConflict, true);

  const payAction = classifySafetyDetailed({
    method: 'POST',
    pathTemplate: '/oa/api.do',
    symbolName: 'query',
    actionKey: 'method=payOrder'
  });
  assert.equal(payAction.safety, 'DANGEROUS_WRITE');

  // Chunk priority score checks
  assert.equal(chunkPriorityScore('/assets/087AC4D233B64EB0user.D_Vz81l8.js'), 100);
  assert.equal(chunkPriorityScore('/js/sdk-abc123.js'), 100);
  assert.equal(chunkPriorityScore('/js/defu-1oANYd5X.js'), 2);
  assert.equal(chunkPriorityScore('/js/i18n-zh.js'), 2);
});

test('Round 3 Audit Hardening: preload chunk parity, lexical shadowing, prototype/computed key safety, scoped clientBaseUrls, Webpack 5 numeric IDs & multi-scope spread', () => {
  // 1. extractChunkImportsFromProgram MUST discover SvelteKit /_app/immutable/ and Next.js /_next/static/chunks/
  const preloadSrc = `const __vite__mapDeps = () => ["/_app/immutable/chunks/DTM0uV3n.js", "/_app/immutable/nodes/0.2C2cZQwQ.js", "/_next/static/chunks/pages/orders.js"];`;
  const prog = parseSync('app.js', preloadSrc, { sourceType: 'unambiguous' }).program;
  const liveImports = extractChunkImportsFromProgram(prog);
  assert.ok(liveImports.includes('/_app/immutable/chunks/DTM0uV3n.js'));
  assert.ok(liveImports.includes('/_next/static/chunks/pages/orders.js'));

  // 2. OAZAPFTS_CT_MAP must not match Object.prototype.constructor
  const protoCt = extractFromCode(`fetch('/api/test', x.constructor({ method: 'POST', body: { a: 1 } }));`, 'proto.js');
  const protoCap = protoCt.capabilities.find((c) => c.url === '/api/test');
  assert.ok(protoCap);
  assert.notEqual(typeof protoCap.contentType, 'function');

  // 3. Computed keys & __proto__/constructor/toString keys MUST NOT pollute schemas
  const trickyKeys = extractFromCode(`
    function saveItem(d) { return axios.post('/api/items', d); }
    const dynamicKey = 'k';
    saveItem({ __proto__: null, constructor: 'bad', toString: 'ok', [dynamicKey]: 1, realField: 'yes' });
  `, 'tricky.js');
  const itemCap = trickyKeys.capabilities.find((c) => c.url === '/api/items');
  assert.ok(itemCap);
  assert.equal(Object.getPrototypeOf(itemCap.bodyParams), Object.prototype);
  assert.equal(itemCap.bodyParams.dynamicKey, undefined, 'Computed key [dynamicKey] must not emit literal dynamicKey');
  assert.equal(itemCap.bodyParams.constructor, Object.prototype.constructor, 'constructor must not be set as own body field');
  assert.equal(Object.hasOwn(itemCap.bodyParams, 'constructor'), false);
  assert.equal(Object.hasOwn(itemCap.bodyParams, '__proto__'), false);
  assert.ok(Object.hasOwn(itemCap.bodyParams, 'realField'));
  assert.ok(Object.hasOwn(itemCap.bodyParams, 'toString'));

  // 4. Pass 1c minified factory must NOT bind nested-scope vars using global objectConsts
  const scopedClient = extractFromCode(`
    var m = { headers: {}, baseUrl: '/api' }, h = u(m);
    function unrelated(m) {
      var r = x(m);
      return r('/settings/profile');
    }
  `, 'scoped-client.js');
  assert.equal(
    scopedClient.capabilities.some((c) => c.url === '/settings/profile' || c.baseUrl === '/api'),
    false,
    'Nested minified factory x(m) must not inherit top-level baseUrl /api'
  );

  // 5. Lexical shadowing by minified params/locals prevents cross-chunk & intra-file call-site bleed,
  //    and exact fnNode keying prevents exported function names from bleeding onto unrelated methods
  const linkedShadow = extractFromModuleGraph([
    {
      filename: 'chunks/sdk.js',
      code: `
        export function e(d) { return axios.post('/api/sdk-target', d); }
        const otherObj = { e(d) { return axios.post('/api/other-method', d); } };
      `
    },
    {
      filename: 'chunks/page.js',
      code: `
        import { e } from './sdk.js';
        export function realCaller() { return e({ legitField: 1 }); }
        export function widget(e) { return e({ bogusWidgetWidth: 100 }); }
      `
    }
  ]);
  const sdkCaps = linkedShadow.find((r) => r.filename === 'chunks/sdk.js').extracted.capabilities;
  const targetCap = sdkCaps.find((c) => c.url === '/api/sdk-target');
  const otherMethodCap = sdkCaps.find((c) => c.url === '/api/other-method');
  assert.deepEqual(Object.keys(targetCap.bodyParams || {}), ['legitField'], 'Shadowed widget(e) must NOT bleed into imported sdk.e');
  assert.deepEqual(Object.keys(otherMethodCap.bodyParams || {}), [], 'Exported sdk.e call sites must NOT bleed onto unrelated otherObj.e method');

  // 6. Webpack 5 numeric module IDs + 2-char minified isolation + multi-scope object spread
  const wp5AndSpread = extractFromCode(`
    const outerBase = { tenantId: 't1' };
    function submitWrapped() {
      const innerExtra = { name: 'n1' };
      return saveSpread({ ...outerBase, ...innerExtra });
    }
    function saveSpread(d) { return axios.post('/api/spread', d); }
    const mods = {
      4832: (e, t, n) => {
        n.d(t, { fn: () => fn });
        function fn(d) { return axios.post('/api/wp5-num', d); }
      },
      9001: (e, t, n) => {
        const api = n(4832);
        api.fn({ wp5Field: true });
      },
      9002: (e, t, n) => {
        function fn(d) { return axios.post('/api/wp5-other', d); }
        return fn;
      }
    };
  `, 'wp5.js');
  const spreadCap = wp5AndSpread.capabilities.find((c) => c.url === '/api/spread');
  assert.deepEqual(Object.keys(spreadCap.bodyParams || {}).sort(), ['name', 'tenantId'], 'Multi-scope spread must resolve both outerBase and innerExtra');
  const wp5Cap = wp5AndSpread.capabilities.find((c) => c.url === '/api/wp5-num');
  assert.deepEqual(Object.keys(wp5Cap.bodyParams || {}), ['wp5Field'], 'Webpack 5 numeric module ID 4832 must link cleanly');
  const wp5Other = wp5AndSpread.capabilities.find((c) => c.url === '/api/wp5-other');
  assert.deepEqual(Object.keys(wp5Other.bodyParams || {}), [], 'Unrelated 2-char fn in module 9002 must NOT inherit module 4832 call sites');

  // 7. CatchClause param `catch (e)` MUST NOT shadow `e` in `try` block or top-level imported `e`
  const catchLinked = extractFromModuleGraph([
    { filename: 'chunks/api.js', code: `export function e(d) { return axios.post('/api/catch-safe', d); }` },
    {
      filename: 'chunks/caller.js',
      code: `
        import { e } from './api.js';
        try { init(); } catch (e) { console.error(e); }
        export async function runSafe() {
          try { await e({ orderId: 42 }); } catch (e) { e({ catchErrOnly: true }); }
        }
      `
    }
  ]);
  const catchCap = catchLinked.find((r) => r.filename === 'chunks/api.js').extracted.capabilities.find((c) => c.url === '/api/catch-safe');
  assert.deepEqual(Object.keys(catchCap.bodyParams || {}), ['orderId'], 'try { await e({orderId}) } must resolve while catch(e) { e(...) } stays shadowed');

  // 8. Nested-function Webpack `var r = n("4b72")` resolves cleanly inside inner function
  const nestedWp = extractFromCode(`
    const mods = {
      "4b72": function(e, t, n) {
        n.d(t, "save", function() { return fn; });
        function fn(d) { return axios.post('/api/nested-wp', d); }
      },
      "6f72": function(e, t, n) {
        function innerHandler() {
          var r = n("4b72");
          return Object(r["save"])({ nestedField: 'yes' });
        }
        return innerHandler;
      }
    };
  `, 'nested-wp.js');
  const nestedWpCap = nestedWp.capabilities.find((c) => c.url === '/api/nested-wp');
  assert.deepEqual(Object.keys(nestedWpCap.bodyParams || {}), ['nestedField']);

  // 9. Computed & prototype keys guarded in extractTrailingQueryObject, member-method Pass 1e, and direct payloads
  const astUnsafeKeys = extractFromCode(`
    var m = { headers: {}, baseUrl: '/api' }, h = u(m);
    const dynKey = 'x';
    h.fetchJson(\`/activities\${a(o({ [dynKey]: 1, __proto__: null, constructor: 'bad', albumId: 'a1' }))}\`);
    axios.post('/api/direct-safe', { [dynKey]: 1, __proto__: null, constructor: 'bad', ok: true });
    function render(h) { return h('/settings/profile'); }
  `, 'ast-unsafe.js');
  const qsCap = astUnsafeKeys.capabilities.find((c) => c.url === '/activities');
  assert.ok(qsCap);
  assert.deepEqual(Object.keys(qsCap.queryParams || {}), ['albumId']);
  assert.equal(Object.hasOwn(qsCap.queryParams, 'constructor'), false);
  const directCap = astUnsafeKeys.capabilities.find((c) => c.url === '/api/direct-safe');
  assert.ok(directCap);
  assert.equal(Object.getPrototypeOf(directCap.bodyParams), Object.prototype);
  assert.deepEqual(Object.keys(directCap.bodyParams || {}), ['ok']);
  assert.equal(
    astUnsafeKeys.capabilities.some((c) => c.url === '/settings/profile'),
    false,
    'Parameter-shadowed `render(h)` must NOT inherit top-level oazapfts client `h`'
  );

  // 10. Sibling & nested `clientBaseUrls` do NOT clobber each other; shadowed `h.get(k)` & inner `function h()` do NOT fabricate APIs; computed destructured DTO keys are ignored
  const scopedClientsNoClobber = extractFromCode(`
    var m = { headers: {}, baseUrl: '/api' }, h = u(m);
    function topFetch() { return h.fetchJson('/users'); }
    function localOverride() {
      const h = createClient({ baseURL: '/internal' });
      return h.get('/status');
    }
    function modA() {
      const api = axios.create({ baseURL: '/api/v1' });
      return api.get('/alpha');
    }
    function modB() {
      const api = axios.create({ baseURL: '/api/v2' });
      return api.get('/beta');
    }
    function readCacheParam(k, h) { return h.get(k); }
    readCacheParam('/settings/profile', myMap);
    function readCacheLocal(k) { const h = new Map(); return h.get(k); }
    readCacheLocal('/settings/profile');
    function outerFnDeclShadow() {
      function h(x) { return x; }
      return h('/settings/profile');
    }
    const dynProp = 'other';
    function compDestruct({ [dynProp]: e }) { return axios.post('/api/comp-destruct', e); }
    compDestruct({ dynProp: { leakedSecret: 1 } });
  `, 'scoped-clients.js');
  const scopedIr = mergeCapabilities(scopedClientsNoClobber.capabilities, { baseUrl: 'https://app.test' });
  assert.ok(scopedIr.capabilities.some((c) => c.pathTemplate === '/api/users'), 'Top-level oazapfts h must keep /api despite nested localOverride');
  assert.ok(scopedIr.capabilities.some((c) => c.pathTemplate === '/internal/status'), 'Nested localOverride h must keep /internal');
  assert.ok(scopedIr.capabilities.some((c) => c.pathTemplate === '/api/v1/alpha'), 'Sibling modA api must keep /api/v1');
  assert.ok(scopedIr.capabilities.some((c) => c.pathTemplate === '/api/v2/beta'), 'Sibling modB api must keep /api/v2');
  assert.equal(
    scopedIr.capabilities.some((c) => c.pathTemplate.includes('/settings/profile')),
    false,
    'Shadowed h.get(k) and inner function h() MUST NOT emit /api/settings/profile'
  );
  const compDestructCap = scopedIr.capabilities.find((c) => c.pathTemplate === '/api/comp-destruct');
  assert.ok(compDestructCap);
  assert.deepEqual(Object.keys(compDestructCap.bodyParams || {}), [], 'Computed destructured key { [dynProp]: e } must NOT bind dynProp');
});
