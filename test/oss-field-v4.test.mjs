import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { extractFromCode } from '../src/extract/ast-extractor.mjs';
import { analyzeLocalDirectory } from '../src/extract/bundle-loader.mjs';
import { mergeCapabilities } from '../src/ir/schema.mjs';

test('Exp9-1: Bare identifier HTTP calls (request/$fetch/ofetch/ky) with 1 or 2 args and TS generics are extracted', () => {
  const code = `
    import { request } from '@umijs/max';
    export const currentUser = () => request<{ ok: boolean }>('/api/currentUser', { method: 'GET' });
    export const listTags = () => request('/api/tags');
    export const createItem = (body: { name: string }) => $fetch('/api/items/create', { method: 'POST', body });
    export const searchItems = (q: { keyword?: string }) => ofetch('/api/items/search', { query: q });
  `;
  const ext = extractFromCode(code, 'src/services/api.ts', { evidenceTag: 'repo' });
  const sigs = new Set(ext.capabilities.map((c) => `${c.method} ${c.url}`));
  assert.ok(sigs.has('GET /api/currentUser'), `Got ${[...sigs]}`);
  assert.ok(sigs.has('GET /api/tags'), `Got ${[...sigs]}`);
  assert.ok(sigs.has('POST /api/items/create'), `Got ${[...sigs]}`);
  assert.ok(sigs.has('GET /api/items/search'), `Got ${[...sigs]}`);
  const createCap = ext.capabilities.find((c) => c.url === '/api/items/create');
  assert.equal(createCap?.bodyParams?.name?.required, true);
});

test('Exp9-2: Ambient declare namespace (.d.ts), TSQualifiedName & TS utility types (Partial/Required/Pick/Omit) resolve cleanly across files', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-exp9-ns-'));
  try {
    const files = {
      'src/services/typings.d.ts': `declare namespace API {
  type LoginParams = {
    username: string;
    password: string;
    autoLogin?: boolean;
  };
  type RuleItem = {
    id: string;
    name: string;
    status: string;
    callNo?: number;
  };
}`,
      'src/services/api.ts': `import { request } from '@umijs/max';
type RuleQuery = { current?: number } & Partial<Pick<API.RuleItem, 'name' | 'status'>>;
type CreateRuleReq = Omit<API.RuleItem, 'id'>;
type StrictRuleReq = Required<Pick<API.RuleItem, 'callNo'>>;

export const login = (body: API.LoginParams) => request('/api/login/account', { method: 'POST', data: body });
export const queryRules = (params: RuleQuery) => request('/api/rule', { params });
export const createRule = (payload: CreateRuleReq) => request('/api/rule/create', { method: 'POST', data: payload });
export const bumpRule = (payload: StrictRuleReq) => request('/api/rule/bump', { method: 'POST', data: payload });`,
      'src/services/api.test.tsx': `import { request } from '@umijs/max';
export const fakeMock = () => request('/api/unit-test-only', { method: 'DELETE' });`
    };
    for (const [rel, content] of Object.entries(files)) {
      const abs = path.join(tmpDir, rel);
      await fs.mkdir(path.dirname(abs), { recursive: true });
      await fs.writeFile(abs, content, 'utf8');
    }

    const res = await analyzeLocalDirectory(tmpDir, { evidenceTag: 'repo' });
    const ir = mergeCapabilities(res.capabilities, { baseUrl: 'https://pro.corp.test' });

    assert.equal(
      ir.capabilities.some((c) => c.pathTemplate === '/api/unit-test-only'),
      false,
      'Test files (*.test.tsx) must be excluded in repo mode by default'
    );

    const loginCap = ir.capabilities.find((c) => c.pathTemplate === '/api/login/account');
    assert.ok(loginCap);
    assert.equal(loginCap.bodyParams.username?.required, true);
    assert.equal(loginCap.bodyParams.password?.required, true);
    assert.equal(loginCap.bodyParams.autoLogin?.required, false);
    assert.equal(loginCap.bodyParams.autoLogin?.type, 'boolean');

    const queryCap = ir.capabilities.find((c) => c.pathTemplate === '/api/rule');
    assert.ok(queryCap);
    assert.equal(queryCap.queryParams.current?.type, 'number');
    assert.equal(queryCap.queryParams.name?.required, false, 'Partial<Pick<...>> must set name required=false');
    assert.equal(queryCap.queryParams.status?.required, false);
    assert.equal('id' in queryCap.queryParams, false, 'Pick must exclude id');

    const createCap = ir.capabilities.find((c) => c.pathTemplate === '/api/rule/create');
    assert.ok(createCap);
    assert.equal('id' in createCap.bodyParams, false, 'Omit must remove id');
    assert.equal(createCap.bodyParams.name?.required, true);
    assert.equal(createCap.bodyParams.callNo?.type, 'number');

    const bumpCap = ir.capabilities.find((c) => c.pathTemplate === '/api/rule/bump');
    assert.ok(bumpCap);
    assert.equal(bumpCap.bodyParams.callNo?.required, true, 'Required<Pick<...>> must flip optional callNo to required=true');
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
  }
});

test('Exp9-3: RuoYi proxy.download relative export & 1-arg param wrapper helper preserve path and semantic param name', () => {
  const jsCode = `
    export function getUser(userId) {
      return request({ url: '/system/user/' + parseStrEmpty(userId), method: 'get' });
    }
  `;
  const extJs = extractFromCode(jsCode, 'src/api/system/user.js', { evidenceTag: 'repo' });
  assert.equal(extJs.capabilities[0]?.url, '/system/user/:userId', '1-arg helper wrapping known param must keep :userId');

  const vueCode = `<template>
    <el-button v-hasPermi="['system:user:export']">Export</el-button>
  </template>
  <script setup>
  function handleExport() {
    proxy.download("system/user/export", { status: "0" }, "users.xlsx");
  }
  </script>`;
  const extVue = extractFromCode(vueCode, 'src/views/system/user/index.vue', { evidenceTag: 'repo' });
  const expCap = extVue.capabilities.find((c) => c.url === '/system/user/export');
  assert.ok(expCap, `Expected /system/user/export from proxy.download, got ${JSON.stringify(extVue.capabilities.map((c) => c.url))}`);
  assert.equal(expCap.method, 'POST');
  assert.equal(expCap.bodyParams.status?.type, 'string');
});
