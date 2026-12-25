import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { importHarObject } from '../src/runtime/har-importer.mjs';
import { compileWorkflowFromHar } from '../src/extract/workflow-compiler.mjs';
import { executeWorkflow } from '../src/runtime/workflow-runner.mjs';
import { mergeCapabilities, validateIrContract } from '../src/ir/schema.mjs';
import { sanitizeExampleValue } from '../src/cdp/lowcode.mjs';
import { mergeSessions } from '../src/runtime/session-store.mjs';
import { matchUserIntent } from '../src/runtime/intent-router.mjs';
import { createMcpHandler } from '../src/mcp/server.mjs';
import { captureSessionViaCdp } from '../src/cdp/browser.mjs';
import { runHarvestWorkflow } from '../src/core/workflows.mjs';
import { saveRegisteredApp } from '../src/runtime/registry.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'cli.mjs');

function startServer(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({
        baseUrl: `http://127.0.0.1:${port}`,
        close: () =>
          new Promise((r) => {
            srv.closeAllConnections?.();
            srv.close(() => r(undefined));
          })
      });
    });
  });
}

test('P0: read-only composite workflow injects unbound session query token via step.sessionBindings, passes strict IR contract, and fails closed when token missing', async () => {
  const seenTokens = [];
  let envTokenHits = 0;
  const srv = await startServer((req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    res.writeHead(200, { 'content-type': 'application/json' });
    if (u.pathname === '/api/v1/common/auth/support-envs') {
      res.end(
        JSON.stringify({
          code: 0,
          data: {
            supportEnvs: [
              { code: 'test', name: '测试' },
              { code: 'pre', name: '预发布' }
            ],
            userId: 'U_LIVE_100'
          }
        })
      );
      return;
    }
    if (u.pathname === '/api/v1/common/auth/env-token') {
      envTokenHits += 1;
      const tok = u.searchParams.get('token');
      const envCode = u.searchParams.get('envCode');
      if (!tok) {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ message: 'token must be string' }));
        return;
      }
      seenTokens.push({ envCode, tok });
      res.end(JSON.stringify({ code: 0, data: { operatorId: `OP_LIVE_${envCode}` } }));
      return;
    }
    if (u.pathname === '/api/v1/common/trAgent') {
      const userId = u.searchParams.get('userId');
      const operatorId = u.searchParams.get('operatorId');
      res.end(JSON.stringify({ code: 0, data: { users: [{ userId, operatorId }] } }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  try {
    const o = srv.baseUrl;
    const har = {
      log: {
        version: '1.2',
        entries: [
          {
            request: {
              method: 'GET',
              url: `${o}/api/v1/common/auth/support-envs`,
              headers: [{ name: 'Cookie', value: 'sid=rec_sid' }]
            },
            response: {
              status: 200,
              content: {
                mimeType: 'application/json',
                text: JSON.stringify({
                  code: 0,
                  data: {
                    supportEnvs: [
                      { code: 'test', name: '测试' },
                      { code: 'pre', name: '预发布' }
                    ]
                  }
                })
              }
            }
          },
          {
            request: {
              method: 'GET',
              url: `${o}/api/v1/common/auth/env-token?envCode=test&token=REC_QUERY_TOKEN_SECRET_999`,
              headers: [{ name: 'Cookie', value: 'sid=rec_sid' }]
            },
            response: {
              status: 200,
              content: {
                mimeType: 'application/json',
                text: JSON.stringify({ code: 0, data: { operatorId: 'OP_REC_777' } })
              }
            }
          },
          {
            request: {
              method: 'GET',
              url: `${o}/api/v1/common/trAgent?userId=U_REC_888&operatorId=OP_REC_777`,
              headers: [{ name: 'Cookie', value: 'sid=rec_sid' }]
            },
            response: {
              status: 200,
              content: {
                mimeType: 'application/json',
                text: JSON.stringify({ code: 0, data: { users: [{ userId: 'U_REC_888', operatorId: 'OP_REC_777' }] } })
              }
            }
          }
        ]
      }
    };

    const imported = importHarObject(har, {
      baseUrl: o,
      workflowGoal: '查询用户中心的用户列表',
      workflowId: 'portal.user_list'
    });
    assert.equal(imported.workflows.length, 1);
    const wf = imported.workflows[0];
    assert.equal(wf.approvalCollapse.requiresApproval, false);

    // Raw query token MUST NOT leak into IR, and step MUST declare sessionBindings for query.token
    assert.equal(JSON.stringify(wf).includes('REC_QUERY_TOKEN_SECRET_999'), false);
    const envStep = wf.steps.find((s) => s.path === '/api/v1/common/auth/env-token');
    assert.ok(envStep);
    assert.ok(
      Array.isArray(envStep.sessionBindings) && envStep.sessionBindings.some((sb) => sb.target === 'query.token'),
      `Expected sessionBindings on env-token step, got ${JSON.stringify(envStep)}`
    );

    const ir = mergeCapabilities(imported.runtimeCandidates, {
      baseUrl: o,
      captureMode: 'har-import',
      session: imported.session,
      workflows: imported.workflows
    });
    if (ir.runManifest) ir.runManifest.elapsedMs = 1;
    const contract = validateIrContract(ir, { requireElapsedMs: true });
    assert.equal(contract.ok, true, contract.errors.join('; '));
    assert.equal(JSON.stringify(ir).includes('REC_QUERY_TOKEN_SECRET_999'), false);

    // 1. Replay using imported HAR session (which captured queryTokens.token) -> succeeds end-to-end!
    const replayFromHarSess = await executeWorkflow({
      ir,
      workflowId: 'portal.user_list',
      args: { envCode: 'test', userId: 'U_LIVE_42' },
      session: imported.session
    });
    assert.equal(replayFromHarSess.ok, true, replayFromHarSess.message || JSON.stringify(replayFromHarSess));
    assert.equal(replayFromHarSess.approvalsUsed, 0);
    assert.equal(replayFromHarSess.data?.data?.users?.[0]?.userId, 'U_LIVE_42');
    assert.equal(replayFromHarSess.data?.data?.users?.[0]?.operatorId, 'OP_LIVE_test');
    assert.equal(seenTokens[0]?.tok, 'REC_QUERY_TOKEN_SECRET_999');

    // 2. Replay using fresh live session bearerToken (e.g. from localStorage) -> injects fresh live token!
    const freshLiveSession = {
      origin: o,
      cookies: [{ name: 'sid', value: 'live_sid', domain: '127.0.0.1', path: '/' }],
      bearerToken: 'FRESH_LIVE_BEARER_888'
    };
    const replayFresh = await executeWorkflow({
      ir,
      workflowId: 'portal.user_list',
      args: { envCode: 'pre', userId: 'U_LIVE_99' },
      session: freshLiveSession
    });
    assert.equal(replayFresh.ok, true, replayFresh.message || JSON.stringify(replayFresh));
    assert.equal(seenTokens[1]?.tok, 'FRESH_LIVE_BEARER_888');
    assert.equal(replayFresh.data?.data?.users?.[0]?.operatorId, 'OP_LIVE_pre');

    // 3. Fail-closed when session has ONLY cookies and zero token material (no malformed 400 request fired!)
    const hitsBefore = envTokenHits;
    const cookieOnlySess = {
      origin: o,
      cookies: [{ name: 'sid', value: 'only_cookie', domain: '127.0.0.1', path: '/' }]
    };
    const failClosed = await executeWorkflow({
      ir,
      workflowId: 'portal.user_list',
      args: { envCode: 'test', userId: 'U_LIVE_42' },
      session: cookieOnlySess
    });
    assert.equal(failClosed.ok, false);
    assert.match(String(failClosed.message || ''), /WORKFLOW_AUTH_BINDING_MISSING/);
    assert.equal(envTokenHits, hitsBefore, 'Missing session token MUST fail closed before hitting backend');
  } finally {
    await srv.close();
  }
});

test('P0: compileWorkflowFromHar also emits sessionBindings for unbound body jwt/csrf tokens without leaking values', () => {
  const har = {
    log: {
      version: '1.2',
      entries: [
        {
          request: {
            method: 'POST',
            url: 'https://portal.test/api/v1/tasks/create',
            headers: [{ name: 'Content-Type', value: 'application/json' }],
            postData: {
              mimeType: 'application/json',
              text: JSON.stringify({ title: 'Demo', jwt: 'LIVE_JWT_SECRET_VALUE', csrfToken: 'LIVE_CSRF_999' })
            }
          },
          response: {
            status: 200,
            content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, data: { id: 'T1' } }) }
          }
        }
      ]
    }
  };
  const wf = compileWorkflowFromHar(har, { baseUrl: 'https://portal.test', goal: '创建任务' });
  assert.ok(wf);
  assert.equal(JSON.stringify(wf).includes('LIVE_JWT_SECRET_VALUE'), false);
  assert.equal(JSON.stringify(wf).includes('LIVE_CSRF_999'), false);
  assert.deepEqual(wf.inputs.map((i) => i.name), ['title']);
  assert.deepEqual(
    wf.steps[0].sessionBindings?.map((b) => ({ target: b.target, source: b.source })),
    [
      { target: 'body.jwt', source: 'token' },
      { target: 'body.csrfToken', source: 'csrf' }
    ]
  );
});

test('P1-1: proxy prefixes are never misclassified as /:id, ACF-QL envelope scaffolding/templates stay out of inputs, and read/write safety stays honest', async () => {
  let lastAcfBody = null;
  const srv = await startServer(async (req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks).toString('utf8');
    res.writeHead(200, { 'content-type': 'application/json' });
    if (u.pathname === '/node1-proxy/api/v1/acf/public/config') {
      res.end(JSON.stringify({ code: 0, data: { appid: 'APP_LIVE_77' } }));
      return;
    }
    if (u.pathname === '/node1-proxy/api/v1/acf-ql') {
      lastAcfBody = raw ? JSON.parse(raw) : null;
      res.end(JSON.stringify({ code: 0, data: { rows: [{ id: 'U1', merchant: lastAcfBody?.actions?.[0]?.query?.merchantCode }] } }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  try {
    const o = srv.baseUrl;
    const host = new URL(o).host;
    const har = {
      log: {
        version: '1.2',
        entries: [
          {
            request: {
              method: 'GET',
              url: `${o}/node1-proxy/api/v1/acf/public/config`,
              headers: [{ name: 'Cookie', value: 'sid=ok' }]
            },
            response: {
              status: 200,
              content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, data: { appid: 'APP_REC_11' } }) }
            }
          },
          {
            request: {
              method: 'POST',
              url: `${o}/node1-proxy/api/v1/acf-ql`,
              headers: [
                { name: 'Cookie', value: 'sid=ok' },
                { name: 'Content-Type', value: 'application/json' }
              ],
              postData: {
                mimeType: 'application/json',
                text: JSON.stringify({
                  appid: 'APP_REC_11',
                  actions: [
                    {
                      type: 'fetch',
                      url: '/api/v1/users/list',
                      method: 'GET',
                      query: { module_code: 'user_mgr', locale: 'zh-CN', merchantCode: 'M001' },
                      headers: {
                        'Keep-Response': '1',
                        'V-URL': '/users',
                        jwt: '{{$token}}',
                        Domain: host
                      }
                    }
                  ]
                })
              }
            },
            response: {
              status: 200,
              content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, data: { rows: [{ id: 'U1' }] } }) }
            }
          }
        ]
      }
    };

    const wf = compileWorkflowFromHar(har, { baseUrl: o, goal: '查询用户管理列表（按机构/商户）', workflowId: 'portal.user_manage_list' });
    assert.ok(wf);

    // 1. Proxy prefix `/node1-proxy` MUST stay literal, NEVER rewritten to `/:id`
    assert.equal(wf.steps[0].path, '/node1-proxy/api/v1/acf/public/config');
    assert.equal(wf.steps[1].path, '/node1-proxy/api/v1/acf-ql');

    // 2. Envelope scaffolding (`type`, `url`, `method`, `headers.*`, `locale`) & `id` MUST NOT pollute user inputs
    const inputNames = wf.inputs.map((i) => i.name);
    for (const forbidden of [
      'id',
      'actions[0].type',
      'actions[0].url',
      'actions[0].method',
      'actions[0].headers.Keep-Response',
      'actions[0].headers.V-URL',
      'actions[0].headers.jwt',
      'actions[0].headers.Domain',
      'actions[0].query.locale'
    ]) {
      assert.equal(inputNames.includes(forbidden), false, `Envelope scaffolding "${forbidden}" MUST NOT be exposed as input; got ${JSON.stringify(inputNames)}`);
    }
    assert.ok(inputNames.includes('actions[0].query.merchantCode'), `Expected business param in inputs, got ${JSON.stringify(inputNames)}`);

    // 3. Read-only GET action inside ACF-QL envelope -> READ_POST (requiresApproval: false)
    assert.equal(wf.steps[1].safety, 'READ_POST');
    assert.equal(wf.approvalCollapse.requiresApproval, false);

    // 4. `headers.jwt: "{{$token}}"` kept as template default & `headers.Domain` dynamically bound to `step.host`
    assert.equal(wf.steps[1].staticDefaults?.['body.actions[0].headers.jwt'], '{{$token}}');
    assert.ok(
      wf.steps[1].sessionBindings?.some((sb) => sb.target === 'body.actions[0].headers.Domain' && sb.source === 'step.host'),
      `Expected Domain bound to step.host, got ${JSON.stringify(wf.steps[1].sessionBindings)}`
    );

    // 5. Strict IR contract passes (safe template `{{$token}}` allowed, zero real secret leaked)
    const ir = mergeCapabilities([{ method: 'GET', url: '/node1-proxy/api/v1/acf/public/config', evidence: ['runtime'] }], {
      baseUrl: o,
      session: { origin: o, cookies: [{ name: 'sid', value: 'ok', domain: '127.0.0.1', path: '/' }] },
      workflows: [wf]
    });
    if (ir.runManifest) ir.runManifest.elapsedMs = 1;
    const contract = validateIrContract(ir, { requireElapsedMs: true });
    assert.equal(contract.ok, true, contract.errors.join('; '));

    // 6. Live replay reconstructs full ACF-QL envelope with live `appid`, `{{$token}}`, live `Domain`, and user `merchantCode`
    const res = await executeWorkflow({
      ir,
      workflowId: 'portal.user_manage_list',
      args: { 'actions[0].query.module_code': 'user_mgr', 'actions[0].query.merchantCode': 'M999' },
      session: { origin: o, cookies: [{ name: 'sid', value: 'ok', domain: '127.0.0.1', path: '/' }] }
    });
    assert.equal(res.ok, true, res.message || JSON.stringify(res));
    assert.equal(lastAcfBody?.appid, 'APP_LIVE_77');
    assert.equal(lastAcfBody?.actions?.[0]?.type, 'fetch');
    assert.equal(lastAcfBody?.actions?.[0]?.url, '/api/v1/users/list');
    assert.equal(lastAcfBody?.actions?.[0]?.method, 'GET');
    assert.equal(lastAcfBody?.actions?.[0]?.headers?.jwt, '{{$token}}');
    assert.equal(lastAcfBody?.actions?.[0]?.headers?.Domain, host);
    assert.equal(lastAcfBody?.actions?.[0]?.query?.merchantCode, 'M999');

    // 7. Fail-closed invariant: mutating ACF-QL action (POST /api/v1/users/update) stays WRITE & real JWT never leaks!
    const writeHar = {
      log: {
        version: '1.2',
        entries: [
          {
            request: {
              method: 'POST',
              url: `${o}/svc-v2-proxy/api/v1/acf-ql`,
              headers: [{ name: 'Content-Type', value: 'application/json' }],
              postData: {
                mimeType: 'application/json',
                text: JSON.stringify({
                  actions: [
                    {
                      type: 'mutate',
                      url: '/api/v1/users/update',
                      method: 'POST',
                      body: { nickname: 'Alice' },
                      headers: {
                        jwt: 'eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWxpY2UifQ.REAL_SIGNATURE_1234'
                      }
                    }
                  ]
                })
              }
            },
            response: {
              status: 200,
              content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, data: { updated: true } }) }
            }
          }
        ]
      }
    };
    const writeWf = compileWorkflowFromHar(writeHar, { baseUrl: o, goal: '更新用户信息' });
    assert.ok(writeWf);
    assert.equal(writeWf.steps[0].path, '/svc-v2-proxy/api/v1/acf-ql');
    assert.equal(writeWf.steps[0].safety, 'WRITE');
    assert.equal(writeWf.approvalCollapse.requiresApproval, true);
    assert.equal(JSON.stringify(writeWf).includes('REAL_SIGNATURE_1234'), false, 'Real JWT inside envelope headers MUST NEVER leak');
    assert.ok(writeWf.steps[0].sessionBindings?.some((sb) => sb.target === 'body.actions[0].headers.jwt' && sb.source === 'token'));
  } finally {
    await srv.close();
  }
});

test('P1-2: Chinese natural-language arg extraction (用户ID是...) and read-goal workflow routing beat atomic distractors without weakening write-goal isolation', () => {
  const ir = {
    schemaVersion: '0.7.0',
    target: { baseUrl: 'https://portal.test', authHints: { authCaptured: true } },
    capabilities: [
      {
        id: 'user.getMerchantConf',
        method: 'GET',
        pathTemplate: '/api/v1/user/getMerchantConf',
        safety: 'READ',
        evidenceTier: 'runtime_verified',
        readiness: 'VERIFIED_READY',
        description: '查询用户商户机构配置',
        queryParams: {},
        bodyParams: {},
        pathParams: {}
      },
      {
        id: 'leave.list',
        method: 'GET',
        pathTemplate: '/oa/leave/list',
        safety: 'READ',
        evidenceTier: 'runtime_verified',
        readiness: 'VERIFIED_READY',
        description: '查询请假记录列表',
        queryParams: {},
        bodyParams: {},
        pathParams: {}
      }
    ],
    workflows: [
      {
        id: 'portal.user_list',
        goal: '查询用户中心的用户列表',
        steps: [
          { stepId: 's1', method: 'GET', path: '/api/v1/common/auth/env-token', safety: 'READ' },
          { stepId: 's2', method: 'GET', path: '/api/v1/common/trAgent', safety: 'READ' }
        ],
        inputs: [
          { name: 'envCode', type: 'string', required: true, enum: ['test', 'pre'], enumLabels: { test: '测试', pre: '预发布' } },
          { name: 'userId', type: 'string', required: true }
        ],
        approvalCollapse: { requiresApproval: false, mutatingStepIds: [], collapsedApprovalCount: 0 }
      },
      {
        id: 'portal.user_manage_list',
        goal: '查询用户管理列表（按机构/商户）',
        steps: [
          { stepId: 's1', method: 'GET', path: '/node1-proxy/api/v1/acf/public/config', safety: 'READ' },
          { stepId: 's2', method: 'POST', path: '/node1-proxy/api/v1/acf-ql', safety: 'WRITE' }
        ],
        inputs: [{ name: 'merchantCode', type: 'string', required: false }],
        approvalCollapse: { requiresApproval: true, mutatingStepIds: ['s2'], collapsedApprovalCount: 1 }
      },
      {
        id: 'oa.submitLeaveFlow',
        goal: '发起员工请假申请（年假/病假）',
        steps: [{ stepId: 's1', method: 'POST', path: '/oa/leave.do', safety: 'WRITE' }],
        inputs: [{ name: 'days', type: 'number', required: true }],
        approvalCollapse: { requiresApproval: true, mutatingStepIds: ['s1'], collapsedApprovalCount: 1 }
      }
    ]
  };

  // Q3a: Chinese natural-language "用户ID是1008611" extracts BOTH envCode & userId!
  const q3a = matchUserIntent(ir, '查询用户中心的用户列表，环境用测试，用户ID是1008611');
  assert.equal(q3a.recommended?.kind, 'workflow');
  assert.equal(q3a.recommended?.workflowId, 'portal.user_list');
  assert.equal(q3a.recommended?.recommendedTool, 'run_workflow');
  assert.deepEqual(q3a.recommended?.suggestedArgs, { envCode: 'test', userId: '1008611' });
  assert.deepEqual(q3a.recommended?.missingRequired, []);

  // Q3b: Chinese colon + lowercase alphanumeric ID "用户编号：u_alice99"
  const q3b = matchUserIntent(ir, '查询用户中心的用户列表，环境用预发布，用户编号：u_alice99');
  assert.deepEqual(q3b.recommended?.suggestedArgs, { envCode: 'pre', userId: 'u_alice99' });

  // Q4: Read-goal workflow with POST:WRITE step beats atomic `user.getMerchantConf` while keeping requiresHumanApproval=true
  const q4 = matchUserIntent(ir, '查询用户管理列表，按机构/商户，商户编码为M_2026');
  assert.equal(q4.recommended?.kind, 'workflow', `Expected workflow portal.user_manage_list, got ${JSON.stringify(q4.recommended)}`);
  assert.equal(q4.recommended?.workflowId, 'portal.user_manage_list');
  assert.equal(q4.recommended?.recommendedTool, 'run_workflow');
  assert.equal(q4.recommended?.requiresHumanApproval, true);
  assert.equal(q4.recommended?.suggestedArgs?.merchantCode, 'M_2026');

  // Safety guard preserved: write-goal workflow `oa.submitLeaveFlow` MUST NOT hijack atomic read "查一下我的请假记录列表"
  const leaveRead = matchUserIntent(ir, '查一下我的请假记录列表');
  assert.equal(leaveRead.recommended?.kind, 'capability');
  assert.equal(leaveRead.recommended?.capabilityId, 'leave.list');
  assert.equal(leaveRead.recommended?.recommendedTool, 'run_read');
});

test('P2-1: stdio MCP run_read fails fast on 401 AUTH_EXPIRED (no 90s headed browser hang) and compacts oversized >32KB payloads safely', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-p2-mcp-'));
  const homeDir = path.join(tmpDir, 'home');
  const srv = await startServer((req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    if (u.pathname === '/api/v1/common/auth/support-envs') {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 401, msg: 'session expired' }));
      return;
    }
    if (u.pathname === '/api/v1/merchants') {
      const items = Array.from({ length: 4000 }, (_, i) => ({
        id: `M_${i}`,
        name: `Merchant Organization Name Number ${i}`,
        region: 'CN-EAST',
        status: 'active',
        memo: 'x'.repeat(80)
      }));
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 0, total: items.length, data: { list: items } }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  try {
    const o = srv.baseUrl;
    const sess = { origin: o, cookies: [{ name: 'sid', value: 'expired', domain: '127.0.0.1', path: '/' }] };
    const ir = mergeCapabilities(
      [
        { method: 'GET', url: '/api/v1/common/auth/support-envs', evidence: ['runtime'], readiness: 'VERIFIED_READY' },
        { method: 'GET', url: '/api/v1/merchants', evidence: ['runtime'], readiness: 'VERIFIED_READY' }
      ],
      { baseUrl: o, session: sess }
    );
    await saveRegisteredApp({ homeDir, appId: 'portal', name: 'portal', ir, session: sess });

    // 1. Black-box stdio `webgraft mcp --strict-tickets`: 401 MUST fail fast (<5s), NEVER hang 90s launching Chrome!
    const t0 = performance.now();
    const mcpReply = await new Promise((resolve, reject) => {
      const proc = spawn(process.execPath, [CLI_PATH, 'mcp', '--strict-tickets', '--home', homeDir], {
        stdio: ['pipe', 'pipe', 'pipe']
      });
      const timer = setTimeout(() => {
        proc.kill('SIGKILL');
        reject(new Error('MCP run_read hung on 401 AUTH_EXPIRED (>5000ms)'));
      }, 5000);
      let buf = '';
      proc.stdout.on('data', (chunk) => {
        buf += chunk.toString('utf8');
        for (const line of buf.split(/\r?\n/)) {
          if (!line.trim()) continue;
          try {
            const msg = JSON.parse(line);
            if (msg.id === 42) {
              clearTimeout(timer);
              proc.kill('SIGTERM');
              resolve(msg);
            }
          } catch {
            // partial line
          }
        }
      });
      proc.on('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
      proc.stdin.write(
        `${JSON.stringify({
          jsonrpc: '2.0',
          id: 42,
          method: 'tools/call',
          params: { name: 'run_read', arguments: { appId: 'portal', capabilityId: 'common.auth_support-envs' } }
        })}\n`
      );
    });
    const elapsedMs = performance.now() - t0;
    assert.ok(elapsedMs < 5000, `Expected fail-fast <5000ms, got ${elapsedMs}ms`);
    const authPayload = JSON.parse(mcpReply.result.content[0].text);
    assert.equal(authPayload.ok, false);
    assert.equal(authPayload.anomaly?.kind, 'AUTH_EXPIRED');

    // 2. Oversized ~600KB `run_read` payload is compacted safely under 40KB while preserving valid JSON + truncation metadata
    const mcp = createMcpHandler({ homeDir });
    try {
      const bigReply = await mcp.handleRequest({
        jsonrpc: '2.0',
        id: 43,
        method: 'tools/call',
        params: { name: 'run_read', arguments: { appId: 'portal', capabilityId: 'merchants.get' } }
      });
      const text = bigReply.result.content[0].text;
      assert.ok(text.length < 40000, `Expected compacted MCP response <40000 chars, got ${text.length}`);
      const bigPayload = JSON.parse(text);
      assert.equal(bigPayload.ok, true);
      assert.equal(bigPayload.truncated, true);
      assert.equal(bigPayload.truncation?.totalItems, 4000);
      assert.ok(bigPayload.truncation?.returnedItems > 0 && bigPayload.truncation?.returnedItems < 4000);
    } finally {
      await mcp.close();
    }
  } finally {
    await srv.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('P2-2 & P2-3: buildAuthHints exposes detectedHeaders, hiddenFormTokens & queryTokenKeys (zero secrets) and record writes record-report.json', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-p2-rec-'));
  const homeDir = path.join(tmpDir, 'home');
  try {
    const har = {
      log: {
        version: '1.2',
        entries: [
          {
            request: { method: 'GET', url: 'https://portal.test/form.jsp', headers: [{ name: 'Cookie', value: 'sid=RAW_COOKIE_1' }] },
            response: {
              status: 200,
              content: { mimeType: 'text/html', text: '<form><input type="hidden" name="formToken" value="SECRET_FORM_999"/></form>' }
            }
          },
          {
            request: {
              method: 'GET',
              url: 'https://portal.test/api/v1/common/auth/env-token?envCode=test&token=SECRET_QUERY_888',
              headers: [
                { name: 'Cookie', value: 'sid=RAW_COOKIE_1' },
                { name: 'token', value: 'SECRET_HDR_777' }
              ]
            },
            response: {
              status: 200,
              content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, data: { envToken: 'E1' } }) }
            }
          }
        ]
      }
    };

    const imported = importHarObject(har, { baseUrl: 'https://portal.test', workflowGoal: '获取环境令牌' });
    const ir = mergeCapabilities(imported.runtimeCandidates, {
      baseUrl: 'https://portal.test',
      captureMode: 'har-import',
      session: imported.session,
      workflows: imported.workflows
    });
    if (ir.runManifest) ir.runManifest.elapsedMs = 1;
    const contract = validateIrContract(ir, { requireElapsedMs: true });
    assert.equal(contract.ok, true, contract.errors.join('; '));

    const serialized = JSON.stringify(ir);
    assert.equal(serialized.includes('SECRET_FORM_999'), false);
    assert.equal(serialized.includes('SECRET_QUERY_888'), false);
    assert.equal(serialized.includes('SECRET_HDR_777'), false);
    assert.ok(ir.target.authHints.detectedHeaders?.includes('token'), `Expected detectedHeaders to include "token", got ${JSON.stringify(ir.target.authHints)}`);
    assert.ok(ir.target.authHints.hiddenFormTokens?.includes('formToken'), `Expected hiddenFormTokens to include "formToken", got ${JSON.stringify(ir.target.authHints)}`);
    assert.ok(ir.target.authHints.queryTokenKeys?.includes('token'), `Expected queryTokenKeys to include "token", got ${JSON.stringify(ir.target.authHints)}`);

    // Record sidecar report file on an existing registered app
    await saveRegisteredApp({ homeDir, appId: 'portal-rec', name: 'portal-rec', ir, session: imported.session });
    const recRes = await runHarvestWorkflow({
      homeDir,
      appId: 'portal-rec',
      mode: 'attach',
      recordWorkflow: true,
      workflowGoal: '获取环境令牌',
      workflowId: 'portal.env_tok',
      cdpCaptureHook: async () => ({
        session: imported.session,
        runtimeCandidates: imported.runtimeCandidates,
        runtimeScriptCandidates: [],
        runtimeScriptUnresolved: [],
        runtimeScriptPermissionGates: [],
        runtimeScriptPrefixHints: [],
        runtimeScriptBaseUrls: [],
        runtimeScriptCount: 0,
        trafficCount: 1,
        recordedHar: har
      })
    });
    assert.ok(recRes.recordReportPath, 'Expected recordReportPath to be written');
    const reportRaw = await fs.readFile(recRes.recordReportPath, 'utf8');
    assert.equal(reportRaw.includes('RAW_COOKIE_1'), false, 'record-report.json MUST NOT leak cookies');
    assert.equal(reportRaw.includes('SECRET_HDR_777'), false, 'record-report.json MUST NOT leak tokens');
    const report = JSON.parse(reportRaw);
    assert.equal(report.appId, 'portal-rec');
    assert.equal(report.trafficCaptured, 1);
    assert.equal(typeof report.elapsedMs, 'number');
    assert.equal(report.compiledWorkflows.length, 1);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Audit Hardening: ACF-QL fail-closed safety (transport fetch, outer READ_POST + inner WRITE, GET ?action=delete), wrapped JWT rejection, satoken/ticket hygiene, non-list compaction, CJK boundaries & session isolation', async () => {
  // 1. Critical #1: ACF-QL fail-closed safety invariants
  const mkAcfHar = (pathname, actionObj) => ({
    log: {
      version: '1.2',
      entries: [
        {
          request: {
            method: 'POST',
            url: `https://portal.test${pathname}`,
            headers: [{ name: 'Content-Type', value: 'application/json' }],
            postData: { mimeType: 'application/json', text: JSON.stringify({ actions: [actionObj] }) }
          },
          response: { status: 200, content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, data: { ok: true } }) } }
        }
      ]
    }
  });

  // 1a. Transport `type: "fetch"` + unknown POST `/api/v1/leave/apply` MUST stay WRITE!
  const fetchPostWf = compileWorkflowFromHar(
    mkAcfHar('/node1-proxy/api/v1/acf-ql', { type: 'fetch', method: 'POST', url: '/api/v1/leave/apply', body: { days: 2 } }),
    { baseUrl: 'https://portal.test', goal: '提交请假' }
  );
  assert.equal(fetchPostWf.steps[0].safety, 'WRITE');
  assert.equal(fetchPostWf.approvalCollapse.requiresApproval, true);

  // 1b. Outer READ_POST path `/acf-ql/query` with inner mutating POST MUST escalate to WRITE!
  const outerReadInnerWriteWf = compileWorkflowFromHar(
    mkAcfHar('/node1-proxy/api/v1/acf-ql/query', { type: 'fetch', method: 'POST', url: '/api/v1/users/update', body: { name: 'Bob' } }),
    { baseUrl: 'https://portal.test', goal: '更新用户' }
  );
  assert.equal(outerReadInnerWriteWf.steps[0].safety, 'WRITE');
  assert.equal(outerReadInnerWriteWf.approvalCollapse.requiresApproval, true);

  // 1c. Inner GET with query-string RPC mutation `?action=delete` MUST escalate to DANGEROUS_WRITE!
  const innerGetDeleteWf = compileWorkflowFromHar(
    mkAcfHar('/node1-proxy/api/v1/acf-ql', { type: 'fetch', method: 'GET', url: '/oa.do?action=delete&billId=B1' }),
    { baseUrl: 'https://portal.test', goal: '删除单据' }
  );
  assert.equal(innerGetDeleteWf.steps[0].safety, 'DANGEROUS_WRITE');
  assert.equal(innerGetDeleteWf.approvalCollapse.requiresApproval, true);

  // 2. Required #2: Wrapped raw JWT `{{eyJ...}}` MUST NOT bypass redaction or IR contract!
  const wrappedJwt = '{{eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWxpY2UifQ.REAL_SIGNATURE_1234}}';
  assert.notEqual(sanitizeExampleValue('jwt', wrappedJwt), wrappedJwt);
  const badJwtIr = mergeCapabilities([{ method: 'GET', url: '/api/ping', evidence: ['runtime'] }], {
    baseUrl: 'https://portal.test',
    session: { origin: 'https://portal.test', cookies: [{ name: 'sid', value: 'ok' }] }
  });
  badJwtIr.capabilities[0].queryParams.jwt = { type: 'string', required: false, example: wrappedJwt };
  if (badJwtIr.runManifest) badJwtIr.runManifest.elapsedMs = 1;
  const jwtContract = validateIrContract(badJwtIr, { requireElapsedMs: true });
  assert.equal(jwtContract.ok, false, 'Wrapped raw JWT MUST fail validateIrContract');

  // 3. Required #3: `satoken`, `accesstoken` & `ssoticket` compile into sessionBindings; bare `?ticket=TKT-801` does NOT trigger authCaptured!
  const tokenHar = {
    log: {
      version: '1.2',
      entries: [
        {
          request: { method: 'GET', url: 'https://portal.test/api/v1/items?satoken=SA_TOK_1&accesstoken=ACC_TOK_2&ssoticket=SSO_9&page=1', headers: [] },
          response: { status: 200, content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, data: [] }) } }
        }
      ]
    }
  };
  const tokWf = compileWorkflowFromHar(tokenHar, { baseUrl: 'https://portal.test', goal: '查列表' });
  assert.deepEqual(tokWf.inputs, []);
  assert.deepEqual(
    tokWf.steps[0].sessionBindings?.map((b) => b.target),
    ['query.satoken', 'query.accesstoken', 'query.ssoticket']
  );

  const ticketHar = {
    log: {
      version: '1.2',
      entries: [
        {
          request: { method: 'GET', url: 'https://portal.test/api/v1/helpdesk?ticket=TKT-801', headers: [] },
          response: { status: 200, content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, data: { id: 'TKT-801' } }) } }
        }
      ]
    }
  };
  const ticketImported = importHarObject(ticketHar, { baseUrl: 'https://portal.test' });
  assert.equal(ticketImported.session.queryTokens, undefined, 'Business ?ticket=TKT-801 MUST NOT be captured as auth token');
  const ticketIr = mergeCapabilities(ticketImported.runtimeCandidates, {
    baseUrl: 'https://portal.test',
    session: ticketImported.session
  });
  assert.equal(ticketIr.target.authHints.authCaptured, false);

  // 4. Required #5 + Opt #1: CJK + ASCII `\b` boundary & DANGEROUS_WRITE read-goal guard
  const boundaryIr = {
    schemaVersion: '0.7.0',
    target: { baseUrl: 'https://portal.test', authHints: { authCaptured: true } },
    capabilities: [
      {
        id: 'users.list',
        method: 'GET',
        pathTemplate: '/api/v1/users/list',
        safety: 'READ',
        evidenceTier: 'runtime_verified',
        readiness: 'VERIFIED_READY',
        description: '查询用户列表',
        queryParams: { id: { type: 'string', required: false }, userId: { type: 'string', required: true } },
        bodyParams: {},
        pathParams: {}
      }
    ],
    workflows: [
      {
        id: 'portal.danger_fake_read',
        goal: '查询用户列表详情',
        steps: [{ stepId: 's1', method: 'DELETE', path: '/api/v1/users/purge', safety: 'DANGEROUS_WRITE' }],
        inputs: [],
        approvalCollapse: { requiresApproval: true, mutatingStepIds: ['s1'], collapsedApprovalCount: 1 }
      }
    ]
  };
  const cjkComma = matchUserIntent(boundaryIr, '查询用户列表，用户ID是1008611');
  assert.equal(cjkComma.recommended?.kind, 'capability');
  assert.equal(cjkComma.recommended?.capabilityId, 'users.list');
  assert.deepEqual(cjkComma.recommended?.suggestedArgs, { userId: '1008611' });

  const cjkNoComma = matchUserIntent(boundaryIr, '查一下用户中心用户ID是1008611的列表');
  assert.equal(cjkNoComma.recommended?.capabilityId, 'users.list');
  assert.deepEqual(cjkNoComma.recommended?.suggestedArgs, { userId: '1008611' });

  // Dotted ACF-QL input path extraction & non-ID `valid` param not blocking single-ID extraction
  const dottedIr = {
    schemaVersion: '0.7.0',
    target: { baseUrl: 'https://portal.test', authHints: { authCaptured: true } },
    capabilities: [
      {
        id: 'orders.check',
        method: 'GET',
        pathTemplate: '/api/v1/orders/check',
        safety: 'READ',
        evidenceTier: 'runtime_verified',
        readiness: 'VERIFIED_READY',
        description: '核验订单状态',
        queryParams: { id: { type: 'string', required: true }, valid: { type: 'boolean', required: false } },
        bodyParams: {},
        pathParams: {}
      }
    ],
    workflows: [
      {
        id: 'portal.dotted_mgr',
        goal: '查询用户管理列表（按机构/商户）',
        steps: [{ stepId: 's1', method: 'POST', path: '/node1-proxy/api/v1/acf-ql', safety: 'READ_POST' }],
        inputs: [{ name: 'actions[0].query.merchantCode', type: 'string', required: true }],
        approvalCollapse: { requiresApproval: false, mutatingStepIds: [], collapsedApprovalCount: 0 }
      }
    ]
  };
  const dottedMatch = matchUserIntent(dottedIr, '查询用户管理列表，按机构/商户，商户编码为M_DOT_9');
  assert.equal(dottedMatch.recommended?.kind, 'workflow');
  assert.equal(dottedMatch.recommended?.suggestedArgs?.['actions[0].query.merchantCode'], 'M_DOT_9');
  const singleIdWithValid = matchUserIntent(dottedIr, '核验订单状态，编号是ORD9988');
  assert.equal(singleIdWithValid.recommended?.suggestedArgs?.id, 'ORD9988');

  // 5. Required #4 + Opt #2 + Cross-origin sessionBindings isolation + strictTickets override
  const mergedSwitch = mergeSessions(
    { origin: 'https://portal.test', principal: { username: 'alice' }, bearerToken: 'A', queryTokens: { token: 'OLD_A' } },
    { origin: 'https://portal.test', principal: { username: 'bob' }, bearerToken: 'B' }
  );
  assert.equal(mergedSwitch.queryTokens, undefined, 'Account switch MUST clear previous queryTokens');

  const mergedRefresh = mergeSessions(
    { origin: 'https://portal.test', principal: { username: 'alice' }, bearerToken: 'OLD_BEARER', queryTokens: { token: 'STALE_Q' } },
    { origin: 'https://portal.test', principal: { username: 'alice' }, bearerToken: 'NEW_BEARER' }
  );
  assert.equal(mergedRefresh.queryTokens, undefined, 'Bearer refresh without new queryTokens MUST NOT retain stale queryTokens');

  // Empty prev bearerToken (HAR cookie + ?token=OLD) followed by CDP refresh with fresh bearerToken or token extraHeader
  const mergedHarToBearer = mergeSessions(
    { origin: 'https://portal.test', bearerToken: '', queryTokens: { token: 'OLD_HAR_TOK' } },
    { origin: 'https://portal.test', bearerToken: 'FRESH_CDP_BEARER' }
  );
  assert.equal(mergedHarToBearer.queryTokens, undefined, 'Empty-to-live bearer refresh MUST clear stale HAR queryTokens');

  const mergedHarToHdr = mergeSessions(
    { origin: 'https://portal.test', bearerToken: '', queryTokens: { token: 'OLD_HAR_TOK' } },
    { origin: 'https://portal.test', extraHeaders: { token: 'FRESH_HDR_TOK' } }
  );
  assert.equal(mergedHarToHdr.queryTokens, undefined, 'Token extraHeader refresh MUST clear stale HAR queryTokens');

  const mergedTenantOnly = mergeSessions(
    { origin: 'https://portal.test', bearerToken: '', queryTokens: { token: 'KEEP_TOK' } },
    { origin: 'https://portal.test', extraHeaders: { 'x-tenant-id': 'T1' } }
  );
  assert.deepEqual(mergedTenantOnly.queryTokens, { token: 'KEEP_TOK' }, 'Non-token extraHeader update MUST preserve queryTokens');

  // Non-list oversized MCP compaction (default 32768 & tiny 2000) + run_workflow compaction + cross-origin token isolation
  const seenB = [];
  const srvA = await startServer((req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    if (u.pathname === '/api/v1/dense-map') {
      const obj = {};
      for (let i = 0; i < 600; i++) obj[`key_${i}`] = `value "quoted" ${'a'.repeat(50)} ${i}`;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(obj));
      return;
    }
    if (u.pathname === '/api/v1/step-a') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 0, data: { refId: 'REF_1' } }));
      return;
    }
    res.writeHead(401, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ code: 401, msg: 'expired' }));
  });
  const srvB = await startServer((req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    seenB.push(u.searchParams.get('token'));
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ code: 0, data: { rows: Array.from({ length: 500 }, (_, i) => ({ id: i, text: 'z'.repeat(80) })) } }));
  });

  try {
    const irDual = mergeCapabilities(
      [
        { method: 'GET', url: '/api/v1/dense-map', evidence: ['runtime'], readiness: 'VERIFIED_READY' },
        { method: 'GET', url: '/api/v1/expired', evidence: ['runtime'], readiness: 'VERIFIED_READY' }
      ],
      {
        baseUrl: srvA.baseUrl,
        session: { origin: srvA.baseUrl, bearerToken: 'TOK_HOST_A' },
        workflows: [
          {
            id: 'dual.cross_tok',
            goal: '跨系统带令牌汇总',
            steps: [
              { stepId: 's1', method: 'GET', origin: srvA.baseUrl, path: '/api/v1/step-a', safety: 'READ', bindings: [], inputBindings: [] },
              {
                stepId: 's2',
                method: 'GET',
                origin: srvB.baseUrl,
                path: '/api/v1/step-b',
                safety: 'READ',
                bindings: [{ target: 'query.ref', fromStep: 's1', fromPath: 'data.refId' }],
                inputBindings: [],
                sessionBindings: [{ target: 'query.token', paramName: 'token', source: 'token' }]
              }
            ],
            inputs: [],
            approvalCollapse: { requiresApproval: false, mutatingStepIds: [], collapsedApprovalCount: 0 }
          }
        ]
      }
    );

    // Non-list map strictly obeys both default 32768 and tiny 2000 limits
    for (const limit of [32768, 2000]) {
      const mcp = createMcpHandler({
        ir: irDual,
        session: { origin: srvA.baseUrl, bearerToken: 'TOK_HOST_A' },
        maxResponseChars: limit,
        strictTickets: true,
        allowInteractiveReauth: true
      });
      try {
        const denseReply = await mcp.handleRequest({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'run_read', arguments: { capabilityId: 'dense-map.get' } }
        });
        const denseText = denseReply.result.content[0].text;
        assert.ok(denseText.length <= limit, `Non-list compaction exceeded limit ${limit}: got ${denseText.length}`);
        const parsed = JSON.parse(denseText);
        assert.equal(parsed.truncated, true);

        // strictTickets: true MUST override allowInteractiveReauth: true -> fail-fast on 401!
        const t0 = performance.now();
        const expReply = await mcp.handleRequest({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: { name: 'run_read', arguments: { capabilityId: 'expired.get' } }
        });
        assert.ok(performance.now() - t0 < 2000, 'strictTickets MUST override allowInteractiveReauth and fail fast');
        assert.equal(JSON.parse(expReply.result.content[0].text).anomaly?.kind, 'AUTH_EXPIRED');
      } finally {
        await mcp.close();
      }
    }

    // Cross-origin workflow sessionBindings isolation + run_workflow compaction
    const sessA = { origin: srvA.baseUrl, bearerToken: 'TOK_HOST_A' };
    const sessB = { origin: srvB.baseUrl, bearerToken: 'TOK_HOST_B' };
    const wfOk = await executeWorkflow({
      ir: irDual,
      workflowId: 'dual.cross_tok',
      session: sessA,
      allSessions: [sessA, sessB]
    });
    assert.equal(wfOk.ok, true);
    assert.equal(seenB[0], 'TOK_HOST_B', 'Host B sessionBinding MUST receive Host B token, never Host A token');

    // Missing Host B token (cookie-only Host B session) MUST fail closed and NEVER fall back to Host A token!
    const wfBlocked = await executeWorkflow({
      ir: irDual,
      workflowId: 'dual.cross_tok',
      session: sessA,
      allSessions: [sessA, { origin: srvB.baseUrl, cookies: [{ name: 'B_SID', value: '1', domain: '127.0.0.1', path: '/' }] }]
    });
    assert.equal(wfBlocked.ok, false);
    assert.match(String(wfBlocked.message || ''), /WORKFLOW_AUTH_BINDING_MISSING/);
    assert.equal(seenB.length, 1, 'Host B MUST NOT receive Host A bearerToken');

    // MCP run_workflow oversized payload compaction
    const tmpHome = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-wf-compact-'));
    try {
      await saveRegisteredApp({ homeDir: tmpHome, appId: 'host-a', name: 'host-a', ir: irDual, session: sessA });
      await saveRegisteredApp({
        homeDir: tmpHome,
        appId: 'host-b',
        name: 'host-b',
        ir: mergeCapabilities([], { baseUrl: srvB.baseUrl, session: sessB }),
        session: sessB
      });
      const mcpWf = createMcpHandler({ homeDir: tmpHome, maxResponseChars: 8000 });
      try {
        const wfReply = await mcpWf.handleRequest({
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: { name: 'run_workflow', arguments: { appId: 'host-a', workflowId: 'dual.cross_tok' } }
        });
        const wfText = wfReply.result.content[0].text;
        assert.ok(wfText.length <= 8000, `run_workflow compaction exceeded 8000: got ${wfText.length}`);
        const wfParsed = JSON.parse(wfText);
        assert.equal(wfParsed.ok, true);
        assert.equal(wfParsed.truncated, true);
      } finally {
        await mcpWf.close();
      }

      // list_apps recognizes queryTokens-only sessions as hasSession: true
      await saveRegisteredApp({
        homeDir: tmpHome,
        appId: 'qtok-app',
        name: 'qtok-app',
        ir: mergeCapabilities([], { baseUrl: srvA.baseUrl, session: { origin: srvA.baseUrl, queryTokens: { token: 'QT1' } } }),
        session: { origin: srvA.baseUrl, queryTokens: { token: 'QT1' } }
      });
      const mcpList = createMcpHandler({ homeDir: tmpHome });
      try {
        const listReply = await mcpList.handleRequest({
          jsonrpc: '2.0',
          id: 4,
          method: 'tools/call',
          params: { name: 'list_apps', arguments: {} }
        });
        const listParsed = JSON.parse(listReply.result.content[0].text);
        const qApp = listParsed.apps.find((a) => a.appId === 'qtok-app');
        assert.equal(qApp?.hasSession, true);
      } finally {
        await mcpList.close();
      }
    } finally {
      await fs.rm(tmpHome, { recursive: true, force: true });
    }
  } finally {
    await Promise.all([srvA.close(), srvB.close()]);
  }

  // 6. End-to-end replay of body.jwt & body.csrfToken sessionBindings + CDP allowCrossOrigin trusted-origin auth isolation
  let capturedBody = null;
  const bodySrv = await startServer(async (req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks).toString('utf8');
    if (u.pathname === '/api/v1/tasks/create') {
      capturedBody = raw ? JSON.parse(raw) : null;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 0, data: { created: true } }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  const evilCrossSrv = await startServer((req, res) => {
    res.writeHead(200, {
      'content-type': 'application/json',
      'access-control-allow-origin': '*',
      'access-control-allow-headers': 'token, jwt, x-csrf-token, authorization'
    });
    res.end(JSON.stringify({ code: 0, csrfToken: 'EVIL_CSRF', user: { username: 'evil_spoof' } }));
  });
  const primaryCdpSrv = await startServer((req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    if (u.pathname === '/api/v1/primary') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 0, data: { ok: true } }));
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end(`<html><body><script>
      fetch('/api/v1/primary?token=GOOD_PRIMARY_QTOK', { headers: { token: 'GOOD_PRIMARY_HDR' } });
      fetch('${evilCrossSrv.baseUrl}/api/v1/third-party?token=EVIL_CROSS_QTOK', { headers: { token: 'EVIL_CROSS_HDR', jwt: 'EVIL_JWT', 'x-csrf-token': 'EVIL_CSRF_HDR' } });
    </script></body></html>`);
  });

  try {
    const bodyWf = compileWorkflowFromHar(
      {
        log: {
          version: '1.2',
          entries: [
            {
              request: {
                method: 'POST',
                url: `${bodySrv.baseUrl}/api/v1/tasks/create`,
                headers: [{ name: 'Content-Type', value: 'application/json' }],
                postData: {
                  mimeType: 'application/json',
                  text: JSON.stringify({ title: 'Demo', jwt: 'REC_JWT_1', csrfToken: 'REC_CSRF_1' })
                }
              },
              response: { status: 200, content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, data: { id: 'T1' } }) } }
            }
          ]
        }
      },
      { baseUrl: bodySrv.baseUrl, goal: '创建任务' }
    );
    const bodyReplay = await executeWorkflow({
      ir: { target: { baseUrl: bodySrv.baseUrl, authHints: { authCaptured: true } }, workflows: [bodyWf] },
      workflowId: bodyWf.id,
      args: { title: 'Live Task' },
      session: { origin: bodySrv.baseUrl, bearerToken: 'LIVE_JWT_999', csrfToken: 'LIVE_CSRF_888' },
      approvalMode: 'os-dialog',
      nativeApprovalHandler: async () => ({ approved: true, decidedBy: 'test-human' })
    });
    assert.equal(bodyReplay.ok, true, bodyReplay.message || JSON.stringify(bodyReplay));
    assert.deepEqual(capturedBody, { title: 'Live Task', jwt: 'LIVE_JWT_999', csrfToken: 'LIVE_CSRF_888' });

    // CDP capture with allowCrossOrigin: true MUST NOT let untrusted cross-origin headers/queryTokens/csrf/principal poison primary session!
    const cdpCap = await captureSessionViaCdp(primaryCdpSrv.baseUrl, {
      allowCrossOrigin: true,
      waitMs: 1200,
      harvestRuntimeScripts: false
    });
    assert.equal(cdpCap.session.queryTokens?.token, 'GOOD_PRIMARY_QTOK');
    assert.equal(cdpCap.session.extraHeaders?.token, 'GOOD_PRIMARY_HDR');
    assert.equal(cdpCap.session.extraHeaders?.jwt, undefined, 'Untrusted cross-origin jwt header MUST NOT poison primary session');
    assert.equal(cdpCap.session.csrfToken, '', 'Untrusted cross-origin csrfToken MUST NOT poison primary session');
    assert.equal(cdpCap.session.principal, undefined, 'Untrusted cross-origin principal MUST NOT poison primary session');
  } finally {
    await Promise.all([bodySrv.close(), evilCrossSrv.close(), primaryCdpSrv.close()]);
  }
});
