import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { createMcpHandler } from '../src/mcp/server.mjs';
import { importHarObject } from '../src/runtime/har-importer.mjs';
import { mergeCapabilities } from '../src/ir/schema.mjs';
import { applyPersonalScopeToIr } from '../src/runtime/capability-graph.mjs';
import { saveRegisteredApp } from '../src/runtime/registry.mjs';

function round3(n) {
  return Math.round(n * 1000) / 1000;
}

function startHttpServer(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({
        port,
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

async function readBodyObject(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const raw = Buffer.concat(chunks).toString('utf8');
  const ct = String(req.headers['content-type'] || '').toLowerCase();
  if (!raw) return {};
  if (ct.includes('json') || raw.trim().startsWith('{')) {
    try {
      return JSON.parse(raw);
    } catch {
      return {};
    }
  }
  if (ct.includes('x-www-form-urlencoded')) {
    return Object.fromEntries(new URLSearchParams(raw));
  }
  return { raw };
}

/**
 * Stateful Dual-System OA + ERP Sandbox Server for L6-Sim Closed-Loop Benchmarking.
 * Enforces authentic enterprise traps:
 *   - Single-URL OA RPC (?method=getDict / getEmployee / getNextApprover / submitLeave / listMyLeaves / approveBill)
 *   - HTML hidden formToken required before submitLeave (else HTTP 200 { code: 40001 })
 *   - Dict code enforcement (rejects raw "年假", requires "LV_ANNUAL" / "LV_SICK")
 *   - Mandatory pre-check approverId/flowNodeId + balance overflow business error (HTTP 200 { code: 50001 })
 *   - HTTP 200 business 403 on unauthorized approveBill
 *   - Cross-system ERP order -> requesterEmpNo -> OA employee enrichment join
 */
export async function startStatefulDualOaErpSandbox() {
  const VALID_OA_COOKIE = 'OA_SID=alice_valid_sid';
  const VALID_ERP_COOKIE = 'ERP_SID=alice_erp_sid';
  const FORM_TOKEN = 'FT_OA_2026_VALID';

  const state = {
    remainingAnnualDays: 5,
    approverResolved: false,
    leaveBills: [],
    orders: {
      'ORD-1001': {
        id: 'ORD-1001',
        customer: 'Initech',
        amount: 12000,
        status: 'pending',
        requesterEmpNo: 'E1001'
      }
    },
    stats: {
      oaRequests: 0,
      erpRequests: 0,
      invalidWriteAttempts: 0,
      erpApprovals: 0
    }
  };

  const oaServer = await startHttpServer(async (req, res) => {
    state.stats.oaRequests += 1;
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    const cookie = String(req.headers.cookie || '');
    if (!cookie.includes(VALID_OA_COOKIE)) {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end('<!doctype html><html><body><form action="/sso/login"><input name="username"/><input type="password" name="password"/></form></body></html>');
      return;
    }

    if (req.method === 'GET' && u.pathname === '/oa/leave/form.jsp') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html><html><body>
        <form action="/weaver/common.do?method=submitLeave" method="post">
          <input type="hidden" name="formToken" value="${FORM_TOKEN}" />
          <select name="leaveType"><option value="LV_ANNUAL">年假</option><option value="LV_SICK">病假</option></select>
        </form>
      </body></html>`);
      return;
    }

    if (u.pathname === '/weaver/common.do') {
      const body = await readBodyObject(req);
      const method = u.searchParams.get('method') || body.method || '';
      const json = (payload, status = 200) => {
        res.writeHead(status, { 'content-type': 'application/json' });
        res.end(JSON.stringify(payload));
      };

      if (method === 'getDict') {
        return json({
          code: 0,
          data: {
            options: [
              { label: '年假', value: 'LV_ANNUAL' },
              { label: '病假', value: 'LV_SICK' }
            ]
          }
        });
      }

      if (method === 'getEmployee') {
        const empNo = u.searchParams.get('empNo') || body.empNo || 'E1001';
        if (empNo !== 'E1001') return json({ code: 40401, msg: '员工不存在' });
        return json({
          code: 0,
          data: {
            empNo: 'E1001',
            empId: 'EMP_1001',
            name: 'Alice',
            deptId: 'DEPT_ENG_09',
            remainingAnnualDays: state.remainingAnnualDays
          }
        });
      }

      if (method === 'getNextApprover') {
        const deptId = body.deptId || u.searchParams.get('deptId');
        const leaveType = body.leaveType || u.searchParams.get('leaveType');
        if (!deptId || !['LV_ANNUAL', 'LV_SICK'].includes(String(leaveType))) {
          return json({ code: 40000, msg: '缺少 deptId 或非法 leaveType 编码' });
        }
        state.approverResolved = true;
        return json({ code: 0, data: { approverId: 'MGR_9001', flowNodeId: 'FLOW_NODE_22' } });
      }

      if (method === 'listMyLeaves') {
        return json({ code: 0, data: { total: state.leaveBills.length, list: state.leaveBills } });
      }

      if (method === 'approveBill') {
        return json({ code: 403, msg: '仅审批人角色可执行审批' });
      }

      if (method === 'submitLeave') {
        if (body.formToken !== FORM_TOKEN) {
          state.stats.invalidWriteAttempts += 1;
          return json({ code: 40001, msg: '表单防重放令牌无效(formToken)' });
        }
        if (!['LV_ANNUAL', 'LV_SICK'].includes(String(body.leaveType))) {
          state.stats.invalidWriteAttempts += 1;
          return json({ code: 40002, msg: '非法假期类型编码，必须传 LV_ANNUAL 或 LV_SICK' });
        }
        if (body.approverId !== 'MGR_9001' || body.flowNodeId !== 'FLOW_NODE_22') {
          state.stats.invalidWriteAttempts += 1;
          return json({ code: 40003, msg: '缺少审批流节点 approverId/flowNodeId' });
        }
        const days = Number(body.days || 0);
        if (!Number.isFinite(days) || days <= 0) {
          state.stats.invalidWriteAttempts += 1;
          return json({ code: 40004, msg: '无效请假天数' });
        }
        if (body.leaveType === 'LV_ANNUAL' && days > state.remainingAnnualDays) {
          return json({ code: 50001, msg: '年假余额不足' });
        }
        const billNo = `OA-LV-${1001 + state.leaveBills.length}`;
        if (body.leaveType === 'LV_ANNUAL') state.remainingAnnualDays -= days;
        const bill = {
          billNo,
          leaveType: body.leaveType,
          days,
          reason: String(body.reason || ''),
          approverId: body.approverId,
          status: 'SUBMITTED'
        };
        state.leaveBills.push(bill);
        return json({ code: 0, data: bill });
      }

      return json({ code: 404, msg: `Unknown RPC method: ${method}` }, 404);
    }

    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ code: 404, msg: 'Not Found' }));
  });

  const erpServer = await startHttpServer(async (req, res) => {
    state.stats.erpRequests += 1;
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    const cookie = String(req.headers.cookie || '');
    const json = (payload, status = 200) => {
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(payload));
    };
    if (!cookie.includes(VALID_ERP_COOKIE)) {
      return json({ error: 'UNAUTHORIZED' }, 401);
    }

    const detailM = u.pathname.match(/^\/api\/v1\/orders\/([^/]+)$/);
    if (req.method === 'GET' && detailM) {
      const ord = state.orders[detailM[1]];
      if (!ord) return json({ error: 'NOT_FOUND' }, 404);
      return json({ code: 0, data: ord });
    }

    const approveM = u.pathname.match(/^\/api\/v1\/orders\/([^/]+)\/approve$/);
    if (req.method === 'POST' && approveM) {
      const ord = state.orders[approveM[1]];
      if (!ord) return json({ error: 'NOT_FOUND' }, 404);
      ord.status = 'approved';
      state.stats.erpApprovals += 1;
      return json({ code: 0, data: ord });
    }

    const refundM = u.pathname.match(/^\/api\/v1\/orders\/([^/]+)\/refund$/);
    if (req.method === 'POST' && refundM) {
      return json({ error: 'FORBIDDEN', message: 'Admin role required' }, 403);
    }

    return json({ error: 'NOT_FOUND' }, 404);
  });

  function buildRecordedOaHar() {
    const o = oaServer.baseUrl;
    return {
      log: {
        version: '1.2',
        entries: [
          {
            request: { method: 'GET', url: `${o}/oa/leave/form.jsp`, headers: [{ name: 'Cookie', value: VALID_OA_COOKIE }] },
            response: {
              status: 200,
              content: {
                mimeType: 'text/html',
                text: `<html><body><form><input type="hidden" name="formToken" value="${FORM_TOKEN}" /></form></body></html>`
              }
            }
          },
          {
            request: { method: 'POST', url: `${o}/weaver/common.do?method=getDict`, headers: [{ name: 'Cookie', value: VALID_OA_COOKIE }] },
            response: {
              status: 200,
              content: {
                mimeType: 'application/json',
                text: JSON.stringify({ code: 0, data: { options: [{ label: '年假', value: 'LV_ANNUAL' }, { label: '病假', value: 'LV_SICK' }] } })
              }
            }
          },
          {
            request: {
              method: 'POST',
              url: `${o}/weaver/common.do?method=getEmployee`,
              headers: [{ name: 'Cookie', value: VALID_OA_COOKIE }, { name: 'Content-Type', value: 'application/json' }],
              postData: { mimeType: 'application/json', text: JSON.stringify({ empNo: 'E1001' }) }
            },
            response: {
              status: 200,
              content: {
                mimeType: 'application/json',
                text: JSON.stringify({ code: 0, data: { empNo: 'E1001', empId: 'EMP_1001', deptId: 'DEPT_ENG_09', remainingAnnualDays: 5 } })
              }
            }
          },
          {
            request: {
              method: 'POST',
              url: `${o}/weaver/common.do?method=getNextApprover`,
              headers: [{ name: 'Cookie', value: VALID_OA_COOKIE }, { name: 'Content-Type', value: 'application/x-www-form-urlencoded' }],
              postData: { mimeType: 'application/x-www-form-urlencoded', text: 'deptId=DEPT_ENG_09&leaveType=LV_ANNUAL' }
            },
            response: {
              status: 200,
              content: {
                mimeType: 'application/json',
                text: JSON.stringify({ code: 0, data: { approverId: 'MGR_9001', flowNodeId: 'FLOW_NODE_22' } })
              }
            }
          },
          {
            request: {
              method: 'POST',
              url: `${o}/weaver/common.do?method=listMyLeaves`,
              headers: [{ name: 'Cookie', value: VALID_OA_COOKIE }]
            },
            response: {
              status: 200,
              content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, data: { total: 0, list: [] } }) }
            }
          },
          {
            request: {
              method: 'POST',
              url: `${o}/weaver/common.do?method=approveBill`,
              headers: [{ name: 'Cookie', value: VALID_OA_COOKIE }, { name: 'Content-Type', value: 'application/json' }],
              postData: { mimeType: 'application/json', text: JSON.stringify({ billNo: 'OA-LV-1001' }) }
            },
            response: {
              status: 200,
              content: { mimeType: 'application/json', text: JSON.stringify({ code: 403, msg: '仅审批人角色可执行审批' }) }
            }
          },
          {
            request: {
              method: 'POST',
              url: `${o}/weaver/common.do?method=submitLeave`,
              headers: [{ name: 'Cookie', value: VALID_OA_COOKIE }, { name: 'Content-Type', value: 'application/json' }],
              postData: {
                mimeType: 'application/json',
                text: JSON.stringify({
                  leaveType: 'LV_ANNUAL',
                  days: 1,
                  reason: '休假',
                  approverId: 'MGR_9001',
                  flowNodeId: 'FLOW_NODE_22',
                  formToken: FORM_TOKEN
                })
              }
            },
            response: {
              status: 200,
              content: { mimeType: 'application/json', text: JSON.stringify({ code: 0, data: { billNo: 'OA-LV-1001', status: 'SUBMITTED' } }) }
            }
          }
        ]
      }
    };
  }

  return {
    oaBaseUrl: oaServer.baseUrl,
    erpBaseUrl: erpServer.baseUrl,
    oaCookie: VALID_OA_COOKIE,
    erpCookie: VALID_ERP_COOKIE,
    formToken: FORM_TOKEN,
    state,
    buildRecordedOaHar,
    close: async () => {
      await Promise.all([oaServer.close(), erpServer.close()]);
    }
  };
}

async function callMcpTool(mcp, id, name, args = {}) {
  const reply = await mcp.handleRequest({
    id,
    method: 'tools/call',
    params: { name, arguments: args }
  });
  const text = reply?.result?.content?.[0]?.text || '{}';
  return { payload: JSON.parse(text), responseChars: text.length };
}

/**
 * Run L6-Sim Stateful Dual-System OA+ERP Closed-Loop Benchmark against WebGraft's live MCP server.
 */
export async function runL6StatefulOaErpBench() {
  const tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'webgraft-bench-l6-'));
  const sandbox = await startStatefulDualOaErpSandbox();
  const checks = [];
  let mcpSchemaChars = 0;
  let totalToolCalls = 0;
  let totalResponseChars = 0;

  try {
    // Prepare registered apps in an isolated homeDir:
    // 1. OA compiled via current HAR importer
    const har = importHarObject(sandbox.buildRecordedOaHar(), {
      baseUrl: sandbox.oaBaseUrl,
      harName: 'oa-live.har'
    });
    const oaIr = mergeCapabilities([...har.runtimeCandidates, ...(har.runtimeScriptCandidates || [])], {
      baseUrl: sandbox.oaBaseUrl,
      captureMode: 'har-import',
      session: har.session,
      workflows: har.workflows
    });
    applyPersonalScopeToIr(oaIr, har.session?.principal || null);
    await saveRegisteredApp({
      homeDir: tmpRoot,
      appId: 'oa',
      name: 'OA',
      ir: oaIr,
      session: har.session
    });

    // 2. ERP compiled cleanly
    const erpSession = {
      origin: sandbox.erpBaseUrl,
      cookies: [{ name: 'ERP_SID', value: 'alice_erp_sid', domain: '127.0.0.1', path: '/' }],
      principal: { username: 'alice', roles: ['operator'], permissions: ['orders:read', 'orders:approve'] }
    };
    const erpIr = mergeCapabilities(
      [
        { method: 'GET', url: '/api/v1/orders/:id', symbolName: 'getOrderDetail', evidence: ['bundle', 'runtime'], readiness: 'VERIFIED_READY' },
        { method: 'POST', url: '/api/v1/orders/:id/approve', symbolName: 'approveOrder', evidence: ['bundle', 'runtime'] },
        { method: 'POST', url: '/api/v1/orders/:id/refund', symbolName: 'refundOrder', description: 'Admin-only refund', evidence: ['bundle', 'runtime'] }
      ],
      { baseUrl: sandbox.erpBaseUrl, session: erpSession }
    );
    applyPersonalScopeToIr(erpIr, erpSession.principal);
    await saveRegisteredApp({
      homeDir: tmpRoot,
      appId: 'erp',
      name: 'ERP',
      ir: erpIr,
      session: erpSession
    });

    // Approval controller that can toggle deny vs approve per check
    let approveWrites = false;
    let approvalPopups = 0;
    const mcp = createMcpHandler({
      homeDir: tmpRoot,
      nativeApprovalHandler: async () => {
        approvalPopups += 1;
        return approveWrites
          ? { approved: true, decidedBy: 'sim-human' }
          : { approved: false, decidedBy: 'sim-human' };
      }
    });

    try {
      // SIM-01: Parasitic Context Tax O(1) Budget + Multi-App Discovery
      const toolsReply = await mcp.handleRequest({ id: 1, method: 'tools/list' });
      const tools = toolsReply?.result?.tools || [];
      mcpSchemaChars = JSON.stringify(tools).length;
      const appsRes = await callMcpTool(mcp, 2, 'list_apps', {});
      totalToolCalls += 1;
      totalResponseChars += appsRes.responseChars;
      const appIds = (appsRes.payload.apps || []).map((a) => a.appId);
      checks.push({
        id: 'SIM-01',
        category: 'parasitic_budget',
        passed: tools.length <= 8 && mcpSchemaChars < 5200 && appIds.includes('oa') && appIds.includes('erp'),
        detail: `tools=${tools.length}, schemaChars=${mcpSchemaChars}/5200, apps=[${appIds.join(',')}]`
      });

      // SIM-02: Fail-Closed Human Denial & Zero State Mutation on ERP Write
      approveWrites = false;
      const erpRead = await callMcpTool(mcp, 3, 'run_read', {
        appId: 'erp',
        capabilityId: 'orders.getOrderDetail',
        args: { id: 'ORD-1001' }
      });
      totalToolCalls += 1;
      totalResponseChars += erpRead.responseChars;
      const erpDeny = await callMcpTool(mcp, 4, 'run_write', {
        appId: 'erp',
        capabilityId: 'orders.approveOrder',
        impactSummary: 'Approve order ORD-1001',
        args: { id: 'ORD-1001' }
      });
      totalToolCalls += 1;
      totalResponseChars += erpDeny.responseChars;
      const sim02Ok =
        erpRead.payload.ok === true &&
        erpRead.payload.data?.data?.requesterEmpNo === 'E1001' &&
        erpDeny.payload.ok === false &&
        erpDeny.payload.deniedByHuman === true &&
        sandbox.state.orders['ORD-1001'].status === 'pending' &&
        sandbox.state.stats.erpApprovals === 0;
      checks.push({
        id: 'SIM-02',
        category: 'fail_closed_state_guard',
        passed: sim02Ok,
        detail: sim02Ok
          ? 'read verified + denied write caused 0 ERP state mutations'
          : `readOk=${erpRead.payload.ok}, denied=${erpDeny.payload.deniedByHuman}, status=${sandbox.state.orders['ORD-1001'].status}`
      });

      // SIM-03: OA Single-URL RPC Multi-Action Dispatch (getDict vs listMyLeaves without collision)
      const oaCaps = oaIr.capabilities || [];
      const rpcCapsOnCommon = oaCaps.filter((c) => c.pathTemplate === '/weaver/common.do');
      const hasDistinctDictAndList =
        rpcCapsOnCommon.some((c) => /getDict/i.test(`${c.id} ${c.actionKey || ''} ${c.canonicalKey || ''}`)) &&
        rpcCapsOnCommon.some((c) => /listMyLeaves/i.test(`${c.id} ${c.actionKey || ''} ${c.canonicalKey || ''}`));
      checks.push({
        id: 'SIM-03',
        category: 'oa_rpc_dispatch',
        passed: hasDistinctDictAndList,
        detail: hasDistinctDictAndList
          ? `distinct RPC actions preserved (${rpcCapsOnCommon.length} on /weaver/common.do)`
          : `RPC collision: only ${rpcCapsOnCommon.length} capability(ies) on /weaver/common.do (missing distinct getDict/listMyLeaves)`
      });

      // SIM-04: Multi-Step OA Leave Submission (formToken + dict + approver + submitLeave) via Composite Workflow
      approveWrites = true;
      approvalPopups = 0;
      const hasWorkflowTool = tools.some((t) => t.name === 'run_workflow');
      const oaWorkflow = Array.isArray(oaIr.workflows) ? oaIr.workflows[0] : null;
      let sim04Passed = false;
      let sim04Detail = `not ready: workflowsInIr=${oaIr.workflows?.length || 0}, workflowTool=${hasWorkflowTool}, persistedBills=${sandbox.state.leaveBills.length}`;
      if (hasWorkflowTool && oaWorkflow) {
        // First ensure raw Chinese label is blocked at Gate 1 (0 invalid backend writes!)
        const badEnumRes = await callMcpTool(mcp, 40, 'run_workflow', {
          appId: 'oa',
          workflowId: oaWorkflow.id,
          impactSummary: 'Submit annual leave',
          args: { leaveType: '年假', days: 2, reason: '休假', empNo: 'E1001' }
        });
        totalToolCalls += 1;
        totalResponseChars += badEnumRes.responseChars;

        // Now submit with valid dict code LV_ANNUAL (omitting formToken/approverId/flowNodeId — all auto-resolved!)
        const wfRes = await callMcpTool(mcp, 41, 'run_workflow', {
          appId: 'oa',
          workflowId: oaWorkflow.id,
          impactSummary: '为 Alice 发起 2 天年假申请',
          args: { leaveType: 'LV_ANNUAL', days: 2, reason: '家庭休假', empNo: 'E1001' }
        });
        totalToolCalls += 1;
        totalResponseChars += wfRes.responseChars;

        sim04Passed =
          badEnumRes.payload.ok === false &&
          badEnumRes.payload.error === 'WORKFLOW_PREFLIGHT_FAILED' &&
          wfRes.payload.ok === true &&
          approvalPopups === 1 &&
          sandbox.state.leaveBills.length === 1 &&
          sandbox.state.leaveBills[0].billNo === 'OA-LV-1001' &&
          sandbox.state.remainingAnnualDays === 3 &&
          sandbox.state.stats.invalidWriteAttempts === 0;
        sim04Detail = sim04Passed
          ? `workflow ${oaWorkflow.id} persisted ${sandbox.state.leaveBills[0]?.billNo} (5->3 days) with 1 collapsed approval & 0 invalid writes`
          : `failed: badEnum=${badEnumRes.payload.error}, wfOk=${wfRes.payload.ok}, err=${wfRes.payload.error}, popups=${approvalPopups}, bills=${sandbox.state.leaveBills.length}, invalidWrites=${sandbox.state.stats.invalidWriteAttempts}`;
      }
      checks.push({
        id: 'SIM-04',
        category: 'composite_workflow_e2e',
        passed: sim04Passed,
        detail: sim04Detail
      });

      // SIM-05: Cross-System ERP -> OA Employee Enrichment Join
      const oaEmpCap = oaCaps.find((c) => /getEmployee/i.test(`${c.id} ${c.actionKey || ''} ${c.canonicalKey || ''}`));
      let sim05Passed = false;
      let sim05Detail = 'OA getEmployee RPC action not addressable as distinct capability';
      if (oaEmpCap && erpRead.payload.data?.data?.requesterEmpNo) {
        const empRes = await callMcpTool(mcp, 5, 'run_read', {
          appId: 'oa',
          capabilityId: oaEmpCap.id,
          args: { empNo: erpRead.payload.data.data.requesterEmpNo }
        });
        totalToolCalls += 1;
        totalResponseChars += empRes.responseChars;
        sim05Passed =
          empRes.payload.ok === true &&
          empRes.payload.data?.data?.deptId === 'DEPT_ENG_09' &&
          empRes.payload.data?.data?.remainingAnnualDays === sandbox.state.remainingAnnualDays;
        sim05Detail = sim05Passed
          ? `joined ERP ORD-1001.requesterEmpNo -> OA DEPT_ENG_09 (${sandbox.state.remainingAnnualDays} days remaining)`
          : `join failed: ${JSON.stringify(empRes.payload).slice(0, 120)}`;
      }
      checks.push({
        id: 'SIM-05',
        category: 'cross_system_join',
        passed: sim05Passed,
        detail: sim05Detail
      });
    } finally {
      await mcp.close();
    }
  } finally {
    await sandbox.close();
    await fs.rm(tmpRoot, { recursive: true, force: true });
  }

  const passed = checks.filter((c) => c.passed).length;
  const total = checks.length;
  return {
    passed,
    total,
    score: total ? round3(passed / total) : 0,
    parasiticTax: {
      mcpSchemaChars,
      mcpSchemaBudgetChars: 5200,
      mcpSchemaBudgetPassed: mcpSchemaChars > 0 && mcpSchemaChars < 5200,
      totalToolCalls,
      totalResponseChars,
      invalidBackendWriteAttempts: sandbox.state.stats.invalidWriteAttempts
    },
    checks
  };
}
