import test from 'node:test';
import assert from 'node:assert/strict';
import { mergeCapabilities } from '../src/ir/schema.mjs';
import { applyPersonalScopeToIr } from '../src/runtime/capability-graph.mjs';
import { matchUserIntent } from '../src/runtime/intent-router.mjs';

function makeTestIr() {
  const session = {
    origin: 'https://erp.test',
    cookies: [{ name: 'sid', value: '1' }],
    principal: { username: 'ops', roles: ['operator'], permissions: ['orders:read', 'orders:approve', 'expenses:read', 'expenses:create', 'tickets:read', 'tickets:update'] }
  };
  const caps = [
    { method: 'GET', url: '/api/v1/orders', symbolName: 'listOrders', queryParams: { status: { type: 'string', enum: ['pending', 'approved'] } }, evidence: ['bundle', 'runtime'], readiness: 'VERIFIED_READY' },
    { method: 'POST', url: '/api/v1/orders/:id/approve', symbolName: 'approveOrder', evidence: ['bundle', 'runtime'] },
    { method: 'GET', url: '/api/v1/expenses/list', symbolName: 'listExpenses', queryParams: { status: { type: 'string', enum: ['pending', 'approved'] } }, evidence: ['bundle', 'runtime'], readiness: 'VERIFIED_READY' },
    { method: 'POST', url: '/api/v1/expenses/submit', symbolName: 'submitExpense', bodyParams: { amount: { type: 'number', required: true } }, evidence: ['bundle', 'runtime'] },
    { method: 'POST', url: '/api/v1/tickets/:id/escalate', symbolName: 'escalateTicket', bodyParams: { level: { type: 'string', required: true } }, evidence: ['bundle', 'runtime'] },
    { method: 'POST', url: '/gateway/call/dispatch', symbolName: 'dispatchCall', bodyParams: { callee: { type: 'string', required: true } }, evidence: ['bundle', 'runtime'] },
    { method: 'GET', url: '/api/v1/logs/listSendHistory', symbolName: 'listSendHistory', evidence: ['bundle', 'runtime'], readiness: 'VERIFIED_READY' },
    { method: 'GET', url: '/api/v1/catalog_mod_10/entity_10/info', symbolName: 'catalogOp10', evidence: ['bundle', 'runtime'], readiness: 'VERIFIED_READY' },
    { method: 'POST', url: '/api/v1/pipelines/:id/start', symbolName: 'startPipeline', evidence: ['bundle', 'runtime'] },
    { method: 'POST', url: '/api/v1/catalog_mod_2/entity_42/update', symbolName: 'catalogOp42', evidence: ['bundle', 'runtime'] }
  ];
  const ir = mergeCapabilities(caps, { baseUrl: 'https://erp.test', session });
  applyPersonalScopeToIr(ir, session.principal);
  return { ir, principal: session.principal };
}

test('Routing P1-1: Past-participle status modifiers & history nouns stay READ (never hijack into WRITE)', () => {
  const { ir, principal } = makeTestIr();

  const r1 = matchUserIntent(ir, '看看已经审批通过的订单', { principal });
  assert.equal(r1.recommended?.capabilityId, 'orders.listOrders');
  assert.equal(r1.recommended?.suggestedArgs?.status, 'approved');
  assert.equal(r1.status, 'CAN_COMPLETE_NOW');

  const r2 = matchUserIntent(ir, 'view approved expenses', { principal });
  assert.equal(r2.recommended?.capabilityId, 'expenses.listExpenses');
  assert.equal(r2.recommended?.suggestedArgs?.status, 'approved');

  const r3 = matchUserIntent(ir, '查看外呼发送历史日志', { principal });
  assert.equal(r3.recommended?.capabilityId, 'logs.listSendHistory');
  assert.equal(r3.status, 'CAN_COMPLETE_NOW');
});

test('Routing P1-2: Unmatched write action (DELETE order / void ticket) MUST NOT mis-route onto orthogonal WRITE (approve / escalate)', () => {
  const { ir, principal } = makeTestIr();

  const r1 = matchUserIntent(ir, '删除订单 ORD-1001', { principal });
  assert.equal(r1.recommended, null, `Must NOT recommend ${r1.recommended?.capabilityId} when user asked to DELETE order`);
  assert.equal(r1.status, 'AMBIGUOUS_WRITE_INTENT');

  const r2 = matchUserIntent(ir, '作废所有待审批工单', { principal });
  assert.equal(r2.recommended, null, `Must NOT recommend ${r2.recommended?.capabilityId} when user asked to void tickets`);
});

test('Routing P1-3: Pure numeric tokens (10点 / PIPE-42) must NOT cause spurious BM25 collisions with numbered endpoints', () => {
  const { ir, principal } = makeTestIr();

  const ood = matchUserIntent(ir, '帮我预约会议室A明天上午10点', { principal });
  assert.equal(ood.recommended, null, `OOD time "10点" must NOT trigger ${ood.recommended?.capabilityId}`);

  const pipe = matchUserIntent(ir, '启动流水线 PIPE-42', { principal });
  assert.equal(pipe.recommended?.capabilityId, 'pipelines.startPipeline');
  assert.equal(pipe.recommended?.suggestedArgs?.id, 'PIPE-42');
});

test('Routing P1-4: submit -> create and escalate -> update align with domain RBAC permissions', () => {
  const { ir, principal } = makeTestIr();

  const exp = matchUserIntent(ir, '新建报销单 amount=500', { principal });
  assert.equal(exp.recommended?.capabilityId, 'expenses.submitExpense');
  assert.equal(exp.status, 'NEEDS_CONFIRMATION');

  const esc = matchUserIntent(ir, '升级工单 TKT-501 level=P0', { principal });
  assert.equal(esc.recommended?.capabilityId, 'tickets.escalateTicket');
  assert.equal(esc.status, 'NEEDS_CONFIRMATION');
});
