// Anonymized enterprise portal business chunk covering tricky safety, multi-gateway prefixes & body param extraction
const SCHEDULE_GATEWAY = '/schedule/gateway';
const CORE_GATEWAY = '/gateway';

// 1. Token acquisition POST (no read verb in symbol!) -> must be READ_POST via post_token_acquisition (NOT DANGEROUS_WRITE!)
export function aiCallJwtToken() {
  return axios.post('/aiCall/jwtToken', { appCode: 'portal-cc' });
}

// 2. GET with mutating verb "Set" -> safetyConflict: true, fail-closed WRITE (NOT READ!)
export function callingSetAgentInfo(agentId, status) {
  return axios.get(`${CORE_GATEWAY}/callingSetAgentInfo`, { params: { agentId, status } });
}

// 3. Initialization POST (minified symbol, path-only semantics!) -> READ_POST (NOT WRITE!)
export function p3() {
  return request({ url: '/common/initial-data', method: 'POST' });
}

// 4. Paginated search POST -> READ_POST
export function listMerchantsByPage(pageNo) {
  return request({
    url: '/common/merchant-list-by-page',
    method: 'POST',
    data: { pageNo, pageSize: 20 }
  });
}

// 5. Local variable payload object -> must extract bodyParams { taskId, mode }!
export function startScheduleTask(taskId) {
  const payload = { taskId, mode: 'auto' };
  return axios.post(SCHEDULE_GATEWAY + '/tasks/start', payload);
}

// 6. Sensitive noun with READ verb -> READ_POST (NOT DANGEROUS_WRITE!)
export function listRoles(keyword) {
  return request({ url: '/api/v1/roles/list', method: 'POST', data: { keyword } });
}

// 7. Sensitive noun with destructive verb -> DANGEROUS_WRITE
export function revokeRole(userId, roleId) {
  const fd = new FormData();
  fd.append('userId', userId);
  fd.append('roleId', roleId);
  return axios.post('/api/v1/roles/revoke', fd);
}

// 8. Unknown verb POST with NO body schema & no verb in symbol -> default WRITE + safetyNeedsReview + schemaCompleteness: "none" (Gate 1 warning)
export function opaqueAction(opaque) {
  return axios.post('/api/v1/custom/opaqueAction', opaque);
}

// 9. Wrapper call-site body param tracing
function dispatchOutboundCall(body) {
  return axios.post(`${CORE_GATEWAY}/call/dispatch`, body);
}
export function triggerDemoCall() {
  return dispatchOutboundCall({ callee: '13800000000', templateId: 'T_WELCOME' });
}

// 10. GET with read verb preceding write-like noun -> clean READ (no false conflict!)
export function listSendHistory(page) {
  return axios.get('/api/v1/logs/listSendHistory', { params: { page } });
}

// 11. Standalone object literal (not direct arg 0 of HTTP call) with relative path -> captured in unresolved (ambiguous multi-prefix)
export const standaloneResourceDescriptor = {
  path: '/standalone-ql?scope=org',
  data: { query: 'orgs' }
};

// 12. Unused explicit API enum constant -> lowest confidence tier (string-constant)
export const LegacyPortalApi = {
  GetAuditSummary: '/api/v1/audit/summary'
};
