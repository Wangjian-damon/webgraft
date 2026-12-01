// Anonymized enterprise intranet portal entry chunk (models multi-gateway + dynamic proxy + router noise)
const apiClient = axios.create({
  baseURL: '/api/v1',
  withCredentials: true
});

const proxyPrefix = `/${window.__PROXY__}/api/v1`;
const SCHEDULE_GATEWAY = '/schedule/gateway';
const CORE_GATEWAY = '/gateway';

export function proxyRequest(cfg) {
  return axios({
    url: `${proxyPrefix}${cfg.path}`,
    method: cfg.method || 'POST',
    data: cfg.data,
    headers: {
      'X-Access-Token': localStorage.getItem('portal_access_token')
    }
  });
}

// Frontend router table MUST NOT pollute API discovery
export const routerTable = [
  { path: '/dashboard', component: () => import('./aicall-chunk.js') },
  { path: '/settings', redirect: '/dashboard' },
  { path: '/call-center', children: [{ path: '/agents', component: () => null }] }
];

// Static baseURL client call with leading slash (tests /api/v1 + /system/health join)
export function fetchSystemHealth() {
  return apiClient.get('/system/health');
}

// Dynamic-prefix object literal call (must be captured in unresolved with unresolvedPrefix: true, never silently dropped!)
export function loadI18nBundle(locale) {
  return proxyRequest({
    path: `/resource-ql?name=i18n_${locale}`,
    data: { actions: ['i18n.load'] }
  });
}

export { SCHEDULE_GATEWAY, CORE_GATEWAY };
