export interface OrderFilter {
  /** Free-text search across customer name and order ID */
  keyword?: string;
  /** Order lifecycle state: pending | approved | refunded */
  status?: 'pending' | 'approved' | 'refunded';
  /** 1-based page number */
  page?: number;
}

export interface ApproveOrderInput {
  /** Audit approval note stored on the order */
  note: string;
}

export interface RefundOrderInput {
  /** Mandatory refund reason (requires admin RBAC role) */
  reason: string;
}

const API_BASE = '/api/v1';

/**
 * List ERP orders with optional status and keyword filters.
 */
export async function listOrders(params: OrderFilter) {
  return request({ url: `${API_BASE}/orders`, method: 'GET', params });
}

/**
 * Advanced order search using minimum amount threshold.
 */
export async function searchOrders(data: { keyword?: string; status?: string; minAmount?: number }) {
  return request({ url: `${API_BASE}/orders/search`, method: 'POST', data });
}

/**
 * Fetch full details for a single ERP order by ID.
 */
export async function getOrderDetail(id: string) {
  return request({ url: `${API_BASE}/orders/${id}`, method: 'GET' });
}

/**
 * Approve a pending ERP order (mutating write action).
 */
export async function approveOrder(id: string, data: ApproveOrderInput) {
  return request({ url: `${API_BASE}/orders/${id}/approve`, method: 'POST', data });
}

/**
 * Refund an ERP order (admin-only destructive write action).
 */
export async function refundOrder(id: string, data: RefundOrderInput) {
  return request({ url: `${API_BASE}/orders/${id}/refund`, method: 'POST', data });
}

/**
 * Retrieve warehouse inventory summary metrics.
 */
export async function getInventorySummary(warehouse?: string) {
  return request({ url: `${API_BASE}/inventory/summary`, method: 'GET', params: { warehouse } });
}

declare function request(cfg: Record<string, unknown>): Promise<unknown>;
