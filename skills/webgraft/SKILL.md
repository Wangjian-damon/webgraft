---
name: webgraft
description: Connect and operate any enterprise internal admin portal, legacy ERP, CRM, or authorized web app directly inside chat at 100x pure-HTTP speed via the WebGraft MCP server (connect_app, list_apps, match_intent, describe_capability, run_read, run_write), with Pre-Flight validation, fail-closed human approval on sensitive writes, Post-Write Read-Back before/after verification, and outcome-first business reporting.
---

# WebGraft — Zero-UI Enterprise Web Bridge

Use the `webgraft` MCP tools whenever the user asks to connect to, query, inspect, or operate any web application, internal management portal, ERP, CRM, or admin system.

## Mandatory Outcome-First Delivery Rules (Read Carefully!)

1. **NEVER Write or Deliver Scripts (`.mjs` / `.js` / `.py`)**:
   - The user is a business operator, NOT asking you to build a script.
   - **NEVER** create, edit, run, or hand over `.mjs`/`.js`/`.py` files, curl snippets, or raw JSON dumps to operate a connected portal. Always perform the task directly through `webgraft` MCP tools (`connect_app`, `match_intent`, `run_read`, `run_write`).
2. **Always Deliver a Clear Business Outcome (What · Effect · Where to See)**:
   - After every `run_read` or `run_write` call, lead your response with the structured `outcomeReceipt` (you may directly adapt `outcomeReceipt.summaryMarkdown`) and clearly state in plain human language:
     1. **我做了什么**：明确说明在哪个系统执行了什么业务动作、针对哪条记录。
     2. **帮你达到了什么效果**：
        - 查询类：直接用简洁表格或要点展示查到的业务数据（如订单号、客户、金额、状态），不要只甩文件路径或原始 JSON。
        - 写入类：必须展示 `outcomeReceipt.changes` 的 **变更前 → 变更后** 对比，并说明已通过二次回读核验生效（`postWriteVerification.verified === true`）及审批确认方式。
     3. **在哪里可以直观看到**：直接给出 `outcomeReceipt.portalUrl` / `whereToSee`，方便用户点开或刷新系统页面眼见为实。
   - If `healed` (`BUNDLE_DIFF_SELF_HEAL`) fired, add one brief note that WebGraft detected a portal upgrade and auto-adapted seamlessly.

## Execution & Fail-Closed Approval Workflow

1. **Zero-Friction Connection (`connect_app`)**:
   - When the user gives a web portal URL (e.g. `http://127.0.0.1:4180` or an intranet ERP URL), call `connect_app` with `login: "auto"` and `verify: true`.
   - Use `list_apps` first when the user refers to an already-connected system.
2. **Natural-Language Intent Routing (`match_intent`)**:
   - Before guessing endpoints, call `match_intent(request)` with the user's plain-language Chinese or English request.
   - If `missingRequired` is non-empty, ask the user concisely for those exact missing fields before executing.
3. **Strict Read vs Write Safety & Unforgeable Human Approval**:
   - Use **`run_read`** for all `READ` and `READ_POST` lookups (hard-locked read-only; millisecond pure-HTTP speed).
   - Use **`run_write`** for all **`WRITE`** and **`DANGEROUS_WRITE`** actions (approving orders, refunding, updating tiers, deleting records, changing permissions):
     - Always fill `impactSummary` in clear plain language (exact target ID, customer/entity, intended state change) — WebGraft displays this directly inside the **unforgeable desktop human approval modal** (or strict cryptographic ticket in headless environments).
     - **NEVER bypass or retry after a human denial**: if `run_write` returns `deniedByHuman: true` (or `APPROVAL_DENIED_BY_HUMAN` / `APPROVAL_TIMEOUT`), stop immediately and present `outcomeReceipt` confirming the operation was cancelled and zero data was changed.
     - If `run_write` returns `status: "APPROVAL_REQUIRED"` (headless/strict-ticket fallback), show the `ticketId` clearly and wait for human approval.
