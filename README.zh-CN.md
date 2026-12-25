<p align="right"><a href="./README.md">English</a> · <strong>简体中文</strong></p>

# WebGraft（`webgraft`）

[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg)](./LICENSE)
[![CI](https://github.com/Wangjian-damon/webgraft/actions/workflows/ci.yml/badge.svg)](https://github.com/Wangjian-damon/webgraft/actions/workflows/ci.yml)
[![Node >= 22](https://img.shields.io/badge/Node-%3E%3D22-60a5fa.svg)](#10-秒快速体验)
[![Runtime Chrome](https://img.shields.io/badge/Runtime%20Chrome-0MB-a78bfa.svg)](#同口径实测基准与真实生产站盲测)
[![MCP Surface](https://img.shields.io/badge/MCP-8%20Tools%20(~1.1k%20tok)-38bdf8.svg)](#接入-claude-code--cursor-与常用工作流)
[![Dependencies](https://img.shields.io/badge/Runtime%20Deps-1%20(oxc--parser)-22c55e.svg)](#10-秒快速体验)

> **没有官方 API？网站没接 WebMCP？直接从前端 JS Bundle 编译出纯 HTTP MCP 工具，接入 Claude Code、Cursor 与各类 AI Agent —— 运行时 `0MB` 浏览器、不可伪造的原生人工确认、接口升级毫秒级自愈。**

<p align="center">
  <img src="./docs/assets/webgraft-demo.gif" alt="WebGraft：纯 HTTP MCP 对比浏览器 Agent、不可伪造原生确认弹窗与毫秒级 Bundle-Diff 发版自愈" width="100%" />
</p>

WebGraft 通过解析目标网站的前端 JS 分包（`oxc-parser` AST）——可选融合本地源码、OpenAPI 或 DevTools HAR——并继承你当前的登录态与权限边界，将其编译为仅 **8 个超薄工具（约 `1,100` tokens，即使接入 10 个系统、500 个接口也恒定不膨胀）** 的 MCP 服务。读操作走纯 HTTP 毫秒直连（零浏览器内存）；写操作强制经过**不可伪造的原生桌面确认（或 SHA-256 单次票据）+ 写后回读验真**；目标网站静默发版改路径/改参数时，自动重扫前端分包并在毫秒内完成自愈。

---

## 10 秒快速体验

要求 **Node.js >= 22**（仅 1 个运行时依赖 `oxc-parser`）。

```bash
# 1. 一条命令跑通 1 秒本地真实沙箱（0 Chrome、无需 clone、全流程真实执行）：
#    AST 编译 ESM 分包 -> 纯 HTTP 并发查 REST+GraphQL -> 权限越界拦截与写门禁验真 -> 模拟 v1->v2 断链自愈
npx webgraft demo

# 2. 或立刻扫描一个真实公开生产级 SPA（约 3 秒提取 123 个业务 API）：
npx webgraft analyze https://vue.ruoyi.vip

# 3. 一键接入 Claude Code / Cursor / 任意 MCP 宿主：
claude mcp add webgraft -- npx -y webgraft mcp
```

---

## 为什么选择 WebGraft？

| 方案路线 | 代表工具 | 实际落地的真实短板 |
|---|---|---|
| **浏览器视觉 / DOM Agent** | Browser Use、Stagehand、Playwright MCP | 每一步都要驱动完整浏览器（数百 MB 内存、持续烧视觉/DOM Token、页面选择器一改就碎） |
| **静态 HAR 转换器** | AnythingMCP、`har-mcp` | 只能录到你手工点过的寥寥几个接口；CSRF 轮换、登录过期或发版升级即全线失效 |
| **网站官方改造协议** | WebMCP（`navigator.modelContext`） | 要求每个 SaaS / 企业内网 / 老旧 ERP 团队重写前端代码配合（99% 短期不会改） |
| **WebGraft** | **`npx webgraft`** | **编译前端 JS Bundle AST + 继承真实登录态与 RBAC → 纯 HTTP MCP（`0MB` Chrome）+ 不可伪造人工确认 + Bundle-Diff 发版自愈** |

---

## 工作原理

```mermaid
flowchart LR
  S1["线上 JS 分包<br/>(Webpack 4/5, Vite, Next.js)"] --> IR
  S2["可选源码 / OpenAPI / HAR<br/>(TS, Vue SFC, Swagger, HAR 1.2)"] --> IR
  S3["员工真实登录态<br/>(CDP 浏览器 SSO / --attach 9222)"] --> IR

  IR["权限感知个人能力图谱<br/>~/.webgraft/apps/（IR 零密钥）"] --> MCP["8 工具超薄 MCP（~1,100 tok）<br/>Claude Code · Cursor · CLI"]
  MCP --> GATE["三层安全门禁<br/>预检 · Fail-Closed 原生确认 · 写后回读"]
  GATE --> EXEC["纯 HTTP 执行引擎（0MB Chrome）<br/>REST · GraphQL · tRPC · 表单 · 复合工作流"]
  EXEC -- "404 / 参数改名" --> HEAL["Bundle-Diff 自愈（~8–13ms）<br/>重拉分包 AST 对比并自动重映射"]
  HEAL --> EXEC
```

### 面向真实复杂系统（含 SaaS 与企业内网 / ERP / OA）的 4 个核心能力

1. **JS Bundle AST 编译器 + 跨文件 TS 链接器（`oxc-parser`）**
   - 无需把每个菜单点一遍，自动顺藤摸瓜发现 Webpack / Vite / Next.js / Rspack 懒分包；支持 barrel 重导出、`@/` 别名、`axios.create({ baseURL })`、`fetch`/`ofetch`/`ky`、GraphQL 片段、tRPC、传统 OA 单地址 RPC 分发与前端 RBAC `permissionGates`。
2. **权限感知个人能力图谱 + 遇阻破局顾问**
   - 复用当前账号真实会话（`HttpOnly` Cookie、`localStorage` JWT、自定义认证头、动态 CSRF、多跳 SSO/MFA），遇到 `403` 自动剪枝。
   - 执行前由 `match_intent` 先评估“当前账号能不能办成”：若卡在权限边界（`BLOCKED_PERMISSION`），**0 弹窗前置拦截**，先拉取安全只读详情，直接给出可落地的下一步方案（如预填好关键信息的管理员转交摘要）。
3. **三层 Fail-Closed 写安全门禁**
   - **Gate 1（请求前预检）**：`<0.1ms` 确定性校验必填参数、枚举与类型；`run_read` 在代码层物理拒绝所有写操作（`READ_ONLY_TOOL_VIOLATION`）。
   - **Gate 2（不可伪造人工确认）**：`run_write` 与 `run_workflow` 默认弹出**原生桌面确认卡**（macOS / Windows，默认按钮永远为「取消」、55 秒超时自动拒绝），即便宿主开启自动放行 MCP 工具，模型也无法绕过；无头 / SSH / CI 环境自动降级为单次 SHA-256 参数与 Origin 绑定票据（`--strict-tickets`）。
   - **Gate 3（写后回读验真）**：自动定位父资源详情接口回读落盘状态，返回字段级 **变更前 → 变更后** 核验回执。
4. **Bundle-Diff 发版自愈 + 复合工作流（Composite Workflows）**
   - 线上静默发版改路径或参数名（如 `/api/v1/orders` → `/api/v2/orders`、`keyword` → `searchTerm`）时，捕获 `404`/`400` 后重拉新分包做 AST Diff，**~8–13ms 自动修复并重试**（同时严格禁止已审批的写操作静默漂移到新 URL）。
   - 多步业务流（如含隐藏 `formToken` 的 OA 审批流）可录制成**复合工作流**（`run_workflow`），静默执行前置读取并将多步写入折叠为 **1 次**人工确认。

---

## 同口径实测基准与真实生产站盲测

### 1. 同口径运行时基准（`npm run bench`）
同一套带 `HttpOnly` Cookie + 动态 CSRF 的 3 步认证业务流（REST 列表 + POST 检索 + GraphQL 查询，**不含大模型等待耗时**）：

| 实测指标 | 结果 | 口径说明 |
|---|---|---|
| 温热复用浏览器 DOM（3 步串行） | **34.2 ms / 次** | 已登录常驻页签，不含冷启动 |
| **WebGraft 纯 HTTP 串行（同口径公平对比）** | **2.61 ms / 次（提速 13.1×）** | `0MB` Chrome，`$0` 视觉 Token |
| **WebGraft 纯 HTTP 并行（`Promise.all`）** | **1.35 ms / 次（提速 25.3×）** | 独立读请求并发执行 |
| 冷启动浏览器 + 登录 + 3 步 DOM | **601.0 ms / 次（纯 HTTP 提速 ~230×）** | 单独列示，不与热态混写 |
| 模拟线上 `v1 → v2` 破坏性升级 | **~8–13 ms 自动自愈** | 重拉分包 + `oxc-parser` AST Diff |
| 1.2 MB 压缩包压测（`npm run eval`） | **~132–250 ms（`FP=0`）** | CI 预算 800 ms |

### 2. 7 大公开生产级 Web 应用冷盲测（`npm run blind-test`，零源码、零点击）

完整实测细节与真实踩坑记录见 [`docs/field-validation.md`](./docs/field-validation.md)。

| 公开生产目标 | 打包器 / 技术栈 | 发现真实 API 数 | 未解动态前缀 | 端点误报数 | 耗时 |
|---|---|---:|---:|---:|---:|
| `preview.pro.ant.design` | Webpack 5 + Umi + React | **25** | 0 | **0** | 6.2s |
| `panjiachen.github.io/vue-element-admin` | Webpack 4 + Vue CLI | **14** | 0 | **0** | 7.4s |
| `www.vben.pro` | Vite 6 + Rolldown + Vue 3 | **41** | 0 | **0** | 4.2s |
| `app.cal.com/auth/login` | Next.js App Router | **6** | 3 | **0** | 5.7s |
| `vue.ruoyi.vip` | Spring Boot + Vite + Vue 3 | **123** | 0 | **0** | 3.1s |
| `demo.gin-vue-admin.com` | Go Gin + Vite + Vue 3 | **149** | 0 | **0** | 4.4s |
| `pro.arco.design` | Arco Design Pro | **1** | 5 | **0** | 1.9s |
| **合计（7 套主流栈）** | Webpack 4/5 · Vite 6 · Next.js | **359** | **8** | **0** | **1.9s–7.4s** |

> **诚实口径说明**：`0` 误报**仅指端点发现层**（区分真实业务 API 与三方库/静态资源噪音）。对于网关前缀高度动态的站点（如 `pro.arco.design`、`cal.com`），冷扫描无法凭空猜出运行时域名，WebGraft 会如实写入 `ir.unresolved` 并在登录抓包后自动级联消解。冷扫描阶段的 `safety` / `safetyAxes` 分级仅供参考；未认证的冷扫描能力（`evidenceTier: "discovered"`）会被强制禁止直接执行。

---

## 接入 Claude Code / Cursor 与常用工作流

### 在 AI 编程工具中零界面使用

```bash
claude mcp add webgraft -- npx -y webgraft mcp
npx webgraft init   # 可选：在当前项目生成 Agent Skill（.agents/skills/webgraft-bridge/SKILL.md）与 MCP 配置片段
```

之后直接自然语言对话即可：
- `“帮我连上 https://app.company.internal”`（仅在需要登录时拉起浏览器，登完自动关闭）
- `“把 Initech 那笔待审订单批了”`（自动先查定位单号 → 弹原生确认卡 → 写后回读核验 `变更前 → 变更后`）
- `“把 ORD-1002 退款”`（超出账号权限时 0 弹窗拦截，拉取订单摘要并起草给管理员的转交说明）

### 独立 CLI（企业 SSO、附着已登录 Chrome、离线 HAR、多 Host 与复合工作流）

```bash
# 拉起浏览器完成 SSO/MFA/扫码登录，或直接附着已登录的 Chrome（--remote-debugging-port=9222）
npx webgraft connect https://app.company.internal --name my-app --headed --verify
npx webgraft connect https://app.company.internal --name my-app --attach 9222 --verify

# 离线确定性导入 DevTools HAR 1.2（Network 勾选 Preserve log -> Save all as HAR with content）
npx webgraft import har ./session.har --name my-app --base-url https://app.company.internal

# 多 Host（门户 + 登录域 + 子系统）扫描与权限码召回审计
npx webgraft analyze --site ./site-profile.json --check-permissions ./expected-perms.json --out ./cold.json
npx webgraft validate ./cold.json --strict

# 录制多步浏览器操作并编译为单次确认的复合工作流
npx webgraft record my-app --attach 9222 --goal "提交请假单"
npx webgraft run-workflow <workflowId> --app my-app

# 本机环境与 Chrome CDP 诊断
npx webgraft doctor
```

每条编译出的能力均带有四档证据级别 `evidenceTier`（`discovered` → `authenticated_reachable` → `pruned_403` → `runtime_verified`）与可审计三轴安全标记 `safetyAxes`（`httpSemantics`、`dataSensitivity`、`blastRadius`）。完整的 `site-profile.json` 配置、HAR 安全规范、全量 CLI 参考、红队安全不变量与 `WebGraft-Bench v5`（`npm run eval`）说明请参阅 [`docs/reference.md`](./docs/reference.md)。

---

## 诚实能力边界（能做什么、不能做什么）

- **Tier 1（`pure-http`）—— 最佳适用**：标准 REST、GraphQL、tRPC、`form-urlencoded`、文件上传、Cookie/JWT/CSRF/SSO 鉴权 Web 应用 → 纯 Node `fetch()` 直连，`0MB` Chrome。
- **Tier 2（`page-fetch`）—— 自动平滑降级**：遇到 `SameSite` 限制或轻量级浏览器上下文校验 → 自动降级到常驻复用的浏览器页面 `fetch()`（仍无需 DOM 点击）。
- **Tier 3（强混淆前端加密 / 反爬 WAF / 验证码）—— 明确边界**：对强反爬 VM 混淆签名或人机验证站点，WebGraft **不会**假装成功，而是诚实上报拦截原因。
- **本地优先密钥隔离**：Cookie / Token / CSRF 仅存本机 `~/.webgraft/apps/<appId>/session.json`（`0600` 权限），永不进入 `capabilities.json` 或 Git。

## 开源协议

[MIT](./LICENSE)
