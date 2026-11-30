<p align="right"><a href="./README.md">English</a> · <strong>简体中文</strong></p>

# WebGraft（`webgraft`）

[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg)](./LICENSE)
[![Node >= 22](https://img.shields.io/badge/Node-%3E%3D22-60a5fa.svg)](#快速开始)
[![Runtime Browser](https://img.shields.io/badge/Runtime%20Chrome-0MB-a78bfa.svg)](#实测基准与真实生产站盲测)
[![Tests](https://img.shields.io/badge/Tests-6%2F6%20passing-22c55e.svg)](#快速开始)

> **别再让 AI 每天启动 1 万次 Chrome 盲点网页——直接用自然语言指挥你的老旧 ERP 与管理后台。**
> **WebGraft** 把企业内部后台、老旧 ERP/CRM 与无 API Web 系统编译为 **提速 100×、经过实测验真的纯 HTTP MCP Server & CLI**，并提供 **中英双语自然语言意图命中**、**防 AI 绕过的参数绑定人类审批门禁**、**继承真实员工 RBAC** 与 **Bundle-Diff 发版自愈**。

---

## 为什么选择 WebGraft？

| 方案路线 | 代表工具 | 生产落地的致命短板 |
|---|---|---|
| **浏览器视觉/DOM Agent** | Browser Use、Stagehand、Skyvern | 每次执行仍需拉起完整 Chrome DOM（单次 5–20 秒、600MB 内存、烧 VLM/LLM Token） |
| **静态 HAR 转换器** | AnythingMCP、`har-mcp` | 只看到你手工点过的 3 个接口；Cookie/CSRF 过期或网站一改版就全线崩盘 |
| **网站官方改造协议** | WebMCP | 要求老旧系统或 SaaS 厂商改前端代码配合（99% 永远不会改） |
| **WebGraft（三源融合编译器）** | **`npx webgraft`** | **前端 JS Bundle AST（`oxc-parser`）+ 可选源码/OpenAPI 证据 + 继承人类登录态 → 纯 HTTP 毫秒级执行 + Bundle-Diff 发版自愈（0 次 UI 点击！）** |

---

## 实测基准与真实生产站盲测

### 1. 企业 ERP 全链路基准（`npm run bench` / `npm run demo`）
同一套带 `HttpOnly` Cookie + 动态 CSRF + 双角色 RBAC 的 3 步业务流（REST 列表 + POST 检索 + GraphQL 查询）：

| 实测指标 | 结果 |
|---|---|
| 一次性编译 + Chrome CDP 登录态捕捉 | **1,090 ms**（3 业务分包挖出 10 个能力，含未点击的隐藏库存接口） |
| 无头 Chrome DOM 执行（不含大模型等待） | **585.6 ms / 次** |
| **WebGraft 纯 HTTP MCP（0 Chrome、\$0 Token）** | **1.68 ms / 次（提速 348.5×）** |
| **模拟线上破坏性升级（v1 → v2：路径迁移 + `keyword → searchTerm` 改名）** | **5.8 ms 自动完成 Bundle-Diff 自愈**（0 次界面点击） |
| 渐进式超薄 MCP 上下文占用 | **3 个元工具（约 242 tokens）**——接 300 个接口的 ERP 也不超过 400 tokens |

### 2. 真实公开生产级 Web 应用冷盲测（`npm run blind-test`，零源码、零点击）

| 真实公开目标 | 打包器 / 技术栈 | 冷提取真实 API 数 | 误报数 | 耗时 |
|---|---|---|---|---|
| `preview.pro.ant.design` | Webpack 5 + Umi + React | **25 个**（扫 36 分包，自动跳过 38 个三方包） | **0** | 7.8s |
| `panjiachen.github.io/vue-element-admin` | Webpack 4 + Vue CLI（内联清单） | **14 个**（自动解析内联表拉取 76 个懒分包） | **0** | 5.8s |
| `www.vben.pro` | Vite 6 + Rolldown + Vue 3 | **41 个完整 CRUD**（12 并发扫 100 分包） | **0** | 2.2s |
| `app.cal.com/auth/login` | Next.js App Router | **6 个**（自动过滤 `.md`/`/_head`） | **0** | 3.1s |

---

## 快速开始

要求 **Node.js >= 22**（原生 `fetch` + 原生 `WebSocket` CDP；核心仅依赖 `oxc-parser`）。

```bash
# 1. 运行 20 秒完整 Show HN 终端演示（极速对比 + RBAC 拦截 + v1→v2 自愈）
npm run demo

# 2. 一行编译任意已授权 Web 后台（弹出可见浏览器完成 SSO/扫码登录 + 安全 READ 验真）
npx webgraft compile https://admin.your-company.internal --headed --verify

#    或直接挂载当前已登录的 Chrome 标签页（--remote-debugging-port=9222）
npx webgraft compile https://admin.your-company.internal --attach 9222

#    或直接分析本地脱敏 dist/ 目录 + 可选源码仓与 OpenAPI
npx webgraft compile ./dist --repo ./src --openapi ./openapi.json

# 3. 一键生成 AI Agent SKILL.md + Claude Code / Cursor MCP 配置
npx webgraft init --name acme-erp --ir capabilities.json --session .webgraft/session.json

# 4. 直接用自然语言指挥系统（无需懂任何接口名，自动命中并抽取参数）
npx webgraft ask "帮我查一下 Acme 待审批的订单" --execute
npx webgraft ask "帮我看看 US-WEST 仓库库存" --execute

# 5. 敏感写操作人类授权（MCP 模式下 AI 绝不能自批，参数防篡改、单次有效）
npx webgraft approvals --pending
npx webgraft approve <ticketId>
npx webgraft approve-ui          # 启动仅监听 127.0.0.1 的本机一键审批网页

# 6. 对比发版差异或启动超薄 MCP Server（4 个元工具 + 自动暴露 CAPABILITIES.md 指南）
npx webgraft diff capabilities-v1.json capabilities-v2.json
npx webgraft mcp --ir capabilities.json --session .webgraft/session.json
```

---

## 安全红线与诚实能力边界

- **本地优先、密钥物理隔离**：敏感 Cookie / JWT / CSRF 仅存本地 `.webgraft/session.json`（`0600` 权限，自动写入 `.gitignore`），永不进入 `capabilities.json` 或 Git 仓库。
- **天然继承企业 RBAC**：复用员工自身合法登录态，普通运营调用管理员接口会被服务端原有权限体系天然拒绝（兼容标准 HTTP `401/403` 与企业 `HTTP 200` 业务码信封）。
- **写操作默认干跑保护**：`READ` / `READ_POST` 直接放行；所有 `WRITE` 写操作默认强制 `dryRun: true` 预览，必须人类显式确认（`confirm: true`）才执行。
- **三层执行阶梯**：Tier 1 `pure-http`（0 Chrome 毫秒直连）→ Tier 2 `page-fetch`（同源浏览器上下文免 DOM 点击）→ Tier 3 强前端 JS 加密签名接口诚实标注，绝不静默假装成功。

## 开源协议

[MIT](./LICENSE)
