<p align="right"><a href="./README.md">English</a> · <strong>简体中文</strong></p>

# WebGraft（`webgraft`）

[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg)](./LICENSE)
[![Node >= 22](https://img.shields.io/badge/Node-%3E%3D22-60a5fa.svg)](#快速开始)
[![Runtime Browser](https://img.shields.io/badge/Runtime%20Chrome-0MB-a78bfa.svg)](#实测基准与真实生产站盲测)
[![Tests](https://img.shields.io/badge/Tests-7%2F7%20passing-22c55e.svg)](#快速开始)

> **零新界面！留在你正在用的 Claude Code、Cursor、Antigravity 或 OpenClaw 对话框里，直接用自然语言以 100× 纯 HTTP 速度操控任意老旧 ERP 与企业内部后台。**
> **WebGraft** 是一个寄生在现有 Agent 内的全局多系统隐形桥接器（`~/.webgraft/apps/`）：通过 **前端 Bundle AST + 可选源码/OpenAPI** 自动编译，严格隔离 **`run_read`（始终允许）** 与 **`run_write`（借力 Agent 宿主原生确认弹窗 + 写后回读验真质量门禁）**，并在后台发版改接口时 **毫秒级 Bundle-Diff 自动自愈**。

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
# 1. 运行零界面纯对话实战演示（对话内一键接入 -> 纯 HTTP 查询 -> 宿主原生审批 -> 写后回读验真 -> v2 发版自愈）
npm run demo:chat

# 2. 一次性把 WebGraft 挂进你常用的 AI Agent（Claude Code / Cursor / Antigravity / OpenClaw）
claude mcp add webgraft -- npx -y webgraft mcp
#    推荐宿主权限配置：
#    • 始终允许（Always Allow）：connect_app, list_apps, match_intent, describe_capability, run_read
#    • 每次询问（Ask Every Time）：run_write（直接在对话里弹出原生同意/拒绝确认！）
#    （无 IDE 弹窗的飞书/Slack/OpenClaw 机器人可加 --strict-tickets 启用加密单次审批票据）

# 3. 之后直接留在 Agent 对话框里说话，无需打开任何新后台：
#    “帮我连上公司内网 ERP https://erp.company.internal”
#    “查一下 Acme 还没审批的订单，看看 US-WEST 仓库库存够不够”
#    “把 ORD-1001 审批通过” → 聊天框原生点同意 → 1ms 写后回读验真返回实证状态！

# 4. 独立 CLI 命令（可选）
npx webgraft connect https://erp.company.internal --name acme-erp --headed --verify
npx webgraft apps
npx webgraft ask "帮我查一下 Acme 待审批的订单" --execute
```

---

## 安全红线与诚实能力边界

- **本地优先、密钥物理隔离**：敏感 Cookie / JWT / CSRF 仅存本地 `.webgraft/session.json`（`0600` 权限，自动写入 `.gitignore`），永不进入 `capabilities.json` 或 Git 仓库。
- **天然继承企业 RBAC**：复用员工自身合法登录态，普通运营调用管理员接口会被服务端原有权限体系天然拒绝（兼容标准 HTTP `401/403` 与企业 `HTTP 200` 业务码信封）。
- **写操作默认干跑保护**：`READ` / `READ_POST` 直接放行；所有 `WRITE` 写操作默认强制 `dryRun: true` 预览，必须人类显式确认（`confirm: true`）才执行。
- **三层执行阶梯**：Tier 1 `pure-http`（0 Chrome 毫秒直连）→ Tier 2 `page-fetch`（同源浏览器上下文免 DOM 点击）→ Tier 3 强前端 JS 加密签名接口诚实标注，绝不静默假装成功。

## 开源协议

[MIT](./LICENSE)
