<p align="right"><a href="./README.md">English</a> · <strong>简体中文</strong></p>

# WebGraft（`webgraft`）

[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg)](./LICENSE)
[![Node >= 22](https://img.shields.io/badge/Node-%3E%3D22-60a5fa.svg)](#快速开始)
[![Runtime Browser](https://img.shields.io/badge/Runtime%20Chrome-0MB-a78bfa.svg)](#实测基准与真实生产站盲测)
[![Tests](https://img.shields.io/badge/Tests-58%2F58%20passing-22c55e.svg)](#快速开始)
[![CI](https://github.com/Wangjian-damon/webgraft/actions/workflows/ci.yml/badge.svg)](https://github.com/Wangjian-damon/webgraft/actions/workflows/ci.yml)
[![Dependencies](https://img.shields.io/badge/Dependencies-1%20(oxc--parser)-38bdf8.svg)](#快速开始)

> **把你有权访问的企业内网后台与老旧 ERP，自动编译成隐形寄生在 AI Agent 里的「权限感知个人能力图谱」—— 100×–350× 纯 HTTP 极速执行、不可伪造的人工确认门禁、遇阻自动给破局方案，零新后台界面。**

<p align="center">
  <img src="./docs/assets/webgraft-demo.gif" alt="WebGraft vs 传统浏览器 Agent：200倍纯 HTTP 提速、不可伪造原生确认弹窗与 12ms 发版自愈" width="100%" />
</p>

**WebGraft** 通过仅 **7 个超薄工具（约 1,100 tokens）** 的全局 MCP Bridge，隐形寄生在你日常使用的 **Claude Code、Cursor、Antigravity、DSH 或 OpenClaw** 中：利用 **前端 JS Bundle AST（`oxc-parser`）+ 可选源码/OpenAPI/HAR + 员工真实登录态与角色权限**，把杂乱的企业后台编译成你的个人能力边界；围绕 **“这事能不能办成？办不成我能怎么办？”** 给出最优解法，写操作强制经过 **Fail-Closed 原生桌面确认（中英自动适配）+ 写后回读核验**，系统静默发版改接口还能 **毫秒级 Bundle-Diff 自动自愈**。

---

## 为什么选择 WebGraft？

| 方案路线 | 代表工具 | 企业生产落地的真实短板 |
|---|---|---|
| **浏览器视觉/DOM Agent** | Browser Use、Stagehand、Playwright MCP | 每一步都要驱动完整 Chrome DOM（5–20 秒、600MB 内存、烧 Token、选择器一改就碎） |
| **静态 HAR 转换器** | AnythingMCP、`har-mcp` | 只能录到手工点过的 3 个接口；CSRF 轮换、登录过期或系统发版即全线瘫痪 |
| **网站官方改造协议** | WebMCP | 要求老旧 ERP / 内部系统团队重写前端代码配合（99% 永远不会改） |
| **WebGraft** | **`npx webgraft`** | **编译前端 Bundle AST + 继承员工真实 RBAC → 个人权限边界图谱 + 纯 HTTP 毫秒级执行 + 不可伪造确认 + Bundle-Diff 发版自愈** |

---

## 核心特性

1. **权限感知的个人能力图谱 + 任务可行性破局顾问（企业外挂智脑）**
   - 登录捕获时自动提取当前人的身份、角色与权限（兼容 `Cookie`、`Bearer`、`X-Token`、`X-Access-Token`、`CSRF` 及 `/session`、`/me` 载荷），并在运行态遇到 `403` 时自动剪枝。
   - 能力图谱沉在底层当 Agent 的**隐形地图**，不向用户背诵后台菜单；用户每提一个自然语言任务，WebGraft 会精准判断：
     - **能办成**：自动补全前置查询（如缺单号自动先查列表定位），给出清晰逻辑步骤并直达结果；
     - **卡在权限边界（`BLOCKED_PERMISSION`）**：**0 弹窗前置拦截**，自动提示安全只读 `prepAction` 先拉取目标详情，直接交付**“卡在哪 + 现在能怎么办”**（含填好核心数据的管理员转交单草稿、切号路径或权限内替代操作）。
2. **三层质量门禁 + Fail-Closed 不可伪造人工确认**
   - **Gate 1（请求前预检）**：`<0.1ms` 确定性校验必填参数、枚举值与类型，在发包前拦住模型幻觉。
   - **Gate 2（Fail-Closed 写操作人工确认）**：
     - 默认弹出**去研发黑话的原生桌面确认卡**（macOS / Windows，默认按钮永远为「取消」、55 秒超时自动安全拒绝），即便 Agent 宿主静默自动放行工具调用，AI 也无法伪造或绕过确认。
     - 在无头服务器 / SSH / CI / 机器人环境下自动安全降级为 **SHA-256 参数绑定单次加密票据（`--strict-tickets`）**。
   - **Gate 3（写后回读验真）**：自动精准匹配父资源详情接口（排除 `/logs`、`/invoice` 等干扰子接口），写完立刻回读核验落盘状态，输出字段级 **变更前 → 变更后** 业务回执。
3. **纯结果交付（不写脚本、不露管道细节）**
   - 内置 Agent Skill（`skills/webgraft/SKILL.md`），彻底杜绝 Coding Agent 动不动写 `.mjs`/`.py` 脚本或甩裸 JSON，只向用户交付**最终办成了什么、核验后的变化对照、去哪一眼看到**。
4. **Bundle-Diff 发版自愈 + 动态前缀运行时自动消解**
   - 当企业后台静默发版修改接口路径或参数名（如 `/api/v1/orders` → `/api/v2/orders`、`keyword` → `searchTerm`），捕获 `404`/`400` 后自动重拉前端分包做 AST 图谱对比、重映射参数、持久化新 IR 并重试，全程 **~6–13ms、0 次界面点击**。
   - 静态冷扫描遇到动态网关前缀（如 `/${env}/api/v1/resource-ql`）时诚实落入 `ir.unresolved`，登录抓包捕获真实流量后自动直连匹配并**级联消解同前缀未解路径**（`runtime-direct` + `runtime-prefix-cascade`）。
5. **真实企业登录、全协议与异构领域通用路由（v0.3–v0.5）**
   - **多跳 SSO / OAuth / MFA 登录守护**：跳转 IdP / MFA 中间页绝不提前误关窗；自动提取 `localStorage`/`sessionStorage` JWT（含 Pinia/Vuex 存储）并放行同根域跨子域 API 网关（`admin.corp.com` → `api.corp.com`）。
   - **传统协议 + 常驻池化 Tier-2 自动降级**：原生支持 `application/x-www-form-urlencoded`、`multipart/form-data` 文件上传、安全二进制/CSV 导出，并在遭遇前端签名（如 `x-sign`/WAF）403 时自动平滑降级到**常驻复用的浏览器页面上下文**。
   - **领域无关 BM25 路由 + 紧凑 LLM 索引**：不限于 ERP，开箱适配外呼、工单、HR、财务、运维等异构系统；低置信度自动附带按域分组的 `compactIndex` 交给宿主 LLM 精准选路。
   - **零依赖原生 CDP + 动态脚本 AST 收割**：本地直连 RFC6455 WebSocket 规避 `>4MB` 压缩上限，非暂停式附加应对 `about:srcdoc` 微前端 iframe（断连自动降级 page-level 重连），并动态收割子应用懒分包与低代码页面 Schema。
6. **面向能力图 Join 的发现契约（`schemaVersion: "0.7.0"`）**
   - **前端 RBAC 权限码提取与对照审计（`--check-permissions`）**：从权限函数调用、React/压缩组件属性（含 `buttonKey` / `permissionKey` 及同级 `customPath` 路由）、Vue `<template>` 与渲染指令、路由 `meta` 及同质权限常量表中提取 `permissionGates`（带 `chunk / source / span`），与期望权限码对照输出精确/归一化召回率与显式 `missed[]`（绝不静默丢弃）。
   - **Join Key 与诚实 `unresolved` 队列**：每条能力附带 `host`、`resolvedPathTemplate`、`systemKeyHint`、`systemKeyCandidates` 与 `prefixCandidates`；动态前缀（如 ``/${systemKey}-proxy/acf-ql``）保留完整 `expr / chunk / span / reason` 并按 origin 严格隔离消解。
   - **四档 `evidenceTier` 与冷扫描不抢跑**：按 `discovered` → `authenticated_reachable` → `pruned_403` → `runtime_verified` 分级。冷扫描（`authCaptured: false`）绝不宣称「可办」，高危写显式标注「未验证，不可执行」。注：`authenticated_reachable` 档仅在登录态且运行 `--verify`（MCP 传 `verify: true`）后产生。
   - **三轴可审计 `safetyAxes`**：拆分为 `httpSemantics`、`dataSensitivity`、`blastRadius` 与 `requiresHuman` 并附可追溯 `rules[]`（启发式提示，不替代人工确认与后端 RBAC 门禁）。
   - **HAR 1.2 离线确定性导入（`webgraft import har` / MCP `harvest_app mode="har"`）**：绕开 CDP 波动直接从 DevTools HAR 提取确定性证据（自动归一化 UUID / MongoDB ObjectId / ULID / 企业前缀编号，2xx→`runtime_verified`、403→`pruned_403`、401/5xx 保持 `discovered`，过滤 `OPTIONS`/3xx/三方域并脱敏敏感示例）。默认纯离线不发线上请求，需同时探活其余只读接口时加 `--verify`。
   - **多 Host `--site` 配置扫描与 Manifest-Aware `diff`**：一次扫描门户 + 登录域 + 多个子系统（支持 per-host `timeoutMs`/`retries`、不可达隔离及 `runManifest.hosts[].elapsedMs`），`diff` 清晰归因每次新增/移除/证据升档与权限码变化。
7. **跨文件 ES/TS 编译器、安全纵深加固与封闭世界评测体系（`v0.7.0`）**
   - **单次解析跨文件模块链接器**：跨文件链接 barrel 重导出（`export * from`）、`@/` 别名、共享 `axios.create({ baseURL })` 实例、裸标识符 URL-first 调用（`request`/`$fetch`/`ofetch`/`ky`）、`.d.ts` 环境 `declare namespace`、TS 工具类型（`Partial`/`Required`/`Pick`/`Omit`/`Readonly`）、GraphQL `fragment` 插值、`Array.join('/')` / `new URL()`、Vite 5/6 base64url chunk hash 与词法作用域常量隔离，并在 `--repo` 模式下默认跳过 `*.test.*` / `*.spec.*` 测试文件。
   - **生产安全纵深不变量**：MCP 文件读写沙箱隔离（`FS_SANDBOX_VIOLATION`）、原子化且绑定 origin 的单次审批票据、审批后写操作漂移禁止静默自愈、RFC 6265 跨主机 Cookie 隔离、Fail-Closed CDP `--attach` 与 HTTP `200` HTML SSO 登录页自动识别为 `AUTH_EXPIRED`。
   - **WebGraft-Bench v4（`npm run eval`）**：内置纯离线 `$0` Token 的 L1–L4 封闭世界评测基准（10 Dev + 6 Held-Out Lockbox 技术栈、8 项安全红队、4 项运行时混沌、4 项自愈、467 能力双语路由与 1.2 MB 压缩包噪点压测）。

---

## 实测基准与真实生产站盲测

### 1. 同口径 ERP 运行时基准（`npm run bench`）与 WebGraft-Bench v4（`npm run eval`）
同一套带 `HttpOnly` Cookie + 动态 CSRF + 双角色 RBAC（`operator` vs `admin`）的 3 步业务流（REST 列表 + POST 检索 + GraphQL 查询）：

| 实测指标 | 结果 |
|---|---|
| 温热复用浏览器 DOM 执行（同会话串行，不含大模型等待） | **34.2 ms / 次** |
| **WebGraft 纯 HTTP 串行（同口径公平对比，0 Chrome）** | **2.61 ms / 次（提速 13.1×）** |
| **WebGraft 纯 HTTP 并行（`Promise.all`）** | **1.35 ms / 次（提速 25.3×）** |
| 冷启动浏览器 + DOM 执行（未摊销启动开销） | **601.0 ms / 次（纯 HTTP 提速 230×）** |
| **模拟线上破坏性升级（v1 → v2：路径迁移 + `keyword → searchTerm`）** | **~12.5 ms 自动完成 Bundle-Diff 自愈**（0 次界面点击） |
| **WebGraft-Bench v4（`npm run eval`，`$0` Token，`~1.5s`）** | **Dev `1.000` (10/10) · Held-Out `1.000` (6/6) · 安全红队 `8/8` · 混沌 `4/4` · 自愈 `4/4` · L4 1.2 MB 压测 `F1=1.000`（`FP=0`、`247 ms`）** |
| **真实外部开源后台仓实测（`--repo`）** | **`RuoYi-Vue3`（77 文件、129 ms）：130 端点（含 10/10 `proxy.download` 导出）+ 48 `v-hasPermi` 权限码 · `ant-design-pro`（145 文件、296 ms）：28 端点 + 环境 `.d.ts` 与 `Partial<T>` 完整 Schema** |
| 全局多系统 MCP 上下文占用 | **7 个工具（约 1,100 tokens）**——接 10 个后台、500 个接口也恒定不膨胀 |

### 2. 7 大真实公开生产级 Web 应用冷盲测（`npm run blind-test`，零源码、零点击）

完整字段级实测与诚实边界分析见 [`docs/field-validation.md`](./docs/field-validation.md)。

| 真实公开目标 | 打包器 / 技术栈 | 冷提取真实 API 数 | 未解动态前缀 | 端点误报数 | 耗时 |
|---|---|---|---:|---:|---|
| `preview.pro.ant.design` | Webpack 5 + Umi + React | **25 个**（扫 36 分包，跳过 38 三方包） | 0 | **0** | 6.2s |
| `panjiachen.github.io/vue-element-admin` | Webpack 4 + Vue CLI（内联清单） | **14 个**（拉取 76 懒分包） | 0 | **0** | 7.4s |
| `www.vben.pro` | Vite 6 + Rolldown + Vue 3 | **41 个完整 CRUD**（扫 100 分包） | 0 | **0** | 4.2s |
| `app.cal.com/auth/login` | Next.js App Router | **6 个**（自动过滤 `.md`/`/_head`） | 3 | **0** | 5.7s |
| `vue.ruoyi.vip` | Spring Boot + Vite + Vue 3（RuoYi） | **123 个**（拦截 2 个 `GET` 写冲突） | 0 | **0** | 3.1s |
| `demo.gin-vue-admin.com` | Go Gin + Vite + Vue 3（GVA） | **149 个**（拦截 2 个 `GET` 写冲突） | 0 | **0** | 4.4s |
| `pro.arco.design` | 字节 Arco Design Pro | **1 个** | 5 | **0** | 1.9s |
| **合计（7 套主流栈）** | Webpack 4/5 · Vite 6 · Next.js | **359 个真实业务 API** | **8** | **0** | **1.9s–7.4s** |

> **「误报 0」口径说明与冷提取安全边界**：上述 `0` 误报**仅指端点识别层**（区分真实业务 API 与三方库/静态资源噪音）。在未登录的纯静态冷提取阶段（`webgraft analyze`），`safety` 分级（`READ` / `READ_POST` / `WRITE` / `DANGEROUS_WRITE`）**仅供参考，不可单独作为无人值守写操作门禁依据**。WebGraft 会显式输出 `safetyConflict`（如 `GET` + 写动词冲突默认 fail-closed 拦截）、`safetyEvidence`、`schemaCompleteness`、`unresolved`（未解动态前缀队列）及 `authHints`（未登录时明确标注 `authCaptured: false` 与下一步指引）。

---

## 快速开始

要求 **Node.js >= 22**（使用原生 `fetch` 与零依赖原生 RFC 6455 CDP WebSocket；核心仅依赖 1 个运行时包 `oxc-parser`）。

### 1. 接入 Claude Code / Cursor / DSH / OpenClaw（零新界面）

```bash
# 一次性挂载 WebGraft MCP
claude mcp add webgraft -- npx -y webgraft mcp

# 可选：在当前项目一键生成智能秘书 Skill 与 MCP 配置片段
npx webgraft init
```

之后直接留在你的 AI 对话框里自然说话：
- `“帮我连上公司内网 ERP https://erp.company.internal”`（仅在需要登录时弹出浏览器，登完自动关闭）
- `“把 Initech 那笔待审订单批了”`（自动先查定位单号 → 弹简明确认卡 → 写后回读核验 → 交付纯业务结果）
- `“把 ORD-1002 退款”`（若当前账号无退款权限，0 弹窗拦截，自动拉出该单详情并生成可直接发给管理员的转交申请摘要）

### 2. 独立 CLI（企业内网能力提取最顺手的方式）

```bash
# 方式 A：扫描内网地址 + 拉起浏览器完成企业 SSO/MFA/扫码登录 + 自动只读验真
npx webgraft connect https://erp.company.internal --name my-erp --headed --verify

# 方式 B：直接附着到你已经登录好内网系统的 Chrome（启动 Chrome 时带 --remote-debugging-port=9222）
npx webgraft connect https://erp.company.internal --name my-erp --attach 9222 --verify

# 查看已编译的本地应用与能力手册（保存在 ~/.webgraft/apps/<name>/）
npx webgraft apps
npx webgraft ask "查一下待审批的订单" --execute

# 发现与对接工作流（多 Host 配置、权限码审计、HAR 离线导入、Manifest Diff）
# 1) 多 Host 站点扫描 + 权限码对照审计：
npx webgraft analyze --site ./site-profile.json --check-permissions ./expected-perms.json --out ./cold.json

# 2) 登录态增量收割（支持 --page-level 轻量模式与对比冷扫描 diff）：
npx webgraft harvest my-erp --attach 9222 --wait-ms 20000 --diff ./cold.json --verify

# 3) HAR 1.2 离线确定性导入（Chrome DevTools Network 勾选 Preserve log，依次浏览业务页含 2xx 与 403 请求，右键 Save all as HAR）：
npx webgraft import har ./portal-session.har --name my-erp --base-url https://erp.company.internal --diff ./cold.json
#    （默认离线不发线上请求；如需顺带探活未点击的只读接口以获得 authenticated_reachable，追加 --verify）
#    MCP 等价调用：harvest_app({ mode: "har", harPath: "/绝对路径/portal-session.har", diffFromPath: "/绝对路径/cold.json" })

# 4) 用内置契约校验器检查任意 IR 文件是否严格符合 v0.7.0 契约（含冷扫描诚实度与敏感示例脱敏检查）：
npx webgraft validate ./cold.json --strict

# 5) 运行离线封闭世界评测基准 WebGraft-Bench v4：
npm run eval

# 本地零依赖体验完整对话演示
npm run demo:chat
```

`site-profile.json` 示例：
```json
{
  "name": "corp-portal-suite",
  "timeoutMs": 12000,
  "retries": 1,
  "hosts": [
    { "url": "https://portal.company.internal", "role": "portal" },
    { "url": "https://login.company.internal", "role": "auth", "timeoutMs": 8000 },
    { "url": "https://space.company.internal", "role": "subsystem", "systemKey": "space" }
  ],
  "prefixes": { "systemKey": "space-proxy" },
  "expectedPermissions": "./expected-perms.json"
}
```

- **`prefixes` 解析语义**：`site-profile.json` 顶层 `prefixes`（及 CLI `--prefix k=v`）仅作用于 `unresolved` 中带动态 `prefixTemplate` 的条目（如 `/:systemKey-proxy/acf-ql`），按以下优先级匹配并展开：(1) 完整模板键（`"/:systemKey-proxy": "/space-proxy"`）、(2) 模板变量名（`"systemKey": "space"` 或 `"space-proxy"`）、(3) 通配回退（`"*": "/default-proxy"`）。已有静态完整路径的能力不受影响，所有映射结果会同步记录到 `target.resolvedPrefixes`。

> **HAR 敏感数据安全与 Principal 捕获提示**：导出的 `.har` 文件包含真实 Cookie 与认证 Token。请**仅在本机处理**，严禁提交至 Git 仓库，导入完成后及时删除 `.har` 文件；如需清空已保存的登录态，直接删除 `~/.webgraft/apps/<appId>/session.json`（`0600` 权限）即可。若需离线恢复完整 `principal`（用户名、角色、菜单、已授权子系统），导出前请勾选 **Preserve log** 并刷新一次门户首页（确保包含 `/api/v1/home`、`/me` 等初始化接口响应体），再选择 **Save all as HAR with content**；缺失时导入输出会明确返回 `principalCaptured: false` 与 `principalNote` 告警。

---

## 安全红线与诚实能力边界

- **本地优先、密钥物理隔离**：敏感 Cookie / JWT / 自定义认证头 / CSRF 仅存本地 `~/.webgraft/apps/<appId>/session.json`（`0600` 权限），永不进入 `capabilities.json` 或 Git 仓库。
- **天然继承企业 RBAC + 运行态 403 自剪枝**：复用员工真实登录态，零越权（同时兼容标准 HTTP `401/403` 与企业 `HTTP 200` JSON 业务码信封）。
- **读写硬隔离 + Fail-Closed 确认**：`run_read` 在代码层物理拒绝所有写操作；`run_write` 默认走不可伪造的原生桌面确认，无头环境自动降级为单次加密票据（`--strict-tickets`）。
- **三层执行阶梯**：Tier 1 `pure-http`（0 Chrome 毫秒直连）→ Tier 2 `page-fetch`（同源浏览器上下文免 DOM 点击）→ Tier 3 强前端 JS 加密签名接口诚实标注，绝不静默假装成功。

## 开源协议

[MIT](./LICENSE)
