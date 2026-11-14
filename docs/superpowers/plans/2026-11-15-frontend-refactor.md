# 管理端与个人门户前端重构 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans or superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 将管理端拆为可通过 URL 访问的业务页面，建立独立会话边界和可重复运行的前端质量检查。

**Architecture:** 用 React Router 的嵌套路由组织管理布局和业务页面。React Context 管理本端登录会话，管理布局通过 Outlet 提供当前权限下的聚合数据，表单和操作状态留在页面。现有 Ant Design 视图及同源 Go API 继续承载业务交互。

**Tech Stack:** React 19、TypeScript、Vite、Ant Design 6、React Router、ESLint Flat Config、Prettier、Playwright。

**Spec:** [前端重构设计](../specs/2026-11-15-frontend-refactor-design.md)

## 全局约束

- 以设计稿的路径、权限顺序、10 秒刷新周期和验收条件为准。复用 Go 的静态路由回退和现有 `/api/` 契约。
- API 始终发送当前登录端的 `X-Session-Realm`。CSRF 令牌在本端会话内存中，凭证响应直接交付浏览器下载。
- 保留现有 UI 主题、界面文案、权限与数据范围、操作提示及实际发布状态。运行环境以仓库的 Node.js 22 为准。
- 每个任务在检查通过后提交。工作分支为 `codex/frontend-refactor`。

## 回归重点

| 场景 | 可观察结果 | 任务 |
| --- | --- | --- |
| 窗口聚焦刷新后连接暂时失败 | 保留当前会话并显示错误，恢复后重新读取 | 2 |
| 退出时旧 GET 仍在途中，随后重登 | 迟到的响应无法恢复过期身份或旧数据 | 2 |
| 正在编辑时失去当前模块，或只失去另一模块 | 关闭编辑窗口，前者跳回首个可用页，后者保留路径并重载 | 2、3 |
| 配置编辑时后台轮询读到相同配置的新响应 | 保留未提交的表单修改，预览使用当前输入 | 4 |
| 下载包文件名与单文件不同 | 个人配置沿用现有文件名，节点部署包保留响应中的文件名 | 3、4 |

## 任务 1　建立 lint、格式和可重复执行的浏览器检查

**文件：** 修改 `web/package.json`、`web/package-lock.json`、`README.md`。新增 `web/eslint.config.js`、`web/.prettierrc.json`、`web/.prettierignore`。统一 `web/src/`、Vite 配置与纳入检查的浏览器脚本格式。

**脚本接口：** `npm run lint`、`npm run format`、`npm run format:check`，保留 `npm run build`。浏览器脚本通过锁文件中的 `playwright-core` 使用环境变量 `CHROME_PATH` 和 `OPENVPN_TEST_URL`。

- [ ] 配置 ESLint Flat Config 的 JavaScript、TypeScript、React Hooks、浏览器和 Node 环境。保留 `exhaustive-deps` 检查，修复现有轮询和表单的依赖问题，确认依赖变化既能触发重新读取，又不会每次渲染重建轮询。
- [ ] 添加 Prettier 与 npm 脚本。格式化受检查文件，排除生成产物和锁文件。将运行方式写入开发文档。
- [ ] 用临时的未使用变量确认 lint 非零退出，删除该变量。运行 `npm --prefix web ci`、`npm --prefix web run lint`、`npm --prefix web run format:check`、`npm --prefix web run build`，四条命令均应退出 0。提交工具链改动。

## 任务 2　拆出两端会话、路由与管理布局

**文件：** 修改 `web/src/main.tsx`，迁移 `web/src/navigation.tsx`。新增 `web/src/app/App.tsx`、`web/src/app/adminRoutes.tsx`、`web/src/app/AdminLayout.tsx`、`web/src/app/useAdminState.ts`、`web/src/auth/SessionProvider.tsx`、`web/src/auth/sessionContext.ts`、`web/src/auth/LoginPage.tsx`、`web/src/api/client.ts`。扩展 `web/tests/portal.cjs`。

**接口：** `SessionRealm = 'personal' | 'admin'`。API 请求类型沿用 `(path: string, method?: string, body?: unknown, headers?: Record<string, string>, signal?: AbortSignal) => Promise<Response>`。会话 hook 提供 `request`、`me`、`refresh`、`login`、`logout`。管理数据 hook 提供当前权限范围的 `data`、`error`、`refresh`。路由定义提供 `path`、`title`、`group`、`description`、`icon` 和可选的 `module`。

- [ ] 扩展个人门户 fixture 用例。登录后直达 `/admin/users`，刷新仍为用户管理，点击资源菜单后浏览器后退应回到用户管理，前进回到资源授权。验证仅有资源权限的账号访问 `/admin/users` 后路径为 `/admin/resources`，空权限管理员进入 `/admin/connection`。运行用例，确认原代码在直达或路径断言处失败。
- [ ] 实现 API client 和会话 Context。使用 HTTP 状态区分 401 和服务错误。初始请求失败时允许重试，会话已建立时暂时失败仍保留身份。登录切换、退出及 401 后废弃旧读取。同一请求正在刷新时合并轮询或聚焦触发，变更完成后的刷新应在变更之后发起。
- [ ] 接入 Router。用路由定义构造菜单和页面边界，保留有效深链接，按设计以替换导航处理默认、未知和无权页面。以账号 ID、角色和排序后的模块集合标识管理上下文，旧数据和旧页面在标识变化时一起卸载。在这一提交中允许现有业务视图继续使用原 JSX，通过当前路由选中，任务 3 迁移到独立路由页面。
- [ ] 扩展 fixture，验证权限刷新依次经历 503、恢复、401，以及退出后放行一个迟到的旧 GET 再重登。确保 503 后保留会话并可恢复，401 后返回本端登录页，旧 GET 不显示旧账号。个人入口请求列表仍不包含 `/api/state` 或 `/api/sessions`。运行 `web/tests/portal.cjs` 和前端 lint、格式检查、构建。提交会话与路由改动。

## 任务 3　拆分账号、资源和在线会话页面

**文件：** 新增 `web/src/features/accounts/AccountsPage.tsx`、`AccountForm.tsx`，迁入并调整原 `UserDetails`。新增 `web/src/features/resources/ResourcesPage.tsx`、`ResourceForm.tsx`、`GrantsTable.tsx`、`GrantForm.tsx`，以及 `web/src/features/sessions/SessionsPage.tsx`、`useSessions.ts`。将共用表格、表单规则、用例操作状态及公共传输类型拆到 `web/src/shared/`、`web/src/api/types.ts`。新增 `web/tests/access-workflows.cjs`，复用 `web/tests/disconnect.cjs` 和 `web/tests/mapping.cjs`。

**接口：** 管理页面使用 `useOutletContext<AdminData>()` 读取聚合数据。各页面独立持有搜索、筛选、加载和表单状态。在线会话 hook 提供 `useSessions(enabled: boolean): { data?: Sessions; refresh: () => Promise<void> }`，仅在在线会话页或具备会话权限的用户页轮询。各页面的请求复用任务 2 的会话 client。

- [ ] 新增账号与资源 fixture 用例。断言创建用户提交 `POST /api/users`，普通管理员保护操作受限，超级管理员能打开模块表单，详情的授权保存提交目标账号的资源 ID。断言资源表单将 IPv4 文本转换成 `Addresses: string[]` 并保留 `SiteID`，授权提交 `{ Kind, SubjectID, ResourceID }`。
- [ ] 将账号、资源、会话从应用入口拆出，表单继续使用 Ant Design。账号详情按账号和资源模块组合展示，资源节点选择保持原有隧道地址约束。断开会话保留原确认文案、精确会话字段以及失败后的列表刷新。
- [ ] 扩展权限回归。在 `/admin/users` 打开账号详情，再撤销 `resources`，触发窗口聚焦，断言抽屉关闭且仍在用户页。再次打开编辑后撤销 `accounts`，断言旧编辑窗口和账号数据消失，路由跳到首个可用页。此检查同时覆盖仍可访问和已无权访问两种分支。
- [ ] 运行 `portal.cjs`、`access-workflows.cjs`、`disconnect.cjs` 和 `mapping.cjs`，确认通过后运行 lint、格式检查与构建，提交业务模块改动。

## 任务 4　迁移配置、节点、审计与个人连接并交付

**文件：** 按职责迁移 `web/src/{audit,ldap,portal,sites,vpn,wireguard}.tsx` 至 `web/src/features/`。拆出 `OpenVPNSettings`、`WireGuardSettings`、`WireGuardPeers`、`WireGuardDownload`、`SitesPage` 和两端个人连接页面。新增 `web/src/api/download.ts`。复用 `web/tests/{audit,ldap,portal,sites,wireguard,mapping,console,login-realms}.cjs`。新增 `web/tests/openvpn-preview.cjs`，用 fixture 验证预览和表单刷新。

**接口：** `downloadFile(response: Response, fallbackName: string): Promise<void>` 负责下载命名和回收对象 URL。个人 OpenVPN、WireGuard 的默认文件名仍为 `client.ovpn` 与 `home.conf`。节点下载沿用响应文件名。各路由直接挂载其业务页面，`main.tsx` 负责 React 挂载和全局样式入口。

- [ ] 用 fixture 修改 VPN 客户端连接地址，触发普通后台刷新，让服务器返回相同配置的新对象，断言编辑仍在表单中。打开预览，断言候选请求使用编辑值，取消预览时不发送发布请求。
- [ ] 接入各路由业务模块，把配置、节点、会话的轮询限制在当前路由与权限下。保留发布成功和失败状态、身份源保存与同步、审计详情、节点部署包和双协议个人下载行为。删除迁移后的旧页面分支和不再使用的导出。
- [ ] 运行 `audit.cjs`、`ldap.cjs`、`sites.cjs`、`mapping.cjs`、`wireguard.cjs`、`openvpn-preview.cjs`，核对浏览器错误和请求结果。对旧脚本中变化的选择器，在核对实际交互后按当前文案更新断言。
- [ ] 执行 `npm --prefix web ci`、`npm --prefix web run lint`、`npm --prefix web run format:check` 和 `npm --prefix web run build`。用隔离的 Go 后台服务 `web/dist`，检查个人入口和管理深链接的 HTML、静态资源，并运行两端真实 Cookie 隔离用例 `login-realms.cjs`。配置了隔离网关时运行 `console.cjs`，使用专用测试账号；记录 fixture 和真实服务各自覆盖的场景。
- [ ] 审查相对基线的完整差异，检查两端 realm、权限回退、旧请求隔离、表单稳定和交付文档。完成相关检查后提交。报告实际执行结果和仍需实机验证的场景。

## 实施验证

- Node.js 22.13 下完成 npm 锁文件安装、ESLint、Prettier、TypeScript 和 Vite 生产构建。
- Chromium 共通过 11 个脚本，覆盖双端登录、直达路径和浏览器历史、权限回退、迟到的会话响应、账号与资源操作、审计、LDAP、接入节点、会话断开和双协议配置下载。
- 使用临时 SQLite 的 Go 后台验证生产静态资源、管理深链接和真实 Cookie 隔离。控制台冒烟用例通过只读网关配置响应 fixture 验证预览和重置，其余需要实时网关数据的浏览器用例使用 API fixture。
- Go 1.26 下通过 `go test ./...`、`go vet ./...` 和两个入口构建。真实隧道、规则发布及节点实机部署未参与本次前端验证。

目录整理后，路由页面位于 \`web/src/pages/\`，管理布局位于 \`web/src/layout/\`，跨页面组件位于 \`web/src/components/\`。目录树以[当前设计](../specs/2026-11-15-frontend-refactor-design.md#代码组织)为准。
