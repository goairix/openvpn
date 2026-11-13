# 个人门户与管理入口验收

## 行为

- `/` 登录后统一显示「我的 OpenVPN」，包括管理员。页面采用居中卡片和浅色渐变背景，提供 macOS / Windows 官方客户端下载入口、个人 `.ovpn` 下载、按名称展示的已授权资源（展开查看地址）和退出登录。
- `/admin` 与 `/admin/` 显示独立管理登录文案。管理员按模块权限进入现有控制台；普通用户显示无管理权限，可返回个人门户或退出换账号。
- 共用现有登录会话，不增加账号体系或独立管理密码；已登录时切换入口无需重复登录。根路径不查询 `/api/state` 或 `/api/sessions`，后端管理权限校验继续保留。
- 未配置 VPN 或无资源授权时禁用配置下载并说明原因。下载复用现有带 CSRF 的个人凭证接口，失败显示错误。不加入设备绑定、额外设备配置或截图中的一次性下载链接规则。
- 客户端安装包由 OpenVPN 官方站点提供，本系统不托管安装包、不固定版本号。

## 已完成验证（2026-11-13）

- `npm ci` 首次受本机默认 npm 缓存权限影响失败，使用临时缓存 `npm --cache /tmp/openvpn-npm-cache --prefix web ci` 后成功；TypeScript 检查和生产构建通过，没有添加依赖。仍有原有 JS 包大于 500 kB 的提示。
- [门户浏览器检查](../../../web/tests/portal.cjs) 先在旧版复现入口未分离，再验证新版：根路径管理员登录、个人资源展开、下载请求与 CSRF、下载失败提示、刷新和退出、`/admin` 与尾斜杠、普通用户拒绝、普通管理员模块范围、无授权/未配置时禁用、已登录加载失败可退出。使用 API 夹具，不签发真实证书。
- 检查桌面 1440×1000、手机 390×844：个人卡片和操作按钮正常，页面无横向溢出，无未处理 JavaScript 异常。
- 隔离 Linux 环境连接真实后端：管理员从 `/` 登录显示个人门户且不请求管理状态，切到 `/admin` 复用会话进入控制台；退出后返回 `/` 需要重新登录。
- [管理端冒烟检查](../../../web/tests/console.cjs)与[断开会话前端检查](../../../web/tests/disconnect.cjs)改为 `/admin` 入口并通过，包含分组菜单、VPN 预览/重置、LDAP 校验、用户授权抽屉、手机布局及断开操作流程。断开检查使用会话响应夹具，不影响真实用户连接。
- `go test ./internal/admin` 通过（含角色、模块和 API 权限校验）。本地 `/admin`、`/admin/` 均返回页面，容器完整健康检查通过。只更新前端构建，未重启网关或 OpenVPN。

## 复查方式

沿用已有 `playwright-core` 与 Chrome 测试环境；门户检查不需要真实账号密码：

```sh
NODE_PATH=/tmp/openvpn-browser/node_modules \
CHROME_PATH='/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' \
OPENVPN_TEST_URL=https://127.0.0.1:18443 \
node web/tests/portal.cjs
```

未重新安装 macOS / Windows 客户端，未重做 VPN 连通、DNS、systemd 恢复或配置回滚专项；此次未修改这些实现。
