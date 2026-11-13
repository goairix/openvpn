# 运维管理台改版验收

## 页面约定

沿用 React、Ant Design 和现有接口，采用深灰侧栏、浅色工作区和蓝色主操作。以运维人员的日常查询与配置为主，统一菜单名称、表格工具栏、状态、详情抽屉和设置页。未增加前端依赖。

| 导航分组 | 页面 |
| --- | --- |
| 运行监控 | 在线会话、操作审计 |
| 访问管理 | 用户管理、资源授权 |
| 网络配置 | VPN配置 |
| 系统配置 | 身份集成 |
| 个人入口 | 侧栏底部「我的连接」 |

- 按模块授权隐藏无权访问的菜单和空分组。VPN配置直接作为网络配置分组下的页面，沿用原有 VPN 模块权限。
- 用户列表增加来源和角色筛选；资源授权保留在行内，详情、角色调整、模块权限、密码及删除操作收纳到更多菜单。用户详情按权限展示基本信息、资源授权、管理权限和在线会话。
- 资源管理与授权关系收纳到同一页。个人资源默认展示名称和地址数量，可展开查看地址。
- VPN配置分为连接设置、地址路由、域名解析、安全会话；预览、确认发布和失败回滚接口保持原有行为，增加重置未提交修改。
- LDAP 分为连接设置、同步范围和字段映射，保留全部字段。隐藏页签中出现必填校验错误时自动切回连接设置。
- 窄屏侧栏可收起，设置页使用顶部页签，宽表格在卡片内部滚动，用户抽屉不超过视口宽度。

## 实测结果

2026-11-13 使用 Chrome 连接隔离的 Linux systemd 网关，以下检查通过：

- 前端依赖安装、TypeScript 检查和生产构建；`git diff --check`。
- 超级管理员提升用户、分配模块、撤回模块、降级；普通管理员创建普通用户，越权接口返回拒绝；原登录会话在撤权后受限。
- 多 IPv4/CIDR 资源创建、规范化与编辑；用户列表直接授权、详情重新打开、个人资源名称展示及 `.ovpn` 实际下载。
- 删除测试用户后，旧登录会话返回 401；删除测试资源。
- VPN 页签切换保留未保存值、配置差异预览、取消发布和重置修改；没有发布测试配置。
- LDAP 字段映射可访问；从字段映射页保存缺少连接必填项的表单，自动切到可见错误。
- 桌面 1440×1000、手机 390×844：侧栏、表格、个人下载、详情抽屉和设置表单；浏览器无未处理 JavaScript 异常。
- 本地演示入口返回最新前端资源；无需重启后端或 VPN。

## 可重复的浏览器冒烟检查

[检查脚本](../../../web/tests/console.cjs) 使用现有 Chrome 和 `playwright-core`，不写入业务配置、不发布 VPN。目标应为已配置 VPN 的隔离测试环境，账号需拥有全部管理模块。密码通过环境变量提供，不写入脚本。

```sh
# 测试工具单独安装，不增加应用运行依赖。
npm install --prefix /tmp/openvpn-browser --no-package-lock playwright-core
export NODE_PATH=/tmp/openvpn-browser/node_modules
export CHROME_PATH='/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
export OPENVPN_TEST_URL='https://127.0.0.1:55443'
export OPENVPN_TEST_USERNAME='admin'
read -rs OPENVPN_TEST_PASSWORD
export OPENVPN_TEST_PASSWORD
node web/tests/console.cjs
unset OPENVPN_TEST_PASSWORD
```

本轮没有修改后端、数据库或 VPN 数据面，未重复真实 LDAP 认证、VPN/DNS、开机恢复及发布回滚验收。生产构建仍有原有的大包提示（主 JS 约 1.14 MB，gzip 约 365 KB）；本轮未拆包。
