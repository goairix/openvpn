# AI 运维治理与 MCP / Skill 接入指南

GoAirix OpenVPN 原生内置 **“只读 Service Account 令牌护栏 + 纯 Go MCP Server（`openvpn-sync mcp`）+ `vpn-ops` 运维 Skill”** 三层 AI 治理体系，可直接接入 **Antigravity**、**Codex**、**WorkBuddy**、**Claude Code**、**Claude Desktop**、**Cursor** 等支持 MCP 的 AI 工具，实现自然语言连通性排障、每日安全巡检与人工审批后的受控操作。

---

## 1. 30 秒极速接入（推荐：复制一段话发给 AI 全自动配好）

### 第 1 步：签发只读令牌（管理端 10 秒完成）

1. 登录 GoAirix OpenVPN 管理端，进入 **「安全与告警 → API 令牌与 OpenAPI」**。
2. 点击 **「签发 Service Account 令牌」**：
   - **令牌名称**：例如 `ai-ops-readonly`
   - **模块权限**：勾选 `sessions`、`resources`、`audit`、`sites`（如需模拟配置可加选 `vpn`）
   - **只读模式**：保持开启 **「只读」**（默认开启，服务端物理拦截全部写请求）
3. 点击 **「立即签发」**。
   > **最省事方式**：弹窗内已自动生成填入你当前平台域名和令牌的「一键复制给 AI 自动接入提示词」，直接点击复制即可跳过下方占位符替换！

### 第 2 步：将下面这段指令直接发给你的 AI 工具

把 `https://vpn.example.com` 和 `gax_sa_替换为你的只读令牌` 替换成实际值后，整段发送给 **Antigravity / Codex / WorkBuddy / Claude Code / Cursor**：

```text
请帮我自动接入 GoAirix OpenVPN 的 AI 运维工具（MCP Server + vpn-ops Skill），严格按以下步骤执行，不要修改或覆盖我已有的其他 MCP 配置：

1. 环境信息：
   - 平台地址：https://vpn.example.com
   - 只读令牌：gax_sa_替换为你的只读令牌
   - 发布仓库：https://github.com/goairix/openvpn/releases/latest

2. 自动下载并安装 openvpn-sync：
   - 识别当前操作系统（darwin / linux / windows）与 CPU 架构（amd64 / arm64）。
   - 从 GitHub Releases 最新版本下载对应的 openvpn-sync-<tag>-<os>-<arch>.tar.gz（Windows 为 .zip）以及 SHA256SUMS.txt，先校验 SHA256 哈希后再解压。
   - 将 openvpn-sync 二进制安装到 ~/.local/bin/openvpn-sync（macOS/Linux 赋 chmod +x；Windows 放到 %USERPROFILE%\.local\bin\openvpn-sync.exe），并执行 openvpn-sync version 验证。

3. 安全保存只读令牌（禁止写入 Git 或明文放进 JSON / TOML）：
   - 将上面的只读令牌写入 ~/.config/goairix-openvpn/mcp.token（macOS/Linux 目录权限 700、文件权限 600；Windows 放入 %USERPROFILE%\.config\goairix-openvpn\mcp.token）。

4. 安装 vpn-ops 运维 Skill：
   - 将解压包内自带的 skills/vpn-ops/SKILL.md 安装到当前 AI 工具的技能目录：
     - 通用 / Antigravity：~/.agents/skills/vpn-ops/SKILL.md
     - Codex：~/.codex/skills/vpn-ops/SKILL.md
     - WorkBuddy：~/.workbuddy/skills/vpn-ops/SKILL.md（如存在 ~/.codebuddy/skills 也同步复制）
     - Claude Code / Cursor：如存在 ~/.claude/skills 或 ~/.cursor/skills 也同步复制一份

5. 注册 MCP Server（增量合并，保留现有配置，默认只读不加 -allow-write）：
   - command: ~/.local/bin/openvpn-sync（展开为绝对路径）
   - args: ["mcp", "-server", "https://vpn.example.com", "-token-file", "~/.config/goairix-openvpn/mcp.token"]（均展开为绝对路径）
   - 按当前 AI 工具写入对应配置：
     - Antigravity：~/.gemini/antigravity/mcp_config.json（mcpServers["goairix-openvpn"]）
     - Codex：执行 codex mcp add goairix-openvpn -- <abs_bin> mcp -server https://vpn.example.com -token-file <abs_token>，或在 ~/.codex/config.toml 追加 [mcp_servers.goairix-openvpn]
     - WorkBuddy：~/.workbuddy/connectors/default/mcp.json（mcpServers["goairix-openvpn"]，如使用 CodeBuddy 则写 ~/.codebuddy/mcp.json）
     - Cursor / Claude Desktop：~/.cursor/mcp.json 或 claude_desktop_config.json（mcpServers["goairix-openvpn"]）
     - Claude Code：执行 claude mcp add goairix-openvpn -- <abs_bin> mcp -server https://vpn.example.com -token-file <abs_token>

6. 验收：
   - 使用命令行对 openvpn-sync mcp 发送一次 JSON-RPC initialize + tools/list 自检（确认能正常返回 12 个只读工具且无报错，绝不在输出中回显令牌明文）。
   - 完成后告知我安装路径、配置文件路径，以及是否需要重载/重启 AI 客户端使 MCP 生效。
```

---

## 2. 分步手动配置指南（离线 / 严格审计环境适用）

如果希望完全手动掌控每一步，或处于离线内网环境，可按以下 4 步完成接入。

### 2.1 下载并校验 `openvpn-sync`

每次仓库推送带版本的 Git Tag（如 `v1.2.0`）时，GitHub Actions 会自动构建全平台产物并发布到 [GitHub Releases](https://github.com/goairix/openvpn/releases)。压缩包内同时包含 `openvpn-sync` 二进制、`LICENSE` 以及 `skills/vpn-ops/SKILL.md`。

| 系统与架构 | 下载文件名格式 |
| --- | --- |
| macOS Apple Silicon (M1–M4) | `openvpn-sync-<tag>-darwin-arm64.tar.gz` |
| macOS Intel | `openvpn-sync-<tag>-darwin-amd64.tar.gz` |
| Linux x86_64 | `openvpn-sync-<tag>-linux-amd64.tar.gz` |
| Linux ARM64 | `openvpn-sync-<tag>-linux-arm64.tar.gz` |
| Windows x86_64 | `openvpn-sync-<tag>-windows-amd64.zip` |
| Windows ARM64 | `openvpn-sync-<tag>-windows-arm64.zip` |

**macOS / Linux 安装示例：**

```bash
# 以 macOS Apple Silicon、v1.2.0 为例（按实际版本与架构替换）
TAG=v1.2.0
OS=darwin
ARCH=arm64
PKG="openvpn-sync-${TAG}-${OS}-${ARCH}"

curl -fSLO "https://github.com/goairix/openvpn/releases/download/${TAG}/${PKG}.tar.gz"
curl -fSLO "https://github.com/goairix/openvpn/releases/download/${TAG}/SHA256SUMS.txt"

# 校验完整性（macOS 可用 shasum -a 256 -c）
grep "${PKG}.tar.gz" SHA256SUMS.txt | shasum -a 256 -c -

tar -xzf "${PKG}.tar.gz"
install -d -m 755 "$HOME/.local/bin"
install -m 755 "${PKG}/openvpn-sync" "$HOME/.local/bin/openvpn-sync"
"$HOME/.local/bin/openvpn-sync" version
```

**Windows PowerShell 安装示例：**

```powershell
$Tag = "v1.2.0"
$Pkg = "openvpn-sync-$Tag-windows-amd64"
Invoke-WebRequest "https://github.com/goairix/openvpn/releases/download/$Tag/$Pkg.zip" -OutFile "$Pkg.zip"
Expand-Archive "$Pkg.zip" -DestinationPath . -Force
New-Item -ItemType Directory -Force -Path "$env:USERPROFILE\.local\bin" | Out-Null
Copy-Item "$Pkg\openvpn-sync.exe" "$env:USERPROFILE\.local\bin\openvpn-sync.exe" -Force
& "$env:USERPROFILE\.local\bin\openvpn-sync.exe" version
```

> 也可直接从源码编译：`go build -trimpath -o ~/.local/bin/openvpn-sync ./cmd/openvpn-sync`。

### 2.2 安全保存只读令牌

强烈建议使用 `-token-file` 从受限文件读取令牌，避免将明文密钥直接写入 AI 客户端的 JSON 配置文件：

```bash
mkdir -p "$HOME/.config/goairix-openvpn"
chmod 700 "$HOME/.config/goairix-openvpn"
printf '%s\n' 'gax_sa_替换为你的只读令牌' > "$HOME/.config/goairix-openvpn/mcp.token"
chmod 600 "$HOME/.config/goairix-openvpn/mcp.token"
```

### 2.3 配置 AI 客户端 MCP Server

以下配置均使用**默认只读模式**（不带 `--allow-write`），请将 `/Users/你的用户名` 替换为你的实际家目录路径：

#### Antigravity（`~/.gemini/antigravity/mcp_config.json`）

```json
{
  "mcpServers": {
    "goairix-openvpn": {
      "command": "/Users/你的用户名/.local/bin/openvpn-sync",
      "args": [
        "mcp",
        "-server",
        "https://vpn.example.com",
        "-token-file",
        "/Users/你的用户名/.config/goairix-openvpn/mcp.token"
      ]
    }
  }
}
```

#### Codex（OpenAI Codex CLI / App）

方式 A（推荐，CLI 一行注册）：

```bash
codex mcp add goairix-openvpn -- \
  "$HOME/.local/bin/openvpn-sync" mcp \
  -server "https://vpn.example.com" \
  -token-file "$HOME/.config/goairix-openvpn/mcp.token"
```

方式 B（直接编辑 `~/.codex/config.toml`）：

```toml
[mcp_servers.goairix-openvpn]
command = "/Users/你的用户名/.local/bin/openvpn-sync"
args = [
  "mcp",
  "-server",
  "https://vpn.example.com",
  "-token-file",
  "/Users/你的用户名/.config/goairix-openvpn/mcp.token",
]
```

#### WorkBuddy（`~/.workbuddy/connectors/default/mcp.json`）

在 `~/.workbuddy/connectors/default/mcp.json`（若使用 CodeBuddy 则为 `~/.codebuddy/mcp.json`）的 `mcpServers` 中增量加入，或在 WorkBuddy 设置「连接器 / MCP → 自定义 JSON」中粘贴：

```json
{
  "mcpServers": {
    "goairix-openvpn": {
      "command": "/Users/你的用户名/.local/bin/openvpn-sync",
      "args": [
        "mcp",
        "-server",
        "https://vpn.example.com",
        "-token-file",
        "/Users/你的用户名/.config/goairix-openvpn/mcp.token"
      ],
      "disabled": false
    }
  }
}
```

#### Cursor（`~/.cursor/mcp.json`）

```json
{
  "mcpServers": {
    "goairix-openvpn": {
      "command": "/Users/你的用户名/.local/bin/openvpn-sync",
      "args": [
        "mcp",
        "-server",
        "https://vpn.example.com",
        "-token-file",
        "/Users/你的用户名/.config/goairix-openvpn/mcp.token"
      ]
    }
  }
}
```

#### Claude Desktop

- macOS：`~/Library/Application Support/Claude/claude_desktop_config.json`
- Windows：`%APPDATA%\Claude\claude_desktop_config.json`

配置结构与上方 `mcpServers` 完全一致。

#### Claude Code（CLI 一行注册）

```bash
claude mcp add goairix-openvpn -- \
  "$HOME/.local/bin/openvpn-sync" mcp \
  -server "https://vpn.example.com" \
  -token-file "$HOME/.config/goairix-openvpn/mcp.token"
```

### 2.4 安装 `vpn-ops` 运维 Skill

压缩包内已随附 `skills/vpn-ops/SKILL.md`（源码路径为仓库 `skills/vpn-ops/SKILL.md`），固化了连通性逐层排查 SOP、每日安全巡检模板、异常研判流程与零信任红线：

```bash
# Antigravity / 通用 Agent Skills 目录
install -d "$HOME/.agents/skills/vpn-ops"
cp "${PKG}/skills/vpn-ops/SKILL.md" "$HOME/.agents/skills/vpn-ops/SKILL.md"

# Codex
install -d "$HOME/.codex/skills/vpn-ops"
cp "${PKG}/skills/vpn-ops/SKILL.md" "$HOME/.codex/skills/vpn-ops/SKILL.md"

# WorkBuddy（CodeBuddy 对应 ~/.codebuddy/skills/vpn-ops/）
install -d "$HOME/.workbuddy/skills/vpn-ops"
cp "${PKG}/skills/vpn-ops/SKILL.md" "$HOME/.workbuddy/skills/vpn-ops/SKILL.md"

# Claude Code（可选）
install -d "$HOME/.claude/skills/vpn-ops"
cp "${PKG}/skills/vpn-ops/SKILL.md" "$HOME/.claude/skills/vpn-ops/SKILL.md"
```

---

## 3. 三级安全治理模型与 MCP 工具清单

### 三级权限边界

| 治理层级 | 开放能力 | 强制安全护栏 |
| --- | --- | --- |
| **L1 只读诊断与巡检（默认）** | 运行概览、网关诊断、在线会话、策略模拟、复合连通性排障、流日志/DNS 日志/审计日志、安全异常、接入节点与资源清单 | 令牌勾选 **只读模式（`ReadOnly`）**，服务端中间件物理拦截全部写请求，仅放行已授权模块的 `GET`/`HEAD` 及 `POST /api/policy/simulate`、`POST /api/config/preview` |
| **L2 受控写操作（按需启用）** | 安全异常处置/解除隔离、FQDN 立即刷新、JIT 临时权限审批 | 必须**同时满足** 3 个条件：① 启动 `openvpn-sync mcp` 时显式追加 `-allow-write`；② 使用**非只读**且具备对应模块的 `gax_sa_*` 令牌；③ 按 `vpn-ops` Skill 规范经人类明确确认。所有写入在审计日志独立记账为 `sa:<id>` |
| **L3 物理禁区（永不交由 AI）** | 私钥 / `.ovpn` / `.conf` 导出、超管升降级、OIDC/安全策略/加密备份修改、删用户/删资源、放宽 `0.0.0.0/0` | MCP 工具层不暴露任何高危接口，且 Service Account 令牌在服务端永不具备 SuperAdmin 权限 |

### MCP 工具全表（共 15 个）

| 工具名 | 模式 | 说明 | 所需令牌模块 |
| --- | --- | --- | --- |
| `vpn_diagnose_access` | 只读（复合） | **核心排障工具**：一键串联用户状态 → 策略模拟 → OpenVPN/WireGuard 在线会话 → NFLOG 流日志 → 网关自检/接入节点 | `resources`, `sessions`, `sites` |
| `vpn_security_posture_report` | 只读（复合） | **核心巡检工具**：汇总证书到期、IPv4 转发、防火墙阻断/隔离、未处置安全异常、接入节点与待审批 JIT，自动评定 `healthy / warning / critical` | `sessions`, `resources`, `sites` |
| `vpn_simulate_access` | 只读 | 无副作用模拟指定用户访问目标 IP:端口的 `nftables` 判定结果与原因 | `resources` |
| `vpn_overview` | 只读 | 获取宿主机资源、各协议服务健康状态与实体统计 | 任意管理模块 |
| `vpn_gateway_diagnostics` | 只读 | 获取 OpenVPN 监听、内核转发/NAT、`nftables` 策略版本、WireGuard 与服务端证书状态 | `sessions` 或 `vpn` |
| `vpn_list_sessions` | 只读 | 查询当前在线 OpenVPN 会话与 WireGuard 实时握手（支持按用户关键词过滤） | `sessions` |
| `vpn_query_flow_logs` | 只读 | 按动作（`allow`/`drop`）、协议、用户、目标 IP、时间段检索 NFLOG 流日志 | `sessions` 或 `audit` |
| `vpn_query_dns_logs` | 只读 | 按域名、动作、用户检索网关私有 DNS 代理 Split-Horizon 日志 | `sessions` 或 `audit` |
| `vpn_list_anomalies` | 只读 | 查询行为安全异常事件与自动隔离状态 | `sessions` 或 `audit` |
| `vpn_query_audit` | 只读 | 按操作人、动作前缀、关键词检索管理审计流水 | `audit` |
| `vpn_list_sites` | 只读 | 查询专用接入节点配置、子网映射与主备 HA 故障切换状态 | `sites` |
| `vpn_list_resources` | 只读 | 检索内网资源、资源组、授权与 ZTNA 应用（支持关键词过滤） | `resources` |
| `vpn_resolve_anomaly` | 受控写 | 需 `-allow-write`：将异常标记为已处置或误报，可选解除自动隔离 | `sessions` 或 `accounts`（非只读） |
| `vpn_refresh_fqdn` | 受控写 | 需 `-allow-write`：立即刷新 FQDN 资源 DNS 解析并在 IP 变化时重发策略 | `resources`（非只读） |
| `vpn_decide_access_request` | 受控写 | 需 `-allow-write`：经人工确认后审批或驳回待处理 JIT 申请 | `resources`（非只读） |

---

## 4. 高频自然语言运维示例

接好 MCP + `vpn-ops` Skill 后，可以直接用自然语言向 AI 下达指令：

- **连通性排障**：`帮我查一下 alice 为什么连不上 192.168.10.3:8006`
- **每日安全巡检**：`对 VPN 做一次完整的今日安全与健康巡检，按风险等级给出摘要`
- **流量与拦截核查**：`查一下最近 1 小时有哪些被防火墙 DROP 的内网连接，重点看是不是有人在扫描端口`
- **DNS 分流诊断**：`bob 反馈解析不到 gitlab.corp.internal，查一下网关私有 DNS 日志`
- **变更与审计溯源**：`查一下今天审计日志里有哪些授权变更或令牌签发记录`
- **接入节点检查**：`检查一下家庭 PVE 接入节点和所有 Site Connector 当前是否在线、有没有发生 HA 切换`

---

## 5. 常见问题与安全维护

- **自签名测试环境证书报错**：仅限内网测试环境，可在 `args` 中追加 `"-insecure"`；生产环境请配置受信任 HTTPS 证书（参考 [domain-tls.md](domain-tls.md)）。
- **部分巡检项提示 HTTP 403**：说明对应模块未勾选在当前 `gax_sa_*` 令牌中；复合工具（`vpn_security_posture_report`、`vpn_diagnose_access`）会自动跳过无权模块并在 `skipped_checks` 中标注，不会中断其余检查。
- **怀疑令牌泄露**：立即在管理端 **「安全与告警 → API 令牌与 OpenAPI」** 对该令牌执行 **「轮换」** 或 **「吊销」**，旧令牌秒级失效；然后更新本机 `~/.config/goairix-openvpn/mcp.token` 即可。
