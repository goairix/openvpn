import { useCallback, useEffect, useState, type CSSProperties } from 'react'
import {
  Alert,
  Button,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Select,
  Space,
  Switch,
  Table,
  Tabs,
  Tag,
  Typography,
  theme,
} from 'antd'
import { useSession } from '@/auth/sessionContext'
import { downloadFile } from '@/api/download'
import { required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'

type APITokenRecord = {
  ID: string
  Kind: string
  Name: string
  TokenPrefix: string
  Modules?: string[]
  ReadOnly?: boolean
  CreatedBy: string
  CreatedAt: string
  ExpiresAt?: string
  LastUsedAt?: string
  LastUsedIP?: string
  RevokedAt?: string
}

type IssuedAPIToken = {
  Token: string
  Record: APITokenRecord
}

const moduleOptions = [
  { value: 'resources', label: '资源与授权 (resources)' },
  { value: 'accounts', label: '用户账号 (accounts)' },
  { value: 'sessions', label: '在线会话与流日志 (sessions)' },
  { value: 'audit', label: '审计日志 (audit)' },
  { value: 'vpn', label: 'OpenVPN 配置 (vpn)' },
  { value: 'wireguard', label: 'WireGuard 配置 (wireguard)' },
  { value: 'sites', label: '接入节点 (sites)' },
  { value: 'directory', label: '企业目录 (directory)' },
]

function buildAISetupPrompt(origin: string, token: string): string {
  return `请帮我自动接入 GoAirix OpenVPN 的 AI 运维工具（MCP Server + vpn-ops Skill），严格按以下步骤执行，不要覆盖我已有的其他 MCP 配置：

1. 环境信息：
   - 平台地址：${origin}
   - 只读令牌：${token}
   - 发布仓库：https://github.com/goairix/openvpn/releases/latest

2. 自动下载并安装 openvpn-sync：
   - 识别当前操作系统（darwin / linux / windows）与 CPU 架构（amd64 / arm64）。
   - 从 GitHub Releases 最新版本下载对应的 openvpn-sync-<tag>-<os>-<arch>.tar.gz（Windows 为 .zip）以及 SHA256SUMS.txt，先校验 SHA256 哈希后再解压。
   - 将 openvpn-sync 安装到 ~/.local/bin/openvpn-sync（macOS/Linux 赋 chmod +x；Windows 放到 %USERPROFILE%\\.local\\bin\\openvpn-sync.exe），并执行 openvpn-sync version 验证。

3. 安全保存只读令牌（禁止写入 Git 或明文放进 JSON / TOML）：
   - 将上面的只读令牌写入 ~/.config/goairix-openvpn/mcp.token（macOS/Linux 目录权限 700、文件权限 600）。

4. 安装 vpn-ops 运维 Skill：
   - 将解压包内自带的 skills/vpn-ops/SKILL.md 安装到对应技能目录：
     - 通用 / Antigravity：~/.agents/skills/vpn-ops/SKILL.md
     - Codex：~/.codex/skills/vpn-ops/SKILL.md
     - WorkBuddy：~/.workbuddy/skills/vpn-ops/SKILL.md（如存在 ~/.codebuddy/skills 也同步复制）
     - Claude Code / Cursor：如存在 ~/.claude/skills 或 ~/.cursor/skills 也同步复制一份

5. 增量注册 MCP Server（保留现有配置，默认只读不加 -allow-write）：
   - command: ~/.local/bin/openvpn-sync（展开为绝对路径）
   - args: ["mcp", "-server", "${origin}", "-token-file", "~/.config/goairix-openvpn/mcp.token"]（均展开为绝对路径）
   - 按当前 AI 工具写入对应配置：
     - Antigravity：~/.gemini/antigravity/mcp_config.json（mcpServers["goairix-openvpn"]）
     - Codex：codex mcp add goairix-openvpn -- <abs_bin> mcp -server ${origin} -token-file <abs_token>（或在 ~/.codex/config.toml 追加 [mcp_servers.goairix-openvpn]）
     - WorkBuddy：~/.workbuddy/connectors/default/mcp.json（mcpServers["goairix-openvpn"]，CodeBuddy 为 ~/.codebuddy/mcp.json）
     - Cursor / Claude Desktop：~/.cursor/mcp.json 或 claude_desktop_config.json（mcpServers["goairix-openvpn"]）
     - Claude Code：claude mcp add goairix-openvpn -- <abs_bin> mcp -server ${origin} -token-file <abs_token>

6. 验收：
   - 发送一次 JSON-RPC initialize + tools/list 自检（确认返回 12 个只读工具且绝不回显令牌明文），并告知我是否需要重载 AI 客户端使 MCP 生效。`
}

export function ApiTokensTab() {
  const { token: antToken } = theme.useToken()
  const { request } = useSession()
  const { act, busy, error, clear } = useAction()
  const [items, setItems] = useState<APITokenRecord[]>([])
  const [createOpen, setCreateOpen] = useState(false)
  const [issued, setIssued] = useState<IssuedAPIToken>()
  const [copiedKey, setCopiedKey] = useState('')
  const [notice, setNotice] = useState('')
  const [form] = Form.useForm()

  const copyText = useCallback(async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text)
    } catch {
      const ta = document.createElement('textarea')
      ta.value = text
      ta.style.position = 'fixed'
      ta.style.opacity = '0'
      document.body.appendChild(ta)
      ta.select()
      document.execCommand('copy')
      document.body.removeChild(ta)
    }
    setCopiedKey(key)
    window.setTimeout(() => {
      setCopiedKey((prev) => (prev === key ? '' : prev))
    }, 2000)
  }, [])

  const codeBlockStyle: CSSProperties = {
    margin: 0,
    padding: '12px 14px',
    borderRadius: antToken.borderRadiusLG,
    border: `1px solid ${antToken.colorBorderSecondary}`,
    background: antToken.colorFillAlter,
    color: antToken.colorText,
    fontFamily: antToken.fontFamilyCode,
    fontSize: 12,
    lineHeight: 1.65,
    whiteSpace: 'pre-wrap',
    wordBreak: 'break-word',
    overflowY: 'auto',
  }

  const sectionHeaderStyle: CSSProperties = {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: 12,
    marginBottom: 8,
  }

  const load = useCallback(async () => {
    try {
      const list: APITokenRecord[] = await (await request('tokens')).json()
      setItems(Array.isArray(list) ? list : [])
    } catch {
      // Handled by user actions if needed.
    }
  }, [request])

  useEffect(() => {
    void load()
  }, [load])

  const createToken = (values: {
    Name: string
    Modules: string[]
    ExpiresInDays: number
    ReadOnly?: boolean
  }) =>
    void act(async () => {
      setNotice('')
      const res: IssuedAPIToken = await (
        await request('tokens', 'POST', {
          Name: values.Name,
          Modules: values.Modules,
          ExpiresInDays: values.ExpiresInDays || 0,
          ReadOnly: Boolean(values.ReadOnly),
        })
      ).json()
      setCreateOpen(false)
      form.resetFields()
      setIssued(res)
      await load()
    })

  const rotateToken = (id: string) =>
    void act(async () => {
      setNotice('')
      const res: IssuedAPIToken = await (
        await request(`tokens/${encodeURIComponent(id)}/rotate`, 'POST', {})
      ).json()
      setIssued(res)
      await load()
    })

  const revokeToken = (id: string) =>
    void act(async () => {
      setNotice('')
      await request(`tokens/${encodeURIComponent(id)}`, 'DELETE')
      setNotice('令牌已吊销')
      await load()
    })

  const downloadOpenAPI = () =>
    void act(async () => {
      const res = await request('openapi.json')
      await downloadFile(res, 'openapi.json')
      setNotice('已下载 OpenAPI 3.1.0 规范文件 openapi.json')
    })

  return (
    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
      <div className="settings-section-heading" style={{ marginBottom: 4 }}>
        <h2>Service Account API 令牌与 OpenAPI 3.1</h2>
        <p>
          供 CI/CD、工单/OA 审批系统或 IaC 脚本通过 <code>Authorization: Bearer gax_sa_...</code>{' '}
          调用平台 API（最小模块权限，永不授予超管）。审计日志独立记录操作人{' '}
          <code>sa:&lt;id&gt;</code>，明文仅在签发或轮换时展示一次。
        </p>
      </div>
      {error && <Alert type="error" showIcon title={error} />}
      {notice && <Alert type="success" showIcon title={notice} />}
      <Space wrap>
        <Button
          type="primary"
          onClick={() => {
            clear()
            form.setFieldsValue({
              Name: '',
              Modules: ['sessions', 'resources', 'audit', 'sites'],
              ExpiresInDays: 90,
              ReadOnly: true,
            })
            setCreateOpen(true)
          }}
        >
          签发 Service Account 令牌
        </Button>
        <Button onClick={downloadOpenAPI} loading={busy}>
          下载 OpenAPI 3.1 (openapi.json)
        </Button>
      </Space>

      <Table
        size="middle"
        rowKey="ID"
        pagination={false}
        scroll={{ x: 'max-content' }}
        dataSource={items}
        columns={[
          { title: '名称', dataIndex: 'Name' },
          {
            title: '前缀',
            dataIndex: 'TokenPrefix',
            render: (v: string) => <Typography.Text code>{v}…</Typography.Text>,
          },
          {
            title: '模块权限',
            dataIndex: 'Modules',
            render: (mods?: string[]) => (
              <Space size={4} wrap>
                {(mods || []).map((m) => (
                  <Tag color="blue" key={m}>
                    {m}
                  </Tag>
                ))}
              </Space>
            ),
          },
          {
            title: '模式',
            width: 84,
            render: (_, item) =>
              item.ReadOnly ? <Tag color="cyan">只读</Tag> : <Tag color="orange">读写</Tag>,
          },
          {
            title: '状态',
            width: 90,
            render: (_, item) => {
              if (item.RevokedAt) return <Tag color="default">已吊销</Tag>
              if (item.ExpiresAt && new Date(item.ExpiresAt).getTime() <= Date.now()) {
                return <Tag color="orange">已过期</Tag>
              }
              return <Tag color="green">有效</Tag>
            },
          },
          {
            title: '到期时间',
            dataIndex: 'ExpiresAt',
            render: (v?: string) => (v ? new Date(v).toLocaleDateString() : '永不过期'),
          },
          {
            title: '最近使用',
            render: (_, item) =>
              item.LastUsedAt ? (
                <Typography.Text type="secondary">
                  {new Date(item.LastUsedAt).toLocaleString()}
                  {item.LastUsedIP ? ` (${item.LastUsedIP})` : ''}
                </Typography.Text>
              ) : (
                '—'
              ),
          },
          {
            title: '操作',
            width: 140,
            render: (_, item) =>
              !item.RevokedAt ? (
                <Space size={4}>
                  <Popconfirm
                    title="轮换后旧令牌立即失效，确定轮换？"
                    onConfirm={() => rotateToken(item.ID)}
                  >
                    <Button type="link" size="small" disabled={busy}>
                      轮换
                    </Button>
                  </Popconfirm>
                  <Popconfirm
                    title="吊销后不可恢复，确定吊销？"
                    onConfirm={() => revokeToken(item.ID)}
                  >
                    <Button type="link" size="small" danger disabled={busy}>
                      吊销
                    </Button>
                  </Popconfirm>
                </Space>
              ) : (
                '—'
              ),
          },
        ]}
      />

      <Modal
        open={createOpen}
        title="签发 Service Account API 令牌"
        okText="立即签发"
        cancelText="取消"
        onCancel={() => setCreateOpen(false)}
        onOk={form.submit}
        confirmLoading={busy}
        destroyOnHidden
      >
        <Form form={form} layout="vertical" onFinish={createToken}>
          <Form.Item name="Name" label="令牌名称" rules={required}>
            <Input placeholder="例如：OA 自动审批 / Terraform CI" maxLength={64} />
          </Form.Item>
          <Form.Item
            name="Modules"
            label="允许访问的模块权限"
            rules={[{ required: true, type: 'array', min: 1, message: '至少选择一个模块' }]}
            extra="Service Account 令牌永远不具备超级管理员权限，无法升降级管理员或修改安全/备份策略。"
          >
            <Select mode="multiple" options={moduleOptions} placeholder="选择模块权限" />
          </Form.Item>
          <Form.Item
            name="ReadOnly"
            label="只读模式（推荐用于 AI 治理 / MCP / 监控巡检）"
            valuePropName="checked"
            extra="开启后该令牌仅允许调用 GET 只读查询及策略模拟 / 配置预览接口，服务端物理拦截所有新增、修改与删除操作。"
          >
            <Switch checkedChildren="只读" unCheckedChildren="读写" />
          </Form.Item>
          <Form.Item
            name="ExpiresInDays"
            label="有效期（天，0 表示永不过期，最大 365 天）"
            initialValue={90}
          >
            <InputNumber min={0} max={365} precision={0} style={{ width: '100%' }} />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        open={Boolean(issued)}
        title="请立即保存 API 令牌（仅展示一次）"
        footer={
          <Button
            type="primary"
            onClick={() => {
              setIssued(undefined)
              setCopiedKey('')
            }}
          >
            我已妥善保存
          </Button>
        }
        onCancel={() => {
          setIssued(undefined)
          setCopiedKey('')
        }}
        width={720}
        destroyOnHidden
      >
        {issued &&
          (() => {
            const curlCmd = `curl -H "Authorization: Bearer ${issued.Token}" ${window.location.origin}/api/openapi.json`
            const aiPrompt = buildAISetupPrompt(window.location.origin, issued.Token)
            const curlPanel = (
              <div>
                <div style={sectionHeaderStyle}>
                  <Typography.Text type="secondary">
                    使用 Bearer Token 调用 OpenAPI 或受权接口：
                  </Typography.Text>
                  <Button size="small" onClick={() => void copyText('curl', curlCmd)}>
                    {copiedKey === 'curl' ? '已复制 ✓' : '复制命令'}
                  </Button>
                </div>
                <pre style={{ ...codeBlockStyle, wordBreak: 'break-all' }}>{curlCmd}</pre>
              </div>
            )
            return (
              <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
                <Alert
                  type="warning"
                  showIcon
                  title="关闭此窗口后无法再次查看明文令牌；若遗失请使用「轮换」生成新密钥。"
                />
                <div>
                  <div style={sectionHeaderStyle}>
                    <Space size={8}>
                      <Typography.Text strong>明文令牌</Typography.Text>
                      {issued.Record.ReadOnly ? (
                        <Tag color="cyan">只读模式</Tag>
                      ) : (
                        <Tag color="orange">读写模式</Tag>
                      )}
                    </Space>
                    <Button size="small" onClick={() => void copyText('token', issued.Token)}>
                      {copiedKey === 'token' ? '已复制 ✓' : '复制令牌'}
                    </Button>
                  </div>
                  <pre
                    style={{
                      ...codeBlockStyle,
                      fontSize: 13,
                      fontWeight: 500,
                      wordBreak: 'break-all',
                    }}
                  >
                    {issued.Token}
                  </pre>
                </div>

                {issued.Record.ReadOnly ? (
                  <Tabs
                    defaultActiveKey="ai"
                    size="small"
                    items={[
                      {
                        key: 'ai',
                        label: '一键接入 AI 工具（推荐）',
                        children: (
                          <div>
                            <div style={sectionHeaderStyle}>
                              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                                复制整段发给 Antigravity / Codex / WorkBuddy / Claude Code /
                                Cursor，自动安装 openvpn-sync、MCP 与 vpn-ops Skill
                              </Typography.Text>
                              <Button
                                type="primary"
                                size="small"
                                onClick={() => void copyText('ai', aiPrompt)}
                              >
                                {copiedKey === 'ai' ? '已复制 ✓' : '一键复制提示词'}
                              </Button>
                            </div>
                            <pre style={{ ...codeBlockStyle, maxHeight: 240 }}>{aiPrompt}</pre>
                          </div>
                        ),
                      },
                      {
                        key: 'curl',
                        label: 'API 调用示例 (curl)',
                        children: curlPanel,
                      },
                    ]}
                  />
                ) : (
                  curlPanel
                )}
              </Space>
            )
          })()}
      </Modal>
    </Space>
  )
}
