import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Form, Select, Space, Spin, Switch } from 'antd'
import type { ExitNodeConfig } from '@/api/types'
import { useSession } from '@/auth/sessionContext'
import { useAdminData } from '@/layout/useAdminState'
import { useAction } from '@/shared/useAction'

export function ExitNodeTab() {
  const { request } = useSession()
  const { data, refresh: refreshAdmin } = useAdminData()
  const [form] = Form.useForm<ExitNodeConfig>()
  const { act, busy, error, notice } = useAction()
  const [loading, setLoading] = useState(true)

  const state = data?.Data
  const userOptions = (state?.Users || []).map((u) => ({
    value: u.ID,
    label:
      u.DisplayName && u.DisplayName !== u.Username
        ? `${u.DisplayName}（${u.Username}）`
        : u.Username,
  }))
  const deptOptions = Object.entries(state?.DepartmentNames || {}).map(([value, label]) => ({
    value,
    label,
  }))
  const groupOptions = Object.entries(state?.Groups || {}).map(([value, label]) => ({
    value,
    label,
  }))

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const cfg: ExitNodeConfig = await (await request('exit-node/config')).json()
      form.setFieldsValue({
        Enabled: Boolean(cfg.Enabled),
        AllowedUsers: cfg.AllowedUsers || [],
        AllowedDepartments: cfg.AllowedDepartments || [],
        AllowedGroups: cfg.AllowedGroups || [],
        EnableIPv6: Boolean(cfg.EnableIPv6),
      })
    } finally {
      setLoading(false)
    }
  }, [form, request])

  useEffect(() => {
    void load()
  }, [load])

  const onSave = (values: ExitNodeConfig) =>
    void act(async () => {
      await request('exit-node/config', 'PUT', {
        Enabled: Boolean(values.Enabled),
        AllowedUsers: values.AllowedUsers || [],
        AllowedDepartments: values.AllowedDepartments || [],
        AllowedGroups: values.AllowedGroups || [],
        EnableIPv6: Boolean(values.EnableIPv6),
      })
      await load()
      await refreshAdmin().catch(() => {})
    }, '受控出口节点（Exit Node）策略已保存并发布至网关。')

  return (
    <>
      <div className="settings-section-heading">
        <h2>受控出口节点（Exit Node / 固定公网出口）</h2>
        <p>
          按用户、部门或目录组白名单授予通过网关固定公网 IP 访问外部互联网（如 SaaS
          白名单接口）的权限。
        </p>
      </div>
      <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
        <Alert
          type="info"
          showIcon
          title="严格隔离私有内网（RFC 1918 / ULA 默认拒绝不绕过）"
          description="Exit Node 仅放行前往公网地址的转发与源 NAT 伪装，nftables 自动屏蔽 10.0.0.0/8、172.16.0.0/12、192.168.0.0/16、100.64.0.0/10、fc00::/7 等私网前缀。获得出口权限的用户仍无法访问未经授权的内网资源。"
        />
        {error && <Alert type="error" showIcon title={error} />}
        {notice && <Alert type="success" showIcon title={notice} />}
        <Spin spinning={loading}>
          <Form form={form} layout="vertical" onFinish={onSave}>
            <Form.Item name="Enabled" label="启用受控出口节点" valuePropName="checked">
              <Switch checkedChildren="已启用" unCheckedChildren="关闭" />
            </Form.Item>
            <Form.Item
              name="EnableIPv6"
              label="同时放行 IPv6 公网出口（双栈环境可选）"
              valuePropName="checked"
            >
              <Switch checkedChildren="开启" unCheckedChildren="仅 IPv4" />
            </Form.Item>
            <Form.Item name="AllowedUsers" label="允许使用出口节点的指定用户">
              <Select
                mode="multiple"
                allowClear
                showSearch={{ optionFilterProp: 'label' }}
                options={userOptions}
                placeholder="选择用户"
              />
            </Form.Item>
            <Form.Item name="AllowedDepartments" label="允许使用出口节点的部门（含下级部门）">
              <Select
                mode="multiple"
                allowClear
                showSearch={{ optionFilterProp: 'label' }}
                options={deptOptions}
                placeholder="选择部门"
              />
            </Form.Item>
            <Form.Item name="AllowedGroups" label="允许使用出口节点的目录组">
              <Select
                mode="multiple"
                allowClear
                showSearch={{ optionFilterProp: 'label' }}
                options={groupOptions}
                placeholder="选择目录组"
              />
            </Form.Item>
            <Button type="primary" htmlType="submit" loading={busy}>
              保存并发布至网关
            </Button>
          </Form>
        </Spin>
      </Space>
    </>
  )
}
