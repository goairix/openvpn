import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Divider,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
} from 'antd'
import type { BackupConfigView, BackupRecord } from '@/api/types'
import { useSession } from '@/auth/sessionContext'
import { bytes } from '@/components/ui'
import { useAction } from '@/shared/useAction'

type BackupFormValues = {
  Enabled: boolean
  Schedule: 'off' | 'daily' | 'weekly'
  LocalDir: string
  RetentionCount: number
  IncludeGatewayPKI: boolean
  Passphrase?: string
  ClearPassphrase?: boolean
  S3Enabled: boolean
  S3Endpoint: string
  S3Region: string
  S3Bucket: string
  S3Prefix: string
  S3AccessKeyID: string
  S3Secret?: string
  ClearS3Secret?: boolean
  S3PathStyle: boolean
}

export function BackupsTab({ refreshKey = 0 }: { refreshKey?: number }) {
  const { request } = useSession()
  const { act, busy, error } = useAction()
  const [loading, setLoading] = useState(false)
  const [notice, setNotice] = useState('')
  const [cfgView, setCfgView] = useState<BackupConfigView>()
  const [records, setRecords] = useState<BackupRecord[]>([])
  const [runOpen, setRunOpen] = useState(false)
  const [oneTimePass, setOneTimePass] = useState('')
  const [form] = Form.useForm<BackupFormValues>()

  const fetchBackups = useCallback(async () => {
    setLoading(true)
    try {
      const [cfg, list]: [BackupConfigView, BackupRecord[]] = await Promise.all([
        request('backups/config').then((r) => r.json()),
        request('backups').then((r) => r.json()),
      ])
      setCfgView(cfg)
      setRecords(Array.isArray(list) ? list : [])
      form.setFieldsValue({
        Enabled: cfg.Enabled,
        Schedule: cfg.Schedule || 'off',
        LocalDir: cfg.LocalDir || '',
        RetentionCount: cfg.RetentionCount || 7,
        IncludeGatewayPKI: cfg.IncludeGatewayPKI,
        Passphrase: '',
        ClearPassphrase: false,
        S3Enabled: cfg.S3Enabled,
        S3Endpoint: cfg.S3Endpoint || '',
        S3Region: cfg.S3Region || '',
        S3Bucket: cfg.S3Bucket || '',
        S3Prefix: cfg.S3Prefix || '',
        S3AccessKeyID: cfg.S3AccessKeyID || '',
        S3Secret: '',
        ClearS3Secret: false,
        S3PathStyle: cfg.S3PathStyle,
      })
    } finally {
      setLoading(false)
    }
  }, [form, request])

  const load = useCallback(() => void act(fetchBackups), [act, fetchBackups])

  useEffect(() => {
    load()
  }, [load, refreshKey])

  const saveConfig = (values: BackupFormValues) =>
    void act(async () => {
      setNotice('')
      await request('backups/config', 'PUT', values)
      await fetchBackups()
      setNotice('加密备份策略已保存')
    })

  const runBackupNow = () =>
    void act(async () => {
      setNotice('')
      const recs: BackupRecord[] = await (
        await request('backups', 'POST', oneTimePass ? { Passphrase: oneTimePass } : {})
      ).json()
      setRunOpen(false)
      setOneTimePass('')
      const okCount = recs.filter((r) => r.Status === 'completed').length
      await fetchBackups()
      setNotice(`备份执行完成：成功 ${okCount}/${recs.length} 个目标`)
    })

  const downloadArchive = (rec: BackupRecord) =>
    void act(async () => {
      const resp = await request('backups/' + encodeURIComponent(rec.ID) + '/download')
      const blob = await resp.blob()
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = rec.Location.split('/').pop() || `${rec.ID}.ovpnbackup`
      a.click()
      URL.revokeObjectURL(url)
    })

  return (
    <div className="page-stack">
      {error && <Alert type="error" showIcon title={error} />}
      {notice && (
        <Alert type="success" showIcon closable onClose={() => setNotice('')} title={notice} />
      )}
      <Alert
        type="info"
        showIcon
        title="端到端加密备份与离线灾难恢复说明"
        description={
          <div>
            归档文件使用独立恢复口令经 <strong>Argon2id + AES-256-GCM</strong> 加密并附带逐文件
            SHA-256 清单（不绑定原宿主机加密密钥）。离线校验与恢复命令：
            <div style={{ marginTop: 6 }}>
              <Typography.Text code copyable>
                openvpn-admin restore -archive backup.ovpnbackup -passphrase-file pass.txt
                -verify-only
              </Typography.Text>
            </div>
          </div>
        }
      />

      <Card
        title="备份策略与异地 S3（兼容 MinIO / R2 / OSS）配置"
        extra={
          <Button type="primary" onClick={() => setRunOpen(true)} disabled={busy}>
            立即执行加密备份
          </Button>
        }
      >
        <Form form={form} layout="vertical" onFinish={saveConfig}>
          <div className="settings-grid">
            <Form.Item name="Enabled" label="启用定时自动备份" valuePropName="checked">
              <Switch checkedChildren="开启" unCheckedChildren="关闭" />
            </Form.Item>
            <Form.Item name="Schedule" label="备份周期">
              <Select
                options={[
                  { value: 'off', label: '关闭定时（仅手动）' },
                  { value: 'daily', label: '每日一次 (daily)' },
                  { value: 'weekly', label: '每周一次 (weekly)' },
                ]}
              />
            </Form.Item>
            <Form.Item name="LocalDir" label="本地备份目录（留空且未开 S3 时使用临时目录）">
              <Input placeholder="/var/backups/openvpn-management" />
            </Form.Item>
            <Form.Item name="RetentionCount" label="本地保留最新份数（1–90）">
              <InputNumber min={1} max={90} precision={0} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item
              name="IncludeGatewayPKI"
              label="同时打包本机网关 PKI / WireGuard 密钥"
              valuePropName="checked"
            >
              <Switch checkedChildren="包含" unCheckedChildren="仅数据库" />
            </Form.Item>
            <Form.Item
              name="Passphrase"
              label="默认加密恢复口令（至少 12 位，留空保持原值）"
              extra={cfgView?.HasPassphrase ? '已加密保存默认恢复口令' : '开启定时备份时必填'}
            >
              <Input.Password autoComplete="new-password" placeholder="至少 12 位高强度口令" />
            </Form.Item>
          </div>
          {cfgView?.HasPassphrase && (
            <Form.Item name="ClearPassphrase" valuePropName="checked">
              <Checkbox>清除已保存的默认恢复口令</Checkbox>
            </Form.Item>
          )}

          <Divider plain>S3 兼容对象存储异地归档（纯 Go AWS SigV4）</Divider>
          <div className="settings-grid">
            <Form.Item name="S3Enabled" label="启用 S3 异地上传" valuePropName="checked">
              <Switch checkedChildren="开启" unCheckedChildren="关闭" />
            </Form.Item>
            <Form.Item
              name="S3PathStyle"
              label="Path-Style 地址风格（MinIO 建议开启）"
              valuePropName="checked"
            >
              <Switch />
            </Form.Item>
            <Form.Item name="S3Endpoint" label="S3 Endpoint URL">
              <Input placeholder="https://s3.ap-east-1.amazonaws.com" />
            </Form.Item>
            <Form.Item name="S3Region" label="Region">
              <Input placeholder="ap-east-1" />
            </Form.Item>
            <Form.Item name="S3Bucket" label="Bucket 名称">
              <Input placeholder="corp-vpn-dr" />
            </Form.Item>
            <Form.Item name="S3Prefix" label="对象前缀（可选）">
              <Input placeholder="openvpn/prod" />
            </Form.Item>
            <Form.Item name="S3AccessKeyID" label="Access Key ID">
              <Input />
            </Form.Item>
            <Form.Item
              name="S3Secret"
              label="Secret Access Key（留空保持原值）"
              extra={cfgView?.HasS3Secret ? '已加密保存 S3 Secret' : ''}
            >
              <Input.Password autoComplete="new-password" />
            </Form.Item>
          </div>
          {cfgView?.HasS3Secret && (
            <Form.Item name="ClearS3Secret" valuePropName="checked">
              <Checkbox>清除已保存的 S3 Secret</Checkbox>
            </Form.Item>
          )}
          <Button type="primary" htmlType="submit" loading={busy}>
            保存备份配置
          </Button>
        </Form>
      </Card>

      <Card
        className="table-card"
        title="加密备份历史记录"
        extra={
          <Button onClick={load} loading={loading || busy}>
            刷新
          </Button>
        }
      >
        <Table<BackupRecord>
          size="middle"
          rowKey="ID"
          loading={loading}
          pagination={{ pageSize: 15 }}
          scroll={{ x: 'max-content' }}
          dataSource={records}
          columns={[
            {
              title: '时间',
              dataIndex: 'CreatedAt',
              width: 170,
              render: (v: string) => (v ? new Date(v).toLocaleString() : '—'),
            },
            {
              title: '类型 / 目标',
              render: (_, r) => (
                <Space size={4}>
                  <Tag>{r.Kind === 'scheduled' ? '定时' : '手动'}</Tag>
                  <Tag color={r.Target === 's3' ? 'purple' : 'blue'}>{r.Target}</Tag>
                </Space>
              ),
            },
            {
              title: '归档位置与校验',
              render: (_, r) => (
                <div>
                  <Typography.Text code>{r.Location}</Typography.Text>
                  <div>
                    <Typography.Text type="secondary">
                      策略 v{r.PolicyVersion} · {bytes(r.SizeBytes)} · SHA-256:{' '}
                      {r.SHA256 ? r.SHA256.slice(0, 16) + '...' : '—'}
                    </Typography.Text>
                  </div>
                  {r.Error && <Typography.Text type="danger">{r.Error}</Typography.Text>}
                </div>
              ),
            },
            {
              title: '状态',
              dataIndex: 'Status',
              width: 90,
              render: (v: string) => (
                <Tag color={v === 'completed' ? 'green' : 'red'}>
                  {v === 'completed' ? '成功' : '失败'}
                </Tag>
              ),
            },
            {
              title: '操作',
              width: 150,
              render: (_, r) => (
                <Space size={4}>
                  {r.Target === 'local' && r.Status === 'completed' && (
                    <Button
                      type="link"
                      size="small"
                      onClick={() => downloadArchive(r)}
                      disabled={busy}
                    >
                      下载
                    </Button>
                  )}
                  <Popconfirm
                    title="删除此备份记录及本地文件？"
                    onConfirm={() =>
                      void act(async () => {
                        setNotice('')
                        await request('backups/' + encodeURIComponent(r.ID), 'DELETE')
                        await fetchBackups()
                        setNotice('已删除备份记录')
                      })
                    }
                  >
                    <Button type="link" size="small" danger disabled={busy}>
                      删除
                    </Button>
                  </Popconfirm>
                </Space>
              ),
            },
          ]}
        />
      </Card>

      <Modal
        open={runOpen}
        title="立即执行加密备份"
        okText="开始备份"
        cancelText="取消"
        onCancel={() => setRunOpen(false)}
        onOk={runBackupNow}
        confirmLoading={busy}
      >
        <Space orientation="vertical" style={{ width: '100%' }}>
          <Alert
            type="info"
            showIcon
            title={
              cfgView?.HasPassphrase
                ? '留空将使用已保存的默认恢复口令；也可临时指定本次备份专用口令（至少 12 位）。'
                : '尚未保存默认口令，请输入本次加密备份的恢复口令（至少 12 位，请务必牢记）。'
            }
          />
          <Input.Password
            placeholder="临时恢复口令（至少 12 位，已保存默认口令可留空）"
            value={oneTimePass}
            onChange={(e) => setOneTimePass(e.target.value)}
          />
        </Space>
      </Modal>
    </div>
  )
}
