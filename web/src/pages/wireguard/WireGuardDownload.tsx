import { useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Input,
  Modal,
  Popconfirm,
  Space,
  Table,
  Tag,
  Typography,
} from 'antd'
import type { DeviceView, MyVPN } from '@/api/types'
import { Icon } from '@/components/ui'
import type { DeviceDownloadOptions } from '@/pages/connection/useConnectionActions'

export function WireGuardDownload({
  me,
  busy,
  cardClassName = 'portal-card',
  onDownload,
  onShowQR,
  onRevokeDevice,
  onRevokeAll,
}: {
  me: MyVPN
  busy: boolean
  cardClassName?: string
  onDownload: (opts?: DeviceDownloadOptions) => void
  onShowQR?: (opts?: DeviceDownloadOptions) => void
  onRevokeDevice: (deviceId: string) => void
  onRevokeAll: () => void
}) {
  const wg = me.WireGuard
  const [includeDNS, setIncludeDNS] = useState(false)
  const [addOpen, setAddOpen] = useState(false)
  const [deviceName, setDeviceName] = useState('')

  if (!wg?.Configured && !wg?.CredentialState) return null
  const devices = (me.Devices || []).filter((d) => d.Protocol === 'wireguard')
  const maxDevices = me.MaxDevicesPerProtocol || 3
  const disabled = !wg.Configured || !me.Resources?.length
  const canAdd = !disabled && devices.length < maxDevices
  const showSplitDNS = Boolean(wg.SplitDNSConfigured && wg.CanIncludeDNS)

  function handleCreate() {
    if (busy) return
    const trimmed = deviceName.trim()
    if (!trimmed) return
    setAddOpen(false)
    setDeviceName('')
    onDownload({
      name: trimmed,
      includeDNS: showSplitDNS && includeDNS,
    })
  }

  return (
    <Card
      className={cardClassName}
      title={
        cardClassName === 'connection-card' ? (
          <Space>
            <span className="connection-icon">
              <Icon name="shield" />
            </span>
            WireGuard 家庭与多端连接
          </Space>
        ) : (
          'WireGuard 家庭与多端连接'
        )
      }
      extra={
        <Typography.Text type="secondary">
          已签发 {devices.length} / {maxDevices} 台
        </Typography.Text>
      }
    >
      <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
        <Typography.Text strong>公司 OpenVPN Connect 保持连接</Typography.Text>
        <Typography.Text type="secondary">
          WireGuard 客户端独立运行，仅路由已授权的 IPv4 资源，默认不接管默认网关或全局
          DNS；每台设备拥有独立密钥对与隧道 IP，可单独吊销。
        </Typography.Text>
        <Space wrap>
          <Button
            href="https://www.wireguard.com/install/"
            target="_blank"
            rel="noopener noreferrer"
          >
            下载 WireGuard 客户端
          </Button>
          <Button
            type={devices.length > 0 ? 'primary' : 'default'}
            disabled={!canAdd || busy}
            onClick={() => {
              setDeviceName('')
              setAddOpen(true)
            }}
          >
            添加 WireGuard 设备
          </Button>
          {devices.length > 0 && (
            <Popconfirm
              title="吊销全部 WireGuard 凭证？"
              description="当前账号下所有 WireGuard 设备都将失效；OpenVPN 凭证不受影响。"
              onConfirm={onRevokeAll}
            >
              <Button danger disabled={busy}>
                全部吊销
              </Button>
            </Popconfirm>
          )}
        </Space>

        {!wg.Configured ? (
          <Alert type="info" showIcon title="WireGuard 尚未启用" />
        ) : !me.Resources?.length ? (
          <Alert type="info" showIcon title="尚未获得资源授权" />
        ) : null}

        {(wg.RoutesNeedUpdate || devices.some((d) => d.RoutesNeedUpdate)) && (
          <Alert
            type="warning"
            showIcon
            title="资源范围已扩大，请重新下载或扫码导入对应 WireGuard 设备配置。"
          />
        )}

        {showSplitDNS && (
          <Alert
            type="info"
            showIcon
            title={
              <Checkbox
                checked={includeDNS}
                disabled={disabled || busy}
                onChange={(e) => setIncludeDNS(e.target.checked)}
              >
                下载 / 扫码时包含内网 Split DNS（后缀：{(wg.SplitDNSDomains || []).join('、')}）
              </Checkbox>
            }
            description="仅 macOS / iOS 官方 WireGuard 客户端支持原生按域分流；Windows、Android 及 Linux resolvconf 开启后可能接管全局 DNS，请按需谨慎勾选（默认关闭）。"
          />
        )}

        {devices.length === 0 ? (
          <Space wrap>
            <Button
              type="primary"
              loading={busy}
              disabled={disabled}
              onClick={() => onDownload({ includeDNS: showSplitDNS && includeDNS })}
            >
              下载默认 WireGuard 配置
            </Button>
            {onShowQR && (
              <Button
                loading={busy}
                disabled={disabled}
                onClick={() => onShowQR({ includeDNS: showSplitDNS && includeDNS })}
              >
                扫码导入（手机端）
              </Button>
            )}
          </Space>
        ) : (
          <Table<DeviceView>
            rowKey="ID"
            size="small"
            pagination={false}
            scroll={{ x: 640 }}
            dataSource={devices}
            columns={[
              {
                title: '设备名称',
                dataIndex: 'Name',
                render: (name: string) => <strong>{name || '默认设备'}</strong>,
              },
              {
                title: '隧道 IPv4',
                dataIndex: 'TunnelIP',
                render: (ip: string) => <Typography.Text code>{ip || '—'}</Typography.Text>,
              },
              {
                title: '状态',
                render: (_, d) => (
                  <Space size={4} wrap>
                    <Tag color={d.Status === '有效' ? 'success' : 'warning'}>{d.Status}</Tag>
                    {d.RoutesNeedUpdate && <Tag color="orange">需更新路由</Tag>}
                  </Space>
                ),
              },
              {
                title: '操作',
                width: 240,
                render: (_, d) => (
                  <Space size="small">
                    <Button
                      type="link"
                      size="small"
                      disabled={disabled || busy}
                      onClick={() =>
                        onDownload({ deviceId: d.ID, includeDNS: showSplitDNS && includeDNS })
                      }
                    >
                      下载配置
                    </Button>
                    {onShowQR && (
                      <Button
                        type="link"
                        size="small"
                        disabled={disabled || busy}
                        onClick={() =>
                          onShowQR({ deviceId: d.ID, includeDNS: showSplitDNS && includeDNS })
                        }
                      >
                        扫码
                      </Button>
                    )}
                    <Popconfirm
                      title={`吊销设备「${d.Name || '默认设备'}」？`}
                      description="仅吊销该 WireGuard 设备密钥，其他设备与 OpenVPN 不受影响。"
                      onConfirm={() => onRevokeDevice(d.ID)}
                    >
                      <Button type="link" size="small" danger disabled={busy}>
                        吊销
                      </Button>
                    </Popconfirm>
                  </Space>
                ),
              },
            ]}
          />
        )}
      </Space>

      <Modal
        title="添加 WireGuard 新设备"
        open={addOpen}
        onCancel={() => setAddOpen(false)}
        footer={
          <Space>
            <Button onClick={() => setAddOpen(false)}>取消</Button>
            {onShowQR && (
              <Button
                disabled={!deviceName.trim() || busy}
                onClick={() => {
                  const trimmed = deviceName.trim()
                  if (!trimmed) return
                  setAddOpen(false)
                  setDeviceName('')
                  onShowQR({ name: trimmed, includeDNS: showSplitDNS && includeDNS })
                }}
              >
                生成并扫码导入
              </Button>
            )}
            <Button type="primary" disabled={!deviceName.trim() || busy} onClick={handleCreate}>
              生成并下载 .conf
            </Button>
          </Space>
        }
      >
        <Space orientation="vertical" size="small" style={{ width: '100%' }}>
          <Typography.Text type="secondary">
            为新终端设置便于识别的名称（例如 iPhone、家里 Mac），保存后将生成该设备独立的密钥对与
            WireGuard 隧道地址。
          </Typography.Text>
          <Input
            maxLength={40}
            placeholder="例如：iPhone 16"
            value={deviceName}
            onChange={(e) => setDeviceName(e.target.value)}
            onPressEnter={handleCreate}
          />
        </Space>
      </Modal>
    </Card>
  )
}
