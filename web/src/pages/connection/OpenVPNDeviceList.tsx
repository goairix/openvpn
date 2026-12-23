import { useState } from 'react'
import { Alert, Button, Input, Modal, Popconfirm, Space, Table, Tag, Typography } from 'antd'
import type { DeviceView, MyVPN } from '@/api/types'
import { Icon } from '@/components/ui'
import type { DeviceDownloadOptions } from '@/pages/connection/useConnectionActions'

export function OpenVPNDeviceList({
  me,
  busy,
  onDownload,
  onRevokeDevice,
}: {
  me: MyVPN
  busy: boolean
  onDownload: (opts?: DeviceDownloadOptions) => void
  onRevokeDevice: (deviceId: string) => void
}) {
  const [addOpen, setAddOpen] = useState(false)
  const [deviceName, setDeviceName] = useState('')
  const devices = (me.Devices || []).filter((d) => d.Protocol === 'openvpn')
  const maxDevices = me.MaxDevicesPerProtocol || 3
  const disabled = !me.VPNConfigured || !me.Resources?.length
  const canAdd = !disabled && devices.length < maxDevices

  function handleCreate() {
    if (busy) return
    const trimmed = deviceName.trim()
    if (!trimmed) return
    setAddOpen(false)
    setDeviceName('')
    onDownload({ name: trimmed })
  }

  return (
    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
      <Space wrap style={{ width: '100%', justifyContent: 'space-between' }}>
        <Typography.Text type="secondary">
          已签发 OpenVPN 设备：{devices.length} / {maxDevices} 台（每台设备拥有独立证书与固定隧道
          IP，可单独吊销）
        </Typography.Text>
        <Space wrap>
          {devices.length === 0 ? (
            <Button
              type="primary"
              icon={<Icon name="download" />}
              loading={busy}
              disabled={disabled}
              onClick={() => onDownload()}
            >
              下载我的 .ovpn
            </Button>
          ) : null}
          <Button
            type={devices.length > 0 ? 'primary' : 'default'}
            disabled={!canAdd || busy}
            onClick={() => {
              setDeviceName('')
              setAddOpen(true)
            }}
          >
            添加新设备
          </Button>
        </Space>
      </Space>

      {devices.some((d) => d.ExpiringSoon) && (
        <Alert
          type="warning"
          showIcon
          title="存在即将到期的 OpenVPN 设备证书，请点击对应设备的「下载配置」重新下载并导入（下载时将自动续签新证书）。"
        />
      )}

      {devices.length > 0 && (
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
                  {d.ExpiringSoon && <Tag color="orange">即将到期</Tag>}
                </Space>
              ),
            },
            {
              title: '证书有效期',
              render: (_, d) =>
                d.CertExpiresAt ? new Date(d.CertExpiresAt).toLocaleDateString() : '—',
            },
            {
              title: '操作',
              width: 170,
              render: (_, d) => (
                <Space size="small">
                  <Button
                    type="link"
                    size="small"
                    disabled={disabled || busy}
                    onClick={() => onDownload({ deviceId: d.ID })}
                  >
                    下载配置
                  </Button>
                  <Popconfirm
                    title={`吊销设备「${d.Name || '默认设备'}」？`}
                    description="该设备的 OpenVPN 证书将被立即吊销并阻断连接，其他设备不受影响。"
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

      <Modal
        title="添加 OpenVPN 新设备"
        open={addOpen}
        onCancel={() => setAddOpen(false)}
        onOk={handleCreate}
        okText="生成并下载 .ovpn"
        okButtonProps={{ disabled: !deviceName.trim() || busy }}
      >
        <Space orientation="vertical" size="small" style={{ width: '100%' }}>
          <Typography.Text type="secondary">
            为新终端设置便于识别的名称（例如 MacBook Pro、办公台式机），保存后将直接下载该设备专属的
            .ovpn 配置文件。
          </Typography.Text>
          <Input
            maxLength={40}
            placeholder="例如：MacBook Pro"
            value={deviceName}
            onChange={(e) => setDeviceName(e.target.value)}
            onPressEnter={handleCreate}
          />
        </Space>
      </Modal>
    </Space>
  )
}
