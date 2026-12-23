import { useMemo, useState } from 'react'
import { Alert, Button, Modal, QRCode, Space, Typography } from 'antd'

const MAX_QR_BYTES = 2900

function downloadTextAsFile(content: string, filename: string) {
  const url = URL.createObjectURL(new Blob([content], { type: 'text/plain;charset=utf-8' }))
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.append(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function WireGuardQRModal({
  open,
  config,
  onClose,
}: {
  open: boolean
  config: string
  onClose: () => void
}) {
  const [copied, setCopied] = useState(false)
  const [copyError, setCopyError] = useState('')

  const byteLength = useMemo(() => new TextEncoder().encode(config).length, [config])
  const tooLarge = byteLength > MAX_QR_BYTES

  const handleClose = () => {
    setCopied(false)
    setCopyError('')
    onClose()
  }

  const handleCopy = async () => {
    setCopyError('')
    try {
      await navigator.clipboard.writeText(config)
      setCopied(true)
    } catch {
      setCopyError('无法自动写入剪贴板，请直接下载 .conf 文件导入。')
    }
  }

  return (
    <Modal
      open={open}
      title="扫码导入 WireGuard 配置"
      onCancel={handleClose}
      footer={
        <Space wrap>
          <Button onClick={() => void handleCopy()} disabled={!config}>
            {copied ? '已复制配置' : '复制配置'}
          </Button>
          <Button
            type="primary"
            disabled={!config}
            onClick={() => downloadTextAsFile(config, 'home.conf')}
          >
            下载 .conf
          </Button>
          <Button onClick={handleClose}>关闭</Button>
        </Space>
      }
      destroyOnHidden
    >
      <Space orientation="vertical" size="middle" style={{ width: '100%', alignItems: 'center' }}>
        <Alert
          type="warning"
          showIcon
          style={{ width: '100%' }}
          title="二维码包含个人 WireGuard 私钥，请勿截图或分享给他人；关闭窗口后将立即从内存清除。"
        />
        {copyError && <Alert type="error" showIcon style={{ width: '100%' }} title={copyError} />}
        {tooLarge ? (
          <Alert
            type="info"
            showIcon
            style={{ width: '100%' }}
            title="已授权路由条目较多，配置内容超出二维码容量上限，请点击下方「下载 .conf」后导入客户端。"
          />
        ) : (
          config && <QRCode value={config} errorLevel="L" size={280} />
        )}
        <Typography.Text type="secondary">
          打开手机端 WireGuard App → 点击右上角「+」→ 选择「从二维码扫描」即可完成导入。
        </Typography.Text>
      </Space>
    </Modal>
  )
}
