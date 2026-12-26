import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Card, Form, Input, Modal, QRCode, Space, Spin, Tag, Typography } from 'antd'
import type { ApiRequest } from '@/api/client'
import { required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'

type MFAStatus = {
  Enabled: boolean
  RecoveryCodesRemaining: number
  EncryptionConfigured: boolean
  RequiredByPolicy: boolean
}

type SetupPayload = {
  Secret: string
  OTPAuthURI: string
}

function RecoveryCodesBox({ codes, onDone }: { codes: string[]; onDone?: () => void }) {
  const [copied, setCopied] = useState(false)
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(codes.join('\n'))
      setCopied(true)
    } catch {
      setCopied(false)
    }
  }
  return (
    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
      <Alert
        type="warning"
        showIcon
        title="请立即妥善保存以下一次性恢复码（仅展示这一次）"
        description="当手机丢失或无法获取动态验证码时，每个恢复码可替代一次 2FA 登录验证，用后即焚。"
      />
      <Card size="small">
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(2, minmax(0, 1fr))',
            gap: 8,
            fontFamily: 'monospace',
          }}
        >
          {codes.map((code) => (
            <Typography.Text code key={code}>
              {code}
            </Typography.Text>
          ))}
        </div>
      </Card>
      <Space>
        <Button onClick={() => void copy()}>{copied ? '已复制全部恢复码' : '复制恢复码'}</Button>
        {onDone && (
          <Button type="primary" onClick={onDone}>
            我已妥善保存，继续
          </Button>
        )}
      </Space>
    </Space>
  )
}

export function MFASettingsModal({
  open,
  request,
  onClose,
  onChanged,
}: {
  open: boolean
  request: ApiRequest
  onClose: () => void
  onChanged?: () => void
}) {
  const [status, setStatus] = useState<MFAStatus>()
  const [setup, setSetup] = useState<SetupPayload>()
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>()
  const [mode, setMode] = useState<'idle' | 'setup' | 'disable' | 'rotate'>('idle')
  const [loadError, setLoadError] = useState('')
  const [form] = Form.useForm<{ Code: string }>()
  const { act, busy, error, clear } = useAction()

  const load = useCallback(
    async (signal?: AbortSignal) => {
      setLoadError('')
      try {
        const data: MFAStatus = await (
          await request('me/mfa', 'GET', undefined, undefined, signal)
        ).json()
        if (!signal?.aborted) setStatus(data)
      } catch (failure) {
        if (signal?.aborted) return
        setLoadError(failure instanceof Error ? failure.message : '加载 2FA 状态失败')
      }
    },
    [request],
  )

  const switchMode = useCallback(
    (next: 'idle' | 'setup' | 'disable' | 'rotate') => {
      setSetup(undefined)
      form.resetFields()
      clear()
      setMode(next)
    },
    [clear, form],
  )

  useEffect(() => {
    setSetup(undefined)
    setRecoveryCodes(undefined)
    setMode('idle')
    setLoadError('')
    form.resetFields()
    clear()
    if (!open) return
    const controller = new AbortController()
    void load(controller.signal)
    return () => controller.abort()
  }, [open, load, clear, form])

  const startSetup = () =>
    void act(async () => {
      const next: SetupPayload = await (await request('me/mfa/setup', 'POST')).json()
      setSetup(next)
      setMode('setup')
      form.resetFields()
    })

  const confirmSetup = (values: { Code: string }) =>
    void act(async () => {
      const next: { RecoveryCodes: string[] } = await (
        await request('me/mfa/confirm', 'POST', { Code: values.Code })
      ).json()
      setRecoveryCodes(next.RecoveryCodes)
      setSetup(undefined)
      setMode('idle')
      await load()
      onChanged?.()
    })

  const disableMFA = (values: { Code: string }) =>
    void act(async () => {
      await request('me/mfa/disable', 'POST', { Code: values.Code })
      setMode('idle')
      form.resetFields()
      await load()
      onChanged?.()
    })

  const rotateRecovery = (values: { Code: string }) =>
    void act(async () => {
      const next: { RecoveryCodes: string[] } = await (
        await request('me/mfa/recovery-codes', 'POST', { Code: values.Code })
      ).json()
      setRecoveryCodes(next.RecoveryCodes)
      setMode('idle')
      form.resetFields()
      await load()
    })

  return (
    <Modal
      open={open}
      title="两步验证（TOTP 2FA）"
      onCancel={onClose}
      footer={<Button onClick={onClose}>关闭</Button>}
      destroyOnHidden
      width={520}
    >
      <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
        {(error || loadError) && <Alert type="error" showIcon title={error || loadError} />}
        {!status ? (
          loadError ? (
            <Button onClick={() => void load()}>重试</Button>
          ) : (
            <div className="loading-panel">
              <Spin />
            </div>
          )
        ) : recoveryCodes ? (
          <RecoveryCodesBox codes={recoveryCodes} onDone={() => setRecoveryCodes(undefined)} />
        ) : (
          <>
            <Space>
              <Typography.Text strong>当前状态：</Typography.Text>
              <Tag color={status.Enabled ? 'green' : 'default'}>
                {status.Enabled ? '已启用' : '未启用'}
              </Tag>
              {status.Enabled && (
                <Typography.Text type="secondary">
                  剩余一次性恢复码：{status.RecoveryCodesRemaining} 个
                </Typography.Text>
              )}
            </Space>

            {!status.EncryptionConfigured && !status.Enabled && (
              <Alert
                type="warning"
                showIcon
                title="服务端未配置静态加密主密钥（-encryption-key-file），暂不可启用 2FA。"
              />
            )}

            {mode === 'idle' && !status.Enabled && (
              <Button
                type="primary"
                loading={busy}
                disabled={!status.EncryptionConfigured}
                onClick={startSetup}
              >
                绑定验证器 App
              </Button>
            )}

            {mode === 'setup' && setup && (
              <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
                <Typography.Text type="secondary">
                  使用 Google Authenticator、1Password、飞书验证器等扫码绑定，或手动输入密钥：
                </Typography.Text>
                <div style={{ display: 'flex', justifyContent: 'center' }}>
                  <QRCode value={setup.OTPAuthURI} size={220} />
                </div>
                <Typography.Text copyable code>
                  {setup.Secret}
                </Typography.Text>
                <Form form={form} layout="vertical" onFinish={confirmSetup}>
                  <Form.Item name="Code" label="输入验证器显示的 6 位动态验证码" rules={required}>
                    <Input maxLength={6} placeholder="例如 123456" autoComplete="one-time-code" />
                  </Form.Item>
                  <Space>
                    <Button type="primary" htmlType="submit" loading={busy}>
                      确认并启用 2FA
                    </Button>
                    <Button onClick={() => switchMode('idle')}>取消</Button>
                  </Space>
                </Form>
              </Space>
            )}

            {mode === 'idle' && status.Enabled && (
              <Space wrap>
                <Button onClick={() => switchMode('rotate')} disabled={busy}>
                  重新生成恢复码
                </Button>
                {status.RequiredByPolicy ? (
                  <Typography.Text type="secondary">
                    系统已开启「强制管理员 2FA」，无法自行关闭。
                  </Typography.Text>
                ) : (
                  <Button danger onClick={() => switchMode('disable')} disabled={busy}>
                    关闭 2FA
                  </Button>
                )}
              </Space>
            )}

            {mode === 'rotate' && (
              <Form form={form} layout="vertical" onFinish={rotateRecovery}>
                <Form.Item name="Code" label="请输入 6 位动态验证码确认重置恢复码" rules={required}>
                  <Input maxLength={6} autoComplete="one-time-code" />
                </Form.Item>
                <Space>
                  <Button type="primary" htmlType="submit" loading={busy}>
                    重新生成 8 组恢复码
                  </Button>
                  <Button onClick={() => switchMode('idle')}>取消</Button>
                </Space>
              </Form>
            )}

            {mode === 'disable' && (
              <Form form={form} layout="vertical" onFinish={disableMFA}>
                <Form.Item
                  name="Code"
                  label="请输入 6 位动态验证码或恢复码确认关闭"
                  rules={required}
                >
                  <Input autoComplete="one-time-code" />
                </Form.Item>
                <Space>
                  <Button danger type="primary" htmlType="submit" loading={busy}>
                    确认关闭 2FA
                  </Button>
                  <Button onClick={() => switchMode('idle')}>取消</Button>
                </Space>
              </Form>
            )}
          </>
        )}
      </Space>
    </Modal>
  )
}

export function ForceMFASetupCard({
  username,
  request,
  onCompleted,
  onLogout,
  logoutBusy,
  logoutError,
}: {
  username?: string
  request: ApiRequest
  onCompleted: () => void
  onLogout: () => void
  logoutBusy?: boolean
  logoutError?: string
}) {
  const [setup, setSetup] = useState<SetupPayload>()
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>()
  const [form] = Form.useForm<{ Code: string }>()
  const { act, busy, error } = useAction()

  const start = () =>
    void act(async () => {
      const next: SetupPayload = await (await request('me/mfa/setup', 'POST')).json()
      setSetup(next)
      form.resetFields()
    })

  const confirm = (values: { Code: string }) =>
    void act(async () => {
      const next: { RecoveryCodes: string[] } = await (
        await request('me/mfa/confirm', 'POST', { Code: values.Code })
      ).json()
      setRecoveryCodes(next.RecoveryCodes)
      setSetup(undefined)
    })

  return (
    <main className="portal">
      <div className="portal-container" style={{ maxWidth: 500 }}>
        <Card title="管理员须完成两步验证（2FA）绑定">
          <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
            <Alert
              type="warning"
              showIcon
              title={
                username
                  ? `系统已强制要求管理员启用 2FA，请先为账号 ${username} 完成绑定后再继续使用管理端。`
                  : '系统已强制要求管理员启用 2FA，请先完成绑定后再继续使用。'
              }
            />
            {(error || logoutError) && <Alert type="error" showIcon title={error || logoutError} />}
            {recoveryCodes ? (
              <RecoveryCodesBox codes={recoveryCodes} onDone={onCompleted} />
            ) : !setup ? (
              <Space style={{ width: '100%', justifyContent: 'space-between' }}>
                <Button onClick={onLogout} disabled={busy || logoutBusy}>
                  退出登录
                </Button>
                <Button type="primary" loading={busy} onClick={start}>
                  开始绑定验证器
                </Button>
              </Space>
            ) : (
              <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
                <div style={{ display: 'flex', justifyContent: 'center' }}>
                  <QRCode value={setup.OTPAuthURI} size={220} />
                </div>
                <Typography.Text copyable code>
                  {setup.Secret}
                </Typography.Text>
                <Form form={form} layout="vertical" onFinish={confirm}>
                  <Form.Item name="Code" label="输入 6 位动态验证码" rules={required}>
                    <Input maxLength={6} autoComplete="one-time-code" />
                  </Form.Item>
                  <Space style={{ width: '100%', justifyContent: 'space-between' }}>
                    <Button onClick={onLogout} disabled={busy || logoutBusy}>
                      退出登录
                    </Button>
                    <Button type="primary" htmlType="submit" loading={busy}>
                      确认绑定
                    </Button>
                  </Space>
                </Form>
              </Space>
            )}
          </Space>
        </Card>
      </div>
    </main>
  )
}
