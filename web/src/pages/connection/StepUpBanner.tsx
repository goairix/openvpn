import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Form, Input, Modal, Popconfirm, Space, Tag } from 'antd'
import type { StepUpStatus } from '@/api/types'
import { ApiError } from '@/api/client'
import { useSession } from '@/auth/sessionContext'
import { required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'

export function StepUpBanner({
  userSource,
  onOpenMFA,
  refreshKey = 0,
  onChanged,
}: {
  userSource?: string
  onOpenMFA?: () => void
  refreshKey?: number
  onChanged?: () => void | Promise<void>
}) {
  const { request } = useSession()
  const { act, busy, error, clear } = useAction()
  const [status, setStatus] = useState<StepUpStatus>()
  const [modalOpen, setModalOpen] = useState(false)
  const [mfaNeeded, setMfaNeeded] = useState(false)
  const [notice, setNotice] = useState('')
  const [form] = Form.useForm<{ Code?: string; Password?: string }>()

  const load = useCallback(async () => {
    try {
      const res = (await (await request('me/stepup', 'GET')).json()) as StepUpStatus
      setStatus(res)
    } catch {
      // ignore initial portal fetch error
    }
  }, [request])

  useEffect(() => {
    void load()
  }, [load, refreshKey])

  if (!status || (!status.Required && !status.Active)) {
    return null
  }

  const needsMFAEnrollment = !status.MFAEnabled && (status.RequireMFA || Boolean(userSource))

  const submitVerify = (values: { Code?: string; Password?: string }) =>
    void act(async () => {
      clear()
      setMfaNeeded(false)
      try {
        const res = (await (
          await request('me/stepup/verify', 'POST', {
            Code: values.Code || '',
            Password: values.Password || '',
          })
        ).json()) as StepUpStatus
        setStatus(res)
        setModalOpen(false)
        form.resetFields()
        setNotice('数据面重认证已激活，网关防火墙已同步放行受保护资源。')
        await onChanged?.()
      } catch (err) {
        if (err instanceof ApiError && err.code === 'MFA_ENROLLMENT_REQUIRED') {
          setMfaNeeded(true)
        }
        throw err
      }
    })

  const revoke = () =>
    void act(async () => {
      clear()
      await request('me/stepup', 'DELETE')
      setNotice('已主动锁定数据面重认证通行证，受保护资源转发已阻断。')
      await load()
      await onChanged?.()
    })

  return (
    <div style={{ marginBottom: 16 }}>
      {notice && <Alert type="success" showIcon title={notice} style={{ marginBottom: 8 }} />}
      {status.Active ? (
        <Alert
          type="success"
          showIcon
          title={
            <Space wrap>
              <span>数据面重认证（Step-Up）已激活</span>
              {status.ExpiresAt && (
                <Tag color="green">有效期至 {new Date(status.ExpiresAt).toLocaleString()}</Tag>
              )}
            </Space>
          }
          description={
            status.GlobalRequired
              ? '当前系统已启用全局周期性数据面重认证，到期后将自动拦截内网转发直至重新验证。'
              : `当前有 ${status.ProtectedResourceCount} 个受高敏重认证保护的资源已放行。`
          }
          action={
            <Space>
              <Button size="small" onClick={() => setModalOpen(true)}>
                延长认证
              </Button>
              <Popconfirm title="立即锁定受保护内网访问？" onConfirm={revoke}>
                <Button size="small" danger loading={busy}>
                  主动锁定
                </Button>
              </Popconfirm>
            </Space>
          }
        />
      ) : (
        <Alert
          type="warning"
          showIcon
          title="访问受保护内网资源需先完成数据面重认证（Step-Up）"
          description={
            status.GlobalRequired
              ? `系统策略要求每 ${status.TTLHours} 小时完成一次重认证，未验证前网关防火墙将拦截全部业务流量。`
              : `您有 ${status.ProtectedResourceCount} 个受保护资源需要完成重认证（单次有效 ${status.TTLHours} 小时）后方可连通。`
          }
          action={
            <Button
              type="primary"
              size="small"
              onClick={() => {
                clear()
                setMfaNeeded(needsMFAEnrollment)
                setModalOpen(true)
              }}
            >
              立即重认证
            </Button>
          }
        />
      )}

      <Modal
        open={modalOpen}
        title="数据面重认证（Step-Up）"
        okText="验证并激活放行"
        cancelText="取消"
        onOk={needsMFAEnrollment || mfaNeeded ? () => setModalOpen(false) : form.submit}
        onCancel={() => setModalOpen(false)}
        confirmLoading={busy}
        destroyOnHidden
      >
        {error && <Alert type="error" showIcon title={error} style={{ marginBottom: 12 }} />}
        {needsMFAEnrollment || mfaNeeded ? (
          <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
            <Alert
              type="warning"
              showIcon
              title="需先绑定两步验证（TOTP 2FA）"
              description="当前安全策略或账号类型要求必须绑定 TOTP 验证器后才能激活数据面重认证。"
            />
            {onOpenMFA && (
              <Button
                type="primary"
                onClick={() => {
                  setModalOpen(false)
                  onOpenMFA()
                }}
              >
                前往绑定 2FA
              </Button>
            )}
          </Space>
        ) : (
          <Form form={form} layout="vertical" onFinish={submitVerify}>
            {status.MFAEnabled ? (
              <Form.Item
                name="Code"
                label="6 位 TOTP 动态验证码"
                rules={required}
                extra={`验证通过后，本次数据面通行证有效 ${status.TTLHours} 小时。`}
              >
                <Input
                  placeholder="请输入验证器中的 6 位数字"
                  maxLength={6}
                  autoComplete="one-time-code"
                />
              </Form.Item>
            ) : (
              <Form.Item
                name="Password"
                label="当前本地账号登录密码"
                rules={required}
                extra={`验证通过后，本次数据面通行证有效 ${status.TTLHours} 小时；建议绑定 2FA 以提升安全性。`}
              >
                <Input.Password autoComplete="current-password" />
              </Form.Item>
            )}
          </Form>
        )}
      </Modal>
    </div>
  )
}
