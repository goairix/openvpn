import { Alert, Button, Card, Form, Input, Modal, Space, Typography } from 'antd'
import { passwordRules, required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'

type PasswordFormValues = {
  CurrentPassword: string
  NewPassword: string
  ConfirmPassword: string
}

function PasswordFields() {
  return (
    <>
      <Form.Item name="CurrentPassword" label="当前密码" rules={required}>
        <Input.Password autoComplete="current-password" />
      </Form.Item>
      <Form.Item name="NewPassword" label="新密码（至少 8 个字符）" rules={passwordRules}>
        <Input.Password autoComplete="new-password" />
      </Form.Item>
      <Form.Item
        name="ConfirmPassword"
        label="确认新密码"
        dependencies={['NewPassword']}
        rules={[
          ...required,
          ({ getFieldValue }) => ({
            validator(_, value) {
              if (!value || getFieldValue('NewPassword') === value) return Promise.resolve()
              return Promise.reject(new Error('两次输入的新密码不一致'))
            },
          }),
        ]}
      >
        <Input.Password autoComplete="new-password" />
      </Form.Item>
    </>
  )
}

export function ChangePasswordModal({
  open,
  onClose,
  onSubmit,
  onSuccess,
}: {
  open: boolean
  onClose: () => void
  onSubmit: (currentPassword: string, newPassword: string) => Promise<void>
  onSuccess?: () => void
}) {
  const [form] = Form.useForm<PasswordFormValues>()
  const { act, busy, error, clear } = useAction()

  const handleClose = () => {
    form.resetFields()
    clear()
    onClose()
  }

  const submit = (values: PasswordFormValues) =>
    void act(async () => {
      await onSubmit(values.CurrentPassword, values.NewPassword)
      form.resetFields()
      onSuccess?.()
      onClose()
    })

  return (
    <Modal
      open={open}
      title="修改登录密码"
      okText="保存新密码"
      cancelText="取消"
      onCancel={handleClose}
      onOk={form.submit}
      confirmLoading={busy}
      destroyOnHidden
    >
      <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
        <Typography.Text type="secondary">
          修改密码后当前浏览器将保持登录，其他设备上的已有登录会话将立即失效。
        </Typography.Text>
        {error && <Alert type="error" showIcon title={error} />}
        <Form form={form} layout="vertical" onFinish={submit}>
          <PasswordFields />
        </Form>
      </Space>
    </Modal>
  )
}

export function ForcePasswordChangeCard({
  username,
  onSubmit,
  onLogout,
  logoutBusy,
  logoutError,
}: {
  username?: string
  onSubmit: (currentPassword: string, newPassword: string) => Promise<void>
  onLogout: () => void
  logoutBusy?: boolean
  logoutError?: string
}) {
  const [form] = Form.useForm<PasswordFormValues>()
  const { act, busy, error } = useAction()

  const submit = (values: PasswordFormValues) =>
    void act(async () => {
      await onSubmit(values.CurrentPassword, values.NewPassword)
      form.resetFields()
    })

  return (
    <main className="portal">
      <div className="portal-container" style={{ maxWidth: 460 }}>
        <Card title="首次登录须修改密码">
          <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
            <Alert
              type="warning"
              showIcon
              title={
                username
                  ? `账号 ${username} 需要先修改初始密码，完成后才能访问平台。`
                  : '当前账号需要先修改初始密码，完成后才能访问平台。'
              }
            />
            {(error || logoutError) && <Alert type="error" showIcon title={error || logoutError} />}
            <Form form={form} layout="vertical" onFinish={submit}>
              <PasswordFields />
              <Space style={{ width: '100%', justifyContent: 'space-between' }}>
                <Button onClick={onLogout} disabled={busy || logoutBusy}>
                  退出登录
                </Button>
                <Button type="primary" htmlType="submit" loading={busy}>
                  确认修改并进入
                </Button>
              </Space>
            </Form>
          </Space>
        </Card>
      </div>
    </main>
  )
}
