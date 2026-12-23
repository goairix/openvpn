import { Alert, Checkbox, Form, Input, Modal } from 'antd'
import type { User } from '@/api/types'
import { passwordRules, required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'

type AccountValues = {
  Username: string
  DisplayName: string
  Password: string
  MustChangePassword?: boolean
}

export function AccountForm({
  account,
  save,
  close,
  onSaved,
}: {
  account: 'new' | User
  save: (path: string, method: string, body: unknown) => Promise<void>
  close: () => void
  onSaved: () => void
}) {
  const [form] = Form.useForm<AccountValues>()
  const { act, error, busy } = useAction()
  const creating = account === 'new'
  const submit = (values: AccountValues) =>
    void act(async () => {
      if (creating) await save('users', 'POST', values)
      else
        await save('users/' + encodeURIComponent(account.ID) + '/password', 'PUT', {
          Password: values.Password,
          MustChangePassword: Boolean(values.MustChangePassword),
        })
      onSaved()
    })
  return (
    <Modal
      open
      title={creating ? '创建本地账号' : '重置密码'}
      okText="保存"
      cancelText="取消"
      onCancel={close}
      onOk={form.submit}
      confirmLoading={busy}
    >
      {error && <Alert type="error" showIcon title={error} />}
      <Form form={form} layout="vertical" onFinish={submit}>
        {creating && (
          <>
            <Form.Item name="Username" label="账号名" rules={required}>
              <Input />
            </Form.Item>
            <Form.Item name="DisplayName" label="显示名" rules={required}>
              <Input />
            </Form.Item>
          </>
        )}
        <Form.Item name="Password" label="密码（至少 8 个字符）" rules={passwordRules}>
          <Input.Password autoComplete="new-password" />
        </Form.Item>
        <Form.Item name="MustChangePassword" valuePropName="checked">
          <Checkbox>下次登录强制要求修改密码</Checkbox>
        </Form.Item>
      </Form>
    </Modal>
  )
}
