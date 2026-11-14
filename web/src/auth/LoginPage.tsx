import { Alert, Button, Card, Form, Input, Radio, Typography } from 'antd'
import { Icon } from '../shared/ui'
import { required } from '../shared/formRules'
import type { SessionRealm } from '../api/client'

export type LoginValues = { Username: string; Password: string; Source: 'local' | 'ldap' }

export function LoginPage({
  realm,
  busy,
  error,
  onLogin,
}: {
  realm: SessionRealm
  busy: boolean
  error: string
  onLogin: (values: LoginValues) => void
}) {
  const adminEntry = realm === 'admin'
  return (
    <main className="login">
      <section className="login-intro">
        <div className="brand">
          <span className="brand-mark">
            <Icon name="shield" />
          </span>
          <div>
            <strong>GoAirix</strong>
            <small>{adminEntry ? 'OPENVPN CONSOLE' : 'MY VPN'}</small>
          </div>
        </div>
        <div className="login-copy">
          <span className="login-symbol">
            <Icon name="shield" />
          </span>
          <h1>
            安全连接，
            <br />
            从这里开始。
          </h1>
          <p>
            {adminEntry ? (
              <>
                统一管理用户身份与网络资源访问，
                <br />
                让每一次远程连接都有明确的权限边界。
              </>
            ) : (
              <>
                下载你的专属 VPN 配置，
                <br />
                安全访问工作所需的网络资源。
              </>
            )}
          </p>
        </div>
        <span className="login-footer">
          GoAirix OpenVPN · {adminEntry ? '访问管理控制台' : '个人连接门户'}
        </span>
      </section>
      <section className="login-panel">
        <Card className="login-card">
          <Typography.Title level={2}>
            {adminEntry ? '登录管理端' : '登录我的 VPN'}
          </Typography.Title>
          <Typography.Paragraph type="secondary">
            使用本地账号或企业 LDAP 账号登录
          </Typography.Paragraph>
          {error && <Alert className="login-error" type="error" showIcon title={error} />}
          <Form layout="vertical" initialValues={{ Source: 'local' }} onFinish={onLogin}>
            <Form.Item name="Username" label="账号名" rules={required}>
              <Input autoComplete="username" />
            </Form.Item>
            <Form.Item name="Password" label="密码" rules={required}>
              <Input.Password autoComplete="current-password" />
            </Form.Item>
            <Form.Item name="Source" label="账号来源">
              <Radio.Group
                options={[
                  { value: 'local', label: '本地账号' },
                  { value: 'ldap', label: 'LDAP 账号' },
                ]}
              />
            </Form.Item>
            <Button type="primary" htmlType="submit" block loading={busy}>
              登录
            </Button>
          </Form>
        </Card>
        <p className="login-note">
          {adminEntry ? '仅限具备管理权限的账号访问' : '登录后下载个人配置，查看可访问资源'}
        </p>
      </section>
    </main>
  )
}
