import { useEffect, useState } from 'react'
import { Alert, Button, Card, Divider, Form, Input, Radio, Space, Typography } from 'antd'
import { Icon } from '@/components/ui'
import { required } from '@/shared/formRules'
import { base64URLToBytes, bytesToBase64URL, isWebAuthnSupported } from '@/shared/webauthn'
import type { SessionRealm } from '@/api/client'

import type { LoginValues } from '@/auth/types'

type AuthProviders = {
  LDAPEnabled: boolean
  OIDCEnabled: boolean
  OIDCDisplayName: string
}

export function LoginPage({
  realm,
  busy,
  error,
  mfaRequired,
  onLogin,
  onVerifyTotp,
  onCancelMfa,
}: {
  realm: SessionRealm
  busy: boolean
  error: string
  mfaRequired?: boolean
  onLogin: (values: LoginValues) => void
  onVerifyTotp?: (code: string) => void
  onCancelMfa?: () => void
}) {
  const adminEntry = realm === 'admin'
  const [providers, setProviders] = useState<AuthProviders>()
  const [passkeyBusy, setPasskeyBusy] = useState(false)
  const [passkeyError, setPasskeyError] = useState('')
  const [form] = Form.useForm<LoginValues>()
  const passkeySupported = isWebAuthnSupported()

  const loginWithPasskey = async () => {
    setPasskeyBusy(true)
    setPasskeyError('')
    try {
      const username = (form.getFieldValue('Username') || '').trim()
      const beginRes = await fetch('/api/auth/webauthn/login/begin', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          'X-Session-Realm': realm,
        },
        body: JSON.stringify({ Username: username }),
      })
      if (!beginRes.ok) {
        const body = await beginRes.json().catch(() => ({}))
        throw new Error(body.Error || '无法发起通行密钥登录')
      }
      const opts = await beginRes.json()
      const publicKey: PublicKeyCredentialRequestOptions = {
        challenge: base64URLToBytes(opts.challenge),
        rpId: opts.rpId,
        timeout: opts.timeout || 300000,
        userVerification: opts.userVerification || 'preferred',
        ...(opts.allowCredentials
          ? {
              allowCredentials: opts.allowCredentials.map(
                (c: { type: PublicKeyCredentialType; id: string }) => ({
                  type: c.type,
                  id: base64URLToBytes(c.id),
                }),
              ),
            }
          : {}),
      }
      const assertion = (await navigator.credentials.get({
        publicKey,
      })) as PublicKeyCredential | null
      if (!assertion) {
        throw new Error('已取消通行密钥验证')
      }
      const resp = assertion.response as AuthenticatorAssertionResponse
      const finishRes = await fetch('/api/auth/webauthn/login/finish', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          'X-Session-Realm': realm,
        },
        body: JSON.stringify({
          Challenge: opts.challenge,
          CredentialID: bytesToBase64URL(assertion.rawId),
          ClientDataJSON: bytesToBase64URL(resp.clientDataJSON),
          AuthenticatorData: bytesToBase64URL(resp.authenticatorData),
          Signature: bytesToBase64URL(resp.signature),
        }),
      })
      if (!finishRes.ok) {
        const body = await finishRes.json().catch(() => ({}))
        throw new Error(body.Error || '通行密钥登录失败')
      }
      window.location.reload()
    } catch (err) {
      setPasskeyError(err instanceof Error ? err.message : '通行密钥登录失败')
    } finally {
      setPasskeyBusy(false)
    }
  }

  useEffect(() => {
    let active = true
    fetch('/api/auth/providers')
      .then((res) => (res.ok ? res.json() : null))
      .then((data: AuthProviders | null) => {
        if (active && data) setProviders(data)
      })
      .catch(() => {})
    return () => {
      active = false
    }
  }, [])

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
          {mfaRequired && onVerifyTotp ? (
            <>
              <Typography.Title level={2}>两步验证（2FA）</Typography.Title>
              <Typography.Paragraph type="secondary">
                请输入验证器 App 中的 6 位动态验证码，或输入一组一次性恢复码。
              </Typography.Paragraph>
              {error && <Alert className="login-error" type="error" showIcon title={error} />}
              <Form
                layout="vertical"
                onFinish={(values: { Code: string }) => onVerifyTotp(values.Code)}
              >
                <Form.Item name="Code" label="动态验证码 / 恢复码" rules={required}>
                  <Input autoComplete="one-time-code" autoFocus placeholder="6 位数字或恢复码" />
                </Form.Item>
                <Space orientation="vertical" size="small" style={{ width: '100%' }}>
                  <Button type="primary" htmlType="submit" block loading={busy}>
                    验证并登录
                  </Button>
                  {onCancelMfa && (
                    <Button block onClick={onCancelMfa} disabled={busy}>
                      返回重新登录
                    </Button>
                  )}
                </Space>
              </Form>
            </>
          ) : (
            <>
              <Typography.Title level={2}>
                {adminEntry ? '登录管理端' : '登录我的 VPN'}
              </Typography.Title>
              <Typography.Paragraph type="secondary">
                使用本地账号或企业 LDAP 账号登录
              </Typography.Paragraph>
              {(error || passkeyError) && (
                <Alert
                  className="login-error"
                  type="error"
                  showIcon
                  title={passkeyError || error}
                />
              )}
              <Form
                form={form}
                layout="vertical"
                initialValues={{ Source: 'local' }}
                onFinish={onLogin}
              >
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
              {(providers?.OIDCEnabled || passkeySupported) && (
                <>
                  <Divider plain>或使用无密码 / 单点登录</Divider>
                  <Space orientation="vertical" size="small" style={{ width: '100%' }}>
                    {passkeySupported && (
                      <Button
                        block
                        loading={passkeyBusy}
                        disabled={busy}
                        onClick={() => void loginWithPasskey()}
                      >
                        使用通行密钥 (Passkey / 安全密钥) 登录
                      </Button>
                    )}
                    {providers?.OIDCEnabled && (
                      <Button
                        block
                        disabled={busy || passkeyBusy}
                        href={`/api/auth/oidc/start?realm=${encodeURIComponent(realm)}`}
                      >
                        {providers.OIDCDisplayName || '企业单点登录（OIDC）'}
                      </Button>
                    )}
                  </Space>
                </>
              )}
            </>
          )}
        </Card>
        <p className="login-note">
          {adminEntry ? '仅限具备管理权限的账号访问' : '登录后下载个人配置，查看可访问资源'}
        </p>
      </section>
    </main>
  )
}
