import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Form, Input, Modal, Popconfirm, Space, Table, Tag } from 'antd'
import { useSession } from '@/auth/sessionContext'
import { required } from '@/shared/formRules'
import { useAction } from '@/shared/useAction'
import { base64URLToBytes, bytesToBase64URL, isWebAuthnSupported } from '@/shared/webauthn'

type PasskeyRecord = {
  ID: string
  Name: string
  Algorithm: number
  SignCount: number
  CreatedAt: string
  LastUsedAt?: string
}

const algLabel: Record<number, string> = {
  [-7]: 'ES256',
  [-8]: 'Ed25519',
  [-257]: 'RS256',
}

export function PasskeysModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { request } = useSession()
  const { act, busy, error, clear } = useAction()
  const [items, setItems] = useState<PasskeyRecord[]>([])
  const [notice, setNotice] = useState('')
  const [form] = Form.useForm<{ Name: string }>()
  const supported = isWebAuthnSupported()

  const load = useCallback(async () => {
    try {
      const list: PasskeyRecord[] = await (await request('me/webauthn/credentials')).json()
      setItems(Array.isArray(list) ? list : [])
    } catch {
      // Handled on interaction.
    }
  }, [request])

  useEffect(() => {
    if (open) {
      clear()
      setNotice('')
      void load()
    }
  }, [open, clear, load])

  const register = (values: { Name: string }) =>
    void act(async () => {
      setNotice('')
      if (!supported) {
        throw new Error('当前浏览器不支持 WebAuthn / Passkey（需在 HTTPS 或 localhost 下使用）')
      }
      const rawOpts = await (await request('me/webauthn/register/begin', 'POST', {})).json()
      const publicKey: PublicKeyCredentialCreationOptions = {
        challenge: base64URLToBytes(rawOpts.challenge),
        rp: rawOpts.rp,
        user: {
          id: base64URLToBytes(rawOpts.user.id),
          name: rawOpts.user.name,
          displayName: rawOpts.user.displayName,
        },
        pubKeyCredParams: rawOpts.pubKeyCredParams,
        timeout: rawOpts.timeout || 300000,
        attestation: rawOpts.attestation || 'none',
        authenticatorSelection: rawOpts.authenticatorSelection,
        excludeCredentials: (rawOpts.excludeCredentials || []).map(
          (c: { type: PublicKeyCredentialType; id: string }) => ({
            type: c.type,
            id: base64URLToBytes(c.id),
          }),
        ),
      }
      const cred = (await navigator.credentials.create({
        publicKey,
      })) as PublicKeyCredential | null
      if (!cred) {
        throw new Error('已取消通行密钥创建')
      }
      const resp = cred.response as AuthenticatorAttestationResponse
      const transports = typeof resp.getTransports === 'function' ? resp.getTransports() : []
      await request('me/webauthn/register/finish', 'POST', {
        Name: values.Name,
        Challenge: rawOpts.challenge,
        ClientDataJSON: bytesToBase64URL(resp.clientDataJSON),
        AttestationObject: bytesToBase64URL(resp.attestationObject),
        Transports: transports,
      })
      form.resetFields()
      setNotice('通行密钥已绑定，下次可在登录页一键无密码登录')
      await load()
    })

  const remove = (id: string) =>
    void act(async () => {
      setNotice('')
      await request(`me/webauthn/credentials/${encodeURIComponent(id)}`, 'DELETE')
      setNotice('已删除该通行密钥')
      await load()
    })

  return (
    <Modal
      open={open}
      onCancel={onClose}
      footer={null}
      title="通行密钥 (Passkeys / FIDO2 硬件密钥)"
      width={660}
    >
      <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
        <Alert
          type="info"
          showIcon
          title="无密码强认证与硬件安全密钥"
          description="支持绑定 Touch ID、Windows Hello、YubiKey 等 FIDO2 凭据（最多 10 把），登录页一键完成防钓鱼无密码认证。"
        />
        {!supported && (
          <Alert
            type="warning"
            showIcon
            title="当前浏览器环境不可用 WebAuthn（请使用支持 Passkeys 的现代浏览器并经 HTTPS 访问）。"
          />
        )}
        {error && <Alert type="error" showIcon title={error} />}
        {notice && <Alert type="success" showIcon title={notice} />}

        <Form form={form} layout="inline" onFinish={register} style={{ rowGap: 8 }}>
          <Form.Item name="Name" rules={required} style={{ flex: 1, minWidth: 220 }}>
            <Input placeholder="密钥备注，如 MacBook Touch ID / YubiKey 5" maxLength={64} />
          </Form.Item>
          <Form.Item>
            <Button type="primary" htmlType="submit" loading={busy} disabled={!supported}>
              绑定新 Passkey
            </Button>
          </Form.Item>
        </Form>

        <Table
          size="small"
          rowKey="ID"
          pagination={false}
          dataSource={items}
          columns={[
            { title: '名称', dataIndex: 'Name' },
            {
              title: '算法',
              dataIndex: 'Algorithm',
              width: 90,
              render: (alg: number) => <Tag color="blue">{algLabel[alg] || String(alg)}</Tag>,
            },
            {
              title: '绑定时间',
              dataIndex: 'CreatedAt',
              render: (v: string) => new Date(v).toLocaleDateString(),
            },
            {
              title: '最近使用',
              dataIndex: 'LastUsedAt',
              render: (v?: string) => (v ? new Date(v).toLocaleString() : '—'),
            },
            {
              title: '操作',
              width: 80,
              render: (_, item) => (
                <Popconfirm title="确定删除此通行密钥？" onConfirm={() => remove(item.ID)}>
                  <Button type="link" size="small" danger disabled={busy}>
                    删除
                  </Button>
                </Popconfirm>
              ),
            },
          ]}
        />
      </Space>
    </Modal>
  )
}
