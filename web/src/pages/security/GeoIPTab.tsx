import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Card, Descriptions, Input, Space, Tag, Typography } from 'antd'
import type { GeoIPStatus } from '@/api/types'
import { useSession } from '@/auth/sessionContext'
import { useAction } from '@/shared/useAction'

export function GeoIPTab() {
  const { request } = useSession()
  const { act, busy, error, clear } = useAction()
  const [status, setStatus] = useState<GeoIPStatus>()
  const [csvText, setCsvText] = useState('')
  const [testIP, setTestIP] = useState('')
  const [lookupResult, setLookupResult] = useState<{ IP: string; Country: string }>()
  const [notice, setNotice] = useState('')

  const loadStatus = useCallback(async () => {
    const res = await request('security/geoip/status', 'GET')
    const data = (await res.json()) as GeoIPStatus
    setStatus(data)
  }, [request])

  useEffect(() => {
    void loadStatus()
  }, [loadStatus])

  const importData = () =>
    void act(async () => {
      clear()
      setNotice('')
      const res = await request('security/geoip', 'PUT', { CSV: csvText })
      const next = (await res.json()) as GeoIPStatus
      setStatus(next)
      setNotice(`已导入 ${next.TotalRanges} 条网段，覆盖 ${next.Countries} 个国家/地区`)
    })

  const lookup = () =>
    void act(async () => {
      clear()
      const res = await request('security/geoip/lookup', 'POST', { IP: testIP.trim() })
      setLookupResult((await res.json()) as { IP: string; Country: string })
    })

  return (
    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
      <div className="settings-section-heading" style={{ marginBottom: 4 }}>
        <h2>离线地域 IP 库（GeoIP）</h2>
        <p>
          条件访问的「国家/地区限制」完全基于本页导入的离线 CIDR
          映射表（零外网查询），采用最长前缀匹配；未导入或未命中网段将按零信任默认拒绝处理。
        </p>
      </div>
      {error && <Alert type="error" showIcon title={error} />}
      {notice && <Alert type="success" showIcon title={notice} />}
      <Card size="small" title="当前已加载状态">
        <Descriptions size="small" column={3} bordered>
          <Descriptions.Item label="网段总数">{status?.TotalRanges ?? 0}</Descriptions.Item>
          <Descriptions.Item label="覆盖国家/地区">{status?.Countries ?? 0}</Descriptions.Item>
          <Descriptions.Item label="最近更新">
            {status?.UpdatedAt ? new Date(status.UpdatedAt).toLocaleString() : '尚未导入'}
          </Descriptions.Item>
        </Descriptions>
      </Card>
      <Card size="small" title="导入离线 CIDR 映射（CSV / TSV，最大 8 MiB）">
        <Space orientation="vertical" size="small" style={{ width: '100%' }}>
          <Typography.Text type="secondary">
            每行格式为 <code>CIDR,COUNTRY_CODE</code>（支持 <code>#</code>{' '}
            注释与首行表头），国家码为 2 位 ISO 大写字母（如 <code>CN</code>、<code>SG</code>、
            <code>US</code>）。
          </Typography.Text>
          <Input.TextArea
            rows={8}
            value={csvText}
            onChange={(e) => setCsvText(e.target.value)}
            placeholder={'# 示例\n203.0.113.0/24,CN\n198.51.100.0/24,SG'}
          />
          <Button type="primary" loading={busy} onClick={importData}>
            保存并热更新离线地域库
          </Button>
        </Space>
      </Card>
      <Card size="small" title="单 IP 归属测试">
        <Space wrap>
          <Input
            placeholder="输入待测公网 IP，例如 203.0.113.8"
            value={testIP}
            onChange={(e) => setTestIP(e.target.value)}
            style={{ width: 260 }}
          />
          <Button onClick={lookup} loading={busy}>
            查询归属
          </Button>
          {lookupResult && (
            <Tag color={lookupResult.Country ? 'green' : 'orange'}>
              {lookupResult.IP} → {lookupResult.Country || '未命中（默认拒绝）'}
            </Tag>
          )}
        </Space>
      </Card>
    </Space>
  )
}
