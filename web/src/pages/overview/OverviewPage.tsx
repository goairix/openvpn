import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Card, Modal, Skeleton, Space, Tag, Tooltip } from 'antd'
import { useNavigate } from 'react-router'
import type { NetworkInterfaceItem, ServiceStatusItem, SystemOverview } from '@/api/types'
import { useSession } from '@/auth/sessionContext'
import { Icon } from '@/components/ui'
import { AdminPage, type PageInfo } from '@/layout/AdminPage'
import { useAdminData } from '@/layout/useAdminState'
import { GatewayDiagnosticsCard } from '@/pages/sessions/GatewayDiagnostics'
import { useAction } from '@/shared/useAction'
import { useRemoteData } from '@/shared/useRemoteData'
import { RingGauge } from '@/pages/overview/RingGauge'
import {
  formatBytes,
  formatDateTime,
  formatDuration,
  formatPercent,
  formatRate,
  formatTime,
} from '@/pages/overview/format'

const kindLabels: Record<string, { text: string; color: string }> = {
  openvpn: { text: 'OpenVPN', color: 'blue' },
  wireguard: { text: 'WireGuard', color: 'cyan' },
  ipsec: { text: 'IPsec', color: 'purple' },
}

const deployTagColors: Record<string, string | undefined> = {
  kubernetes: 'geekblue',
  docker: 'blue',
  podman: 'purple',
  container: 'cyan',
}

export function OverviewPage({ page }: { page: PageInfo }) {
  const { request } = useSession()
  const { mutate, refresh: refreshAdmin } = useAdminData()
  const navigate = useNavigate()
  const [diagOpen, setDiagOpen] = useState(false)
  const [diagRefreshKey, setDiagRefreshKey] = useState(0)
  const { act, busy: actionBusy, error: actionError, notice: actionNotice } = useAction()

  const load = useCallback(
    async (signal: AbortSignal): Promise<SystemOverview> =>
      (await request('overview', 'GET', undefined, undefined, signal)).json(),
    [request],
  )
  const { data, error, refresh } = useRemoteData(load, { onFocus: true })

  useEffect(() => {
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        void refresh(true)
      }
    }, 10000)
    return () => window.clearInterval(timer)
  }, [refresh])

  const handleManualRefresh = async () => {
    await Promise.all([refresh(true), refreshAdmin()])
  }

  if (!data && !error) {
    return (
      <AdminPage page={page} refresh={handleManualRefresh}>
        <Card>
          <Skeleton active paragraph={{ rows: 2 }} />
        </Card>
        <div className="overview-metrics-grid">
          {[0, 1, 2, 3].map((idx) => (
            <Card key={idx}>
              <Skeleton active paragraph={{ rows: 3 }} />
            </Card>
          ))}
        </div>
      </AdminPage>
    )
  }

  if (!data) {
    return (
      <AdminPage page={page} refresh={handleManualRefresh}>
        <Alert
          type="error"
          showIcon
          title={error || '无法加载系统概览'}
          action={
            <Button size="small" onClick={() => void act(handleManualRefresh)}>
              重试
            </Button>
          }
        />
      </AdminPage>
    )
  }

  const { Host, Process, Resources, Interfaces, Services, AttentionCount } = data
  const { CPU, Memory, Disk, Network } = Resources
  const primaryIPv4 = Interfaces.Items.flatMap((i) => i.IPv4 || []).find(Boolean)
  const primaryIPv6 = Interfaces.Items.flatMap((i) => i.IPv6 || []).find(Boolean)
  const diskRatio = Disk.Available ? Math.min(100, Math.max(0, Disk.UsagePercent)) : 0
  const versionText = Process.Version.startsWith('v') ? Process.Version : `v${Process.Version}`

  const loadText =
    CPU.Load1 !== undefined && CPU.Load5 !== undefined
      ? `${CPU.Load1.toFixed(2)} / ${CPU.Load5.toFixed(2)} / ${CPU.Load15 !== undefined ? CPU.Load15.toFixed(2) : '—'}`
      : '—'

  return (
    <AdminPage
      page={page}
      refresh={handleManualRefresh}
      actions={
        data.CanDiagnose && (
          <Button type="primary" icon={<Icon name="activity" />} onClick={() => setDiagOpen(true)}>
            网关自检
          </Button>
        )
      }
    >
      {error && <Alert type="warning" showIcon title={error} />}
      {actionError && <Alert type="error" showIcon title={actionError} />}
      {actionNotice && <Alert type="success" showIcon title={actionNotice} />}

      {/* Host & Platform Summary Card */}
      <Card className="overview-hero-card">
        <div className="overview-hero-inner">
          <div className="overview-hero-left">
            <div className="overview-hero-badge">
              <Icon name="server" />
            </div>
            <div className="overview-hero-identity">
              <div className="overview-hero-title-row">
                <h2>GoAirix OpenVPN</h2>
                {Host.Hostname && <Tag className="overview-host-tag">{Host.Hostname}</Tag>}
                {Host.DeployLabel && (
                  <Tag color={deployTagColors[Host.DeployMode || '']}>{Host.DeployLabel}</Tag>
                )}
              </div>
              <div className="overview-hero-subtitle">
                {[Host.OS, Host.Kernel, Host.Arch].filter(Boolean).join(' · ')}
              </div>
              <div className="overview-hero-meta">
                {Host.UptimeSeconds > 0 && (
                  <span>主机已运行 {formatDuration(Host.UptimeSeconds)}</span>
                )}
                {Host.Timezone && <span>{Host.Timezone}</span>}
                <span className="overview-live-indicator">
                  <i className="overview-pulse-dot" />
                  更新于 {formatTime(data.ObservedAt)}
                </span>
              </div>
            </div>
          </div>

          <div className="overview-hero-kpis">
            <div className="overview-hero-kpi">
              <small>版本</small>
              <strong>{versionText}</strong>
            </div>
            <div className="overview-hero-kpi">
              <small>服务已运行</small>
              <strong>{formatDuration(Process.UptimeSeconds)}</strong>
            </div>
            <div className="overview-hero-kpi">
              <small>服务健康</small>
              <Tag color={AttentionCount > 0 ? 'warning' : 'success'}>
                {AttentionCount > 0 ? `${AttentionCount} 项需关注` : '全部正常'}
              </Tag>
            </div>
          </div>
        </div>
      </Card>

      {/* 4-Column Host Resource Cards */}
      <div className="overview-metrics-grid">
        {/* CPU */}
        <Card
          className="overview-metric-card"
          title={
            <span className="overview-card-title">
              <Icon name="cpu" />
              <span>CPU</span>
            </span>
          }
        >
          <div className="overview-metric-body">
            <RingGauge percent={CPU.UsagePercent} available={CPU.Available} />
            <div className="overview-metric-detail">
              <strong>处理器</strong>
              <dl className="overview-kv">
                <div>
                  <dt>核心</dt>
                  <dd>{CPU.Cores || '—'}</dd>
                </div>
                <div>
                  <dt>负载</dt>
                  <dd>{loadText}</dd>
                </div>
                <div>
                  <dt>峰值 / 均值</dt>
                  <dd>
                    {CPU.Available
                      ? `${formatPercent(CPU.PeakPercent)} / ${formatPercent(CPU.AvgPercent)}`
                      : '—'}
                  </dd>
                </div>
              </dl>
            </div>
          </div>
        </Card>

        {/* Memory */}
        <Card
          className="overview-metric-card"
          title={
            <span className="overview-card-title">
              <Icon name="memory" />
              <span>内存</span>
            </span>
          }
        >
          <div className="overview-metric-body">
            <RingGauge percent={Memory.UsagePercent} available={Memory.Available} />
            <div className="overview-metric-detail">
              <strong>
                {Memory.Available
                  ? `${formatBytes(Memory.UsedBytes)} / ${formatBytes(Memory.TotalBytes)}`
                  : Memory.TotalBytes > 0
                    ? `总计 ${formatBytes(Memory.TotalBytes)}`
                    : '—'}
              </strong>
              <dl className="overview-kv">
                <div>
                  <dt>可用</dt>
                  <dd>{Memory.Available ? formatBytes(Memory.AvailableBytes) : '—'}</dd>
                </div>
                <div>
                  <dt>交换</dt>
                  <dd>
                    {Memory.SwapEnabled
                      ? `${formatBytes(Memory.SwapUsedBytes)} / ${formatBytes(Memory.SwapTotalBytes)}`
                      : '未启用'}
                  </dd>
                </div>
                <div>
                  <dt>峰值 / 均值</dt>
                  <dd>
                    {Memory.Available
                      ? `${formatPercent(Memory.PeakPercent)} / ${formatPercent(Memory.AvgPercent)}`
                      : '—'}
                  </dd>
                </div>
              </dl>
            </div>
          </div>
        </Card>

        {/* Disk */}
        <Card
          className="overview-metric-card"
          title={
            <span className="overview-card-title">
              <Icon name="disk" />
              <span>磁盘</span>
            </span>
          }
        >
          <div className="overview-metric-body">
            <RingGauge percent={Disk.UsagePercent} available={Disk.Available} />
            <div className="overview-metric-detail">
              <strong>
                {Disk.Available
                  ? `${formatBytes(Disk.UsedBytes)} / ${formatBytes(Disk.TotalBytes)}`
                  : '—'}
              </strong>
              <dl className="overview-kv">
                <div>
                  <dt>剩余</dt>
                  <dd>{Disk.Available ? formatBytes(Disk.FreeBytes) : '—'}</dd>
                </div>
                <div>
                  <dt>位置</dt>
                  <dd className="overview-path-cell">
                    <Tooltip title={Disk.Path}>
                      <span>{Disk.Path || '—'}</span>
                    </Tooltip>
                  </dd>
                </div>
              </dl>
            </div>
          </div>
          <div className="overview-disk-footer">
            <div className="overview-disk-bar">
              <span style={{ width: `${diskRatio}%` }} />
            </div>
            <small>统计数据目录所在分区</small>
          </div>
        </Card>

        {/* Network */}
        <Card
          className="overview-metric-card"
          title={
            <span className="overview-card-title">
              <Icon name="network" />
              <span>网络</span>
            </span>
          }
          extra={Interfaces.Source === 'gateway' ? <Tag color="blue">网关侧</Tag> : undefined}
        >
          <div className="overview-net-body">
            {Network.Available ? (
              <>
                <div className="overview-net-row">
                  <span className="overview-net-dot rx" />
                  <span className="overview-net-arrow rx">↓</span>
                  <div>
                    <strong>{formatRate(Network.RxBytesPerSec)}</strong>
                    <small>累计 {formatBytes(Network.RxTotalBytes)}</small>
                  </div>
                </div>
                <div className="overview-net-row">
                  <span className="overview-net-dot tx" />
                  <span className="overview-net-arrow tx">↑</span>
                  <div>
                    <strong>{formatRate(Network.TxBytesPerSec)}</strong>
                    <small>累计 {formatBytes(Network.TxTotalBytes)}</small>
                  </div>
                </div>
                <div className="overview-net-peak">
                  峰值 ↓{formatRate(Network.PeakRxBytesRate)} ↑{formatRate(Network.PeakTxBytesRate)}
                </div>
              </>
            ) : (
              <div className="overview-net-empty">
                <strong>实时速率仅支持 Linux 网关宿主机</strong>
                <small>已识别 {Interfaces.Items.length} 个活动网络接口</small>
              </div>
            )}
          </div>
        </Card>
      </div>

      {/* Lower Asymmetric 2-Column Section */}
      <div className="overview-lower-grid">
        <div className="overview-left-stack">
          {/* Network Interfaces Card */}
          <Card
            className="table-card"
            title={
              <span className="overview-card-title">
                <Icon name="interfaces" />
                <span>网络接口</span>
              </span>
            }
            extra={
              <Space size={6}>
                {Interfaces.Source === 'gateway' && <Tag color="blue">网关侧</Tag>}
                <span className="count">{Interfaces.Items.length} 个</span>
              </Space>
            }
          >
            {(Interfaces.PublicHost || primaryIPv4 || primaryIPv6) && (
              <div className="overview-endpoint-strip">
                {Interfaces.PublicHost && (
                  <span className="overview-endpoint-item">
                    <Icon name="globe" />
                    <small>公网端点</small>
                    <code>{Interfaces.PublicHost}</code>
                  </span>
                )}
                {primaryIPv4 && (
                  <span className="overview-endpoint-item">
                    <small>主 IPv4</small>
                    <code>{primaryIPv4.split('/')[0]}</code>
                  </span>
                )}
                {primaryIPv6 && (
                  <span className="overview-endpoint-item">
                    <small>IPv6</small>
                    <code>{primaryIPv6.split('/')[0]}</code>
                  </span>
                )}
              </div>
            )}

            <div className="overview-iface-list">
              {Interfaces.Items.length === 0 ? (
                <div className="overview-empty-text">暂未检测到活动网络接口</div>
              ) : (
                Interfaces.Items.map((iface) => <InterfaceRow key={iface.Name} iface={iface} />)
              )}
            </div>
          </Card>

          {/* Process Card */}
          <Card
            className="table-card"
            title={
              <span className="overview-card-title">
                <Icon name="process" />
                <span>GoAirix OpenVPN 进程</span>
              </span>
            }
            extra={
              <span className="muted overview-mono">
                {[Host.DeployLabel, Process.Platform, Process.GoVersion]
                  .filter(Boolean)
                  .join(' · ')}
              </span>
            }
          >
            <div className="overview-process-grid">
              <div className="overview-process-cell">
                <small>版本</small>
                <strong>{versionText}</strong>
              </div>
              <div className="overview-process-cell">
                <small>提交</small>
                <strong className="overview-mono">{Process.Commit || '—'}</strong>
              </div>
              <div className="overview-process-cell">
                <small>构建时间</small>
                <Tooltip title={Process.BuildTime ? formatDateTime(Process.BuildTime) : undefined}>
                  <strong>{Process.BuildTime ? formatDateTime(Process.BuildTime) : '—'}</strong>
                </Tooltip>
              </div>
              <div className="overview-process-cell">
                <small>启动时间</small>
                <Tooltip title={formatDateTime(Process.StartedAt)}>
                  <strong>{formatDateTime(Process.StartedAt)}</strong>
                </Tooltip>
              </div>
              <div className="overview-process-cell">
                <small>进程 PID</small>
                <strong className="overview-mono">{Process.PID}</strong>
              </div>
              <div className="overview-process-cell">
                <small>进程 CPU</small>
                <strong>{formatPercent(Process.CPUPercent, 1)}</strong>
              </div>
              <div className="overview-process-cell">
                <small>常驻内存</small>
                <strong>{formatBytes(Process.RSSBytes)}</strong>
              </div>
              <div className="overview-process-cell">
                <small>Go 堆 / 申请</small>
                <strong>
                  {formatBytes(Process.HeapAllocBytes)} / {formatBytes(Process.HeapSysBytes)}
                </strong>
              </div>
            </div>
          </Card>
        </div>

        {/* Service Status Card */}
        <Card
          className="table-card"
          title={
            <span className="overview-card-title">
              <Icon name="heart" />
              <span>服务状态</span>
            </span>
          }
          extra={
            <Tag color={AttentionCount > 0 ? 'warning' : 'success'}>
              {AttentionCount > 0 ? `${AttentionCount} 项需关注` : '全部正常'}
            </Tag>
          }
        >
          <div className="overview-service-list">
            {Services.length === 0 ? (
              <div className="overview-empty-text">当前管理角色暂无可展示的服务模块</div>
            ) : (
              Services.map((svc) => (
                <ServiceRow
                  key={svc.Key}
                  svc={svc}
                  onSelect={svc.Route ? () => void navigate('/admin/' + svc.Route) : undefined}
                />
              ))
            )}
          </div>
        </Card>
      </div>

      {/* Gateway Self-Check Modal */}
      <Modal
        open={diagOpen}
        title={
          <Space size={8} align="center">
            <span>网关运行态自检</span>
            <Tag style={{ marginInlineEnd: 0, fontWeight: 400 }}>只读诊断</Tag>
          </Space>
        }
        width={780}
        onCancel={() => setDiagOpen(false)}
        footer={
          <Space>
            <Button onClick={() => setDiagRefreshKey((k) => k + 1)}>重新检测</Button>
            {data.CanPublish && data.Policy && data.Policy.State !== 'applied' && (
              <Button
                type="primary"
                loading={actionBusy}
                onClick={() =>
                  void act(async () => {
                    await mutate('publish', 'POST')
                    await refresh(true)
                    setDiagRefreshKey((k) => k + 1)
                  }, '已触发策略重新发布。')
                }
              >
                重试发布策略
              </Button>
            )}
            <Button type="primary" onClick={() => setDiagOpen(false)}>
              关闭
            </Button>
          </Space>
        }
        destroyOnHidden
      >
        <GatewayDiagnosticsCard send={request} refreshKey={diagRefreshKey} embedded />
      </Modal>
    </AdminPage>
  )
}

function InterfaceRow({ iface }: { iface: NetworkInterfaceItem }) {
  const kindMeta = kindLabels[iface.Kind]
  const ipv4List = iface.IPv4 || []
  const ipv6List = iface.IPv6 || []
  return (
    <div className="overview-iface-item">
      <div className="overview-iface-top">
        <div className="overview-iface-name">
          <strong>{iface.Name}</strong>
          {kindMeta && <Tag color={kindMeta.color}>{kindMeta.text}</Tag>}
          {!iface.Up && <Tag>DOWN</Tag>}
          {iface.MAC && <span className="overview-iface-mac">{iface.MAC}</span>}
        </div>
        {iface.HasCounters && (
          <div className="overview-iface-rates">
            <span>↓ {formatRate(iface.RxBytesPerSec)}</span>
            <span>↑ {formatRate(iface.TxBytesPerSec)}</span>
          </div>
        )}
      </div>

      {(ipv4List.length > 0 || ipv6List.length > 0) && (
        <div className="overview-iface-addrs">
          {ipv4List.map((addr) => (
            <span key={addr} className="overview-addr-pill">
              {addr}
            </span>
          ))}
          {ipv6List.length > 0 && (
            <Tooltip title={ipv6List.join(', ')}>
              <span className="overview-addr-pill muted">+{ipv6List.length} 个 IPv6</span>
            </Tooltip>
          )}
        </div>
      )}

      <div className="overview-iface-meta">
        <span>MTU {iface.MTU}</span>
        {iface.HasCounters && (
          <>
            <span>接收 {formatBytes(iface.RxBytes)}</span>
            <span>发送 {formatBytes(iface.TxBytes)}</span>
          </>
        )}
      </div>
    </div>
  )
}

function ServiceRow({ svc, onSelect }: { svc: ServiceStatusItem; onSelect?: () => void }) {
  const content = (
    <>
      <span className={'overview-svc-dot ' + svc.Status} aria-hidden="true" />
      <span className="overview-svc-name">{svc.Name}</span>
      <span className="overview-svc-highlights">
        {(svc.Highlights || []).map((hl, idx) => (
          <span key={idx} className="overview-svc-metric">
            {hl.Label && <span className="overview-svc-label">{hl.Label}</span>}
            <strong className={'overview-svc-val ' + (hl.Tone || 'default')}>{hl.Value}</strong>
          </span>
        ))}
      </span>
    </>
  )
  if (!onSelect) {
    return <div className="overview-svc-row">{content}</div>
  }
  return (
    <button type="button" className="overview-svc-row clickable" onClick={onSelect}>
      {content}
    </button>
  )
}
