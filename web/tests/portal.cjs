// Exercise the real UI with API fixtures, without touching users or issuing real credentials.
const assert = require('node:assert/strict')
const { chromium } = require('playwright-core')

async function main() {
  const { OPENVPN_TEST_URL: url, CHROME_PATH: executablePath } = process.env
  assert(url && executablePath, 'Set OPENVPN_TEST_URL and CHROME_PATH')
  const browser = await chromium.launch({ executablePath })
  try {
    const errors = []
    const user = {
      ID: 'local:portal-test',
      Username: 'portal-test',
      DisplayName: '门户测试用户',
      Admin: true,
      SuperAdmin: true,
      Enabled: true,
    }
    async function scenario(path, overrides = {}) {
      const context = await browser.newContext({
        ignoreHTTPSErrors: true,
        viewport: { width: 1440, height: 1000 },
      })
      const page = await context.newPage()
      page.setDefaultTimeout(7000)
      page.on('pageerror', (error) => errors.push(error.message))
      const state = {
        authenticated: false,
        User: { ...user },
        Resources: [
          {
            ID: 'office',
            Name: '办公网络',
            NodeName: '运维节点',
            AccessMode: 'tunnel',
            Addresses: ['10.20.0.0/24', '10.30.0.8/32'],
          },
        ],
        VPNConfigured: true,
        downloadError: false,
        policyVersion: 1,
        requests: [],
        ...overrides,
      }
      const authenticated = { personal: false, admin: false }
      authenticated[path.startsWith('/admin') ? 'admin' : 'personal'] = state.authenticated
      await page.route(
        (url) => url.pathname.startsWith('/api/'),
        async (route) => {
          const req = route.request(),
            endpoint = new URL(req.url()).pathname
          const realm = req.headers()['x-session-realm']
          assert(['personal', 'admin'].includes(realm), 'Every request must select its login realm')
          state.requests.push(endpoint)
          const json = (body, status = 200) => route.fulfill({ status, json: body })
          if (endpoint === '/api/session') {
            if (req.method() === 'DELETE') {
              authenticated[realm] = false
              return json({})
            }
            if (req.method() === 'POST') authenticated[realm] = true
            return authenticated[realm]
              ? json({ CSRF: 'test-csrf', User: state.User })
              : json({ Error: '请登录' }, 401)
          }
          if (!authenticated[realm]) return json({ Error: '请登录' }, 401)
          if (endpoint === '/api/me') {
            const user = state.User
            if (state.readGate) {
              const gate = state.readGate
              state.readGate = undefined
              gate.started()
              await gate.released
              return json({ User: user, Resources: [], VPNConfigured: true })
            }
            if (state.expired) {
              authenticated[realm] = false
              return json({ Error: '请登录' }, 401)
            }
            return state.meError
              ? json({ Error: '测试：个人数据读取失败' }, 503)
              : json({ User: user, Resources: state.Resources, VPNConfigured: state.VPNConfigured })
          }
          if (endpoint === '/api/state')
            return json({
              Data: {},
              Policy: {
                State: 'applied',
                Active: { Version: state.policyVersion },
                DesiredVersion: state.policyVersion,
                Error: '',
              },
            })
          if (endpoint === '/api/overview')
            return json({
              ObservedAt: new Date().toISOString(),
              Host: {
                Hostname: 'vpn-gateway',
                OS: 'Debian GNU/Linux 13',
                Kernel: 'Linux 6.8.0',
                Arch: 'amd64',
                UptimeSeconds: 7740,
                Timezone: 'CST UTC+08:00',
              },
              Process: {
                Version: '1.4.0',
                Commit: 'abc1234',
                BuildTime: '2026-12-25T00:00:00Z',
                StartedAt: new Date(Date.now() - 1380_000).toISOString(),
                UptimeSeconds: 1380,
                PID: 1001,
                GoVersion: 'go1.26.0',
                Platform: 'linux/amd64',
                CPUPercent: 1.2,
                RSSBytes: 64 * 1024 * 1024,
                HeapAllocBytes: 24 * 1024 * 1024,
                HeapSysBytes: 48 * 1024 * 1024,
                Goroutines: 32,
              },
              Resources: {
                CPU: {
                  Available: true,
                  UsagePercent: 15,
                  PeakPercent: 22,
                  AvgPercent: 11,
                  Cores: 4,
                  Load1: 0.42,
                  Load5: 0.35,
                  Load15: 0.28,
                },
                Memory: {
                  Available: true,
                  UsedBytes: 1.1e9,
                  TotalBytes: 4e9,
                  AvailableBytes: 2.9e9,
                  UsagePercent: 28,
                  PeakPercent: 30,
                  AvgPercent: 27,
                  SwapEnabled: false,
                  SwapUsedBytes: 0,
                  SwapTotalBytes: 0,
                },
                Disk: {
                  Available: true,
                  Path: '/var/lib/openvpn-management',
                  UsedBytes: 1.6e9,
                  TotalBytes: 20e9,
                  FreeBytes: 18.4e9,
                  UsagePercent: 8,
                },
                Network: {
                  Available: true,
                  RxBytesPerSec: 1024,
                  TxBytesPerSec: 2048,
                  RxTotalBytes: 87e6,
                  TxTotalBytes: 52e6,
                  PeakRxBytesRate: 4096,
                  PeakTxBytesRate: 8192,
                },
              },
              Interfaces: { PublicHost: 'vpn.example.com', Items: [] },
              Services: [
                {
                  Key: 'openvpn',
                  Name: 'OpenVPN 服务',
                  Status: 'healthy',
                  Highlights: [{ Label: '运行中', Value: 'UDP :1194', Tone: 'success' }],
                  Route: 'openvpn',
                },
              ],
              AttentionCount: 0,
              CanDiagnose: state.User.SuperAdmin,
              CanPublish: state.User.SuperAdmin,
            })
          if (endpoint === '/api/wireguard/peers') return json({ Available: true, Peers: [] })
          if (endpoint === '/api/sessions')
            return json({ Available: true, Sessions: [], OnlineUsers: 0 })
          if (endpoint === '/api/me/profile') {
            assert.equal(req.method(), 'POST')
            assert.equal(req.headers()['x-csrf-token'], 'test-csrf')
            if (state.downloadError) return json({ Error: '测试：凭证暂时无法签发' }, 503)
            state.policyVersion++
            return route.fulfill({
              contentType: 'application/x-openvpn-profile',
              body: 'client\n# test profile only\n',
            })
          }
          throw new Error('Unexpected API request: ' + endpoint)
        },
      )
      await page.goto(new URL(path, url).href)
      return { context, page, state }
    }
    async function login(page, title) {
      await page.getByRole('heading', { name: title, exact: true }).waitFor()
      await page.getByLabel('账号名', { exact: true }).fill('portal-test')
      await page.getByLabel('密码', { exact: true }).fill('fixture-password')
      await page.getByRole('button', { name: /^登\s*录$/ }).click()
    }
    const personal = await scenario('/')
    await login(personal.page, '登录我的 VPN')
    await personal.page.getByRole('heading', { name: '我的 OpenVPN', exact: true }).waitFor()
    assert.equal(
      await personal.page.locator('.sidebar').count(),
      0,
      'Root must never show management navigation, even for super admins',
    )
    await personal.page.getByText('办公网络', { exact: true }).waitFor()
    await personal.page.locator('summary').filter({ hasText: '办公网络' }).click()
    await personal.page.getByText('10.30.0.8/32', { exact: true }).waitFor()
    await personal.page.getByText('运维节点 · 隧道地址访问', { exact: true }).waitFor()
    await personal.page.locator('summary').filter({ hasText: '办公网络' }).click()
    const clientLinks = personal.page.getByRole('link', { name: /官方下载/ })
    assert.equal(await clientLinks.count(), 2)
    for (const link of await clientLinks.all())
      assert.equal(new URL(await link.getAttribute('href')).hostname, 'openvpn.net')
    const downloadButton = personal.page.getByRole('button', {
      name: '下载我的 .ovpn',
      exact: true,
    })
    personal.state.downloadError = true
    await downloadButton.click()
    await personal.page.getByText('测试：凭证暂时无法签发', { exact: true }).waitFor()
    personal.state.downloadError = false
    const download = personal.page.waitForEvent('download')
    await downloadButton.click()
    assert.equal((await download).suggestedFilename(), 'client.ovpn')
    await personal.page.reload()
    await personal.page.getByRole('heading', { name: '我的 OpenVPN', exact: true }).waitFor()
    assert(
      !personal.state.requests.some((path) => path === '/api/state' || path === '/api/sessions'),
      'Personal page must not query management APIs',
    )
    if (process.env.OPENVPN_SCREENSHOT_DIR)
      await personal.page.screenshot({
        path: process.env.OPENVPN_SCREENSHOT_DIR + '/portal-desktop.png',
        fullPage: true,
      })
    await personal.page.setViewportSize({ width: 390, height: 844 })
    await personal.page.evaluate(async () => {
      await document.fonts.ready
      await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)))
    })
    assert.equal(await personal.page.locator('.portal').count(), 1)
    assert(
      await personal.page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
      'Personal page must fit mobile',
    )
    if (process.env.OPENVPN_SCREENSHOT_DIR)
      await personal.page.screenshot({
        path: process.env.OPENVPN_SCREENSHOT_DIR + '/portal-mobile.png',
        fullPage: true,
      })
    await personal.page.getByRole('button', { name: '退出登录', exact: true }).click()
    await personal.page.getByRole('heading', { name: '登录我的 VPN', exact: true }).waitFor()
    await personal.context.close()

    for (const path of ['/admin', '/admin/']) {
      const admin = await scenario(path)
      await login(admin.page, '登录管理端')
      await admin.page.getByRole('heading', { name: 'GoAirix OpenVPN', exact: true }).waitFor()
      assert.equal(new URL(admin.page.url()).pathname, '/admin/overview')
      await admin.page.reload()
      await admin.page.getByRole('heading', { name: 'GoAirix OpenVPN', exact: true }).waitFor()
      await admin.page.goto(new URL('/', url).href)
      await login(admin.page, '登录我的 VPN')
      await admin.page.getByRole('heading', { name: '我的 OpenVPN', exact: true }).waitFor()
      assert.equal(await admin.page.locator('.sidebar').count(), 0)
      await admin.context.close()
    }
    const deep = await scenario('/admin/users')
    await login(deep.page, '登录管理端')
    await deep.page.getByRole('heading', { name: '用户管理', exact: true }).waitFor()
    assert.equal(new URL(deep.page.url()).pathname, '/admin/users')
    await deep.page.reload()
    await deep.page.getByRole('heading', { name: '用户管理', exact: true }).waitFor()
    await deep.page.getByRole('menuitem', { name: '资源授权', exact: true }).click()
    await deep.page.waitForURL('**/admin/resources')
    await deep.page.goBack()
    await deep.page.getByRole('heading', { name: '用户管理', exact: true }).waitFor()
    await deep.page.goForward()
    await deep.page.getByRole('heading', { name: '资源授权', exact: true }).waitFor()
    await deep.context.close()

    const denied = await scenario('/admin', { User: { ...user, Admin: false, SuperAdmin: false } })
    await login(denied.page, '登录管理端')
    await denied.page.getByText('当前账号没有管理权限', { exact: true }).waitFor()
    assert(!denied.state.requests.includes('/api/state'))
    await denied.page.getByRole('link', { name: '前往我的 VPN', exact: true }).click()
    await login(denied.page, '登录我的 VPN')
    await denied.page.getByRole('heading', { name: '我的 OpenVPN', exact: true }).waitFor()
    await denied.context.close()

    const limited = await scenario('/admin/users', {
      authenticated: true,
      User: { ...user, SuperAdmin: false, Modules: ['resources'] },
    })
    await limited.page.getByRole('heading', { name: 'GoAirix OpenVPN', exact: true }).waitFor()
    assert.equal(
      await limited.page.getByRole('menuitem', { name: '用户管理', exact: true }).count(),
      0,
    )
    assert.equal(new URL(limited.page.url()).pathname, '/admin/overview')
    await limited.context.close()

    const noModules = await scenario('/admin', {
      authenticated: true,
      User: { ...user, SuperAdmin: false, Modules: [] },
    })
    await noModules.page.getByRole('heading', { name: '我的连接', exact: true }).waitFor()
    assert.equal(new URL(noModules.page.url()).pathname, '/admin/connection')
    await noModules.context.close()

    const adminConnection = await scenario('/admin/connection', { authenticated: true })
    await adminConnection.page.getByTitle('策略版本 1 / 1').waitFor()
    const adminDownload = adminConnection.page.waitForEvent('download')
    await adminConnection.page.getByRole('button', { name: '下载 .ovpn', exact: true }).click()
    assert.equal((await adminDownload).suggestedFilename(), 'client.ovpn')
    await adminConnection.page.getByTitle('策略版本 2 / 2').waitFor({ timeout: 3000 })
    adminConnection.state.meError = true
    await adminConnection.page.evaluate(() => window.dispatchEvent(new Event('focus')))
    const warning = adminConnection.page.getByText('测试：个人数据读取失败', { exact: true })
    await warning.first().waitFor()
    assert.equal(await warning.count(), 1)
    await adminConnection.context.close()

    const expiry = await scenario('/', { authenticated: true })
    const portalHeading = expiry.page.getByRole('heading', { name: '我的 OpenVPN', exact: true })
    await portalHeading.waitFor()
    expiry.state.meError = true
    await expiry.page.evaluate(() => window.dispatchEvent(new Event('focus')))
    await expiry.page.getByText('测试：个人数据读取失败', { exact: true }).waitFor()
    assert(await portalHeading.isVisible())
    expiry.state.meError = false
    await expiry.page.evaluate(() => window.dispatchEvent(new Event('focus')))
    await expiry.page
      .getByText('测试：个人数据读取失败', { exact: true })
      .waitFor({ state: 'hidden' })
    expiry.state.expired = true
    await expiry.page.evaluate(() => window.dispatchEvent(new Event('focus')))
    await expiry.page.getByRole('heading', { name: '登录我的 VPN', exact: true }).waitFor()
    await expiry.context.close()

    const late = await scenario('/', { authenticated: true })
    await late.page.locator('.portal-identity p').filter({ hasText: user.DisplayName }).waitFor()
    const started = Promise.withResolvers()
    const released = Promise.withResolvers()
    late.state.readGate = { started: started.resolve, released: released.promise }
    await late.page.evaluate(() => window.dispatchEvent(new Event('focus')))
    await started.promise
    await late.page.getByRole('button', { name: '退出登录', exact: true }).click()
    late.state.User = { ...user, DisplayName: '重新登录的用户' }
    await login(late.page, '登录我的 VPN')
    const newUser = late.page.locator('.portal-identity p').filter({ hasText: '重新登录的用户' })
    await newUser.waitFor()
    released.resolve()
    await late.page.waitForLoadState('networkidle')
    assert(await newUser.isVisible())
    assert.equal(
      await late.page.locator('.portal-identity p').filter({ hasText: user.DisplayName }).count(),
      0,
    )
    await late.context.close()

    const failed = await scenario('/', { authenticated: true, meError: true })
    await failed.page.getByText('测试：个人数据读取失败', { exact: true }).waitFor()
    await failed.page.getByRole('button', { name: '退出登录', exact: true }).click()
    await failed.page.getByRole('heading', { name: '登录我的 VPN', exact: true }).waitFor()
    await failed.context.close()

    for (const missing of [
      { Resources: [], text: '尚未获得资源授权，请联系管理员。' },
      { VPNConfigured: false, text: 'VPN 服务尚未配置，请联系管理员。' },
    ]) {
      const empty = await scenario('/', {
        authenticated: true,
        User: { ...user, Admin: false, SuperAdmin: false },
        ...missing,
      })
      await empty.page.getByText(missing.text, { exact: true }).waitFor()
      assert(
        await empty.page.getByRole('button', { name: '下载我的 .ovpn', exact: true }).isDisabled(),
      )
      await empty.context.close()
    }
    assert.deepEqual(errors, [])
    console.log(
      'PASS: path-based portals, admin and user roles, login/reload/logout, personal API isolation, download/error/disabled states, responsive layout',
    )
  } finally {
    await browser.close()
  }
}
main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
