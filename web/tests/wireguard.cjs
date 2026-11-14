const assert = require('node:assert/strict')
const { chromium } = require('playwright-core')
async function main() {
  const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH })
  try {
    const page = await browser.newPage({
        ignoreHTTPSErrors: true,
        viewport: { width: 1440, height: 1000 },
      }),
      errors = [],
      requests = []
    page.on('pageerror', (e) => errors.push(e.message))
    let user = {
      ID: 'local:alice',
      Username: 'alice',
      DisplayName: 'Alice',
      Enabled: true,
      Admin: true,
      Modules: ['wireguard', 'sites', 'sessions'],
    }
    let cfg = null,
      saved,
      revoked = false,
      sites = [],
      personal = false
    await page.route(
      (url) => url.pathname.startsWith('/api/'),
      async (route) => {
        const req = route.request(),
          path = new URL(req.url()).pathname,
          method = req.method()
        requests.push(path)
        let json = {}
        if (path === '/api/session') json = { CSRF: 'test', User: user }
        else if (path === '/api/me')
          json = {
            User: user,
            Resources: [{ ID: 'home', Name: '家庭 NAS', Addresses: ['192.168.10.20/32'] }],
            VPNConfigured: false,
            WireGuard: {
              Configured: true,
              CredentialState: revoked ? '已吊销' : '有效',
              RoutesNeedUpdate: true,
            },
          }
        else if (path === '/api/state')
          json = {
            Data: {},
            Policy: { State: 'pending', Active: { Version: 1 }, DesiredVersion: 2, Error: '' },
          }
        else if (path === '/api/wireguard' && method === 'GET') json = cfg
        else if (path === '/api/wireguard' && method === 'PUT') {
          saved = req.postDataJSON()
          cfg = saved
        } else if (path === '/api/wireguard/peers') json = { Available: false, Peers: [] }
        else if (path === '/api/sessions') json = { Available: true, Sessions: [], OnlineUsers: 0 }
        else if (path === '/api/sites' && method === 'POST') {
          saved = req.postDataJSON()
          sites = [
            {
              ...saved,
              ID: 'home',
              CredentialState: '待签发',
              Available: true,
              LastHandshake: '0001-01-01T00:00:00Z',
            },
          ]
        } else if (path === '/api/sites')
          json = { Available: true, Sites: sites, MappingPorts: { Start: 52000, End: 52199 } }
        else if (path === '/api/sites/home/profile') {
          if (new URL(req.url()).searchParams.get('format') === 'windows') {
            assert.deepEqual(req.postDataJSON(), { LanAddress: '192.168.10.10' })
            await route.fulfill({
              headers: {
                'Content-Disposition': 'attachment; filename="wg-012345abcdef-windows.zip"',
              },
              contentType: 'application/zip',
              body: 'zip-fixture',
            })
            return
          }
          await route.fulfill({
            headers: { 'Content-Disposition': 'attachment; filename="wg-012345abcdef.conf"' },
            contentType: 'text/plain',
            body: 'fixture',
          })
          return
        } else if (path === '/api/me/wireguard/profile' && method === 'POST') {
          assert.equal(req.headers()['x-session-realm'], personal ? 'personal' : 'admin')
          await route.fulfill({
            contentType: 'text/plain',
            headers: { 'content-disposition': 'attachment; filename="home.conf"' },
            body: 'fixture',
          })
          return
        } else if (path === '/api/me/wireguard/profile' && method === 'DELETE') revoked = true
        else throw Error(path + ' ' + method)
        await route.fulfill({ json })
      },
    )
    await page.goto(new URL('/admin', process.env.OPENVPN_TEST_URL).href)
    await page.getByRole('menuitem', { name: 'WireGuard配置', exact: true }).click()
    await page.getByLabel('公网端点', { exact: true }).fill('vpn.example.test')
    await page.getByLabel('隧道 IPv4 地址池', { exact: true }).fill('10.90.0.0/24')
    await page.getByRole('button', { name: '保存并发布', exact: true }).click()
    await page.waitForFunction(() => document.body.innerText.includes('配置已保存'))
    assert.equal(saved.PublicHost, 'vpn.example.test')
    assert.equal(saved.Enabled, true)
    assert.equal(saved.Port, 51820)
    await page.getByRole('menuitem', { name: '接入节点', exact: true }).click()
    await page.getByRole('button', { name: '添加节点', exact: true }).click()
    await page.getByLabel('节点名称', { exact: true }).fill('家庭网络')
    await page.getByLabel('接入协议', { exact: true }).click()
    await page.getByLabel('接入协议', { exact: true }).press('ArrowDown')
    await page.getByLabel('接入协议', { exact: true }).press('Enter')
    await page.getByLabel('访问方式', { exact: true }).click()
    await page
      .locator('.ant-select-dropdown:visible .ant-select-item-option-content')
      .filter({ hasText: /^内网资源访问$/ })
      .click()
    await page.getByLabel('承载 IPv4 网段', { exact: true }).fill('192.168.10.0/24')
    await page.getByRole('button', { name: '保存并发布', exact: true }).click()
    await page.getByText('家庭网络', { exact: true }).waitFor()
    assert.equal(saved.Protocol, 'wireguard')
    await page.getByRole('button', { name: '下载配置', exact: true }).click()
    let download = page.waitForEvent('download')
    await page.getByRole('button', { name: /确\s*定$/ }).click()
    assert.equal((await download).suggestedFilename(), 'wg-012345abcdef.conf')
    await page.getByRole('button', { name: '更多', exact: true }).click()
    await page.getByRole('menuitem', { name: 'Windows 部署包', exact: true }).click()
    await page.getByRole('button', { name: '下载部署包', exact: true }).click()
    await page.getByText('填写 Windows 的内网 IPv4 地址', { exact: true }).waitFor()
    await page.getByLabel('Windows 内网 IPv4', { exact: true }).fill('192.168.10.10')
    download = page.waitForEvent('download')
    await page.getByRole('button', { name: '下载部署包', exact: true }).click()
    assert.equal((await download).suggestedFilename(), 'wg-012345abcdef-windows.zip')
    await page.getByRole('dialog').waitFor({ state: 'hidden' })
    await page.getByRole('menuitem', { name: '在线会话', exact: true }).click()
    await page.getByText('WireGuard 状态未知', { exact: true }).waitFor()
    personal = true
    requests.length = 0
    await page.goto(new URL('/', process.env.OPENVPN_TEST_URL).href)
    await page.getByText('公司 OpenVPN Connect 保持连接', { exact: true }).waitFor()
    await page
      .getByText('资源范围已扩大，请重新下载并导入 WireGuard 配置。', { exact: true })
      .waitFor()
    download = page.waitForEvent('download')
    await page.getByRole('button', { name: '下载 WireGuard 配置', exact: true }).click()
    assert.equal((await download).suggestedFilename(), 'home.conf')
    assert(
      !requests.some((p) =>
        ['/api/state', '/api/wireguard', '/api/wireguard/peers', '/api/sessions'].includes(p),
      ),
    )
    await page.getByRole('button', { name: '吊销 WireGuard 凭证', exact: true }).click()
    await page.getByRole('button', { name: /确\s*定$/ }).click()
    await page.waitForFunction(() => document.body.innerText.includes('已吊销'))
    assert(revoked)
    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForTimeout(300)
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1))
    await page.screenshot({ path: '/tmp/openvpn-wireguard-mobile.png', fullPage: true })
    user = { ...user, Modules: ['sites'] }
    personal = false
    await page.goto(new URL('/admin', process.env.OPENVPN_TEST_URL).href)
    await page.getByRole('heading', { name: '接入节点', exact: true }).waitFor()
    assert.equal(
      await page.getByRole('menuitem', { name: 'WireGuard配置', exact: true }).count(),
      0,
    )
    assert.deepEqual(errors, [])
    console.log(
      'PASS: WG configuration, site protocol/download, observations, personal realm, revoke, module visibility and mobile',
    )
  } finally {
    await browser.close()
  }
}
main().catch((e) => {
  console.error(e)
  process.exitCode = 1
})
