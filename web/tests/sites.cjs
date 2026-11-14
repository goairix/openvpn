const assert = require('node:assert/strict')
const { chromium } = require('playwright-core')
async function main() {
  const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH })
  try {
    const page = await browser.newPage({
      ignoreHTTPSErrors: true,
      viewport: { width: 1440, height: 1000 },
    })
    page.setDefaultTimeout(7000)
    const errors = []
    page.on('pageerror', (e) => errors.push(e.message))
    let user = {
      ID: 'local:operator',
      Username: 'operator',
      Admin: true,
      Modules: ['sites', 'resources'],
    }
    let sites = [],
      resources = {},
      resourceSites = {},
      saved,
      deleteAttempts = 0,
      revokeAttempts = 0,
      readFails = false
    await page.route(
      (url) => url.pathname.startsWith('/api/'),
      async (route) => {
        const req = route.request(),
          path = new URL(req.url()).pathname,
          method = req.method()
        let json = {}
        if (path === '/api/session') json = { CSRF: 'test', User: user }
        else if (path === '/api/me') json = { User: user, Resources: [] }
        else if (path === '/api/state')
          json = {
            Data: {
              SiteOptions: sites,
              Sites: sites,
              SiteNames: Object.fromEntries(sites.map((s) => [s.ID, s.Name])),
              Resources: resources,
              ResourceNames: { nas: '家庭 NAS' },
              ResourceSites: resourceSites,
            },
          }
        else if (path === '/api/sites' && method === 'POST') {
          saved = req.postDataJSON()
          sites = [
            {
              ...saved,
              ID: 'home',
              TunnelAddress: '10.68.0.2',
              CredentialState: '待签发',
              TunnelIP: '',
              Online: false,
              Available: true,
            },
          ]
        } else if (path === '/api/sites/home' && method === 'DELETE') {
          if (++deleteAttempts === 1) {
            sites[0] = { ...sites[0], Deleted: true, Enabled: false }
            await route.fulfill({ status: 409, json: { Error: '测试：清理确认失败' } })
            return
          }
          sites = []
        } else if (path === '/api/sites') {
          if (readFails)
            return route.fulfill({ status: 503, json: { Error: '测试：节点列表暂时不可用' } })
          json = { Sites: sites, Available: true, MappingPorts: { Start: 52000, End: 52199 } }
        } else if (path === '/api/sites/home/profile' && method === 'POST') {
          await route.fulfill({
            headers: { 'Content-Disposition': 'attachment; filename="wg-012345abcdef.ovpn"' },
            contentType: 'application/x-openvpn-profile',
            body: 'test-fixture-profile',
          })
          return
        } else if (path === '/api/sites/home/profile' && method === 'DELETE') {
          revokeAttempts++
          sites[0].CredentialState = '待签发'
        } else if (path === '/api/resources' && method === 'POST') {
          saved = req.postDataJSON()
          resources = { nas: saved.Addresses }
          resourceSites = { nas: saved.SiteID }
        } else throw Error(path + ' ' + method)
        await route.fulfill({ json })
      },
    )
    await page.goto(new URL('/admin/sites', process.env.OPENVPN_TEST_URL).href)
    await page.waitForURL('**/admin/access-nodes', { timeout: 3000 })
    await page.getByRole('heading', { name: '接入节点', exact: true }).waitFor()
    await page.getByRole('button', { name: '添加节点', exact: true }).click()
    await page.getByLabel('节点名称', { exact: true }).fill('家庭网络')
    assert.equal(await page.getByText('内网资源访问需要配置转发', { exact: true }).count(), 0)
    await page.getByLabel('承载 IPv4 网段', { exact: true }).fill('192.168.10.0/24')
    await page.getByRole('button', { name: '保存并发布', exact: true }).click()
    await page.getByText('家庭网络', { exact: true }).waitFor()
    assert.deepEqual(saved, {
      Protocol: 'openvpn',
      AccessMode: 'lan',
      Name: '家庭网络',
      Prefixes: ['192.168.10.0/24'],
      Enabled: true,
    })
    const node = page.getByRole('row').filter({ hasText: '家庭网络' })
    await node.getByText('离线', { exact: true }).waitFor()
    readFails = true
    await page.getByRole('button', { name: '刷新', exact: true }).click()
    await page.getByText('测试：节点列表暂时不可用', { exact: true }).waitFor()
    await node.getByText('未知', { exact: true }).waitFor()
    readFails = false
    await page.getByRole('button', { name: '刷新', exact: true }).click()
    await node.getByText('离线', { exact: true }).waitFor()
    await page.getByRole('button', { name: '下载配置', exact: true }).click()
    const download = page.waitForEvent('download')
    await page.getByRole('button', { name: /确\s*定$/ }).click()
    assert.equal((await download).suggestedFilename(), 'wg-012345abcdef.ovpn')
    await page.getByRole('menuitem', { name: '资源授权', exact: true }).click()
    await page.getByRole('button', { name: '添加资源', exact: true }).click()
    await page.getByLabel('资源名称', { exact: true }).fill('家庭 NAS')
    await page.getByLabel('IPv4 地址或 CIDR', { exact: true }).fill('192.168.10.20')
    await page.getByLabel('关联节点', { exact: true }).click()
    await page
      .locator('.ant-select-dropdown:visible .ant-select-item-option-content')
      .filter({ hasText: /^家庭网络$/ })
      .click()
    await page.getByRole('button', { name: /^保\s*存$/ }).click()
    await page.getByRole('cell', { name: '家庭 NAS', exact: true }).waitFor()
    assert.equal(saved.SiteID, 'home')
    await page.getByRole('dialog').waitFor({ state: 'hidden' })
    await page.getByRole('menuitem', { name: '接入节点', exact: true }).click()
    await page.getByRole('button', { name: '添加节点', exact: true }).click()
    await page.getByLabel('节点名称', { exact: true }).fill('Compute')
    await page.getByLabel('接入协议', { exact: true }).click()
    await page
      .locator('.ant-select-dropdown:visible .ant-select-item-option-content')
      .filter({ hasText: /^WireGuard$/ })
      .click()
    await page.getByLabel('承载 IPv4 网段', { exact: true }).waitFor({ state: 'hidden' })
    assert.equal(await page.getByText('内网资源访问需要配置转发', { exact: true }).count(), 0)
    await page.getByLabel('访问方式', { exact: true }).click()
    await page
      .locator('.ant-select-dropdown:visible .ant-select-item-option-content')
      .filter({ hasText: /^内网资源访问$/ })
      .click()
    await page.getByText('内网资源访问需要配置转发', { exact: true }).waitFor()
    await page.getByText(/目的网段填本平台 VPN 客户端地址池/).waitFor()
    await page.getByLabel('访问方式', { exact: true }).click()
    await page
      .locator('.ant-select-dropdown:visible .ant-select-item-option-content')
      .filter({ hasText: /^隧道地址访问$/ })
      .click()
    await page.getByText('内网资源访问需要配置转发', { exact: true }).waitFor({ state: 'hidden' })
    await page.getByRole('button', { name: '保存并发布', exact: true }).click()
    await page.getByText('Compute', { exact: true }).waitFor()
    assert.equal(saved.AccessMode, 'tunnel')
    assert.deepEqual(saved.Prefixes, [])
    await page.getByRole('menuitem', { name: '资源授权', exact: true }).click()
    await page.getByRole('button', { name: '添加资源', exact: true }).click()
    await page.getByLabel('资源名称', { exact: true }).fill('Compute service')
    await page.getByLabel('关联节点', { exact: true }).click()
    await page
      .locator('.ant-select-dropdown:visible .ant-select-item-option-content')
      .filter({ hasText: /^Compute$/ })
      .click()
    assert.equal(
      await page.getByLabel('IPv4 地址或 CIDR', { exact: true }).inputValue(),
      '10.68.0.2/32',
    )
    await page.locator('textarea[readonly]').waitFor()
    assert.equal(
      await page.getByLabel('IPv4 地址或 CIDR', { exact: true }).getAttribute('readonly'),
      '',
    )
    await page.getByRole('button', { name: /^取\s*消$/ }).click()
    await page.getByRole('menuitem', { name: '接入节点', exact: true }).click()
    await page.getByRole('button', { name: '更多', exact: true }).click()
    await page.getByRole('menuitem', { name: 'Windows 部署包', exact: true }).click()
    await page.getByText(/运行 install.ps1/).waitFor()
    assert.equal(await page.getByText(/自动设置接口/).count(), 0)
    await page.getByRole('button', { name: /^取\s*消$/ }).click()
    sites[0] = {
      ...sites[0],
      Name: 'Compute 运维节点 / 边缘网络服务器',
      AccessMode: 'lan',
      Prefixes: ['192.168.10.0/24', '172.20.100.128/25'],
      Available: true,
      TunnelIP: '10.68.0.2',
      LastHandshake: '2026-11-14T04:07:46Z',
      ReceiveBytes: 34413392,
      TransmitBytes: 22851892,
    }
    await page.getByRole('button', { name: /^刷\s*新$/ }).click()
    await page.getByText(/接收 32.8 MiB/).waitFor()
    assert.equal(
      await page
        .locator('button')
        .filter({ hasText: /^刷\s*新$/ })
        .count(),
      1,
    )
    assert.equal(await page.getByRole('columnheader').count(), 5)
    for (const width of [1440, 1024, 390]) {
      await page.setViewportSize({ width, height: 900 })
      assert(
        await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1),
        'page overflow at ' + width,
      )
      assert.equal(
        await page
          .locator('.node-prefixes code')
          .first()
          .evaluate((el) => getComputedStyle(el).whiteSpace),
        'nowrap',
      )
      await page.screenshot({
        path: '/tmp/openvpn-nodes-' + width + '.png',
        fullPage: true,
        animations: 'disabled',
      })
    }
    await page.setViewportSize({ width: 1440, height: 1000 })
    await page.getByRole('button', { name: '更多', exact: true }).click()
    await page.getByRole('menuitem', { name: '吊销凭证', exact: true }).click()
    await page
      .getByRole('dialog')
      .getByRole('button', { name: /^取\s*消$/ })
      .click()
    assert.equal(revokeAttempts, 0)
    await page.getByRole('button', { name: '更多', exact: true }).click()
    await page.getByRole('menuitem', { name: '吊销凭证', exact: true }).click()
    const revoked = page.waitForResponse(
      (r) => r.url().endsWith('/api/sites/home/profile') && r.request().method() === 'DELETE',
    )
    await page.getByRole('dialog').getByRole('button', { name: '吊销凭证', exact: true }).click()
    await revoked
    await page.getByRole('dialog').waitFor({ state: 'hidden' })
    assert.equal(revokeAttempts, 1)
    await page.getByRole('button', { name: '更多', exact: true }).click()
    await page.getByRole('menuitem', { name: '删除节点', exact: true }).click()
    await page.getByRole('dialog').getByRole('button', { name: '删除节点', exact: true }).click()
    await page.getByText('删除待清理', { exact: true }).waitFor()
    await page.reload()
    await page.getByRole('menuitem', { name: '接入节点', exact: true }).click()
    await page.getByText('删除待清理', { exact: true }).waitFor()
    const pendingRow = page.getByRole('row').filter({ hasText: 'Compute' })
    assert.equal(await pendingRow.getByRole('button', { name: '编辑', exact: true }).count(), 0)
    assert.equal(
      await pendingRow.getByRole('button', { name: 'Windows 部署包', exact: true }).count(),
      0,
    )
    await pendingRow.getByRole('button', { name: '重试删除', exact: true }).click()
    await page.getByText('删除待清理', { exact: true }).waitFor({ state: 'hidden' })
    await page.setViewportSize({ width: 390, height: 844 })
    await page.getByRole('button', { name: '添加节点', exact: true }).click()
    await page.getByLabel('节点名称', { exact: true }).waitFor()
    await page.screenshot({
      path: '/tmp/openvpn-site-mobile.png',
      fullPage: true,
      animations: 'disabled',
    })
    user = { ...user, Modules: ['resources'] }
    await page.goto(new URL('/admin/sites', process.env.OPENVPN_TEST_URL).href)
    await page.waitForURL('**/admin/resources')
    await page.getByRole('heading', { name: '资源授权', exact: true }).waitFor()
    assert.equal(await page.getByRole('menuitem', { name: '接入节点', exact: true }).count(), 0)
    assert.deepEqual(errors, [])
    console.log(
      'PASS: site form, download, resource ownership, mobile rendering and module visibility',
    )
  } finally {
    await browser.close()
  }
}
main().catch((e) => {
  console.error(e)
  process.exitCode = 1
})
