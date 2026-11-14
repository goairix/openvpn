const assert = require('node:assert/strict')
const { chromium } = require('playwright-core')
async function main() {
  const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH })
  try {
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } }),
      errors = []
    page.on('pageerror', (e) => errors.push(e.message))
    let saved,
      posts = 0
    const sites = [
      {
        ID: 'pending',
        Name: '清理中节点',
        Protocol: 'wireguard',
        AccessMode: 'lan',
        Deleted: true,
        MappingPort: 53000,
        Prefixes: ['192.168.10.0/24'],
        Mappings: [{ Real: '192.168.10.0/24', Access: '172.22.101.0/24' }],
      },
    ]
    await page.route(
      (url) => url.pathname.startsWith('/api/'),
      async (route) => {
        const req = route.request(),
          path = new URL(req.url()).pathname
        let json = {}
        if (path === '/api/session')
          json = {
            CSRF: 'test',
            User: {
              ID: 'local:admin',
              Username: 'admin',
              Enabled: true,
              Admin: true,
              Modules: ['sites'],
            },
          }
        else if (path === '/api/me')
          json = {
            User: { ID: 'local:admin', Username: 'admin', Admin: true, Modules: ['sites'] },
            Resources: [],
          }
        else if (path === '/api/state')
          json = {
            Data: {},
            Policy: { State: 'applied', Active: { Version: 1 }, DesiredVersion: 1 },
          }
        else if (path === '/api/sites' && req.method() === 'GET')
          json = { Sites: sites, Available: true, MappingPorts: { Start: 53000, End: 53009 } }
        else if (path.startsWith('/api/sites') && ['POST', 'PUT'].includes(req.method())) {
          posts++
          saved = req.postDataJSON()
          if (req.method() === 'POST')
            sites.push({ ...saved, ID: 'created', CredentialState: '待签发' })
          else Object.assign(sites[1], saved)
        } else throw Error(path)
        await route.fulfill({ json })
      },
    )
    await page.goto(new URL('/admin', process.env.OPENVPN_TEST_URL).href)
    await page.getByRole('button', { name: '添加节点', exact: true }).click()
    await page.getByLabel('节点名称', { exact: true }).fill('办公室节点')
    assert.equal(await page.getByLabel('地址映射', { exact: true }).count(), 0)
    await page.getByLabel('接入协议', { exact: true }).click()
    await page
      .locator('.ant-select-dropdown:visible')
      .getByText('WireGuard', { exact: true })
      .click()
    assert.equal(await page.getByLabel('地址映射', { exact: true }).count(), 0)
    await page.getByLabel('访问方式', { exact: true }).click()
    await page
      .locator('.ant-select-dropdown:visible')
      .getByText('内网资源访问', { exact: true })
      .click()
    await page.getByLabel('承载 IPv4 网段', { exact: true }).fill('192.168.10.0/24')
    await page.getByLabel('地址映射', { exact: true }).click()
    await page.getByText(/允许范围：53000–53009/).waitFor()
    await page.getByLabel('VPN 访问网段', { exact: true }).fill('172.22.102.0/24')
    const port = page.getByLabel('节点 UDP 端口', { exact: true }),
      save = page.getByRole('button', { name: '保存并发布', exact: true })
    await port.fill('53000')
    await save.click()
    await page.getByText('UDP 端口已被其他节点占用', { exact: true }).waitFor()
    assert.equal(posts, 0)
    await port.fill('53001.5')
    await save.click()
    await page.getByText('端口必须是允许范围内的整数', { exact: true }).waitFor()
    assert.equal(posts, 0)
    await port.fill('53009')
    await save.click()
    await page.getByRole('dialog').waitFor({ state: 'hidden' })
    assert.equal(saved.MappingPort, 53009)
    assert.deepEqual(saved.Mappings, [{ Real: '192.168.10.0/24', Access: '172.22.102.0/24' }])
    await page
      .getByRole('row')
      .filter({ hasText: '办公室节点' })
      .getByRole('button', { name: '编辑', exact: true })
      .click()
    await save.click()
    await page.getByRole('dialog').waitFor({ state: 'hidden' })
    assert.equal(posts, 2)
    assert.equal(
      await page.getByRole('menuitem', { name: 'WireGuard配置', exact: true }).count(),
      0,
    )
    for (const width of [1440, 390]) {
      await page.setViewportSize({ width, height: 1000 })
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1))
      await page.screenshot({ path: '/tmp/openvpn-mapping-' + width + '.png', fullPage: true })
    }
    assert.deepEqual(errors, [])
    console.log(
      'PASS: custom range, conditional mapping, pending duplicate, integer validation, upper boundary, unchanged own port and scoped admin',
    )
  } finally {
    await browser.close()
  }
}
main().catch((e) => {
  console.error(e)
  process.exitCode = 1
})
