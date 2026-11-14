const assert = require('node:assert/strict')
const { chromium } = require('playwright-core')

async function main() {
  const { OPENVPN_TEST_URL: url, CHROME_PATH: executablePath } = process.env
  assert(url && executablePath, 'Set OPENVPN_TEST_URL and CHROME_PATH')
  const browser = await chromium.launch({ executablePath })
  try {
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } })
    page.setDefaultTimeout(7000)
    const errors = []
    page.on('pageerror', (error) => errors.push(error.message))
    const user = { ID: 'operator', Username: 'operator', Admin: true, Modules: ['vpn'] }
    const config = { PublicHost: 'vpn.example.test', Protocol: 'udp', Port: 1194 }
    let publishes = 0
    await page.route(
      (req) => req.pathname.startsWith('/api/'),
      async (route) => {
        const req = route.request()
        const path = new URL(req.url()).pathname
        const json = (body) => route.fulfill({ json: body })
        if (path === '/api/session') return json({ CSRF: 'fixture', User: user })
        if (path === '/api/me') return json({ User: user, Resources: [] })
        if (path === '/api/state') return json({ Data: { Instance: config } })
        if (path === '/api/config/preview') {
          const candidate = req.postDataJSON()
          assert.equal(candidate.PublicHost, 'edited.example.test')
          assert.equal(req.headers()['x-csrf-token'], 'fixture')
          return json({
            Current: { ...candidate, ...config },
            Candidate: candidate,
            Revision: '1',
            Redownload: true,
          })
        }
        if (path === '/api/config') {
          publishes++
          return json({})
        }
        throw new Error(req.method() + ' ' + path)
      },
    )

    await page.goto(new URL('/admin/openvpn', url).href)
    const host = page.getByLabel('客户端连接地址', { exact: true })
    await host.fill('edited.example.test')
    const refreshed = page.waitForResponse(
      (response) => new URL(response.url()).pathname === '/api/state',
    )
    await page.evaluate(() => window.dispatchEvent(new Event('focus')))
    await refreshed
    await page.getByRole('tab', { name: '域名解析', exact: true }).click()
    await page.getByRole('tab', { name: '连接设置', exact: true }).click()
    assert.equal(await host.inputValue(), 'edited.example.test')
    await page.getByRole('button', { name: '预览变更', exact: true }).click()
    const dialog = page.getByRole('dialog')
    await dialog.getByText('edited.example.test', { exact: true }).waitFor()
    await dialog.getByRole('button', { name: /返回编辑/ }).click()
    await dialog.waitFor({ state: 'hidden' })
    assert.equal(publishes, 0)
    assert.deepEqual(errors, [])
    console.log(
      'PASS: configuration draft survives refresh and preview uses edited value without publishing',
    )
  } finally {
    await browser.close()
  }
}

main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
