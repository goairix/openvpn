// Browser contract test: fixture the external gateway responses; do not disconnect real users.
const assert = require('node:assert/strict')
const { chromium } = require('playwright-core')
async function main() {
  const {
    OPENVPN_TEST_URL: url,
    OPENVPN_TEST_USERNAME: username,
    OPENVPN_TEST_PASSWORD: password,
    CHROME_PATH: executablePath,
  } = process.env
  assert(
    url && username && password && executablePath,
    'Set the browser test environment variables',
  )
  const browser = await chromium.launch({ executablePath })
  try {
    const page = await browser.newPage({
      ignoreHTTPSErrors: true,
      viewport: { width: 1440, height: 1000 },
    })
    const target = {
      ClientID: '0',
      CommonName: 'dev-test',
      RemoteAddress: '192.0.2.10:1234',
      ConnectedAt: '2026-11-13T00:00:00Z',
    }
    const row = {
      ...target,
      UserID: 'local:test',
      Username: 'test',
      DisplayName: '断连验收',
      TunnelIP: '10.8.0.2',
      BytesReceived: 100,
      BytesSent: 200,
    }
    let rows = [row, { ...row, ClientID: '1', RemoteAddress: '192.0.2.11:1234' }],
      calls = 0
    const errors = []
    page.on('pageerror', (e) => errors.push(e.message))
    const user = {
      ID: 'local:operator',
      Username: 'operator',
      Admin: true,
      Enabled: true,
      Modules: ['sessions'],
    }
    await page.route('**/api/session', (route) =>
      route.fulfill({
        json:
          route.request().method() === 'POST'
            ? { CSRF: 'test', User: user }
            : { Error: '需要登录' },
        status: route.request().method() === 'POST' ? 200 : 401,
      }),
    )
    await page.route('**/api/me', (route) =>
      route.fulfill({ json: { User: user, Resources: [], VPNConfigured: true } }),
    )
    await page.route('**/api/state', (route) => route.fulfill({ json: { Data: {} } }))
    await page.route('**/api/wireguard/peers', (route) =>
      route.fulfill({ json: { Available: true, Peers: [] } }),
    )
    await page.route('**/api/sessions', (route) =>
      route.fulfill({
        json: { Available: true, ObservedAt: target.ConnectedAt, Sessions: rows, OnlineUsers: 1 },
      }),
    )
    await page.route('**/api/sessions/disconnect', async (route) => {
      assert.deepEqual(route.request().postDataJSON(), target)
      calls++
      if (calls === 1) await route.fulfill({ status: 409, json: { Error: '测试网关暂时不可用' } })
      else {
        rows = rows.slice(1)
        await route.fulfill({ json: {} })
      }
    })
    await page.goto(new URL('/admin/sessions', url).href)
    await page.getByLabel('账号名', { exact: true }).fill(username)
    await page.getByLabel('密码', { exact: true }).fill(password)
    await page.getByRole('button', { name: /^登\s*录$/ }).click()
    await page.getByRole('heading', { name: '在线会话', exact: true }).waitFor()
    const selected = page.getByRole('row').filter({ hasText: target.RemoteAddress })
    const open = async () => {
      await selected.getByRole('button', { name: '断开连接', exact: true }).click()
      const dialog = page.getByRole('dialog')
      await dialog.getByText(/自动重连/).waitFor()
      return dialog
    }
    let dialog = await open()
    await dialog.getByRole('button', { name: /^取\s*消$/ }).click()
    await dialog.waitFor({ state: 'hidden' })
    assert.equal(calls, 0)
    dialog = await open()
    await dialog.getByRole('button', { name: '断开连接', exact: true }).click()
    await page.getByText('测试网关暂时不可用', { exact: true }).waitFor()
    await selected.waitFor()
    dialog = await open()
    await dialog.getByRole('button', { name: '断开连接', exact: true }).click()
    await selected.waitFor({ state: 'hidden' })
    await page.getByRole('row').filter({ hasText: '192.0.2.11:1234' }).waitFor()
    assert.equal(calls, 2)
    assert.deepEqual(errors, [])
    console.log(
      'PASS: cancellation sends nothing, exact session target, visible failure, success refresh retains other session',
    )
  } finally {
    await browser.close()
  }
}
main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
