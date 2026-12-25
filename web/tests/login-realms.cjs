// Real-backend check: two tabs in one browser must authenticate and log out independently.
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
    'Set the browser test environment variables; use an isolated super-admin account',
  )
  const browser = await chromium.launch({ executablePath })
  try {
    const context = await browser.newContext({ ignoreHTTPSErrors: true })
    const personal = await context.newPage(),
      admin = await context.newPage()
    const errors = []
    for (const page of [personal, admin]) {
      page.setDefaultTimeout(15000)
      page.on('pageerror', (error) => errors.push(error.message))
    }
    const login = async (page, title) => {
      await page.getByRole('heading', { name: title, exact: true }).waitFor()
      await page.getByLabel('账号名', { exact: true }).fill(username)
      await page.getByLabel('密码', { exact: true }).fill(password)
      await page.getByRole('button', { name: /^登\s*录$/ }).click()
    }
    const status = async (realm) =>
      (
        await context.request.get(new URL('/api/session', url).href, {
          headers: { 'X-Session-Realm': realm },
        })
      ).status()
    await personal.goto(new URL('/', url).href)
    await login(personal, '登录我的 VPN')
    await personal.getByRole('heading', { name: '我的 OpenVPN', exact: true }).waitFor()
    assert.equal(await status('personal'), 200)
    assert.equal(
      await status('admin'),
      401,
      'Personal admin login must not authenticate the management portal',
    )
    await admin.goto(new URL('/admin', url).href)
    await login(admin, '登录管理端')
    await admin.waitForURL('**/admin/overview')
    await admin.getByText('服务状态', { exact: true }).waitFor()
    const cookies = await context.cookies()
    const personalCookie = cookies.find((cookie) => cookie.name === 'openvpn_personal')
    const adminCookie = cookies.find((cookie) => cookie.name === 'openvpn_admin')
    assert(personalCookie?.httpOnly && adminCookie?.httpOnly)
    assert.notEqual(personalCookie.value, adminCookie.value)
    await personal.reload()
    await personal.getByRole('heading', { name: '我的 OpenVPN', exact: true }).waitFor()
    await personal.getByRole('button', { name: '退出登录', exact: true }).click()
    await personal.getByRole('heading', { name: '登录我的 VPN', exact: true }).waitFor()
    assert.equal(await status('personal'), 401)
    assert.equal(await status('admin'), 200)
    await admin.reload()
    await admin.waitForURL('**/admin/overview')
    await admin.getByText('服务状态', { exact: true }).waitFor()
    await login(personal, '登录我的 VPN')
    await personal.getByRole('heading', { name: '我的 OpenVPN', exact: true }).waitFor()
    await admin.getByRole('button', { name: '账号菜单', exact: true }).click()
    await admin.getByRole('menuitem', { name: '退出登录', exact: true }).click()
    await admin.getByRole('heading', { name: '登录管理端', exact: true }).waitFor()
    assert.equal(await status('admin'), 401)
    assert.equal(await status('personal'), 200)
    await personal.reload()
    await personal.getByRole('heading', { name: '我的 OpenVPN', exact: true }).waitFor()
    await personal.getByRole('button', { name: '退出登录', exact: true }).click()
    await personal.getByRole('heading', { name: '登录我的 VPN', exact: true }).waitFor()
    assert.deepEqual(errors, [])
    console.log(
      'PASS: real browser uses distinct tokens; both directions require login and preserve the other portal on logout',
    )
  } finally {
    await browser.close()
  }
}
main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
