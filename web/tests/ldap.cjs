const assert = require('node:assert/strict')
const { chromium } = require('playwright-core')
async function main() {
  const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH })
  try {
    const page = await browser.newPage({ ignoreHTTPSErrors: true })
    const user = { ID: 'local:operator', Username: 'operator', Admin: true, Modules: ['directory'] }
    let config = {
      ID: 'ldap',
      URL: 'ldaps://ldap.example.test',
      BindDN: 'cn=reader,dc=test',
      BaseDN: 'dc=test',
      StartTLS: false,
      Fields: {},
    }
    const requests = []
    await page.route(
      (url) => url.pathname.startsWith('/api/'),
      async (route) => {
        const path = new URL(route.request().url()).pathname
        let json
        if (path === '/api/session') json = { CSRF: 'test', User: user }
        else if (path === '/api/me') json = { User: user, Resources: [] }
        else if (path === '/api/state') json = { Data: {} }
        else if (path === '/api/directory') {
          if (route.request().method() === 'PUT') {
            config = route.request().postDataJSON()
            requests.push(config)
            config = { ...config, Password: '' }
          }
          json = { Config: config, HasPassword: true }
        } else if (path === '/api/directory/test') {
          requests.push(route.request().postDataJSON())
          json = { Users: 2, Departments: 0, Groups: 0 }
        } else throw Error(path)
        await route.fulfill({ json })
      },
    )
    await page.goto(new URL('/admin', process.env.OPENVPN_TEST_URL).href)
    await page.getByLabel('服务器地址', { exact: true }).fill('ldap://192.0.2.1:389')
    await page.getByText(/普通 LDAP 不加密连接/).waitFor()
    await page.getByLabel('绑定密码', { exact: true }).fill('test-only-password')
    await page.getByRole('button', { name: '测试连接', exact: true }).click()
    await page.getByText(/连接成功，读取到 2 位用户/).waitFor()
    assert.equal(requests.at(-1).StartTLS, false)
    await page.getByRole('switch', { name: '启用 StartTLS', exact: true }).click()
    await page.getByText(/普通 LDAP 不加密连接/).waitFor({ state: 'hidden' })
    await page.getByRole('button', { name: '保存配置', exact: true }).click()
    await page.getByText('LDAP 配置已保存', { exact: true }).waitFor()
    assert.equal(requests.at(-1).StartTLS, true)
    await page.reload()
    await page.getByRole('switch', { name: '启用 StartTLS', exact: true }).waitFor()
    assert.equal(
      await page
        .getByRole('switch', { name: '启用 StartTLS', exact: true })
        .getAttribute('aria-checked'),
      'true',
    )
    console.log('PASS: LDAP warning, connection test, StartTLS save and reload')
  } finally {
    await browser.close()
  }
}
main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
