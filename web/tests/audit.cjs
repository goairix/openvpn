// UI contract with audit API fixtures; backend tests cover the event-to-description mapping.
const assert = require('node:assert/strict')
const { chromium } = require('playwright-core')
async function main() {
  const { OPENVPN_TEST_URL: url, CHROME_PATH: executablePath } = process.env
  assert(url && executablePath, 'Set OPENVPN_TEST_URL and CHROME_PATH')
  const browser = await chromium.launch({ executablePath })
  try {
    const page = await browser.newPage({
      ignoreHTTPSErrors: true,
      viewport: { width: 1440, height: 1000 },
    })
    const errors = []
    page.on('pageerror', (error) => errors.push(error.message))
    const user = {
      ID: 'local:reviewer',
      Username: 'reviewer',
      DisplayName: '审计员',
      Admin: true,
      SuperAdmin: false,
      Modules: ['audit'],
    }
    const events = [
      {
        At: '2026-11-13T09:00:00Z',
        Actor: 'system',
        ActorName: '系统',
        Action: 'access.migrate',
        Operation: '升级管理员权限规则',
        Target: '系统',
        Detail: '',
        Result: 'recorded',
      },
      {
        At: '2026-11-13T09:01:00Z',
        Actor: 'local:admin',
        ActorName: '管理员（admin）',
        Action: 'user.resources local:alice',
        Operation: '调整资源授权',
        Target: '张三（alice）',
        Detail: '原记录未保存具体资源清单',
        Result: 'recorded',
      },
      {
        At: '2026-11-13T09:02:00Z',
        Actor: 'local:admin',
        ActorName: '管理员（admin）',
        Action: 'user.update local:alice admin=true',
        Operation: '设为普通管理员',
        Target: '张三（alice）',
        Detail: '',
        Result: 'recorded',
      },
      {
        At: '2026-11-13T09:03:00Z',
        Actor: 'local:admin',
        ActorName: '管理员（admin）',
        Action: 'session.disconnect.unconfirmed client=7',
        Operation: '断开连接',
        Target: '192.0.2.1:1234',
        Detail: '会话 7；请查看当前在线会话，确认是否已断开',
        Result: 'unconfirmed',
      },
      {
        At: '2026-11-13T09:04:00Z',
        Actor: 'local:admin',
        ActorName: '管理员（admin）',
        Action: 'resource.remove deadbeef',
        Operation: '删除资源',
        Target: '资源（名称未留存）',
        Detail: '',
        Result: 'recorded',
      },
    ]
    await page.route(
      (url) => url.pathname.startsWith('/api/'),
      (route) => {
        assert.equal(route.request().headers()['x-session-realm'], 'admin')
        const endpoint = new URL(route.request().url()).pathname
        const json =
          endpoint === '/api/session'
            ? { CSRF: 'test', User: user }
            : endpoint === '/api/me'
              ? { User: user, Resources: [], VPNConfigured: true }
              : endpoint === '/api/state'
                ? { Data: {}, Audit: events }
                : null
        assert(json, 'Unexpected API: ' + endpoint)
        return route.fulfill({ json })
      },
    )
    await page.goto(new URL('/admin', url).href)
    await page.getByRole('heading', { name: '操作审计', exact: true }).waitFor()
    const table = page.getByRole('table')
    const text = await table.innerText()
    assert(
      text.includes('调整资源授权') &&
        text.includes('张三（alice）') &&
        text.includes('设为普通管理员'),
    )
    assert(
      !text.includes('user.resources') &&
        !text.includes('local:admin') &&
        !text.includes('deadbeef'),
      'Main table exposes raw internal codes',
    )
    assert.equal(await page.getByRole('menuitem', { name: '用户管理', exact: true }).count(), 0)
    await table.getByText('结果未确认', { exact: true }).waitFor()
    const search = page.getByLabel('搜索操作者、操作或对象', { exact: true })
    await search.fill('张三')
    assert.equal(await table.locator('tbody tr.ant-table-row').count(), 2)
    await search.fill('调整资源授权')
    await table.getByRole('button', { name: '查看记录详情', exact: true }).click()
    const drawer = page.getByRole('dialog')
    await drawer.getByText('原记录未保存具体资源清单', { exact: true }).waitFor()
    assert((await drawer.locator('pre').innerText()).includes('user.resources local:alice'))
    await page.keyboard.press('Escape')
    await drawer.waitFor({ state: 'hidden' })
    await search.fill('deadbeef')
    await table.getByText('资源（名称未留存）', { exact: true }).waitFor()
    await search.fill('不存在的记录')
    await page.getByText('暂无匹配的操作记录', { exact: true }).waitFor()
    await search.fill('')
    if (process.env.OPENVPN_SCREENSHOT_DIR)
      await page.screenshot({
        path: process.env.OPENVPN_SCREENSHOT_DIR + '/audit-desktop.png',
        fullPage: true,
      })
    await page.setViewportSize({ width: 390, height: 844 })
    await table.getByRole('button', { name: '查看记录详情', exact: true }).first().click()
    await drawer.waitFor()
    await page.waitForFunction(() =>
      document.getAnimations().every((animation) => animation.playState !== 'running'),
    )
    const box = await drawer.boundingBox()
    assert(box.x >= 0 && box.x + box.width <= 391)
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
    assert.deepEqual(errors, [])
    console.log(
      'PASS: Chinese audit summary, names, uncertain result, translated/raw search, details, audit-only role and mobile drawer',
    )
  } finally {
    await browser.close()
  }
}
main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
