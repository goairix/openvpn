// Run against an isolated configured gateway; this smoke test never publishes configuration.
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
    'Set OPENVPN_TEST_URL, OPENVPN_TEST_USERNAME, OPENVPN_TEST_PASSWORD and CHROME_PATH',
  )
  const browser = await chromium.launch({ executablePath })
  try {
    const page = await browser.newPage({
      ignoreHTTPSErrors: true,
      viewport: { width: 1440, height: 1000 },
    })
    const errors = []
    page.on('pageerror', (error) => errors.push(error.message))
    page.setDefaultTimeout(15000)
    await page.goto(new URL('/admin', url).href)
    await page.getByLabel('账号名', { exact: true }).fill(username)
    await page.getByLabel('密码', { exact: true }).fill(password)
    await page.getByRole('button', { name: /^登\s*录$/ }).click()
    await page.waitForURL('**/admin/overview')
    await page.getByText('服务状态', { exact: true }).waitFor()

    const go = async (name) => {
      await page.getByRole('menuitem', { name, exact: true }).click()
      await page.getByRole('heading', { name, exact: true }).waitFor()
    }
    for (const [group, name] of [
      ['网络配置', 'VPN配置'],
      ['系统配置', '身份集成'],
    ]) {
      const section = page
        .locator('.ant-menu-item-group')
        .filter({ has: page.getByText(group, { exact: true }) })
      assert.deepEqual(
        await section.getByRole('menuitem').allTextContents(),
        group === '网络配置' ? [name, 'WireGuard配置', '接入节点'] : [name],
      )
    }
    await go('VPN配置')
    const host = page.getByLabel('客户端连接地址', { exact: true })
    const original = await host.inputValue()
    await host.fill('preview.example.com')
    await page.getByRole('tab', { name: '域名解析', exact: true }).click()
    await page.getByLabel('DNS 服务器', { exact: true }).waitFor()
    await page.getByRole('tab', { name: '连接设置', exact: true }).click()
    assert.equal(await host.inputValue(), 'preview.example.com')
    await page.getByRole('button', { name: '预览变更', exact: true }).click()
    const modal = page.getByRole('dialog')
    await modal.getByRole('cell', { name: 'preview.example.com', exact: true }).waitFor()
    await modal.getByRole('button', { name: '返回编辑', exact: true }).click()
    await page.getByRole('button', { name: '重置修改', exact: true }).click()
    assert.equal(await host.inputValue(), original)

    await go('身份集成')
    await page.getByLabel('服务器地址', { exact: true }).fill('')
    await page.getByRole('tab', { name: '字段映射', exact: true }).click()
    await page.getByLabel('用户 ID', { exact: true }).waitFor()
    await page.getByRole('button', { name: '保存配置', exact: true }).click()
    // Validation in a hidden tab must move the user to the visible error.
    await page.getByText('请填写服务器地址', { exact: true }).waitFor()
    assert.equal(await page.getByRole('tab', { selected: true }).textContent(), '连接设置')

    await go('用户管理')
    await page.getByLabel('账号来源筛选', { exact: true }).click()
    await page
      .locator('.ant-select-dropdown:visible .ant-select-item-option-content')
      .filter({ hasText: /^本地账号$/ })
      .click()
    await page.getByLabel('角色筛选', { exact: true }).click()
    await page
      .locator('.ant-select-dropdown:visible .ant-select-item-option-content')
      .filter({ hasText: /^超级管理员$/ })
      .click()
    await page.getByLabel('搜索账号或姓名', { exact: true }).fill(username)
    await page
      .getByRole('row')
      .filter({ hasText: username })
      .getByRole('button', { name: '资源授权', exact: true })
      .click()
    const drawer = page.getByRole('dialog')
    await drawer.getByRole('heading', { name: '直接授权', exact: true }).waitFor()
    await page.setViewportSize({ width: 390, height: 844 })
    await page.waitForFunction(
      () => document.querySelector('.sidebar').getBoundingClientRect().width === 0,
    )
    await page.waitForFunction(() =>
      document.getAnimations().every((animation) => animation.playState !== 'running'),
    )
    const box = await drawer.boundingBox()
    assert(box.x >= 0 && box.x + box.width <= 391, 'Drawer must fit a narrow viewport')
    await page.keyboard.press('Escape')
    await drawer.waitFor({ state: 'hidden' })
    await page.waitForFunction(() =>
      document.getAnimations().every((animation) => animation.playState !== 'running'),
    )
    assert(
      await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
      'No document overflow on mobile',
    )
    await page.locator('.ant-layout-sider-zero-width-trigger').click()
    await go('VPN配置')
    await page.locator('.ant-layout-sider-zero-width-trigger').click()
    await page.waitForFunction(
      () => document.querySelector('.sidebar').getBoundingClientRect().width === 0,
    )
    await page.getByRole('tab', { name: '地址路由', exact: true }).click()
    await page.getByLabel('隧道网段', { exact: true }).waitFor()
    assert(
      await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
      'Settings must fit a narrow viewport',
    )
    assert.deepEqual(errors, [])
    console.log(
      'PASS: grouped navigation, config preview/reset, hidden-tab validation, user resource drawer, mobile layout; no JS errors',
    )
  } finally {
    await browser.close()
  }
}
main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
