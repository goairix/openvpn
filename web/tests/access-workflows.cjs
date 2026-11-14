const assert = require('node:assert/strict')
const { chromium } = require('playwright-core')

async function main() {
  const { OPENVPN_TEST_URL: url, CHROME_PATH: executablePath } = process.env
  assert(url && executablePath, 'Set OPENVPN_TEST_URL and CHROME_PATH')
  const browser = await chromium.launch({ executablePath })
  try {
    const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } })
    const errors = []
    page.on('pageerror', (error) => errors.push(error.message))
    page.setDefaultTimeout(7000)
    let user = {
      ID: 'operator',
      Username: 'operator',
      DisplayName: '测试管理员',
      Admin: true,
      SuperAdmin: true,
      Enabled: true,
    }
    const target = {
      ID: 'target',
      Username: 'target',
      DisplayName: '目标管理员',
      Source: '',
      Admin: true,
      SuperAdmin: false,
      Enabled: true,
      Modules: [],
    }
    const users = [target]
    const resources = { office: ['192.0.2.0/24'] }
    const names = { office: '办公室网段' }
    const grants = []
    let blockCreate = true
    const createStarted = Promise.withResolvers()
    const releaseCreate = Promise.withResolvers()
    let direct = [],
      savedModules
    await page.route(
      (req) => req.pathname.startsWith('/api/'),
      async (route) => {
        const req = route.request()
        const path = new URL(req.url()).pathname
        const method = req.method()
        const json = (body) => route.fulfill({ json: body })
        assert.equal(req.headers()['x-session-realm'], 'admin')
        if (method !== 'GET') assert.equal(req.headers()['x-csrf-token'], 'fixture')
        if (path === '/api/session') return json({ CSRF: 'fixture', User: user })
        if (path === '/api/me') return json({ User: user, Resources: [] })
        if (path === '/api/state')
          return json({
            Data: {
              Users:
                user.SuperAdmin || user.Modules.includes('accounts')
                  ? users
                  : users.map(({ ID, Username, DisplayName }) => ({ ID, Username, DisplayName })),
              Resources: resources,
              ResourceNames: names,
              Grants: grants,
            },
          })
        if (path === '/api/sessions') return json({ Available: true, Sessions: [] })
        if (path === '/api/users' && method === 'POST') {
          const values = req.postDataJSON()
          assert.deepEqual(values, {
            Username: 'newuser',
            DisplayName: '新建用户',
            Password: 'fixture-password',
          })
          if (blockCreate) {
            createStarted.resolve()
            await releaseCreate.promise
            return route.fulfill({ status: 503, json: { Error: '测试：账号保存暂时失败' } })
          }
          users.push({ ...values, ID: 'new', Source: '', Enabled: true })
          return json({})
        }
        if (path === '/api/users/target')
          return json({
            User: target,
            Membership: { Departments: [], Groups: [] },
            DirectResourceIDs: direct,
            Resources: [],
          })
        if (path === '/api/users/target/modules') {
          savedModules = req.postDataJSON().Modules
          target.Modules = savedModules
          return json({})
        }
        if (path === '/api/users/target/resources') {
          direct = req.postDataJSON().ResourceIDs
          return json({})
        }
        if (path === '/api/resources' && method === 'POST') {
          const values = req.postDataJSON()
          assert.deepEqual(values, {
            Name: '测试资源',
            SiteID: '',
            Addresses: ['198.51.100.0/24', '203.0.113.5'],
          })
          resources.new = values.Addresses
          names.new = values.Name
          return json({})
        }
        if (path === '/api/grants' && method === 'POST') {
          const grant = req.postDataJSON()
          assert.deepEqual(grant, { Kind: 'user', SubjectID: 'target', ResourceID: 'new' })
          grants.push(grant)
          return json({})
        }
        throw new Error(method + ' ' + path)
      },
    )
    const go = async (path) => page.goto(new URL(path, url).href)
    const focus = async () => page.evaluate(() => window.dispatchEvent(new Event('focus')))
    const button = (name) => page.getByRole('button', { name, exact: typeof name === 'string' })
    const menu = (name) => page.getByRole('menuitem', { name, exact: true })
    const dialog = page.getByRole('dialog')
    const pick = async (field, label) => {
      await dialog.getByLabel(field, { exact: true }).click()
      await page.locator('.ant-select-dropdown:visible').getByText(label, { exact: true }).click()
    }
    await go('/admin/users')
    await button('创建用户').click()
    await dialog.getByLabel('账号名', { exact: true }).fill('newuser')
    await dialog.getByLabel('显示名', { exact: true }).fill('新建用户')
    await dialog.getByLabel('密码（至少 8 个字符）', { exact: true }).fill('fixture-password')
    await dialog.getByRole('button', { name: /^保\s*存$/ }).click()
    await createStarted.promise
    await dialog.getByRole('button', { name: /^取\s*消$/ }).click()
    await page.keyboard.press('Escape')
    assert(await dialog.isVisible())
    blockCreate = false
    releaseCreate.resolve()
    await dialog.getByText('测试：账号保存暂时失败', { exact: true }).waitFor()
    await dialog.getByRole('button', { name: /^保\s*存$/ }).click()
    await page.getByText('新建用户', { exact: true }).waitFor()
    await button('target的更多操作').click()
    await menu('模块权限').click()
    await dialog.getByRole('checkbox', { name: '接入节点', exact: true }).check()
    await button('保存模块权限').click()
    await dialog.getByText('模块权限已保存', { exact: true }).waitFor()
    assert.deepEqual(savedModules, ['sites'])
    await dialog.getByRole('tab', { name: '资源授权', exact: true }).click()
    await pick('用户直接授权资源', '办公室网段')
    await dialog.getByRole('heading', { name: '直接授权', exact: true }).click()
    await button(/保存资源授权/).click()
    await dialog.getByText('资源授权已生效', { exact: true }).waitFor()
    assert.deepEqual(direct, ['office'])

    user = { ...user, SuperAdmin: false, Modules: ['accounts', 'resources'] }
    await focus()
    await dialog.waitFor({ state: 'hidden' })
    await button('target的更多操作').click()
    await menu('查看详情').waitFor()
    for (const action of ['模块权限', '设为普通用户', '重置密码', '停用账号', '删除用户'])
      assert.equal(await menu(action).count(), 0)
    await menu('查看详情').click()
    await dialog.getByRole('tab', { name: '资源授权', exact: true }).waitFor()
    user = { ...user, Modules: ['accounts'] }
    await focus()
    await dialog.waitFor({ state: 'hidden' })
    assert.equal(new URL(page.url()).pathname, '/admin/users')

    await button('创建用户').click()
    await dialog.waitFor()
    user = { ...user, Modules: ['resources'] }
    await focus()
    await page.waitForURL('**/admin/resources')
    await dialog.waitFor({ state: 'hidden' })
    assert.equal(await page.getByText('目标管理员', { exact: true }).count(), 0)
    await button('添加资源').click()
    await dialog.getByLabel('资源名称', { exact: true }).fill('测试资源')
    await dialog
      .getByLabel('IPv4 地址或 CIDR', { exact: true })
      .fill('198.51.100.0/24，203.0.113.5')
    await dialog.getByRole('button', { name: /^保\s*存$/ }).click()
    await page.getByText('测试资源', { exact: true }).waitFor()
    await page.getByRole('tab', { name: '授权关系', exact: true }).click()
    await button('授予访问').click()
    await pick('授权对象', '目标管理员')
    await pick('资源', '测试资源')
    await dialog.getByRole('button', { name: /^保\s*存$/ }).click()
    await page.getByRole('row').filter({ hasText: '目标管理员' }).waitFor()
    assert.equal(grants.length, 1)
    assert.deepEqual(errors, [])
    console.log(
      'PASS: account creation, module and direct grants, protected admin, permission revalidation, resources and grants',
    )
  } finally {
    await browser.close()
  }
}

main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
