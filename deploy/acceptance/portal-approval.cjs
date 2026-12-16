// Driven by TestPortalApprovalBrowser. Only stage markers belong on stdout.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const readline = require('node:readline')
const { chromium } = require('playwright')

const scenario = process.argv[2]
const origin = 'https://guest.example.test'
const applicant = '林访客'
const purpose = '设备演示'
const lines = readline.createInterface({ input: process.stdin, crlfDelay: Infinity })
const stream = lines[Symbol.asyncIterator]()

async function receive() {
  const line = await stream.next()
  assert.ok(!line.done, 'Go fixture stopped unexpectedly')
  return JSON.parse(line.value)
}

function stage(name) {
  process.stdout.write(name + '\n')
}

function button(scope, name) {
  return scope.getByRole('button', { name, exact: true })
}

async function checkpoint(page, name) {
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), name + ' overflows viewport')
  const dir = process.env.HALOCTA_UI_REVIEW_DIR
  if (!dir || !['system-approve', 'system-deny', 'email-failure'].includes(scenario)) return
  if (scenario === 'system-deny' && name !== 'denied') return
  if (scenario === 'email-failure' && name !== 'delivery-failed') return
  fs.mkdirSync(dir, { recursive: true })
  await page.screenshot({
    path: path.join(dir, 'approval-' + name + '.png'),
    fullPage: true,
    animations: 'disabled',
    mask: [page.getByRole('img', { name: '访客联网审批二维码' })],
    maskColor: '#CBD5E1',
  })
}

async function login(page, user, otp = '') {
  await page.getByLabel('员工账号').fill(user)
  await page.getByLabel('密码', { exact: true }).fill('correct')
  if (otp) await page.getByLabel(/动态码/).fill(otp)
  await button(page, '登录并查看待办').click()
}

async function checkPrivate(page) {
  await button(page, '登录并查看待办').waitFor()
  assert.equal(await page.getByRole('article').count(), 0)
  const body = await page.locator('body').innerText()
  assert.ok(!body.includes(applicant) && !body.includes(purpose), 'request visible before employee login')
}

async function run() {
  const { guest: url, pin, port } = await receive()
  assert.equal(new URL(url).origin, origin)
  assert.ok(Number.isInteger(port) && port > 0 && port <= 65535)
  const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM_EXECUTABLE || undefined,
    args: [
      '--no-proxy-server',
      '--host-resolver-rules=MAP guest.example.test 127.0.0.1:' + port + ', MAP * ~NOTFOUND',
      '--ignore-certificate-errors-spki-list=' + pin,
    ],
  })
  try {
    const errors = []
    async function openPage(options) {
      const context = await browser.newContext({ ...options, serviceWorkers: 'block', locale: 'zh-CN' })
      await context.route('**/*', route => {
        if (new URL(route.request().url()).origin === origin) return route.continue()
        errors.push('unexpected outbound request')
        return route.abort()
      })
      const page = await context.newPage()
      page.setDefaultTimeout(12000)
      page.on('pageerror', err => errors.push(err.message))
      return page
    }
    const guest = await openPage({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true })
    const staff = await openPage({ viewport: { width: 1280, height: 900 } })
    let navigations = 0
    let submissions = 0
    guest.on('framenavigated', frame => {
      if (frame === guest.mainFrame()) navigations++
    })
    guest.on('request', request => {
      if (request.method() === 'POST') submissions++
    })
    await guest.goto(url)
    const apply = guest.getByRole('link', { name: '申请访客接入', exact: true })
    if (await apply.isVisible()) await apply.click()
    await guest.getByLabel(/访客姓名或称呼/).fill(applicant)
    await guest.getByLabel(/来访事由/).fill(purpose)
    await checkpoint(guest, 'application')
    await button(guest, '提交访客申请').click()
    await guest.getByRole('status').filter({ hasText: '正在等待员工审批' }).waitFor()
    await guest.getByText(/审批剩余约 5 分钟/).waitFor()
    assert.equal(await guest.getByText(/本次接入授权至/).count(), 0)
    await checkpoint(guest, 'pending')
    stage('submitted')
    const { inbox, otp } = await receive()
    assert.equal(new URL(inbox).origin, origin)
    if (scenario === 'email-approve') {
      assert.ok(new URL(inbox).searchParams.has('item'))
      assert.match(otp, /^\d{6}$/)
      await guest.getByText(/已向审批人发送邮件提醒/).waitFor()
    } else if (scenario === 'email-failure') {
      await guest.getByText(/邮件提醒未发出/).waitFor()
      await checkpoint(guest, 'delivery-failed')
    }
    assert.doesNotMatch(await guest.locator('body').innerText(), /synthetic delivery failure|alice@example.org/)
    await staff.goto(inbox)
    await staff.getByRole('heading', { name: '访客审批待办' }).waitFor()
    await checkPrivate(staff)
    if (scenario === 'email-approve' || scenario === 'system-approve') {
      // Neither a valid non-reviewer nor the reviewer without their required OTP may see the request.
      await login(staff, scenario === 'email-approve' ? 'alice' : 'bob')
      await staff.getByText(/请核对站点账号、密码和审批权限/).waitFor()
      await checkPrivate(staff)
    }
    await login(staff, 'alice', otp)
    const request = staff.getByRole('article').filter({ hasText: applicant })
    await request.getByText(purpose, { exact: true }).waitFor()
    await request.getByText('审批剩余约 5 分钟', { exact: true }).waitFor()
    const cookieName = '__Host-halocta-review-global'
    const session = (await staff.context().cookies(origin)).find(cookie => cookie.name === cookieName)
    assert.ok(session && session.secure && session.httpOnly && session.sameSite === 'Strict')
    assert.ok(!(await guest.context().cookies(origin)).some(cookie => cookie.name === cookieName))
    await checkpoint(staff, 'inbox')
    const deny = scenario === 'system-deny'
    const pending = navigations
    await button(request, deny ? '拒绝' : '批准接入').click()
    await staff.getByText(deny ? '已拒绝该申请。' : '已批准，等待接入设备确认放行。', { exact: true }).waitFor()
    assert.equal(await request.count(), 0)

    // Never reload or navigate the guest page after submission. Its own refresh
    // must first show the decision, then wait for the gateway acknowledgement.
    await guest.getByRole('heading', { name: deny ? '接入申请未通过' : '等待网关放行' }).waitFor()
    assert.ok(navigations > pending)
    assert.equal(await guest.getByText(/审批剩余约|本次接入授权至/).count(), 0)
    await checkpoint(guest, deny ? 'denied' : 'gateway')
    const reviewed = navigations
    stage('reviewed')
    const { grantedUntil } = await receive()
    if (deny) {
      assert.equal(grantedUntil, '')
    } else {
      await guest.getByRole('heading', { name: '已连接访客网络' }).waitFor()
      assert.ok(navigations > reviewed)
      assert.ok(grantedUntil)
      await guest.getByText('本次接入授权至 ' + grantedUntil + '，', { exact: false }).waitFor()
      assert.equal(await guest.getByText(/审批剩余约/).count(), 0)
      await checkpoint(guest, 'connected')
    }
    assert.equal(await guest.locator('meta[http-equiv=refresh]').count(), 0)
    assert.equal(submissions, 1)
    await button(staff, '退出').click()
    await checkPrivate(staff)
    assert.deepEqual(errors, [])
    stage('complete')
  } finally {
    await browser.close()
  }
}

run().catch(err => {
  console.error(err)
  process.exitCode = 1
}).finally(() => lines.close())
