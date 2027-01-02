// The page in a real browser.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { after, before, test } from 'node:test'

import { type Browser, chromium, type Page } from 'playwright'

import { FakeWallet } from './fake-wallet'
import { PIURI } from '../src/didcomm/message'
import { ask, invoke, newSigner, payload, startWorld, type World } from './helpers'

let world: World
let browser: Browser
before(async () => {
  execFileSync('npm', ['run', 'build'], { stdio: 'pipe' })
  ;[world, browser] = await Promise.all([startWorld({ service: 4140, id: 4141 }), chromium.launch()])
})
after(async () => {
  await browser?.close()
  await world?.end()
})
async function open(path: string) {
  const page = await (await browser.newContext()).newPage()
  const errors: string[] = []
  page.on('pageerror', (error) => errors.push(error.message))
  page.on('console', (message) => message.type() === 'error' && errors.push(message.text()))
  await page.goto(world.url + path)
  return { page, errors }
}
/** Everything the browser keeps for the site. */
const kept = (page: Page) => page.evaluate(async () => ({ local: localStorage.length, session: sessionStorage.length, databases: (await indexedDB.databases()).length }))

test('Alice gives a permission, and revokes it', async () => {
  const agent = await newSigner()
  const { page, errors } = await open(`/?${new URLSearchParams({ agent: agent.did, name: 'Example Editing Agent', role: 'cawg.editor' })}`)
  await page.getByLabel('How long').selectOption('7')
  await page.getByRole('button', { name: 'Continue with your Citizen Card' }).click()
  await page.getByRole('link', { name: 'alice' }).click()

  await page.getByRole('heading', { name: 'Let Example Editing Agent sign for you?' }).waitFor()
  const text = await page.locator('main').innerText()
  for (const shown of ['Alice Example', 'AI agent', 'Editor', agent.did, 'Nobody has checked']) assert.ok(text.includes(shown), shown)
  assert.equal(await world.db.collection('permissions').countDocuments(), 0)
  await page.getByRole('button', { name: 'Give permission' }).click()
  await page.getByRole('heading', { name: 'Example Editing Agent can sign for you' }).waitFor()
  assert.deepEqual(await kept(page), { local: 0, session: 0, databases: 0 })

  const url = await page.locator('a.id').getAttribute('href')
  const zcap = (await (await fetch(url!)).json()) as any
  assert.equal((await ask(world, await invoke(zcap, payload(), agent, Date.now()))).status, 200)

  await page.getByRole('button', { name: 'Your permissions' }).click()
  await page.getByRole('link', { name: 'alice' }).click()
  await page.getByText('Active', { exact: true }).waitFor()
  page.once('dialog', (dialog) => dialog.accept())
  await page.getByRole('button', { name: 'Revoke' }).click()
  await page.getByText('Revoked', { exact: true }).waitFor()
  assert.equal(await page.getByRole('button', { name: 'Revoke' }).count(), 0)
  assert.equal((await ask(world, await invoke(zcap, payload(), agent, Date.now()))).error, 'cawg.delegation.revoked')
  assert.deepEqual(errors, [])
})

test('Alice approves in her wallet, then says whose card it was', async () => {
  const agent = await newSigner()
  const { page, errors } = await open(`/?agent=${agent.did}&name=Helper`)
  await page.getByRole('button', { name: 'Approve in your wallet' }).click()
  await page.getByRole('heading', { name: 'Approve in your wallet' }).waitFor()
  await page.context().grantPermissions(['clipboard-read', 'clipboard-write'])
  await page.getByRole('button', { name: 'Copy the request' }).click()
  await page.getByRole('button', { name: 'Copied' }).waitFor()
  const wallet = await (await FakeWallet.new()).open(await page.evaluate(() => navigator.clipboard.readText()))
  // What the code says is the same, and there is something in it
  assert.ok(await page.locator('canvas').evaluate((canvas: HTMLCanvasElement) => new Set(canvas.getContext('2d')!.getImageData(0, 0, canvas.width, canvas.height).data).size > 1))
  const request = await wallet.asked()
  await page.getByText('Approve it there').waitFor()
  await wallet.grant(request, 'pseudonymous')
  const { link_url } = (await wallet.next('ack')).body as { link_url: string }
  wallet.close()
  await page.getByRole('heading', { name: 'Helper can sign for you' }).waitFor()
  await page.getByText('Files don’t say your name.').waitFor()
  await page.getByRole('alert').getByText('doesn’t work yet').waitFor()

  world.id.cardKeys.alice = wallet.signer.did
  await page.goto(world.url + new URL(link_url).pathname)
  await page.getByRole('button', { name: 'Continue with your Citizen Card' }).click()
  await page.getByRole('link', { name: 'alice' }).click()
  await page.getByText('don’t say your name').waitFor()
  assert.deepEqual(errors, [])
})

test('Alice declines in her wallet; an invitation opened in a browser', async () => {
  const { page, errors } = await open(`/?agent=${(await newSigner()).did}&name=Helper`)
  const answer = page.waitForResponse(`${world.url}/api/wallet`)
  await page.getByRole('button', { name: 'Approve in your wallet' }).click()
  const { invitation } = await (await answer).json()
  const wallet = await (await FakeWallet.new()).open(invitation)
  const request = await wallet.asked()
  wallet.send(wallet.compose(`${PIURI}/decline`, { reason: 'no' }, { thid: request.id, expires_time: request.expires_time }))
  await page.getByRole('alert').getByText('You declined it').waitFor()
  wallet.close()
  await page.goto(invitation)
  await page.getByRole('heading', { name: 'Open this in your wallet' }).waitFor()
  assert.deepEqual(errors, [])
})

test('the card isn’t shown; a visit that is over; a bad agent ID', async () => {
  const agent = await newSigner()
  const { page } = await open(`/?agent=${agent.did}&name=Helper`)
  await page.getByRole('button', { name: 'Continue with your Citizen Card' }).click()
  await page.getByRole('link', { name: 'cancel' }).click()
  await page.getByRole('alert').getByText('nothing was signed').waitFor()
  await page.goto(`${world.url}/approve`)
  await page.getByRole('alert').getByText('Show your Citizen Card first.').waitFor()

  await page.goto(`${world.url}/`)
  await page.getByLabel('Agent’s name').fill('Helper')
  await page.getByLabel('Agent’s ID').fill('not an ID')
  await page.getByRole('button', { name: 'Continue with your Citizen Card' }).click()
  await page.getByRole('alert').getByText('did:key').waitFor()
})

test('a name can’t add anything to the page', async () => {
  const agent = await newSigner()
  const name = '<img src=x onerror=document.title=1>'
  const { page, errors } = await open(`/?${new URLSearchParams({ agent: agent.did, name })}`)
  await page.getByRole('button', { name: 'Continue with your Citizen Card' }).click()
  await page.getByRole('link', { name: 'alice' }).click()
  await page.getByRole('heading', { name: `Let ${name} sign for you?` }).waitFor()
  assert.equal(await page.locator('img').count(), 0)
  assert.deepEqual(errors, [])
})

test('nothing runs off the side of a phone', async () => {
  const context = await browser.newContext({ viewport: { width: 360, height: 740 } })
  const page = await context.newPage()
  const fits = async (step: string) => assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 360, step)
  await page.goto(`${world.url}/?${new URLSearchParams({ agent: (await newSigner()).did, name: 'W'.repeat(80) })}`)
  await page.getByRole('button', { name: 'Continue with your Citizen Card' }).waitFor()
  await fits('choose')
  await page.getByRole('button', { name: 'Continue with your Citizen Card' }).click()
  await page.getByRole('link', { name: 'alice' }).click()
  await page.getByRole('button', { name: 'Give permission' }).waitFor()
  await fits('approve')
  await page.getByRole('button', { name: 'Give permission' }).click()
  await page.getByRole('button', { name: 'Copy the link' }).waitFor()
  await fits('given')
  await page.getByRole('button', { name: 'Your permissions' }).click()
  await page.getByRole('link', { name: 'alice' }).click()
  await page.getByRole('button', { name: 'Revoke' }).first().waitFor()
  await fits('permissions')
  await page.goto(`${world.url}/?agent=${(await newSigner()).did}&name=Helper`)
  await page.getByRole('button', { name: 'Approve in your wallet' }).click()
  await page.locator('canvas').waitFor()
  await fits('wallet')
})
