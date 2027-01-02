// Signing in with the real Utopia ID (its wallet and verifier are its own labelled fakes, so no phone is needed).
// Runs only when told where that project is, installed and built:
//   UTOPIA_ID_DIR=../utopia-id node --import tsx --test test/real-id.test.ts
import assert from 'node:assert/strict'
import { type ChildProcess, spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { after, before, test } from 'node:test'

import { MongoClient } from 'mongodb'
import { type Browser, chromium, type Page } from 'playwright'

import { ask, invoke, MONGO, newSigner, payload, startWorld, type World } from './helpers'

const folder = process.env.UTOPIA_ID_DIR
const skip = folder ? false : 'set UTOPIA_ID_DIR to run it'
const [PORT, ID_PORT] = [4150, 4152]
const issuer = `http://localhost:${ID_PORT}`
const database = `utopia_delegate_test_id_${ID_PORT}`
let world: World
let browser: Browser
let id: ChildProcess
let dir: string

before(async () => {
  if (!folder) return
  dir = mkdtempSync(path.join(tmpdir(), 'utopia-delegate-id-'))
  const { newKey, writeKeys } = await import(path.resolve(folder, 'scripts/keys.ts'))
  writeKeys(path.join(dir, 'keys.json'), [newKey(), newKey()])
  writeFileSync(
    path.join(dir, 'clients.json'),
    JSON.stringify({ clients: [{ id: 'utopia-delegate', name: 'Utopia Delegation Service', redirectUris: [`http://localhost:${PORT}/callback`], scopes: ['openid', 'profile', 'card_key'] }] }),
  )
  const secret = () => randomBytes(32).toString('hex')
  const clientSecret = secret()
  let output = ''
  id = spawn(process.execPath, ['--import', 'tsx', 'server.ts'], {
    cwd: folder,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      PATH: process.env.PATH!,
      HOME: process.env.HOME!,
      NODE_ENV: 'test',
      UTOPIA_ID_FAKES: 'yes',
      PORT: String(ID_PORT),
      PUBLIC_URL: issuer,
      MONGODB_URI: `${MONGO}/${database}`,
      COOKIE_KEYS: secret(),
      SUBJECT_SECRET: secret(),
      SIGNING_KEYS_FILE: path.join(dir, 'keys.json'),
      CLIENTS_FILE: path.join(dir, 'clients.json'),
      CLIENT_SECRET_UTOPIA_DELEGATE: clientSecret,
    },
  })
  for (const stream of [id.stdout!, id.stderr!]) stream.on('data', (data) => (output += data))
  for (let i = 0; !(await fetch(`${issuer}/health`).then((r) => r.ok, () => false)); i++) {
    if (i > 150 || id.exitCode !== null) throw new Error(`Utopia ID did not start:\n${output}`)
    await new Promise((resolve) => setTimeout(resolve, 200))
  }
  ;[world, browser] = await Promise.all([startWorld({ service: PORT, id: 4151 }, { issuer, clientSecret }), chromium.launch()])
})
after(async () => {
  await browser?.close()
  await world?.end()
  id?.kill()
  if (!folder) return
  const mongo = await new MongoClient(MONGO).connect()
  await mongo.db(database).dropDatabase()
  await mongo.close()
  rmSync(dir, { recursive: true, force: true })
})

/** On Utopia ID's page: what the citizen's wallet does. */
async function wallet(page: Page, answer: object) {
  const link = await page.getByRole('link', { name: 'Open in wallet' }).getAttribute('href')
  const response = await fetch(link!, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(answer) })
  assert.ok(response.ok)
}
const alice = { citizen_number: 'UT-11111111', given_name: 'Alice', family_name: 'Example' }

test('a permission given with one wallet, and revoked with another', { skip }, async () => {
  const agent = await newSigner()
  const page = await (await browser.newContext()).newPage()
  page.setDefaultTimeout(15_000)
  await page.goto(`${world.url}/?${new URLSearchParams({ agent: agent.did, name: 'Example Editing Agent' })}`)
  await page.getByRole('button', { name: 'Continue with your Citizen Card' }).click()
  await wallet(page, { action: 'present', card: alice })
  await page.getByText('You showed the Citizen Card of Alice Example.').waitFor()
  await page.getByRole('button', { name: 'Give permission' }).click()
  const url = await page.locator('a.id').getAttribute('href')
  const zcap = (await (await fetch(url!)).json()) as any
  assert.equal((await ask(world, await invoke(zcap, payload(), agent, Date.now()))).status, 200)

  // The card is asked for again, though this browser has just signed in; and a new wallet is still Alice's
  await page.getByRole('button', { name: 'Your permissions' }).click()
  await wallet(page, { action: 'present', card: alice, holder: 'did:key:zNewPhone' })
  page.once('dialog', (dialog) => dialog.accept())
  await page.getByRole('button', { name: 'Revoke' }).click()
  await page.getByText('Revoked', { exact: true }).waitFor()
  assert.equal((await ask(world, await invoke(zcap, payload(), agent, Date.now()))).error, 'cawg.delegation.revoked')
})
test('declining in the wallet, and a revoked card, give nothing', { skip }, async () => {
  for (const answer of [{ action: 'decline' }, { action: 'present', standing: 'revoked', card: alice }]) {
    const page = await (await browser.newContext()).newPage()
    await page.goto(`${world.url}/?${new URLSearchParams({ agent: (await newSigner()).did, name: 'Helper' })}`)
    await page.getByRole('button', { name: 'Continue with your Citizen Card' }).click()
    await wallet(page, answer)
    await page.waitForTimeout(3000)
    assert.ok(!page.url().startsWith(`${world.url}/approve`), page.url())
  }
})
