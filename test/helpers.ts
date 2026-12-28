// The real service on a database of its own, with a stand-in Utopia ID and a time-stamping authority run by OpenSSL.
import { execFile, execFileSync } from 'node:child_process'
import { generateKeyPairSync, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { promisify } from 'node:util'

import { type Db, MongoClient } from 'mongodb'

import { createApp } from '../src/app'
import { bindingMessage } from '../src/binding'
import { loadConfig } from '../src/config'
import { delegate, ICA, invoke, type SignerPayload, type Status } from '../src/zcap/profile'
import { newSigner, type Signer, toBase58 } from '../src/zcap/proof'
import { startFakeId } from './fake-id'
import { startFakeVerifier } from './fake-verifier'

export const MONGO = process.env.TEST_MONGODB_URI ?? 'mongodb://127.0.0.1:27110'
export const run = promisify(execFile)
export const DID = 'did:web:delegate.utopia-world.dev'

/** OpenSSL itself: macOS has LibreSSL under this name, whose time stamps are signed with SHA-1, which c2pa-rs refuses. */
const OPENSSL = [process.env.OPENSSL, 'openssl', '/opt/homebrew/bin/openssl', '/usr/local/bin/openssl'].find((command) => {
  try {
    return command && execFileSync(command, ['version'], { encoding: 'utf8', stdio: 'pipe' }).startsWith('OpenSSL ')
  } catch {
    return false
  }
})!
if (!OPENSSL) throw new Error('the tests need OpenSSL 3 or later (LibreSSL won’t do): install it, or name it in OPENSSL')

const listen = (server: Server, port = 0) => new Promise<number>((resolve) => server.listen(port, '127.0.0.1', () => resolve((server.address() as AddressInfo).port)))

/** `mode` can be changed: 'down' answers 500. */
async function startTsa(dir: string) {
  const tsa = { mode: 'up' as 'up' | 'down', asked: 0, during: undefined as undefined | (() => Promise<unknown>), url: '', server: undefined as unknown as Server }
  let last: Promise<unknown> = Promise.resolve()
  tsa.server = createServer(async (req, res) => {
    const parts: Buffer[] = []
    for await (const part of req) parts.push(part as Buffer)
    if (tsa.mode === 'down') return void res.writeHead(500).end()
    tsa.asked++
    await tsa.during?.()
    const file = path.join(dir, `${randomUUID()}.tsq`)
    writeFileSync(file, Buffer.concat(parts))
    // One at a time: OpenSSL counts the serial number in a file
    const answer = last.then(() => run(OPENSSL, ['ts', '-reply', '-config', path.join(dir, 'tsa.cnf'), '-queryfile', file], { encoding: 'buffer' }))
    last = answer.catch(() => undefined)
    res.writeHead(200, { 'content-type': 'application/timestamp-reply' }).end((await answer).stdout)
  })
  tsa.url = `http://127.0.0.1:${await listen(tsa.server)}`
  return tsa
}

export type World = Awaited<ReturnType<typeof startWorld>>
/** `realId`: another Utopia ID to sign in with, instead of the stand-in. */
export async function startWorld(ports: { service: number; id: number }, realId?: { issuer: string; clientSecret: string }, serviceDid?: (jwk: object) => string) {
  const dir = mkdtempSync(path.join(tmpdir(), 'utopia-delegate-test-'))
  execFileSync(path.resolve('scripts/test-pki.sh'), [dir], { stdio: 'pipe', env: { ...process.env, OPENSSL } })
  const secret = randomUUID() + randomUUID()
  const id = await startFakeId({ port: ports.id, clientId: 'utopia-delegate', clientSecret: secret })
  const tsa = await startTsa(dir)
  const verifier = await startFakeVerifier()
  const keyFile = path.join(dir, 'service.pem')
  const serviceKey = generateKeyPairSync('ed25519')
  writeFileSync(keyFile, serviceKey.privateKey.export({ type: 'pkcs8', format: 'pem' }))
  const statusKeyFile = path.join(dir, 'status.pem')
  writeFileSync(statusKeyFile, generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }))
  const url = `http://localhost:${ports.service}`
  const dbName = `utopia_delegate_test_${ports.service}`
  const config = await loadConfig({
    NODE_ENV: 'test',
    PUBLIC_URL: url,
    SERVICE_DID: serviceDid?.(serviceKey.publicKey.export({ format: 'jwk' })) ?? DID,
    MONGODB_URI: `${MONGO}/${dbName}`,
    SIGNING_KEY_FILE: keyFile,
    STATUS_KEY_FILE: statusKeyFile,
    UTOPIA_ID_URL: realId?.issuer ?? id.issuer,
    UTOPIA_ID_CLIENT_ID: 'utopia-delegate',
    UTOPIA_ID_CLIENT_SECRET: realId?.clientSecret ?? secret,
    TIME_STAMP_URL: tsa.url,
    VERIFIER_URL: verifier.url,
  })
  const mongo = await new MongoClient(config.mongoUri).connect()
  const db: Db = mongo.db()
  await db.dropDatabase()
  const { app, store, wallets } = await createApp({ config, db })
  const server = await new Promise<Server>((resolve) => {
    const s = app.listen(ports.service, () => resolve(s))
  })
  wallets.attach(server)
  return {
    url,
    dir,
    db,
    store,
    id,
    tsa,
    verifier,
    config,
    async end() {
      wallets.close()
      for (const s of [server, id.server, tsa.server, verifier.server]) {
        s.close()
        s.closeAllConnections()
      }
      await db.dropDatabase()
      await mongo.close()
      rmSync(dir, { recursive: true, force: true })
    },
  }
}

export const DRAFT = { name: 'Example Editing Agent', type: 'cawg.ai_agent', role: 'cawg.editor', days: 3 } as const
export type Answer = { status: number; body: any; headers: Headers }

/** A person's browser, without the browser. */
export class Visitor {
  cookies = new Map<string, string>()
  constructor(readonly world: World) {}

  async fetch(target: string, init: { method?: string; body?: unknown; origin?: string } = {}) {
    const response = await fetch(new URL(target, this.world.url), {
      method: init.method ?? (init.body === undefined ? 'GET' : 'POST'),
      redirect: 'manual',
      headers: {
        ...(this.cookies.size ? { cookie: [...this.cookies].map((pair) => pair.join('=')).join('; ') } : {}),
        ...(init.body === undefined ? {} : { 'content-type': 'application/json', origin: init.origin ?? this.world.url }),
      },
      ...(init.body === undefined ? {} : { body: JSON.stringify(init.body) }),
    })
    for (const line of response.headers.getSetCookie()) {
      const [name, value] = line.split(';')[0]!.split('=') as [string, string]
      if (value) this.cookies.set(name, value)
      else this.cookies.delete(name)
    }
    return response
  }
  async api(target: string, body?: unknown, origin?: string): Promise<Answer> {
    const response = await this.fetch(`/api/${target}`, body === undefined ? {} : { body, ...(origin ? { origin } : {}) })
    return { status: response.status, headers: response.headers, body: await response.json().catch(() => undefined) }
  }
  /** Start, show `who`'s card at Utopia ID, and come back: the path the service sends the browser to. */
  async signIn(who: string, start: object) {
    const { status, body } = await this.api('visits', start)
    if (status !== 200) throw new Error(`${status} ${JSON.stringify(body)}`)
    const back = await this.showCard(who, body.location)
    return (await this.fetch(back)).headers.get('location')!
  }
  async showCard(who: string, location: string) {
    const response = await fetch(`${location}&as=${who}`, { redirect: 'manual' })
    return response.headers.get('location')!
  }
  /** What the page does when the person approves. */
  async sign(change: { terms?: object; signer?: Signer; at?: number } = {}) {
    const { body: visit } = await this.api('visit')
    const signer = change.signer ?? (await newSigner())
    const delegation = await delegate({ ...visit.draft, status: visit.status as Status, ...change.terms }, signer, change.at ?? visit.now)
    const binding = toBase58(await signer.sign(bindingMessage({ service: visit.service, challenge: visit.challenge, principal: signer.did, delegation: delegation.id })))
    return { delegation, binding }
  }
  async give(who: string, agent: string, draft: object = {}) {
    await this.signIn(who, { purpose: 'delegate', draft: { ...DRAFT, agent, ...draft } })
    const { status, body } = await this.api('permissions', await this.sign())
    if (status !== 201) throw new Error(`${status} ${JSON.stringify(body)}`)
    return body
  }
}

export const payload = (over: Partial<SignerPayload> = {}): SignerPayload => ({
  referenced_assertions: [{ url: 'self#jumbf=c2pa/urn:uuid:F9168C5E-CEB2-4faa-B6BF-329BF39FA1E4/c2pa.assertions/c2pa.hash.data', hash: 'U9Gyz05tmpftkoEYP6XYNsMnUbnS/KcktAg2vv7n1n8=' }],
  sig_type: ICA,
  role: ['cawg.editor'],
  ...over,
})

/** The agent asks for a credential: the answer, and the bytes if it got one. */
export async function ask(world: World, invocation: unknown) {
  const response = await fetch(`${world.url}/api/credentials`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ invocation }) })
  const bytes = new Uint8Array(await response.arrayBuffer())
  return { status: response.status, bytes, error: response.ok ? undefined : (JSON.parse(new TextDecoder().decode(bytes)).error as string) }
}
export { invoke, newSigner }
