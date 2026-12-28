// The service: the delegation page's API, and the aggregator that agents ask for credentials.
import { createHash, randomBytes } from 'node:crypto'
import { fileURLToPath } from 'node:url'

import express, { type NextFunction, type Request, type Response } from 'express'
import type { Db } from 'mongodb'

import { bindingMessage } from './binding'
import { cardChecker } from './cards'
import type { Config } from './config'
import { icaCredential, signIca } from './ica'
import { createLogin } from './login'
import { createStore, type Draft, type Stored, type Visit } from './store'
import { timeStamper } from './time-stamp'
import { createWallets } from './wallet'
import { DELEGATE_TYPES, DelegationError, ICA, isPlainName, isUrnUuid, MAX_DAYS, readDelegation, readInvocation, ROLES } from './zcap/profile'
import { fromBase58, isDidKey, publicKeyOf, sameJson, verifyBytes } from './zcap/proof'

const MINUTE = 60_000
/** From the first click to the end of signing in, and from there to the end of the visit. */
const VISIT_MS = 15 * MINUTE
/** How far apart the clocks of an agent or a browser and ours may be. */
const CLOCK_MS = 2 * MINUTE

class Refused extends Error {
  constructor(readonly status: number, readonly code: string, message: string) {
    super(message)
  }
}

function readDraft(value: unknown): Draft {
  const { agent, name, type, role, days } = (value ?? {}) as Partial<Draft>
  const bad = (message: string) => new Refused(400, 'bad_request', message)
  if (!isDidKey(agent)) throw bad('The agent’s ID must be a did:key with an Ed25519 key.')
  if (!isPlainName(name)) throw bad('The agent needs a name of 1 to 80 ordinary characters.')
  if (!type || !DELEGATE_TYPES.includes(type)) throw bad('Say what kind of agent it is.')
  if (!role || !(ROLES as readonly string[]).includes(role)) throw bad('Choose a role.')
  if (!Number.isInteger(days) || days! < 1 || days! > MAX_DAYS[type]) throw bad(`Choose from 1 to ${MAX_DAYS[type]} days.`)
  return { agent, name, type, role, days: days! }
}

export async function createApp({ config, db }: { config: Config; db: Db }) {
  const { key, statusKey, publicUrl } = config
  const store = createStore(db, publicUrl, statusKey)
  await store.prepare()
  const login = createLogin(config)
  const wallets = createWallets({ config, store, checkCard: cardChecker(config) })
  const timeStamp = timeStamper(config.timeStampUrl)

  const app = express()
  app.disable('x-powered-by')
  app.get('/health', (_req, res) => void res.type('text/plain').send('ok'))
  app.use((_req, res, next) => {
    res.set({
      // Nothing from elsewhere runs here, and nobody can show this page inside theirs: a key signs on this page
      'Content-Security-Policy':
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; require-trusted-types-for 'script'",
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
      ...(config.production ? { 'Strict-Transport-Security': 'max-age=31536000' } : {}),
    })
    next()
  })

  // ---- What anybody may read ----

  // From any page: validators in a browser need the service's key
  app.use(['/.well-known/did.json', '/status', '/delegations'], (_req, res, next) => {
    res.set('Access-Control-Allow-Origin', '*')
    next()
  })

  app.get('/.well-known/did.json', (_req, res) => void res.type('application/did+json').send(JSON.stringify(key.didDocument)))
  app.get('/status/did.json', (_req, res) => void res.type('application/did+json').send(JSON.stringify(statusKey.didDocument)))
  app.get('/status/1', async (_req, res) => void res.set('Cache-Control', 'no-cache').json(await store.statusList()))
  // A permission is no secret: it goes in every file signed with it, and is useless without the agent's key
  app.get('/delegations/:uuid', async (req, res) => {
    const found = await store.findPermission(`urn:uuid:${req.params.uuid}`)
    if (!found) throw new Refused(404, 'not_found', 'There is no such permission.')
    res.json(found.delegation)
  })

  // ---- The aggregator ----

  // Answers with the `signature` for a cawg.identity assertion. Who asks doesn't matter: the invocation is signed.
  app.post('/api/credentials', express.json({ limit: '64kb' }), async (req, res) => {
    const invocation = req.body?.invocation
    const use = await readInvocation(invocation)
    if (use.payload.sig_type !== ICA) throw new DelegationError('asset_mismatch', `the sig_type must be ${ICA}`)
    const now = Date.now()
    if (Math.abs(now - use.invoked) > CLOCK_MS) throw new DelegationError('expired', 'the invocation was not made just now')
    if (now >= use.permission.expires) throw new DelegationError('expired', 'the permission has ended')
    // Only for a permission given here, exactly as it was given: this is where the temporary key is tied to a person
    const permission = await store.findPermission(use.permission.id)
    if (!permission || !sameJson(permission.delegation, use.capability)) throw new DelegationError('principal_mismatch', 'this permission was not given here')
    const checkStatus = async () => {
      if (permission.revokedAt || (await store.isRevoked(permission.statusIndex))) throw new DelegationError('revoked', 'the permission was revoked')
    }
    await checkStatus()
    if (permission.exchange) await wallets.checkEvidence(permission)
    const credential = icaCredential({ issuer: key.did, service: publicUrl, person: { ...(permission.personName === undefined ? {} : { name: permission.personName }), verifiedAt: permission.verifiedAt.getTime() }, use, invocation, now })
    const signature = await signIca(credential, key, timeStamp).catch((error) => {
      if (error instanceof DelegationError) throw error
      console.error('time stamp:', error.message)
      throw new DelegationError('time_stamp_missing', 'the time-stamping authority didn’t answer: try again')
    })
    // It may have been revoked while the time stamp was made
    await checkStatus()
    res.type('application/cose').send(Buffer.from(signature))
    if (permission.exchange) await wallets.issued(permission, use).catch((error) => console.error('notice:', error.message))
  })

  // ---- The page's API ----

  const cookieName = config.production ? '__Host-visit' : 'utopia-delegate-visit'
  const cookieOptions = { httpOnly: true, secure: config.production, sameSite: 'lax', path: '/' } as const
  const visitId = (cookie: string) => createHash('sha256').update(cookie).digest('hex')
  const cookieOf = (req: Request) =>
    (req.headers.cookie ?? '')
      .split(/; */)
      .find((pair) => pair.startsWith(`${cookieName}=`))
      ?.slice(cookieName.length + 1)
  /** Start a visit under a new cookie: a visitor never carries on with one that somebody else might have set. */
  const startVisit = async (res: Response, visit: Omit<Visit, '_id' | 'expiresAt'>) => {
    const cookie = randomBytes(32).toString('base64url')
    await store.addVisit({ ...visit, _id: visitId(cookie), expiresAt: new Date(Date.now() + VISIT_MS) })
    res.cookie(cookieName, cookie, cookieOptions)
  }
  const signedIn = async (req: Request, purpose: Visit['purpose']) => {
    const cookie = cookieOf(req)
    const visit = cookie ? await store.findVisit(visitId(cookie)) : null
    if (!visit?.person || visit.purpose !== purpose) throw new Refused(401, 'sign_in', 'Show your Citizen Card first.')
    return { ...visit, person: visit.person }
  }

  app.use('/api', express.json({ limit: '32kb' }), (req, res, next) => {
    res.set('Cache-Control', 'no-store')
    if (req.method !== 'GET' && req.headers.origin !== publicUrl) throw new Refused(403, 'wrong_origin', 'Use this service’s own page.')
    next()
  })

  app.post('/api/visits', async (req, res) => {
    const manage = req.body?.purpose === 'manage'
    const draft = manage ? undefined : readDraft(req.body?.draft)
    const begun = await login.begin().catch((error) => {
      console.error('Utopia ID:', error.message)
      throw new Refused(502, 'no_utopia_id', 'Utopia ID isn’t answering. Try again in a moment.')
    })
    await startVisit(res, { purpose: manage ? 'manage' : 'delegate', step: 'login', login: begun.login, ...(draft ? { draft } : {}) })
    res.json({ location: begun.location })
  })

  // The same, but signed in a wallet. Who asks doesn't matter: the wallet shows its owner what is asked, and signs it
  app.post('/api/wallet', async (req, res) => void res.json(await wallets.invite(readDraft(req.body?.draft))))
  app.get('/api/wallet/:id', async (req, res) => {
    const exchange = await store.findExchange({ _id: req.params.id })
    if (!exchange) throw new Refused(404, 'not_found', 'There is no such request.')
    const permission = await store.grantIn(exchange._id)
    const over = !permission && ['waiting', 'asked'].includes(exchange.state) && exchange.expiresAt.getTime() <= Date.now()
    res.json({ state: permission ? 'granted' : over ? 'expired' : exchange.state, ...(permission ? { permission: viewStored(permission), linked: Boolean(await store.ownerOf(permission)) } : {}) })
  })

  app.get('/callback', async (req, res) => {
    res.set('Cache-Control', 'no-store')
    const cookie = cookieOf(req)
    const visit = cookie ? await store.takeVisit(visitId(cookie)) : null
    if (!visit?.login) return res.redirect('/?problem=expired')
    let person
    try {
      person = await login.finish(req.originalUrl.slice(req.path.length), visit.login)
    } catch (error) {
      const cancelled = (error as { error?: string }).error === 'access_denied'
      if (!cancelled) console.error('sign-in failed:', (error as Error).message)
      return res.redirect(`/?problem=${cancelled ? 'cancelled' : 'sign_in'}`)
    }
    const { purpose, draft } = visit
    const { sub, name, cardKey } = person
    // Any sign-in does it: permissions given with this card in a wallet are now this person's
    if (cardKey && !(await store.linkHolder(cardKey, sub))) console.warn('a card’s key was not linked: it is somebody else’s, or was made for one permission')
    const ready = { purpose, step: 'ready', person: { sub, name, at: Date.now() } } as const
    await startVisit(res, purpose === 'manage' ? ready : { ...ready, draft: draft!, challenge: randomBytes(32).toString('base64url'), status: await store.newStatus() })
    res.redirect(purpose === 'manage' ? '/permissions' : '/approve')
  })

  app.get('/api/visit', async (req, res) => {
    const visit = await signedIn(req, 'delegate')
    if (visit.step !== 'ready') throw new Refused(409, 'used', 'This permission was already given.')
    const { person, draft, challenge, status } = visit
    // The time is ours, because the page's clock may be wrong
    res.json({ service: key.did, name: person.name, draft, challenge, status, now: Date.now() })
  })

  app.post('/api/permissions', async (req, res) => {
    const visit = await signedIn(req, 'delegate')
    const { delegation, binding } = req.body ?? {}
    const permission = await readDelegation(delegation)
    const draft = visit.draft!
    const now = Date.now()
    const asked = { agent: draft.agent, name: draft.name, type: draft.type, roles: [draft.role], lasts: draft.days * 86_400_000, status: visit.status }
    const { agent, name, type, roles, status, created, expires, principal } = permission
    if (!sameJson({ agent, name, type, roles, status, lasts: expires - created }, asked)) throw new Refused(400, 'not_as_asked', 'The permission isn’t the one you were shown.')
    if (Math.abs(now - created) > CLOCK_MS) throw new Refused(400, 'not_now', 'The permission wasn’t signed just now.')
    const message = bindingMessage({ service: key.did, challenge: visit.challenge!, principal, delegation: permission.id })
    let bound = false
    try {
      bound = await verifyBytes(publicKeyOf(principal), fromBase58(String(binding)), message)
    } catch {}
    if (!bound) throw new Refused(400, 'not_bound', 'The key wasn’t proven to be yours.')

    // Anything made to sign one permission is never seen again, and the agent isn't such a key
    if (!(await store.noteKey(agent)) || !(await store.claimKey(principal, permission.id))) throw new Refused(409, 'used', 'That key was used before. Start again.')
    if (!(await store.finishVisit(visit._id))) throw new Refused(409, 'used', 'This permission was already given.')
    const { person } = visit
    const added = await store.addPermission({
      _id: permission.id,
      owner: person.sub,
      personName: person.name,
      verifiedAt: new Date(person.at),
      principal,
      draft,
      delegation,
      statusIndex: Number(status.statusListIndex),
      createdAt: new Date(created),
      expiresAt: new Date(expires),
    })
    if (!added) throw new Refused(409, 'used', 'That key was used before. Start again.')
    res.status(201).json(view({ ...permission, delegation }))
  })

  const view = (permission: { id: string; name: string; type: string; roles: string[]; agent: string; created: number; expires: number; delegation: unknown; attribution?: Stored['attribution'] }, revokedAt?: Date) => {
    const { id, name, type, roles, agent, created, expires, delegation, attribution } = permission
    const state = revokedAt ? 'revoked' : expires <= Date.now() ? 'ended' : 'active'
    return { id, name, type, role: roles[0], agent, created, expires, state, revokedAt: revokedAt?.getTime(), url: `${publicUrl}/delegations/${id.slice('urn:uuid:'.length)}`, delegation, attribution }
  }
  const viewStored = ({ _id, draft, createdAt, expiresAt, delegation, attribution, revokedAt }: Stored) =>
    view({ id: _id, name: draft.name, type: draft.type, roles: [draft.role], agent: draft.agent, created: createdAt.getTime(), expires: expiresAt.getTime(), delegation, attribution }, revokedAt)

  app.get('/api/permissions', async (req, res) => {
    const { person } = await signedIn(req, 'manage')
    res.json({ name: person.name, permissions: (await store.permissionsOf(person.sub)).map(viewStored) })
  })

  app.post('/api/permissions/revoke', async (req, res) => {
    const { person } = await signedIn(req, 'manage')
    const id = req.body?.id
    // The same answer for somebody else's as for none
    const revoked = isUrnUuid(id) ? await store.revoke(id, person.sub) : undefined
    if (!revoked) throw new Refused(404, 'not_found', 'You have no such permission.')
    if (revoked.now && revoked.permission.exchange) await wallets.revoked(revoked.permission).catch((error) => console.error('telling the wallet:', error.message))
    res.json(viewStored((await store.findPermission(id))!))
  })

  app.post('/api/leave', async (req, res) => {
    const cookie = cookieOf(req)
    if (cookie) await store.dropVisit(visitId(cookie))
    res.clearCookie(cookieName, cookieOptions).status(204).end()
  })
  app.use('/api', () => {
    throw new Refused(404, 'not_found', 'There is nothing here.')
  })

  // ---- The page ----

  const file = (name: string) => fileURLToPath(new URL(`../web/${name}`, import.meta.url))
  const send = (name: string) => (_req: Request, res: Response) => void res.set('Cache-Control', 'no-cache').sendFile(file(name))
  app.get('/', (_req, _res, next) => {
    login.wake()
    next()
  })
  app.get(['/', '/approve', '/permissions', '/wallet', '/link'], send('index.html'))
  app.get('/main.js', send('dist/main.js'))
  app.get('/style.css', send('style.css'))

  app.use((_req, _res, next) => next(new Refused(404, 'not_found', 'There is nothing here.')))
  app.use((error: Error & { status?: number }, _req: Request, res: Response, _next: NextFunction) => {
    if (res.headersSent) return
    if (error instanceof Refused) return void res.status(error.status).json({ error: error.code, message: error.message })
    if (error instanceof DelegationError) return void res.status(/time_stamp_missing|status_missing/.test(error.code) ? 503 : 403).json({ error: error.code, message: error.message })
    if (error.status && error.status >= 400 && error.status < 500) return void res.status(error.status).json({ error: 'bad_request', message: 'The request can’t be read.' })
    console.error('request failed:', error)
    res.status(500).json({ error: 'server_error', message: 'Something went wrong here. Try again.' })
  })
  return { app, store, wallets }
}
