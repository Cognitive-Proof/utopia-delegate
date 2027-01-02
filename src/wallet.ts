// Giving and revoking permissions from a wallet: the ZCAP form of `delegate` in CAWG Sign-off 1.0, draft revision 3
// (did-com-o-tron, docs/protocols/cawg-zcap-delegation-1.0.md). The wallet connects to a WebSocket here and is asked for a
// permission. What it answers is kept with our acknowledgement, so the same answer again gets the same one.
import { randomBytes, randomUUID } from 'node:crypto'
import type { IncomingMessage, Server } from 'node:http'
import type { Duplex } from 'node:stream'

import { WebSocket, WebSocketServer } from 'ws'

import type { CheckCard } from './cards'
import type { Config } from './config'
import { createPeerDid, type Peer, resolvePeer, sameDid, shortForm } from './didcomm/did'
import { encrypt, keyPairOf, readEnvelope } from './didcomm/jwe'
import { addMessageProof, checkMessage, DAY, digestOf, type Message, messageProofHolds, PING, PING_RESPONSE, PIURI, Problem, PROBLEM_REPORT, readMessage } from './didcomm/message'
import type { Draft, Exchange, Store, Stored } from './store'
import { capability, type Delegation, DelegationError, readDelegation, timeText, type Use } from './zcap/profile'
import { isDidKey, multikey, sameJson } from './zcap/proof'

/** From the invitation to the end of the exchange. */
const EXCHANGE_MS = 15 * 60_000
const MOST_SOCKETS = 1000
const MOST_BYTES = 256 * 1024
const type = (name: string) => `${PIURI}/${name}`
const seconds = (ms = Date.now()) => Math.floor(ms / 1000)

export type Wallets = ReturnType<typeof createWallets>
export function createWallets({ config, store, checkCard }: { config: Config; store: Store; checkCard: CheckCard }) {
  const { key, publicUrl, cards } = config
  const endpoint = `${publicUrl.replace(/^http/, 'ws')}/didcomm`
  // Where a wallet lets us send its owner: the host of our did:web
  const linkUrl = `https://${key.did.startsWith('did:web:') ? key.did.slice('did:web:'.length).replace('%3A', ':') : new URL(publicUrl).host}/link`
  /** Each exchange has keys of its own, made again from its id whenever they are needed. */
  const keysOf = (id: string) => keyPairOf(key.derive(`didcomm ${id}`))
  const live = new Map<string, WebSocket>()

  // ---- Out ----

  function post(socket: WebSocket, exchange: Exchange, message: Message) {
    const { did, keys } = resolvePeer(exchange.peer!)
    const [fragment, publicKey] = Object.entries(keys)[0]!
    const envelope = encrypt(JSON.stringify(message), { kid: `${exchange.did}#key-1`, privateKey: keysOf(exchange._id).privateKey }, { kid: `${shortForm(did)}#${fragment}`, publicKey })
    return new Promise<void>((resolve, reject) => socket.send(envelope, (error) => (error ? reject(error) : resolve())))
  }
  const compose = (exchange: Exchange, about: Pick<Message, 'type' | 'body' | 'expires_time'> & Partial<Message>): Message => ({
    id: randomUUID(),
    from: exchange.did,
    to: [shortForm(exchange.peer!)],
    created_time: seconds(),
    ...about,
  })
  const report = (exchange: Exchange, pthid: string, { code, message }: Problem) =>
    compose(exchange, { type: PROBLEM_REPORT, pthid, expires_time: Math.max(seconds(exchange.expiresAt.getTime()), seconds() + 60), body: { code: `e.p.msg.cawg-signoff.${code}`, comment: message } })

  /** What happened to a permission since the wallet was last here. */
  async function deliver(exchange: Exchange) {
    const socket = live.get(exchange._id)
    if (!socket) return
    for (const news of await store.newsFor(exchange._id)) {
      let message = compose(exchange, { type: type(news.type), body: news.body, expires_time: seconds() + DAY })
      if (news.type === 'revoke') message = await addMessageProof(message, 'proof', key)
      await post(socket, exchange, message)
      await store.dropNews(news._id)
    }
  }
  async function tell(id: string, news: { type: 'notice' | 'revoke'; body: Message['body'] }) {
    await store.addNews({ _id: randomUUID(), exchange: id, at: new Date(), ...news })
    const exchange = await store.findExchange({ _id: id })
    if (exchange) await deliver(exchange)
  }

  // ---- In ----

  async function makeRequest(exchange: Exchange): Promise<Message> {
    const { agent, name, type: delegate_type, role, days } = exchange.draft
    const now = seconds()
    const status = await store.newStatus()
    const request = compose(exchange, {
      type: type('request'),
      pthid: exchange._id,
      created_time: now,
      expires_time: seconds(exchange.expiresAt.getTime()),
      body: {
        mode: 'delegate',
        purpose: `Let ${name} sign files for you as ${role.replace('cawg.', '')}`,
        requester_did: key.did,
        challenge: randomBytes(32).toString('base64url'),
        // Cards only: no certificate authority is accepted here
        x509: { accepted_roots: [], alg: ['Ed25519'] },
        cards: [{ issuer: cards.issuer, type: cards.type }],
        // A minute less, so that a wallet whose clock is a little behind doesn't give more days than are allowed
        delegation: { format: 'zcap', agent, delegate_type, delegate_name: name, allowed_action: [role], valid_until: timeText((now + days * DAY - 60) * 1000), status },
      },
    })
    return addMessageProof(request, 'requester-proof', key)
  }

  /** The wallet is here: ask it, or tell it what it missed. */
  async function takePing(exchange: Exchange, message: Message, peer: Peer): Promise<Message[]> {
    const pong = (to: Exchange) => (message.body.response_requested === false ? [] : [compose(to, { type: PING_RESPONSE, thid: message.id, body: {}, expires_time: seconds() + 300 })])
    if (exchange.state === 'waiting' && message.pthid === exchange._id && exchange.expiresAt.getTime() > Date.now()) {
      const known = { ...exchange, peer: peer.did }
      const request = await makeRequest(known)
      const asked = await store.askExchange(exchange._id, peer.did, request)
      if (asked) return [...pong(asked), request]
      // Another message of its was faster, or another wallet was
      await store.freeStatus((request.body.delegation as { status: { statusListIndex: string } }).status.statusListIndex)
      return []
    }
    if (exchange.state === 'asked' && message.pthid === exchange._id && exchange.expiresAt.getTime() > Date.now()) return [...pong(exchange), exchange.request!]
    return pong(exchange)
  }

  async function takeGrant(exchange: Exchange, message: Message): Promise<Message> {
    const digest = digestOf(message)
    const stored = async () => {
      const receipt = (await store.grantIn(exchange._id))?.receipt ?? (await store.findExchange({ _id: exchange._id }))?.refusal
      if (!receipt) return undefined
      if (receipt.messageId === message.id && receipt.digest === digest) return receipt.answer
      throw new Problem('invalid-challenge', 'this request was answered before')
    }
    const before = await stored()
    if (before) return before
    try {
      const permission = await readGrant(exchange, message)
      const ack = compose(exchange, {
        type: type('ack'),
        thid: exchange.request!.id,
        expires_time: exchange.request!.expires_time,
        body: {
          status: 'granted',
          grant_id: permission._id,
          attribution: permission.attribution,
          delegation_url: `${publicUrl}/delegations/${permission._id.slice('urn:uuid:'.length)}`,
          ...((await store.ownerOf(permission)) ? {} : { link_url: linkUrl }),
        },
      })
      const added = await store.addPermission({ ...permission, receipt: { messageId: message.id, digest, answer: ack } })
      if (!added) {
        const now = await stored()
        if (now) return now
        throw new Problem('delegation-invalid', 'this permission was given before')
      }
      await store.endExchange(exchange._id, 'granted', permission.expiresAt)
      return ack
    } catch (error) {
      const problem = error instanceof DelegationError ? new Problem('delegation-invalid', error.message) : error
      if (!(problem instanceof Problem)) throw error
      const answer = report(exchange, exchange.request!.id, problem)
      await store.endExchange(exchange._id, 'refused', undefined, { messageId: message.id, digest, answer })
      return answer
    }
  }

  /** Every check of a grant but whether this service saw it before. */
  async function readGrant(exchange: Exchange, message: Message): Promise<Omit<Stored, 'receipt'>> {
    const request = exchange.request
    if (exchange.state !== 'asked' || !request) throw new Problem('invalid-challenge', 'nothing was asked, or it was answered')
    const now = Date.now()
    checkMessage(message, { fields: ['challenge', 'attribution', 'signer_key', 'principal_key'], attachments: ['delegation', 'card', 'x5c', 'proof', 'principal-proof'], deadline: request.expires_time }, seconds(now))
    const { challenge, attribution, signer_key: signer, principal_key: principal } = message.body
    if (message.thid !== request.id) throw new Problem('payload-mismatch', 'the answer is to another request')
    if (challenge !== request.body.challenge) throw new Problem('invalid-challenge', 'the challenge is not the one of the request')
    if (attribution !== 'public' && attribution !== 'pseudonymous') throw new Problem('payload-mismatch', 'the answer doesn’t say whether your name may be shown')

    const attached = (id: string) => message.attachments?.find((a) => a.id === id)?.data.json
    const alone = attribution === 'pseudonymous'
    const proofs = alone ? ['proof', 'principal-proof'] : ['proof']
    const has = (id: string) => message.attachments?.some((a) => a.id === id) ?? false
    const { agent } = exchange.draft
    if (!isDidKey(signer) || !isDidKey(principal)) throw new Problem('key-binding', 'the keys must be Ed25519 did:keys')
    if (alone ? principal === signer || principal === agent : principal !== signer || has('principal-proof')) throw new Problem('key-binding', 'the keys don’t fit how you chose to be named')
    if (agent === signer) throw new Problem('delegation-invalid', 'the agent is the person')
    if (!(await messageProofHolds(message, 'proof', proofs, signer))) throw new Problem('key-binding', 'the answer is not signed with the card’s key')
    if (alone && !(await messageProofHolds(message, 'principal-proof', proofs, principal))) throw new Problem('key-binding', 'the answer is not signed with the permission’s key')

    const zcap = attached('delegation') as Delegation
    const permission = await readDelegation(zcap)
    const { proof: _, ...says } = zcap
    const { status, valid_until } = request.body.delegation as { status: Stored['delegation']['caveat'][1]; valid_until: string }
    if (!sameJson(says, capability({ ...exchange.draft, status }, { id: permission.id, principal, expires: valid_until }))) throw new Problem('delegation-invalid', 'the permission is not the one that was asked for')
    if (permission.created < (request.created_time - 60) * 1000 || permission.created > now + 60_000) throw new Problem('delegation-invalid', 'the permission was not signed just now')

    const shown = attached('card')
    if (!shown || has('x5c')) throw new Problem('untrusted-cert', 'a card is needed here, and nothing else')
    const { holder, name } = await checkCard(shown)
    if (holder !== signer) throw new Problem('key-binding', 'the card belongs to another key')

    const keys = await Promise.all([store.noteKey(agent), store.noteKey(signer)])
    if (!keys.every(Boolean) || (alone && !(await store.claimKey(principal, permission.id)))) throw new Problem('delegation-invalid', 'a key made for one permission was used again')
    return {
      _id: permission.id,
      exchange: exchange._id,
      requestId: request.id,
      attribution,
      signerKey: signer,
      holder: store.nameOfKey(signer),
      card: shown as Record<string, unknown>,
      // What the files say, so not when they are not to say it
      ...(alone ? {} : { personName: name }),
      verifiedAt: new Date(now),
      principal,
      draft: exchange.draft,
      delegation: zcap,
      statusIndex: Number(status.statusListIndex),
      createdAt: new Date(permission.created),
      expiresAt: new Date(permission.expires),
    }
  }

  async function takeRevoke(exchange: Exchange, message: Message): Promise<Message> {
    const permission = await store.grantIn(exchange._id)
    const digest = digestOf(message)
    const before = permission?.revocation
    if (before?.messageId === message.id) {
      if (before.digest === digest) return before.answer
      throw new Problem('payload-mismatch', 'the message was changed')
    }
    checkMessage(message, { fields: ['grant_id', 'reason'], attachments: ['proof'] }, seconds())
    const { grant_id, reason } = message.body
    if (reason !== undefined && (typeof reason !== 'string' || reason.length > 1000)) throw new Problem('payload-mismatch', 'the reason can’t be read')
    // Any key gets the same answer about a permission that isn't its own
    if (!permission || permission._id !== grant_id || !(await messageProofHolds(message, 'proof', ['proof'], permission.signerKey))) throw new Problem('key-binding', 'the message is not signed by the key that gave the permission')
    const ack = compose(exchange, { type: type('ack'), thid: message.id, expires_time: message.expires_time, body: { status: 'revoked', grant_id: permission._id } })
    await store.revokeGrant(permission, { messageId: message.id, digest, answer: ack, message })
    return ack
  }

  /** One message, decrypted: what to answer. */
  async function take(exchange: Exchange, message: Message, peer: Peer): Promise<Message[]> {
    try {
      switch (message.type) {
        case PING:
          return await takePing(exchange, message, peer)
        case type('grant'):
          return exchange.request ? [await takeGrant(exchange, message)] : []
        case type('revoke'):
          return [await takeRevoke(exchange, message)]
        case type('decline'):
        case PROBLEM_REPORT:
          if (exchange.state === 'asked' && [message.thid, message.pthid].includes(exchange.request!.id)) await store.endExchange(exchange._id, message.type === PROBLEM_REPORT ? 'refused' : 'declined')
          return []
        default:
          return []
      }
    } catch (error) {
      if (!(error instanceof Problem)) throw error
      return [report(exchange, message.thid ?? message.id, error)]
    }
  }

  async function receive(socket: WebSocket, data: string) {
    const envelope = readEnvelope(data)
    const [ours, fragment] = envelope.to.split('#')
    const exchange = await store.findExchange({ did: ours! })
    if (!exchange || fragment !== 'key-1') throw new Error('for a DID that is not ours')
    const [sender, kid] = envelope.from.split('#')
    // The first wallet to answer an invitation has it
    if (exchange.peer && !sameDid(sender, exchange.peer)) throw new Error('from somebody else')
    const peer = resolvePeer(exchange.peer ?? sender!)
    const theirs = peer.keys[kid ?? '']
    if (!theirs) throw new Error('from a key that is not in the DID')
    const message = readMessage(envelope.open(keysOf(exchange._id), theirs))
    if (!sameDid(message.from, sender) || message.to[0] !== exchange.did) throw new Error('the message says it is from or for somebody else')

    const answers = await take(exchange, message, peer)
    const now = (await store.findExchange({ _id: exchange._id })) ?? exchange
    if (!now.peer || !sameDid(now.peer, peer.did)) return
    if (live.get(exchange._id) !== socket) {
      live.set(exchange._id, socket)
      socket.once('close', () => live.get(exchange._id) === socket && live.delete(exchange._id))
    }
    for (const answer of answers) await post(socket, now, answer)
    await deliver(now)
  }

  const sockets = new WebSocketServer({ noServer: true, maxPayload: MOST_BYTES, perMessageDeflate: false })
  sockets.on('connection', (socket) => {
    let heard = true
    let last: Promise<unknown> = Promise.resolve()
    const beat = setInterval(() => {
      if (!heard) return socket.terminate()
      heard = false
      socket.ping()
    }, 30_000)
    beat.unref()
    socket.on('pong', () => (heard = true))
    socket.on('close', () => clearInterval(beat))
    socket.on('error', () => socket.terminate())
    socket.on('message', (data) => {
      heard = true
      // In order: an answer may depend on the message before
      last = last.then(() => receive(socket, data.toString())).catch((error) => console.warn('DIDComm message dropped:', (error as Error).message))
    })
  })
  const upgrade = (req: IncomingMessage, socket: Duplex, head: Buffer) => {
    if (new URL(req.url ?? '/', publicUrl).pathname !== '/didcomm' || sockets.clients.size >= MOST_SOCKETS) return void socket.end('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n')
    sockets.handleUpgrade(req, socket, head, (ws) => sockets.emit('connection', ws, req))
  }

  return {
    attach: (server: Server) => void server.on('upgrade', upgrade),
    close() {
      for (const socket of sockets.clients) socket.terminate()
      sockets.close()
    },

    /** An invitation for a wallet, to give the permission in `draft`. */
    async invite(draft: Draft): Promise<{ id: string; invitation: string; expires: number }> {
      const id = randomUUID()
      const { did } = createPeerDid(keysOf(id).publicKey, multikey(Buffer.from(key.x, 'base64url')), endpoint)
      const expiresAt = new Date(Date.now() + EXCHANGE_MS)
      await store.addExchange({ _id: id, did, draft, state: 'waiting', expiresAt, keepUntil: new Date(expiresAt.getTime() + 2 * DAY * 1000) })
      const invitation = { type: 'https://didcomm.org/out-of-band/2.0/invitation', id, from: did, body: { goal_code: 'cawg.delegate', goal: `Let ${draft.name} sign for you`, accept: ['didcomm/v2'] } }
      return { id, invitation: `${publicUrl}/wallet?_oob=${Buffer.from(JSON.stringify(invitation)).toString('base64url')}`, expires: expiresAt.getTime() }
    },

    /** Throws unless the person behind a permission is known and their card is still good. */
    async checkEvidence(permission: Stored) {
      if (!(await store.ownerOf(permission))) throw new DelegationError('principal_mismatch', 'whoever gave this permission has not signed in yet with the same card')
      const { holder } = await checkCard(permission.card).catch((error) => {
        if (!(error instanceof Problem)) throw error
        throw error.code === 'status-unavailable' ? new DelegationError('status_missing', error.message) : new DelegationError('revoked', 'the card of whoever gave this permission is not valid any more')
      })
      if (holder !== permission.signerKey) throw new DelegationError('principal_mismatch', 'the card belongs to another key')
    },
    /** Tell the wallet of a credential issued under its permission. */
    issued(permission: Stored, use: Use) {
      const { url, hash } = use.payload.referenced_assertions.find((a) => /\/c2pa\.hash\.[a-z0-9_.]+$/.test(a.url))!
      return tell(permission.exchange!, { type: 'notice', body: { grant_id: permission._id, invocation_id: use.id, hard_binding: { url, hash }, role: use.role, signed_at: timeText(use.invoked), agent: use.permission.agent } })
    },
    /** Tell the wallet that its permission was revoked on our page. */
    revoked: (permission: Stored) => tell(permission.exchange!, { type: 'revoke', body: { grant_id: permission._id, request_id: permission.requestId!, reason: 'revoked on the web page' } }),
  }
}
