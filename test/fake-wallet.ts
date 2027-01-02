// A wallet for tests, on the service's own DIDComm code. The real one is tested against the service from its repository:
// Open_Wallet_Tauri, crates/owt-holder/tests/delegation_interop.rs.
import { randomBytes, randomUUID } from 'node:crypto'

import { WebSocket } from 'ws'

import { createPeerDid, resolvePeer } from '../src/didcomm/did'
import { encrypt, keyPairOf, readEnvelope } from '../src/didcomm/jwe'
import { addMessageProof, type Message, PING, PIURI, PROBLEM_REPORT } from '../src/didcomm/message'
import { capability } from '../src/zcap/profile'
import { addProof, multikey, newSigner, type Signer } from '../src/zcap/proof'
import { CARD_ISSUER } from './fake-verifier'

const now = () => Math.floor(Date.now() / 1000)
export type Change = { zcap?: (zcap: any) => void; body?: object; card?: (card: any) => void; message?: Partial<Message>; at?: number; fresh?: Signer; without?: string[]; tamper?: (message: any) => void }

export class FakeWallet {
  readonly keys = keyPairOf(randomBytes(32))
  did = ''
  kid = ''
  service!: { id: string; from: string }
  socket?: WebSocket
  inbox: Message[] = []
  private waiting?: () => void
  constructor(readonly signer: Signer, readonly name = ['Alice', 'Example']) {}
  static new = async () => new FakeWallet(await newSigner())

  async open(invitation: string) {
    this.service = JSON.parse(Buffer.from(new URL(invitation).searchParams.get('_oob')!, 'base64url').toString())
    Object.assign(this, createPeerDid(this.keys.publicKey, multikey(randomBytes(32)), 'https://nowhere.example'))
    await this.connect()
    return this
  }
  async connect() {
    const service = this.service.from.split('.S')[1]!
    const { uri } = JSON.parse(Buffer.from(service, 'base64url').toString()).s
    const socket = (this.socket = new WebSocket(uri))
    socket.on('message', (data) => {
      const envelope = readEnvelope(data.toString())
      this.inbox.push(JSON.parse(envelope.open(this.keys, resolvePeer(this.service.from).keys['key-1']!)))
      this.waiting?.()
    })
    await new Promise((resolve, reject) => socket.once('open', resolve).once('error', reject))
  }
  close = () => this.socket?.close()

  compose = (type: string, body: object, more: Partial<Message> = {}): Message => ({ id: randomUUID(), type, from: this.did, to: [this.service.from], created_time: now(), expires_time: now() + 600, body: body as Message['body'], ...more })
  send(message: Message, kid = this.kid, keys = this.keys) {
    this.socket!.send(encrypt(JSON.stringify(message), { kid, privateKey: keys.privateKey }, { kid: `${this.service.from}#key-1`, publicKey: resolvePeer(this.service.from).keys['key-1']! }))
  }
  /** The next message of one of these types. */
  async next(types: string | string[], ms = 5000): Promise<Message> {
    const wanted = [types].flat().flatMap((type) => [type, `${PIURI}/${type}`])
    const end = Date.now() + ms
    for (;;) {
      const at = this.inbox.findIndex((m) => wanted.includes(m.type))
      if (at >= 0) return this.inbox.splice(at, 1)[0]!
      const left = end - Date.now()
      if (left <= 0) throw new Error(`no ${types}; got ${JSON.stringify(this.inbox)}`)
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, left)
        this.waiting = () => (clearTimeout(timer), resolve())
      })
    }
  }
  async ping(pthid?: string) {
    this.send(this.compose(PING, { response_requested: true }, pthid ? { pthid } : {}))
  }
  async asked(): Promise<Message> {
    await this.ping(this.service.id)
    return this.next('request')
  }

  async grant(request: Message, attribution: 'public' | 'pseudonymous', change: Change = {}): Promise<Message> {
    const { delegation, challenge } = request.body as any
    const alone = attribution === 'pseudonymous'
    const principal = alone ? (change.fresh ?? (await newSigner())) : this.signer
    const terms = { agent: delegation.agent, name: delegation.delegate_name, type: delegation.delegate_type, role: delegation.allowed_action[0], status: delegation.status }
    const unsigned = structuredClone(capability(terms, { id: `urn:uuid:${randomUUID()}`, principal: principal.did, expires: delegation.valid_until }))
    change.zcap?.(unsigned)
    const created = new Date((change.at ?? now()) * 1000).toISOString().replace('.000', '')
    const zcap = await addProof(unsigned, principal, created, { proofPurpose: 'capabilityDelegation', capabilityChain: [unsigned.parentCapability] })
    const card = { type: ['VerifiableCredential', 'CitizenCardCredential'], issuer: CARD_ISSUER, credentialSubject: { id: this.signer.did, given_name: this.name[0], family_name: this.name[1] } }
    change.card?.(card)
    const body = { challenge, attribution, signer_key: this.signer.did, principal_key: principal.did, ...change.body }
    let message = this.compose(`${PIURI}/grant`, body, {
      thid: request.id,
      expires_time: request.expires_time,
      attachments: [
        { id: 'delegation', media_type: 'application/json', data: { json: zcap } },
        { id: 'card', media_type: 'application/vc', data: { json: card } },
      ],
      ...change.message,
    })
    // Both proofs are over the message without either
    const [one, two] = [await addMessageProof(message, 'proof', this.signer), await addMessageProof(message, 'principal-proof', principal)]
    message = alone ? { ...one, attachments: [...one.attachments!, two.attachments!.at(-1)!] } : one
    message.attachments = message.attachments!.filter(({ id }) => !change.without?.includes(id))
    change.tamper?.(message)
    this.send(message)
    return message
  }
  async revoke(grant_id: string, signer = this.signer) {
    const message = await addMessageProof(this.compose(`${PIURI}/revoke`, { grant_id, reason: 'done' }), 'proof', signer)
    this.send(message)
    return message
  }
  async refusal(): Promise<string> {
    return ((await this.next(PROBLEM_REPORT)).body.code as string).replace('e.p.msg.cawg-signoff.', '')
  }
}
