// Permissions given and revoked in a wallet, over DIDComm.
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { after, before, test } from 'node:test'

import { decode } from 'cborg'

import { keyPairOf } from '../src/didcomm/jwe'
import { type Message, messageProofHolds, PROBLEM_REPORT } from '../src/didcomm/message'
import { readDelegation } from '../src/zcap/profile'
import { publicKeyOf } from '../src/zcap/proof'
import { type Change, FakeWallet } from './fake-wallet'
import { ask, DID, DRAFT, invoke, newSigner, payload, startWorld, Visitor, type World } from './helpers'

let world: World
before(async () => void (world = await startWorld({ service: 4160, id: 4161 })))
after(() => world?.end())
const agent = await newSigner()
const draft = { ...DRAFT, agent: agent.did }

async function invite(change: object = {}) {
  const { body, status } = await new Visitor(world).api('wallet', { draft: { ...draft, ...change } })
  assert.equal(status, 200)
  return body as { id: string; invitation: string }
}
const stateOf = async (id: string) => (await new Visitor(world).api(`wallet/${id}`)).body
/** Sign in with the card of `wallet`, as `who`. */
async function signIn(who: 'alice' | 'bob', wallet: FakeWallet) {
  world.id.cardKeys[who] = wallet.signer.did
  const visitor = new Visitor(world)
  assert.equal(await visitor.signIn(who, { purpose: 'manage' }), '/permissions')
  return visitor
}
const use = async (zcap: any, by = agent) => ask(world, await invoke(zcap, payload(), by, Date.now()))
const vcOf = (bytes: Uint8Array) => JSON.parse(new TextDecoder().decode((decode(bytes.slice(1), { useMaps: true }) as any)[2]))

test('the proofs of the revision 3 examples hold, and break with any change', async () => {
  for (const name of ['zcap-card-public', 'zcap-card-pseudonymous']) {
    const { messages } = JSON.parse(readFileSync(new URL(`./vectors/${name}.json`, import.meta.url), 'utf8'))
    const grant = messages[1] as Message
    const { signer_key, principal_key } = grant.body
    const proofs = name.endsWith('public') ? ['proof'] : ['proof', 'principal-proof']
    assert.ok(await messageProofHolds(grant, 'proof', proofs, signer_key))
    if (proofs.length > 1) {
      assert.ok(await messageProofHolds(grant, 'principal-proof', proofs, principal_key))
      assert.ok(!(await messageProofHolds(grant, 'principal-proof', proofs, signer_key)))
    }
    for (const change of [{ body: { ...grant.body, attribution: 'other' } }, { thid: 'other' }, { expires_time: grant.expires_time + 1 }, { to: ['did:peer:2.other'] }]) {
      assert.ok(!(await messageProofHolds({ ...grant, ...change }, 'proof', proofs, signer_key)))
    }
  }
})

test('a public permission: asked, given, linked, used, revoked in the wallet', async () => {
  const { id, invitation } = await invite()
  assert.equal((await stateOf(id)).state, 'waiting')
  const wallet = await (await FakeWallet.new()).open(invitation)
  const request = await wallet.asked()
  const { body } = request as any
  assert.equal(request.pthid, id)
  assert.equal(body.requester_did, DID)
  assert.equal(body.delegation.status.statusListIssuer, `${DID}:status`)
  const method = (world.config.key.didDocument as any).assertionMethod.find((m: any) => m.type === 'Multikey')
  const proof = request.attachments![0]!
  assert.equal(proof.id, 'requester-proof')
  assert.equal(JSON.parse(Buffer.from((proof.data.jws as string).split('.')[0]!, 'base64url').toString()).kid, method.id)
  assert.ok(publicKeyOf(`did:key:${method.publicKeyMultibase}`))
  // Asked again, the same
  assert.deepEqual(await wallet.asked(), request)
  assert.equal((await stateOf(id)).state, 'asked')

  const grant = await wallet.grant(request, 'public')
  const ack = await wallet.next('ack')
  const zcap = grant.attachments![0]!.data.json as any
  assert.deepEqual(ack.body, { status: 'granted', grant_id: zcap.id, attribution: 'public', delegation_url: `${world.url}/delegations/${zcap.id.slice(9)}`, link_url: 'https://delegate.utopia-world.dev/link' })
  assert.deepEqual(await (await fetch(ack.body.delegation_url as string)).json(), zcap)
  assert.equal((await readDelegation(zcap)).principal, wallet.signer.did)
  assert.equal((await stateOf(id)).linked, false)

  // Nothing until the same card signs in
  assert.equal((await use(zcap)).error, 'cawg.delegation.principal_mismatch')
  await signIn('alice', await FakeWallet.new())
  assert.equal((await use(zcap)).error, 'cawg.delegation.principal_mismatch')
  const alice = await signIn('alice', wallet)
  assert.ok((await alice.api('permissions')).body.permissions.some((p: any) => p.id === zcap.id && p.attribution === 'public'))
  const answer = await use(zcap)
  assert.equal(answer.status, 200)
  const vc = vcOf(answer.bytes)
  assert.equal(vc.credentialSubject.id, wallet.signer.did)
  assert.deepEqual(vc.credentialSubject.verifiedIdentities[0].name, 'Alice Example')
  assert.ok(!JSON.stringify(vc).includes('CitizenCardCredential'))

  const notice = await wallet.next('notice')
  const { url, hash } = payload().referenced_assertions[0]!
  assert.deepEqual(notice.body, { grant_id: zcap.id, invocation_id: vc.evidence[0].invocation.id, hard_binding: { url, hash }, role: 'cawg.editor', signed_at: vc.evidence[0].invocation.proof.created, agent: agent.did })

  // Not by another key
  await wallet.revoke(zcap.id, await newSigner())
  assert.equal(await wallet.refusal(), 'key-binding')
  assert.equal((await use(zcap)).status, 200)
  const revoke = await wallet.revoke(zcap.id)
  const revoked = await wallet.next('ack')
  assert.deepEqual(revoked.body, { status: 'revoked', grant_id: zcap.id })
  assert.equal((await use(zcap)).error, 'cawg.delegation.revoked')
  wallet.send(revoke)
  assert.deepEqual(await wallet.next('ack'), revoked)

  // The grant again: the same answer, and still revoked
  wallet.send(grant)
  assert.deepEqual(await wallet.next('ack'), ack)
  assert.equal((await use(zcap)).error, 'cawg.delegation.revoked')
  wallet.close()
})

test('a pseudonymous permission says nothing of who gave it', async () => {
  const wallet = await FakeWallet.new()
  // Known already: nothing left to do
  const alice = await signIn('alice', wallet)
  await wallet.open((await invite()).invitation)
  const grant = await wallet.grant(await wallet.asked(), 'pseudonymous')
  const ack = await wallet.next('ack')
  assert.equal(ack.body.attribution, 'pseudonymous')
  assert.equal(ack.body.link_url, undefined)
  const zcap = grant.attachments![0]!.data.json as any
  const answer = await use(zcap)
  assert.equal(answer.status, 200)
  const vc = vcOf(answer.bytes)
  assert.equal(vc.credentialSubject.id, grant.body.principal_key)
  assert.equal(vc.credentialSubject.verifiedIdentities.length, 1)
  assert.equal(vc.credentialSubject.verifiedIdentities[0].name, undefined)
  const everything = JSON.stringify([vc, zcap, await (await fetch(`${world.url}/status/1`)).json()])
  for (const secret of ['Alice', 'Example"', wallet.signer.did, 'citizens.utopia', 'sub-alice']) assert.ok(!everything.includes(secret), secret)
  await wallet.next('notice')

  // Revoked on the page: the wallet hears of it when it is back
  wallet.close()
  await new Promise((resolve) => setTimeout(resolve, 100))
  assert.equal((await alice.api('permissions/revoke', { id: zcap.id })).body.state, 'revoked')
  await wallet.connect()
  await wallet.ping()
  const news = await wallet.next('revoke')
  assert.equal(news.body.grant_id, zcap.id)
  assert.equal(news.body.request_id, grant.thid)
  assert.equal(news.attachments![0]!.id, 'proof')
  wallet.close()
})

test('a grant that isn’t what was asked, or isn’t proven, is refused', async () => {
  const other = await newSigner()
  const cases: [string, 'public' | 'pseudonymous', Change][] = [
    ['invalid-challenge', 'public', { body: { challenge: randomBytes(32).toString('base64url') } }],
    ['payload-mismatch', 'public', { body: { attribution: 'secret' } }],
    ['payload-mismatch', 'public', { body: { note: 'hello' } }],
    ['payload-mismatch', 'public', { message: { thid: 'other' } }],
    ['payload-mismatch', 'public', { message: { expires_time: Math.floor(Date.now() / 1000) + 80_000 } }],
    ['expired', 'public', { message: { created_time: 1_700_000_000, expires_time: 1_700_000_300 } }],
    ['key-binding', 'public', { body: { principal_key: other.did } }],
    ['key-binding', 'public', { body: { signer_key: other.did, principal_key: other.did } }],
    ['key-binding', 'public', { without: ['proof'] }],
    ['key-binding', 'public', { tamper: (m) => (m.attachments[1].data.json.credentialSubject.given_name = 'Mallory') }],
    ['key-binding', 'public', { card: (c) => (c.credentialSubject.id = other.did) }],
    ['key-binding', 'pseudonymous', { without: ['principal-proof'] }],
    ['key-binding', 'pseudonymous', { body: { attribution: 'public' } }],
    ['key-binding', 'pseudonymous', { fresh: agent }],
    ['untrusted-cert', 'public', { without: ['card'], tamper: () => {} }],
    ['delegation-invalid', 'public', { zcap: (z) => (z.allowedAction = ['cawg.creator']) }],
    ['delegation-invalid', 'public', { zcap: (z) => (z.controller = other.did) }],
    ['delegation-invalid', 'public', { zcap: (z) => (z.expires = '2099-01-01T00:00:00Z') }],
    ['delegation-invalid', 'public', { zcap: (z) => (z.caveat[1].statusListIndex = '7') }],
    ['delegation-invalid', 'public', { zcap: (z) => z['@context'].pop() }],
    ['delegation-invalid', 'public', { at: Math.floor(Date.now() / 1000) - 600 }],
  ]
  for (const [code, attribution, change] of cases) {
    const { id, invitation } = await invite()
    const wallet = await (await FakeWallet.new()).open(invitation)
    await wallet.grant(await wallet.asked(), attribution, change)
    // Without a card, the proof is over another message: that is noticed first
    const expected = change.without?.includes('card') ? 'key-binding' : code
    assert.equal(await wallet.refusal(), expected, `${code} ${JSON.stringify(change)} ${Object.values(change).map(String)}`)
    assert.equal((await stateOf(id)).state, 'refused')
    wallet.close()
  }
})

test('a card that isn’t good gives nothing, and stops what it gave', async () => {
  for (const [standing, code] of [['revoked', 'untrusted-cert'], ['unknown', 'status-unavailable'], ['down', 'status-unavailable']] as const) {
    const wallet = await (await FakeWallet.new()).open((await invite()).invitation)
    world.verifier.standing = standing
    await wallet.grant(await wallet.asked(), 'public')
    assert.equal(await wallet.refusal(), code)
    world.verifier.standing = 'good'
    wallet.close()
  }
  world.verifier.issuer = 'did:web:other.example'
  const stranger = await (await FakeWallet.new()).open((await invite()).invitation)
  await stranger.grant(await stranger.asked(), 'public')
  assert.equal(await stranger.refusal(), 'untrusted-cert')
  world.verifier.issuer = 'did:web:citizens.utopia-world.dev'
  stranger.close()

  const wallet = await FakeWallet.new()
  await signIn('bob', wallet)
  await wallet.open((await invite()).invitation)
  const zcap = (await wallet.grant(await wallet.asked(), 'public')).attachments![0]!.data.json as any
  await wallet.next('ack')
  assert.equal((await use(zcap)).status, 200)
  world.verifier.standing = 'revoked'
  assert.equal((await use(zcap)).error, 'cawg.delegation.revoked')
  world.verifier.standing = 'down'
  const answer = await use(zcap)
  assert.deepEqual([answer.status, answer.error], [503, 'cawg.delegation.status_missing'])
  world.verifier.standing = 'good'
  assert.equal((await use(zcap)).status, 200)
  wallet.close()
})

test('a key made for one permission is good for no other, nor for anything else', async () => {
  const fresh = await newSigner()
  const give = async (wallet: FakeWallet, attribution: 'public' | 'pseudonymous', change: Change = {}, about: object = {}) => {
    await wallet.open((await invite(about)).invitation)
    await wallet.grant(await wallet.asked(), attribution, change)
    const { type, body } = await wallet.next(['ack', PROBLEM_REPORT])
    wallet.close()
    return type === PROBLEM_REPORT ? (body.code as string).split('.').at(-1) : 'given'
  }
  assert.equal(await give(await FakeWallet.new(), 'pseudonymous', { fresh }), 'given')
  assert.equal(await give(await FakeWallet.new(), 'pseudonymous', { fresh }), 'delegation-invalid')
  assert.equal(await give(new FakeWallet(fresh), 'public'), 'delegation-invalid')
  assert.equal(await give(await FakeWallet.new(), 'public', {}, { agent: fresh.did }), 'delegation-invalid')
  // And a card's key is no such key; but it may give several public permissions
  const wallet = await FakeWallet.new()
  assert.equal(await give(wallet, 'public'), 'given')
  assert.equal(await give(wallet, 'public'), 'given')
  assert.equal(await give(await FakeWallet.new(), 'pseudonymous', { fresh: wallet.signer }), 'delegation-invalid')
  // Nor is it linked to anybody
  world.id.cardKeys.bob = fresh.did
  const bob = new Visitor(world)
  await bob.signIn('bob', { purpose: 'manage' })
  assert.ok(!(await bob.api('permissions')).body.permissions.some((p: any) => p.attribution === 'pseudonymous'))
})

test('a linked key stays with its person', async () => {
  const wallet = await FakeWallet.new()
  await signIn('alice', wallet)
  await wallet.open((await invite()).invitation)
  const zcap = (await wallet.grant(await wallet.asked(), 'public')).attachments![0]!.data.json as any
  await wallet.next('ack')
  const bob = await signIn('bob', wallet)
  assert.ok(!(await bob.api('permissions')).body.permissions.some((p: any) => p.id === zcap.id))
  assert.equal((await bob.api('permissions/revoke', { id: zcap.id })).status, 404)
  wallet.close()
})

test('one answer to a request, however often it comes', async () => {
  const { invitation } = await invite()
  const wallet = await (await FakeWallet.new()).open(invitation)
  const request = await wallet.asked()
  const first = await wallet.grant(request, 'public')
  wallet.send(first)
  const [one, two] = [await wallet.next('ack'), await wallet.next('ack')]
  assert.deepEqual(one, two)
  assert.equal(await world.db.collection('permissions').countDocuments({ exchange: request.pthid as string }), 1)
  // Another one, or the same id with other contents
  await wallet.grant(request, 'public')
  assert.equal(await wallet.refusal(), 'invalid-challenge')
  wallet.send({ ...first, body: { ...first.body, attribution: 'pseudonymous' } })
  assert.equal(await wallet.refusal(), 'invalid-challenge')
  wallet.close()
})

test('an invitation is for the first wallet, and messages are for their sender', async () => {
  const { id, invitation } = await invite()
  const wallet = await (await FakeWallet.new()).open(invitation)
  const request = await wallet.asked()
  const thief = await (await FakeWallet.new()).open(invitation)
  await thief.ping(id)
  await assert.rejects(thief.next('request', 300))
  // Alice's name on it, but not her key
  thief.did = wallet.did
  thief.send(thief.compose('https://didcomm.org/trust-ping/2.0/ping', {}, { pthid: id }), wallet.kid)
  thief.send(thief.compose('https://didcomm.org/trust-ping/2.0/ping', {}, { pthid: id }), wallet.kid, keyPairOf(randomBytes(32)))
  thief.socket!.send('nonsense')
  await assert.rejects(thief.next('request', 300))
  wallet.send(wallet.compose('https://cawg.io/protocols/cawg-signoff/1.0/decline', { reason: 'no' }, { thid: request.id }))
  for (let i = 0; (await stateOf(id)).state !== 'declined'; i++) {
    assert.ok(i < 50)
    await new Promise((resolve) => setTimeout(resolve, 20))
  }
  await wallet.grant(request, 'public')
  assert.equal((await wallet.next(PROBLEM_REPORT)).pthid, request.id)
  for (const socket of [wallet, thief]) socket.close()
})

test('what nobody answered is deleted, with its number in the status list', async () => {
  const { id, invitation } = await invite()
  const wallet = await (await FakeWallet.new()).open(invitation)
  const index = Number(((await wallet.asked()).body as any).delegation.status.statusListIndex)
  const numbers = world.db.collection<{ _id: number }>('status')
  assert.ok(await numbers.findOne({ _id: index }))
  await world.store.sweep(Date.now() + 86_400_000)
  assert.ok(await numbers.findOne({ _id: index }))
  await world.store.sweep(Date.now() + 3 * 86_400_000)
  assert.equal(await numbers.findOne({ _id: index }), null)
  assert.equal((await stateOf(id)).error, 'not_found')
  wallet.close()
})
