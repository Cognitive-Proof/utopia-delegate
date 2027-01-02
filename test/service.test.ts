import assert from 'node:assert/strict'
import { createPublicKey, verify } from 'node:crypto'
import { after, before, test } from 'node:test'
import { gunzipSync } from 'node:zlib'

import { decode, encode } from 'cborg'

import { readDelegation } from '../src/zcap/profile'
import { fromBase58, proofHolds, publicKeyOf } from '../src/zcap/proof'
import { ask, DID, DRAFT, invoke, newSigner, payload, startWorld, Visitor, type World } from './helpers'

let world: World
before(async () => void (world = await startWorld({ service: 4120, id: 4121 })))
after(() => world?.end())
const agent = await newSigner()

/** The parts of a credential, read without c2pa-rs (test/file.test.ts has it read them). */
function openCose(bytes: Uint8Array) {
  assert.equal(bytes[0], 0xd2)
  const [header, unprotected, body, signature] = decode(bytes.slice(1), { useMaps: true }) as [Uint8Array, Map<string, Map<string, Map<string, Uint8Array>[]>>, Uint8Array, Uint8Array]
  return { header, body, signature, vc: JSON.parse(new TextDecoder().decode(body)), token: unprotected.get('sigTst2')!.get('tstTokens')![0]!.get('val')! }
}
const isRevoked = async (index: string) => {
  const list = (await (await fetch(`${world.url}/status/1`)).json()) as any
  return Boolean(gunzipSync(Buffer.from(list.credentialSubject.encodedList.slice(1), 'base64url'))[Number(index) >> 3]! & (0x80 >> (Number(index) & 7)))
}

test('delegate, sign, revoke, refused', async () => {
  const alice = new Visitor(world)
  const given = await alice.give('alice', agent.did)
  assert.equal(given.state, 'active')
  assert.equal(given.name, DRAFT.name)

  // The agent gets it from the link, and it is what Alice signed
  const zcap = (await (await fetch(given.url)).json()) as any
  assert.deepEqual(zcap, given.delegation)
  const permission = await readDelegation(zcap)
  assert.equal(permission.agent, agent.did)
  assert.equal(permission.expires - permission.created, 3 * 86_400_000)

  const answer = await ask(world, await invoke(zcap, payload(), agent, Date.now()))
  assert.equal(answer.status, 200)
  const { header, body, signature, vc, token } = openCose(answer.bytes)
  const didDocument = (await (await fetch(`${world.url}/.well-known/did.json`)).json()) as any
  assert.equal(didDocument.id, DID)
  const key = createPublicKey({ key: didDocument.assertionMethod[0].publicKeyJwk, format: 'jwk' })
  assert.ok(verify(null, encode(['Signature1', header, new Uint8Array(), body]), key, signature))
  assert.ok(token.length > 500)
  assert.equal(vc.issuer, DID)
  assert.equal(vc.credentialSubject.id, permission.principal)
  assert.deepEqual(vc.credentialSubject.c2paAsset, payload())
  const [identity] = vc.credentialSubject.verifiedIdentities
  assert.equal(identity.type, 'cawg.document_verification')
  assert.equal(identity.name, 'Alice Example')
  assert.deepEqual(vc.evidence[0].invocation.proof.capability, zcap)
  assert.equal(vc.validUntil, undefined)
  assert.ok(!JSON.stringify(vc).includes('sub-alice'), 'the identifier from Utopia ID stays here')

  assert.equal(await isRevoked(permission.status.statusListIndex), false)
  assert.equal(await alice.signIn('alice', { purpose: 'manage' }), '/permissions')
  const { body: mine } = await alice.api('permissions')
  assert.equal(mine.name, 'Alice Example')
  assert.deepEqual(mine.permissions.map((p: any) => p.id), [given.id])
  const revoked = await alice.api('permissions/revoke', { id: given.id })
  assert.equal(revoked.body.state, 'revoked')
  assert.equal(await isRevoked(permission.status.statusListIndex), true)
  assert.equal((await ask(world, await invoke(zcap, payload(), agent, Date.now()))).error, 'cawg.delegation.revoked')
  // Again: no harm, and no change
  assert.equal((await alice.api('permissions/revoke', { id: given.id })).body.revokedAt, revoked.body.revokedAt)
})

test('every permission has a new key, and nothing links two of them in public', async () => {
  const alice = new Visitor(world)
  const [one, two] = [await alice.give('alice', agent.did), await alice.give('alice', agent.did)]
  assert.notEqual(one.delegation.invocationTarget, two.delegation.invocationTarget)
  assert.ok(!JSON.stringify([one, two]).includes('Alice'))
})

test('the agent is refused what it wasn’t given', async () => {
  const zcap = (await new Visitor(world).give('alice', agent.did)).delegation
  const thief = await newSigner()
  const now = Date.now()
  const refused: [string, unknown][] = [
    ['cawg.delegation.action_not_allowed', await invoke(zcap, payload({ role: ['cawg.creator'] }), agent, now)],
    ['cawg.delegation.proof_invalid', await invoke(zcap, payload(), thief, now)],
    ['cawg.delegation.asset_mismatch', await invoke(zcap, payload({ sig_type: 'cawg.x509.cose' }), agent, now)],
    ['cawg.delegation.expired', await invoke(zcap, payload(), agent, now + 300_000)],
    ['cawg.delegation.malformed', undefined],
    ['cawg.delegation.malformed', { type: 'CawgSignerPayloadInvocation' }],
  ]
  for (const [error, invocation] of refused) assert.equal((await ask(world, invocation)).error, error)
  // Nor from before it was given
  assert.equal((await ask(world, await invoke(zcap, payload(), agent, now - 1000))).error, 'cawg.delegation.expired')

  // For another file: the agent's signature is over the first one
  const moved = structuredClone(await invoke(zcap, payload(), agent, Date.now()))
  moved.c2paAsset.referenced_assertions[0]!.hash = 'G5hfJwYeWTlflxOhmfCO9xDAK52aKQ+YbKNhRZeq92c='
  assert.equal((await ask(world, moved)).error, 'cawg.delegation.proof_invalid')
})

test('a permission that has ended, or was made elsewhere, gets nothing', async () => {
  const alice = new Visitor(world)
  const { delegation: zcap } = await alice.give('alice', agent.did)
  // Well signed, by a key that no one here has shown to be theirs
  const stranger = await newSigner()
  const { delegate } = await import('../src/zcap/profile')
  const status = { statusListIndex: '5', statusListCredential: `${world.url}/status/1`, statusListIssuer: `${DID}:status` }
  const foreign = await delegate({ ...DRAFT, agent: agent.did, status }, stranger, Date.now())
  assert.equal((await ask(world, await invoke(foreign, payload(), agent, Date.now()))).error, 'cawg.delegation.principal_mismatch')

  // Ended: signed four days ago for three
  const old = await delegate({ ...DRAFT, agent: agent.did, status }, stranger, Date.now() - 4 * 86_400_000)
  assert.equal((await ask(world, await invoke(old, payload(), agent, Date.now()))).error, 'cawg.delegation.expired')

  // The link to the person is what counts: without it, no credential
  await world.db.collection('permissions').deleteOne({ principal: zcap.invocationTarget })
  assert.equal((await ask(world, await invoke(zcap, payload(), agent, Date.now()))).error, 'cawg.delegation.principal_mismatch')
})

test('no time stamp, no credential; and a revocation while it is made counts', async () => {
  const alice = new Visitor(world)
  const given = await alice.give('alice', agent.did)
  world.tsa.mode = 'down'
  assert.deepEqual(await ask(world, await invoke(given.delegation, payload(), agent, Date.now())).then(({ status, error }) => [status, error]), [503, 'cawg.delegation.time_stamp_missing'])
  world.tsa.mode = 'up'
  world.tsa.during = () => world.store.revoke(given.id, 'sub-alice')
  const answer = await ask(world, await invoke(given.delegation, payload(), agent, Date.now()))
  world.tsa.during = undefined
  assert.equal(answer.error, 'cawg.delegation.revoked')
})

test('the time-stamping authority is only asked for good requests', async () => {
  const before = world.tsa.asked
  await ask(world, await invoke((await new Visitor(world).give('bob', agent.did)).delegation, payload(), await newSigner(), Date.now()))
  assert.equal(world.tsa.asked, before)
})

test('somebody else’s card shows and revokes nothing of Alice’s', async () => {
  const given = await new Visitor(world).give('alice', agent.did)
  const bob = new Visitor(world)
  await bob.signIn('bob', { purpose: 'manage' })
  const { body } = await bob.api('permissions')
  assert.ok(!body.permissions.some((p: any) => p.id === given.id))
  assert.equal((await bob.api('permissions/revoke', { id: given.id })).status, 404)
  assert.equal((await ask(world, await invoke(given.delegation, payload(), agent, Date.now()))).status, 200)
})

test('each card shown is good for one thing, once', async () => {
  const alice = new Visitor(world)
  await alice.signIn('alice', { purpose: 'delegate', draft: { ...DRAFT, agent: agent.did } })
  // Not for looking at her permissions
  assert.equal((await alice.api('permissions')).status, 401)
  // Two at once: one is taken
  const [one, two] = [await alice.sign(), await alice.sign()]
  const answers = await Promise.all([alice.api('permissions', one), alice.api('permissions', two)])
  assert.deepEqual(answers.map(({ status }) => status).sort(), [201, 409])
  assert.equal((await alice.api('visit')).status, 409)

  await alice.signIn('alice', { purpose: 'manage' })
  assert.equal((await alice.api('permissions', one)).status, 401)
  await alice.api('leave', {})
  assert.equal((await alice.api('permissions')).status, 401)
})

test('only what was shown can be signed, by a key proven in this visit', async () => {
  const alice = new Visitor(world)
  await alice.signIn('alice', { purpose: 'delegate', draft: { ...DRAFT, agent: agent.did } })
  const other = await newSigner()
  for (const terms of [{ role: 'cawg.creator' }, { days: 7 }, { agent: other.did }, { name: 'Another' }, { type: 'cawg.human' }, { status: { statusListIndex: '1', statusListCredential: `${world.url}/status/1`, statusListIssuer: `${DID}:status` } }]) {
    assert.equal((await alice.api('permissions', await alice.sign({ terms }))).body.error, 'not_as_asked', JSON.stringify(terms))
  }
  assert.equal((await alice.api('permissions', await alice.sign({ at: Date.now() - 600_000 }))).body.error, 'not_now')
  const good = await alice.sign()
  assert.equal((await alice.api('permissions', { ...good, binding: (await alice.sign()).binding })).body.error, 'not_bound')
  assert.equal((await alice.api('permissions', { ...good, binding: 'nonsense' })).body.error, 'not_bound')
  const tampered = { ...good, delegation: { ...good.delegation, expires: good.delegation.proof.created } }
  assert.equal((await alice.api('permissions', tampered)).body.error, 'cawg.delegation.proof_invalid')

  // Bob's visit has another challenge, so Alice's signatures are no use to him
  const bob = new Visitor(world)
  await bob.signIn('bob', { purpose: 'delegate', draft: { ...DRAFT, agent: agent.did } })
  assert.notEqual((await bob.api('permissions', good)).status, 201)
  // After all that, the honest one still works
  assert.equal((await alice.api('permissions', good)).status, 201)
})

test('a key can’t be used for two permissions', async () => {
  const signer = await newSigner()
  const statuses = []
  for (let i = 0; i < 2; i++) {
    const alice = new Visitor(world)
    await alice.signIn('alice', { purpose: 'delegate', draft: { ...DRAFT, agent: agent.did } })
    statuses.push((await alice.api('permissions', await alice.sign({ signer }))).status)
  }
  assert.deepEqual(statuses, [201, 409])
})

test('signing in: this browser only, once only, and not when the card isn’t shown', async () => {
  const start = { purpose: 'delegate', draft: { ...DRAFT, agent: agent.did } }
  const alice = new Visitor(world)
  assert.equal(await alice.signIn('cancel', start), '/?problem=cancelled')
  assert.equal((await alice.api('visit')).status, 401)

  const back = await alice.showCard('alice', (await alice.api('visits', start)).body.location)
  assert.equal((await new Visitor(world).fetch(back)).headers.get('location'), '/?problem=expired')
  // A visit someone else began, in Alice's browser: the state is for another visit
  const mallory = new Visitor(world)
  const theirs = await mallory.showCard('bob', (await mallory.api('visits', start)).body.location)
  assert.equal((await alice.fetch(theirs)).headers.get('location'), '/?problem=sign_in')

  const again = await alice.showCard('alice', (await alice.api('visits', start)).body.location)
  const cookie = [...alice.cookies.values()][0]
  assert.equal((await alice.fetch(again)).headers.get('location'), '/approve')
  assert.notEqual([...alice.cookies.values()][0], cookie, 'a new cookie after signing in')
  assert.equal((await alice.fetch(again)).headers.get('location'), '/?problem=expired')

  world.id.wrongNonce = true
  assert.equal(await new Visitor(world).signIn('alice', start), '/?problem=sign_in')
  world.id.wrongNonce = false
})

test('bad drafts and other sites are turned away', async () => {
  const visitor = new Visitor(world)
  for (const change of [{ agent: 'did:web:agent.example' }, { name: '' }, { name: 'a\u202eb' }, { role: 'cawg.king' }, { type: 'cat' }, { days: 8 }, { days: 0 }, { days: 1.5 }, { days: '3' }]) {
    assert.equal((await visitor.api('visits', { purpose: 'delegate', draft: { ...DRAFT, agent: agent.did, ...change } })).status, 400, JSON.stringify(change))
  }
  await visitor.api('visits', { purpose: 'delegate', draft: { ...DRAFT, agent: agent.did, type: 'cawg.human', days: 90 } }).then(({ status }) => assert.equal(status, 200))
  for (const path of ['visits', 'permissions', 'permissions/revoke', 'leave']) assert.equal((await visitor.api(path, {}, 'https://evil.example')).status, 403, path)
  assert.equal((await visitor.api('nothing')).status, 404)
  const page = await visitor.fetch('/')
  assert.match(page.headers.get('content-security-policy')!, /frame-ancestors 'none'/)
})

test('other pages may read what is public, and nothing else', async () => {
  const given = await new Visitor(world).give('alice', agent.did)
  const allowed = async (path: string) => (await fetch(new URL(path, world.url), { headers: { origin: 'https://verify.example' } })).headers.get('access-control-allow-origin')
  for (const path of ['/.well-known/did.json', '/status/1', given.url]) assert.equal(await allowed(path), '*', path)
  for (const path of ['/', '/api/visit', '/api/permissions']) assert.equal(await allowed(path), null, path)
})

test('opening the page wakes Utopia ID, but not every time', async () => {
  for (let i = 0; i < 3; i++) await fetch(world.url)
  await new Promise((resolve) => setTimeout(resolve, 200))
  assert.equal(world.id.woken, 1)
})

test('the status list is signed by a key that does nothing else', async () => {
  const list = (await (await fetch(`${world.url}/status/1`)).json()) as any
  const didDocument = (await (await fetch(`${world.url}/status/did.json`)).json()) as any
  assert.equal(didDocument.id, `${DID}:status`)
  assert.equal(list.issuer, didDocument.id)
  const method = didDocument.assertionMethod.find((m: any) => m.id === list.proof.verificationMethod)
  assert.ok(await proofHolds(list, publicKeyOf(`did:key:${method.publicKeyMultibase}`)))
  assert.equal(fromBase58(method.publicKeyMultibase.slice(1)).length, 34)
  assert.ok(!JSON.stringify(world.config.key.didDocument).includes(method.publicKeyMultibase))
  assert.equal(gunzipSync(Buffer.from(list.credentialSubject.encodedList.slice(1), 'base64url')).length, 16_384)
})

test('what has expired is deleted: the link to a person 30 days after the permission ends', async () => {
  const given = await new Visitor(world).give('bob', agent.did)
  const end = given.expires as number
  await world.store.sweep(end + 29 * 86_400_000)
  assert.ok(await world.store.findPermission(given.id))
  await world.store.sweep(end + 31 * 86_400_000)
  assert.equal(await world.store.findPermission(given.id), null)
  assert.equal(await world.db.collection('visits').countDocuments(), 0)
})
