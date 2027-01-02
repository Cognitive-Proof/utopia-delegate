import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import { capability, checkEvidence, CONTEXT, delegate, type Delegation, DelegationError, DISCLOSURE_CONTEXT, ICA, invoke, type Invocation, isPlainName, readDelegation, readInvocation, type SignerPayload, type Terms } from '../src/zcap/profile'
import { addProof, fromBase58, isDidKey, newSigner, proofHolds, publicKeyOf, type Signer, toBase58 } from '../src/zcap/proof'

const vectors = JSON.parse(readFileSync(new URL('./vectors/proposal.json', import.meta.url), 'utf8')) as { delegation: Delegation; invocation: Invocation }
const NOW = Date.parse('2027-01-05T09:00:00Z')
const DAY = 86_400_000
const payload = (over: Partial<SignerPayload> = {}): SignerPayload => ({
  referenced_assertions: [{ url: 'self#jumbf=c2pa/urn:uuid:F9168C5E-CEB2-4faa-B6BF-329BF39FA1E4/c2pa.assertions/c2pa.hash.data', hash: 'U9Gyz05tmpftkoEYP6XYNsMnUbnS/KcktAg2vv7n1n8=' }],
  sig_type: ICA,
  role: ['cawg.editor'],
  ...over,
})
const alice = await newSigner()
const agent = await newSigner()
const other = await newSigner()
const terms: Terms = { agent: agent.did, name: 'Example Editing Agent', type: 'cawg.ai_agent', role: 'cawg.editor', days: 3, status: { statusListIndex: '48213', statusListCredential: 'https://delegate.example/status/1', statusListIssuer: 'did:web:delegate.example:status' } }

const fails = (work: Promise<unknown>, problem: string) =>
  assert.rejects(work, (error) => {
    assert.ok(error instanceof DelegationError, String(error))
    assert.equal(error.code, `cawg.delegation.${problem}`, error.message)
    return true
  })
/** Change a signed document and sign it again with the same purpose: so the rule is tested, not the signature. */
const resign = async (document: any, signer: Signer, change: (copy: any) => void) => {
  const copy = structuredClone(document)
  change(copy)
  const { proof, ...rest } = copy
  const { '@context': _c, type: _t, cryptosuite: _s, created, verificationMethod: _v, proofValue: _p, ...extra } = proof
  return addProof(rest, signer, created, extra)
}

test('the proposal’s signed examples: good signatures, but not of this revision', async () => {
  const { delegation, invocation } = vectors
  assert.ok(await proofHolds(delegation, publicKeyOf(delegation.invocationTarget)))
  assert.ok(await proofHolds(invocation, publicKeyOf(delegation.controller)))
  await fails(readDelegation(delegation), 'malformed')
  await fails(readInvocation(invocation), 'malformed')
})

test('the revision 3 examples verify', async () => {
  for (const name of ['zcap-public', 'zcap-card-public', 'zcap-card-pseudonymous']) {
    const { messages } = JSON.parse(readFileSync(new URL(`./vectors/${name}.json`, import.meta.url), 'utf8'))
    const [request, grant] = messages
    const permission = await readDelegation(grant.attachments.find((a: any) => a.id === 'delegation').data.json)
    assert.equal(permission.principal, grant.body.principal_key)
    assert.equal(permission.agent, request.body.delegation.agent)
    assert.deepEqual(permission.status, request.body.delegation.status)
  }
})

test('a delegation says what was granted', async () => {
  const permission = await readDelegation(await delegate(terms, alice, NOW + 456))
  assert.equal(permission.principal, alice.did)
  assert.equal(permission.agent, agent.did)
  assert.equal(permission.created, NOW)
  assert.equal(permission.expires, NOW + 3 * DAY)
})

test('any change to a delegation breaks it', async () => {
  const good = await delegate(terms, alice, NOW)
  for (const change of [
    (z: any) => (z.controller = other.did),
    (z: any) => (z.allowedAction = ['cawg.creator']),
    (z: any) => (z.expires = '2027-01-09T09:00:00Z'),
    (z: any) => (z.caveat[0].delegateName = 'Somebody Else'),
    (z: any) => (z.caveat[1].statusListIndex = '1'),
    (z: any) => (z.proof.created = '2027-01-05T09:00:01Z'),
  ]) {
    const copy = structuredClone(good)
    change(copy)
    await fails(readDelegation(copy), 'proof_invalid')
  }
})

test('the profile’s rules hold even for well-signed delegations', async () => {
  const good = await delegate(terms, alice, NOW)
  const cases: [string, (z: any) => void][] = [
    ['malformed', (z) => (z['@context'] = ['https://example.com/'])],
    ['malformed', (z) => z['@context'].pop()],
    ['malformed', (z) => z['@context'].push('https://example.com/')],
    ['malformed', (z) => (z.id = 'https://example.com/1')],
    ['malformed', (z) => (z.parentCapability = 'urn:uuid:7c1e3b1a-52a4-4f0e-9a57-0d6f3f1b2c84')],
    ['malformed', (z) => (z.controller = [agent.did, other.did])],
    ['unsupported', (z) => (z.controller = 'did:web:agent.example')],
    ['malformed', (z) => (z.controller = alice.did)],
    ['malformed', (z) => (z.allowedAction = [])],
    ['malformed', (z) => (z.allowedAction = 'cawg.editor')],
    ['unsupported', (z) => (z.allowedAction = ['cawg.editor', 'cawg.king'])],
    ['malformed', (z) => delete z.expires],
    ['malformed', (z) => (z.expires = '2027-02-30T09:00:00Z')],
    ['expired', (z) => (z.expires = z.proof.created)],
    ['expired', (z) => (z.expires = '2027-01-12T09:00:01Z')],
    ['malformed', (z) => z.caveat.pop()],
    ['malformed', (z) => z.caveat.push(z.caveat[0])],
    ['unsupported', (z) => z.caveat.push({ type: 'OnlyOnTuesdays' })],
    ['malformed', (z) => (z.caveat[0].delegateName = 'Alice\u202Etnega')],
    ['malformed', (z) => (z.caveat[1].statusPurpose = 'suspension')],
    ['malformed', (z) => delete z.caveat[1].statusListIssuer],
    ['malformed', (z) => (z.caveat[1].statusListIssuer = 'did:web:delegate.example')],
    ['malformed', (z) => (z.caveat[1].statusListIssuer = alice.did)],
    ['malformed', (z) => (z.nonce = 'what the page would not show')],
    ['malformed', (z) => (z.proof.capabilityChain = [z.parentCapability, z.id])],
    ['malformed', (z) => (z.proof.proofPurpose = 'assertionMethod')],
  ]
  for (const [problem, change] of cases) await fails(readDelegation(await resign(good, alice, change)), problem)
  await fails(readDelegation(await resign(good, other, () => {})), 'proof_invalid')
  for (const nothing of [null, undefined, 'zcap', [], 7]) await fails(readDelegation(nothing), 'malformed')
})

test('people and organizations may be given 90 days, an AI agent 7', async () => {
  await readDelegation(await delegate({ ...terms, days: 7 }, alice, NOW))
  await fails(readDelegation(await delegate({ ...terms, days: 8 }, alice, NOW)), 'expired')
  await readDelegation(await delegate({ ...terms, type: 'cawg.human', days: 90 }, alice, NOW))
  await fails(readDelegation(await delegate({ ...terms, type: 'cawg.human', days: 91 }, alice, NOW)), 'expired')
})

test('an invocation is by the agent, for one file, in the role and time granted', async () => {
  const zcap = await delegate(terms, alice, NOW)
  const good = await invoke(zcap, payload(), agent, NOW + DAY)
  assert.equal((await readInvocation(good)).permission.principal, alice.did)

  await fails(readInvocation(await invoke(zcap, payload(), other, NOW + DAY)), 'proof_invalid')
  await fails(readInvocation(await invoke(zcap, payload(), alice, NOW + DAY)), 'proof_invalid')
  await fails(readInvocation(await invoke(zcap, payload({ role: ['cawg.creator'] }), agent, NOW + DAY)), 'action_not_allowed')
  await fails(readInvocation(await invoke(zcap, payload({ role: ['cawg.editor', 'cawg.creator'] }), agent, NOW + DAY)), 'malformed')
  await fails(readInvocation(await invoke(zcap, payload(), agent, NOW - 1000)), 'expired')
  await fails(readInvocation(await invoke(zcap, payload(), agent, NOW + 3 * DAY)), 'expired')
  await readInvocation(await invoke(zcap, payload(), agent, NOW + 3 * DAY - 1000))

  const unbound = [{ url: 'self#jumbf=c2pa/x/c2pa.assertions/c2pa.actions.v2', hash: 'U9Gyz05tmpftkoEYP6XYNsMnUbnS/KcktAg2vv7n1n8=' }]
  await fails(readInvocation(await invoke(zcap, payload({ referenced_assertions: unbound }), agent, NOW + DAY)), 'malformed')

  const moved = structuredClone(good)
  moved.c2paAsset.referenced_assertions[0]!.hash = 'G5hfJwYeWTlflxOhmfCO9xDAK52aKQ+YbKNhRZeq92c='
  await fails(readInvocation(moved), 'proof_invalid')
  await fails(readInvocation(await resign(good, agent, (i) => (i.proof.capabilityAction = 'cawg.creator'))), 'action_not_allowed')
  await fails(readInvocation(await resign(good, agent, (i) => (i.proof.invocationTarget = other.did))), 'principal_mismatch')
  // A delegation of the agent's own making, in Alice's name
  const forged = await resign(zcap, agent, () => {})
  await fails(readInvocation(await invoke(forged as unknown as Delegation, payload(), agent, NOW + DAY)), 'proof_invalid')
})

test('evidence must match the file it is in', async () => {
  const invocation = await invoke(await delegate(terms, alice, NOW), payload(), agent, NOW + DAY)
  const file = { payload: payload(), subject: alice.did, signedAt: NOW + DAY + 2000 }
  await checkEvidence(invocation, file)
  await checkEvidence(invocation, { ...file, signedAt: NOW + 3 * DAY - 1 })
  const elsewhere = payload({ referenced_assertions: [{ ...payload().referenced_assertions[0]!, hash: 'G5hfJwYeWTlflxOhmfCO9xDAK52aKQ+YbKNhRZeq92c=' }] })
  await fails(checkEvidence(invocation, { ...file, payload: elsewhere }), 'asset_mismatch')
  await fails(checkEvidence(invocation, { ...file, subject: other.did }), 'principal_mismatch')
  await fails(checkEvidence(invocation, { ...file, signedAt: undefined }), 'time_stamp_missing')
  await fails(checkEvidence(invocation, { ...file, signedAt: NOW + DAY - 1000 }), 'expired')
  await fails(checkEvidence(invocation, { ...file, signedAt: NOW + 3 * DAY }), 'expired')
})

test('base58, did:key and names', () => {
  for (const bytes of [[0, 0, 1], [255], [0], [1, 2, 3, 0]]) assert.deepEqual([...fromBase58(toBase58(new Uint8Array(bytes)))], bytes)
  assert.ok(isDidKey(alice.did))
  for (const bad of [`${alice.did}#x`, alice.did.replace('z6Mk', 'z16Mk'), 'did:key:z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc', '', null]) assert.ok(!isDidKey(bad), String(bad))
  for (const good of ['Example Editing Agent', 'Éditeur 编辑']) assert.ok(isPlainName(good))
  for (const bad of ['', ' x', 'a\nb', 'a\u200bb', 'a\u202eb', 'x'.repeat(81), 5]) assert.ok(!isPlainName(bad), String(bad))
})

test('a disclosure caveat is only for a reader that asks for it', async () => {
  const principal = await newSigner()
  const open = { type: 'CawgDelegationDisclosure', delegationService: 'did:web:delegate.example', attribution: 'public', evidenceType: 'card', evidenceDigest: 'A'.repeat(43) }
  const hidden = { type: 'CawgDelegationDisclosure', delegationService: 'did:web:delegate.example', attribution: 'pseudonymous' }
  const make = async (caveats: object[], context = DISCLOSURE_CONTEXT) => {
    const unsigned = capability(terms, { id: 'urn:uuid:7f6f6a0e-6a0c-4a55-9a43-1f2c6c0d5b11', principal: principal.did, expires: '2027-01-08T09:00:00Z' })
    return (await addProof({ ...unsigned, '@context': context, caveat: [...unsigned.caveat, ...caveats] }, principal, '2027-01-05T09:00:00Z', {
      proofPurpose: 'capabilityDelegation',
      capabilityChain: [unsigned.parentCapability],
    })) as unknown as Delegation
  }
  const read = { disclosure: true }
  const { type: _, ...said } = open
  assert.deepEqual((await readDelegation(await make([open]), read)).disclosure, said)
  assert.equal((await readDelegation(await make([hidden]), read)).disclosure?.attribution, 'pseudonymous')
  // The service doesn't ask, as it can't keep to it yet
  await fails(readDelegation(await make([open])), 'malformed')
  await fails(readDelegation(await make([open], CONTEXT)), 'unsupported')

  await fails(readDelegation(await make([open], CONTEXT), read), 'unsupported')
  for (const caveats of [
    [],
    [open, open],
    [open, hidden],
    [{ ...hidden, evidenceDigest: open.evidenceDigest }],
    [{ ...open, evidenceDigest: 'short' }],
    [{ ...open, evidenceType: 'passport' }],
    [{ ...open, delegationService: 'https://delegate.example' }],
    [{ ...open, attribution: 'private' }],
  ]) await fails(readDelegation(await make(caveats), read), 'malformed')
  assert.equal((await readDelegation(await delegate(terms, principal, NOW), read)).disclosure, undefined)

  const granted = await make([hidden])
  const used = await invoke(granted, payload(), agent, NOW + 1000)
  await fails(readInvocation(used, read), 'malformed') // the contexts of the two differ
  const same = await resign(used, agent, (copy) => (copy['@context'] = DISCLOSURE_CONTEXT))
  assert.equal((await readInvocation(same, read)).permission.disclosure?.delegationService, 'did:web:delegate.example')
  await fails(readInvocation(same), 'malformed')
})
