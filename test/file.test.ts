// The whole scenario of PLAN.md, phase 6, with real files: the example agent signs with c2pa-rs, and c2pa-rs checks.
// Needs the agent: (cd agent && cargo build). Skipped, saying so, without it.
import assert from 'node:assert/strict'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { after, before, test } from 'node:test'
import { crc32, deflateSync } from 'node:zlib'

import { checkEvidence } from '../src/zcap/profile'
import { DID, run, startWorld, Visitor, type World } from './helpers'

const AGENT = path.resolve('agent/target/debug/utopia-agent')
const skip = existsSync(AGENT) ? false : 'build the agent first: (cd agent && cargo build)'
let world: World
before(async () => void (world = await startWorld({ service: 4130, id: 4131 })), { timeout: 20_000 })
after(() => world?.end())

/** A small PNG, a different one for each colour. */
function png(colour: number) {
  const chunk = (type: string, data: Buffer) => {
    const body = Buffer.concat([Buffer.from(type), data])
    const [length, crc] = [Buffer.alloc(4), Buffer.alloc(4)]
    length.writeUInt32BE(data.length)
    crc.writeUInt32BE(crc32(body))
    return Buffer.concat([length, body, crc])
  }
  const head = Buffer.from([0, 0, 0, 16, 0, 0, 0, 16, 8, 0, 0, 0, 0])
  const rows = Buffer.concat(Array.from({ length: 16 }, () => Buffer.concat([Buffer.from([0]), Buffer.alloc(16, colour)])))
  return Buffer.concat([Buffer.from('89504e470d0a1a0a', 'hex'), chunk('IHDR', head), chunk('IDAT', deflateSync(rows)), chunk('IEND', Buffer.alloc(0))])
}
const file = (name: string) => path.join(world.dir, name)
const agentDid = async (key: string) => (await run(AGENT, ['key', file(key)])).stdout.trim()
const sign = (from: string, to: string, permission: string, key = 'agent.key', extra: string[] = []) =>
  run(AGENT, ['sign', file(from), file(to), '--key', file(key), '--permission', permission, '--service', world.url, '--cert', file('claim.pem'), '--cert-key', file('claim.key'), ...extra])
async function check(name: string, trust = DID) {
  const report = JSON.parse((await run(AGENT, ['check', file(name), '--trust', trust, '--service', world.url], { maxBuffer: 1e7 })).stdout)
  const manifest = report.manifests[report.active_manifest]
  const results = report.validation_results.activeManifest
  const codes = (kind: string) => (results[kind] ?? []).map((item: any) => item.code as string)
  const actions = manifest.assertions.filter((a: any) => a.label.startsWith('c2pa.actions')).map((a: any) => a.data.actions)
  return { actions, ingredients: manifest.ingredients, success: codes('success'), problems: [...codes('informational'), ...codes('failure')], identity: manifest.assertions.find((a: any) => a.label.startsWith('cawg.identity'))?.data, state: report.validation_state }
}
const cawg = (codes: string[]) => codes.filter((code) => code.startsWith('cawg.'))

test('delegate → sign → check → revoke → refused → the first file still stands', { skip }, async () => {
  writeFileSync(file('one.png'), png(10))
  writeFileSync(file('two.png'), png(200))
  const did = await agentDid('agent.key')
  const alice = new Visitor(world)
  const given = await alice.give('alice', did)

  await sign('one.png', 'one.signed.png', given.url)
  const first = await check('one.signed.png')
  assert.ok(first.success.includes('cawg.ica.credential_valid'), JSON.stringify(first, null, 1))
  assert.ok(first.success.includes('cawg.ica.time_stamp.validated'))
  assert.deepEqual(cawg(first.problems), [])

  // One list of actions, which starts with opening the parent: other validators refuse the file otherwise
  assert.equal(first.actions.length, 1, JSON.stringify(first.actions))
  const [opened, edited, ...more] = first.actions[0]
  assert.equal(opened.action, 'c2pa.opened')
  assert.equal(first.ingredients.length, 1)
  assert.equal(first.ingredients[0].relationship, 'parentOf')
  assert.deepEqual(opened.parameters.ingredients.map((a: any) => a.url.split('/').at(-1)), [first.ingredients[0].label])
  assert.equal(edited.action, 'c2pa.edited')
  assert.match(edited.digitalSourceType, /\/compositeWithTrainedAlgorithmicMedia$/)
  assert.deepEqual(more, [])
  // Alice's credential covers those actions, and the picture
  assert.deepEqual(first.identity.c2paAsset.referenced_assertions.map((a: any) => a.url.split('/').at(-1)).sort(), ['c2pa.actions.v2', 'c2pa.hash.data'])

  // What the Verifier page will do beyond c2pa-rs: check the delegation, and name both
  // (c2pa-rs reports hashes as lists of numbers)
  const { c2paAsset, evidence, verifiedIdentities } = first.identity
  const reported = { ...c2paAsset, referenced_assertions: c2paAsset.referenced_assertions.map((a: any) => ({ ...a, hash: Buffer.from(a.hash).toString('base64') })) }
  const use = await checkEvidence(evidence[0].invocation, { payload: reported, subject: given.delegation.invocationTarget, signedAt: Date.now() })
  assert.equal(use.permission.name, 'Example Editing Agent')
  assert.equal(use.permission.type, 'cawg.ai_agent')
  assert.equal(verifiedIdentities[0].name, 'Alice Example')

  // An aggregator that isn't trusted
  const elsewhere = await check('one.signed.png', 'did:web:other.example')
  assert.ok(!elsewhere.success.includes('cawg.ica.credential_valid'))
  assert.ok(elsewhere.problems.includes('cawg.ica.untrusted_issuer'))

  await alice.signIn('alice', { purpose: 'manage' })
  await alice.api('permissions/revoke', { id: given.id })
  await assert.rejects(sign('two.png', 'two.signed.png', given.url), /cawg\.delegation\.revoked/)
  assert.ok(!existsSync(file('two.signed.png')))
  assert.ok((await check('one.signed.png')).success.includes('cawg.ica.credential_valid'))
})

test('another role, another agent, and another file', { skip }, async () => {
  writeFileSync(file('three.png'), png(90))
  const given = await new Visitor(world).give('alice', await agentDid('agent.key'))
  await assert.rejects(sign('three.png', 'x.png', given.url, 'agent.key', ['--role', 'cawg.creator']), /action_not_allowed/)
  await agentDid('thief.key')
  await assert.rejects(sign('three.png', 'x.png', given.url, 'thief.key'), /proof_invalid/)

  // The picture is changed after signing
  await sign('three.png', 'three.signed.png', given.url)
  assert.equal((await check('three.signed.png')).problems.filter((code) => /mismatch/.test(code)).length, 0)
  const bytes = readFileSync(file('three.signed.png'))
  const at = bytes.indexOf('IDAT') + 8
  bytes[at] = bytes[at]! ^ 1
  writeFileSync(file('changed.png'), bytes)
  const changed = await check('changed.png')
  assert.ok(changed.problems.includes('assertion.dataHash.mismatch'), changed.problems.join())
  assert.equal(changed.state, 'Invalid')
})
