// Makes the Verifier's test files for delegated signing: files that the example agent signs for Alice, on a service made
// for the occasion, whose key is then thrown away. Needs the agent, the test database, and ../utopia-verifier.
//   DAYS=3650 npx tsx scripts/verifier-files.ts ../utopia-verifier
import { writeFileSync } from 'node:fs'
import path from 'node:path'

import { run, startWorld, Visitor } from '../test/helpers'

const verifier = path.resolve(process.argv[2] ?? '../utopia-verifier')
const agent = path.resolve('agent/target/debug/utopia-agent')
if (Number(process.env.DAYS) < 3000) throw new Error('set DAYS=3650, or the files stop being valid when their certificates do')

async function sign(output: string, serviceDid?: (jwk: object) => string) {
  const world = await startWorld({ service: 4170, id: 4171 }, undefined, serviceDid)
  try {
    const file = (name: string) => path.join(world.dir, name)
    const did = (await run(agent, ['key', file('agent.key')])).stdout.trim()
    const { url } = await new Visitor(world).give('alice', did)
    const photo = path.join(verifier, 'examples/media/unsigned.jpg')
    await run(agent, ['sign', photo, path.join(verifier, output), '--key', file('agent.key'), '--permission', url, '--service', world.url, '--cert', file('claim.pem'), '--cert-key', file('claim.key')])
    return await (await fetch(`${world.url}/.well-known/did.json`)).text()
  } finally {
    await world.end()
  }
}
// As from the live service, but with a key of its own: tests give its DID document to the engine
writeFileSync(path.join(verifier, 'src/fixtures/delegation-did.json'), await sign('src/fixtures/delegation.jpg'))
// An example for people to open. Its service has a did:jwk, so nothing is fetched, and nobody trusts it.
// c2pa-rs only reads a did:jwk whose base64 needs no padding, so the key's name fills it up
await sign('examples/media/agent-signed.jpg', (jwk) => {
  const text = (kid: string) => JSON.stringify({ ...jwk, alg: 'EdDSA', kid })
  return `did:jwk:${Buffer.from(text('example'.padEnd(7 + ((3 - (text('example').length % 3)) % 3), '-'))).toString('base64url')}`
})
