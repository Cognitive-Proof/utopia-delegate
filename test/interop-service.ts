// This service for the real wallet's tests (Open_Wallet_Tauri, crates/owt-holder/tests/delegation_interop.rs), with the
// stand-ins of our own tests: the sign-in, the credential verifier, the time stamps. Prints one line of JSON when it is
// ready, and ends with its standard input. Control, on another port: `link` signs a person in with a card's key,
// `sign` has the agent ask for a credential, `revoke` is the button on the page.
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'

import { ask, DID, DRAFT, invoke, newSigner, payload, startWorld, Visitor } from './helpers'

const ports = { service: Number(process.env.PORT ?? 4170), id: Number(process.env.PORT ?? 4170) + 1 }
const world = await startWorld(ports)
const agent = await newSigner()
const people = new Map<string, Visitor>()

const actions: Record<string, (body: any) => Promise<unknown>> = {
  invite: async (draft) => (await new Visitor(world).api('wallet', { draft: { ...DRAFT, agent: agent.did, ...draft } })).body,
  link: async ({ who, key }) => {
    world.id.cardKeys[who] = key
    const visitor = new Visitor(world)
    await visitor.signIn(who, { purpose: 'manage' })
    people.set(who, visitor)
    return (await visitor.api('permissions')).body
  },
  sign: async ({ url }) => {
    const { status, error } = await ask(world, await invoke(await (await fetch(url)).json(), payload(), agent, Date.now()))
    return { status, error }
  },
  revoke: async ({ who, id }) => (await people.get(who)!.api('permissions/revoke', { id })).body,
}
const control = createServer(async (req, res) => {
  let body = ''
  for await (const part of req) body += part
  try {
    res.end(JSON.stringify((await actions[req.url!.slice(1)]!(JSON.parse(body))) ?? {}))
  } catch (error) {
    res.writeHead(500).end(String((error as Error).stack))
  }
})
await new Promise<void>((resolve) => control.listen(0, '127.0.0.1', resolve))
process.stdin
  .on('end', async () => {
    control.close()
    await world.end()
    process.exit(0)
  })
  .resume()
console.log(JSON.stringify({ ready: true, url: world.url, did: DID, agent: agent.did, control: `http://127.0.0.1:${(control.address() as AddressInfo).port}` }))
