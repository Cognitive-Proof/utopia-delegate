// A stand-in for Utopia's credential verifier: any card is good, unless told otherwise. Tests only.
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'

export const CARD_ISSUER = 'did:web:citizens.utopia-world.dev'
export const CARD_TYPE = 'https://citizens.utopia-world.dev/credentials/CitizenCard/v1'

export async function startFakeVerifier() {
  const fake = { standing: 'good' as 'good' | 'revoked' | 'unknown' | 'down', issuer: CARD_ISSUER, asked: 0, url: '', server: undefined as unknown as Server }
  fake.server = createServer(async (req, res) => {
    let body = ''
    for await (const part of req) body += part
    fake.asked++
    if (fake.standing === 'down' || req.url !== '/verify' || !JSON.parse(body).credential) return void res.writeHead(500).end()
    const errors = { good: [], down: [], revoked: [{ stage: 'status', status: 'fail', code: 'CREDENTIAL_REVOKED' }], unknown: [{ stage: 'status', status: 'indeterminate', code: 'STATUS_LIST_UNAVAILABLE' }] }[fake.standing]
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ verified: !errors.length, issuer: fake.issuer, credentialType: CARD_TYPE, errors }))
  })
  fake.url = `http://127.0.0.1:${await new Promise<number>((resolve) => fake.server.listen(0, '127.0.0.1', () => resolve((fake.server.address() as AddressInfo).port)))}`
  return fake
}
