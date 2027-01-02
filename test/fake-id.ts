// A stand-in for Utopia ID: the same OpenID Connect flow, but anyone can say who they are. Tests and local runs only.
//   npm run fake-id        listens on http://localhost:4111
import { createHash, randomUUID } from 'node:crypto'
import type { Server } from 'node:http'
import { fileURLToPath } from 'node:url'

import express from 'express'
import { exportJWK, generateKeyPair, SignJWT } from 'jose'

export type Citizen = { sub: string; given_name: string; family_name: string }
export const CITIZENS: Record<string, Citizen> = {
  alice: { sub: 'sub-alice', given_name: 'Alice', family_name: 'Example' },
  bob: { sub: 'sub-bob', given_name: 'Bob', family_name: 'Sample' },
}

/** `next` is who shows their card, or 'cancel'. When unset, the page asks. */
export async function startFakeId({ port, clientId, clientSecret }: { port: number; clientId: string; clientSecret: string }) {
  const issuer = `http://localhost:${port}`
  const { privateKey, publicKey } = await generateKeyPair('ES256')
  const codes = new Map<string, { citizen: Citizen; nonce: string; challenge: string; redirectUri: string }>()
  const tokens = new Map<string, Citizen>()
  const fake = { issuer, next: undefined as string | undefined, server: undefined as unknown as Server, wrongNonce: false, woken: 0, /** The key of each person's card, once they have one in a wallet. */ cardKeys: {} as Record<string, string> }
  const app = express()
  app.get('/.well-known/openid-configuration', (_req, res) => {
    res.json({
      issuer,
      authorization_endpoint: `${issuer}/authorize`,
      token_endpoint: `${issuer}/token`,
      userinfo_endpoint: `${issuer}/userinfo`,
      jwks_uri: `${issuer}/jwks`,
      response_types_supported: ['code'],
      subject_types_supported: ['pairwise'],
      id_token_signing_alg_values_supported: ['ES256'],
      token_endpoint_auth_methods_supported: ['client_secret_post'],
      code_challenge_methods_supported: ['S256'],
    })
  })
  app.get('/health', (_req, res) => {
    fake.woken++
    res.send('ok')
  })
  app.get('/jwks', async (_req, res) => void res.json({ keys: [{ ...(await exportJWK(publicKey)), kid: '1', alg: 'ES256', use: 'sig' }] }))
  app.get('/authorize', (req, res) => {
    const query = req.query as Record<string, string>
    if (query.client_id !== clientId || query.code_challenge_method !== 'S256') return void res.status(400).send('bad request')
    const who = query.as ?? fake.next
    if (!who) {
      const link = (as: string) => `<p><a href="/authorize?${new URLSearchParams({ ...query, as }).toString().replaceAll('&', '&amp;')}">${as}</a></p>`
      return void res.send(`<!doctype html><title>Fake Utopia ID</title><h1>Fake Utopia ID</h1><p>Whose Citizen Card?</p>${[...Object.keys(CITIZENS), 'cancel'].map(link).join('')}`)
    }
    const back = new URL(query.redirect_uri!)
    back.searchParams.set('state', query.state!)
    back.searchParams.set('iss', issuer)
    if (who === 'cancel') back.searchParams.set('error', 'access_denied')
    else {
      const code = randomUUID()
      codes.set(code, { citizen: CITIZENS[who]!, nonce: fake.wrongNonce ? 'another' : query.nonce!, challenge: query.code_challenge!, redirectUri: query.redirect_uri! })
      back.searchParams.set('code', code)
    }
    res.redirect(back.href)
  })
  app.post('/token', express.urlencoded(), async (req, res) => {
    const body = req.body as Record<string, string>
    const code = codes.get(body.code!)
    codes.delete(body.code!)
    const verified = createHash('sha256').update(body.code_verifier ?? '').digest('base64url')
    if (!code || body.client_id !== clientId || body.client_secret !== clientSecret || code.challenge !== verified || code.redirectUri !== body.redirect_uri) {
      return void res.status(400).json({ error: 'invalid_grant' })
    }
    const access = randomUUID()
    tokens.set(access, code.citizen)
    const idToken = await new SignJWT({ nonce: code.nonce }).setProtectedHeader({ alg: 'ES256', kid: '1' }).setIssuer(issuer).setSubject(code.citizen.sub).setAudience(clientId).setIssuedAt().setExpirationTime('5m').sign(privateKey)
    res.json({ access_token: access, token_type: 'Bearer', expires_in: 300, id_token: idToken })
  })
  app.get('/userinfo', (req, res) => {
    const citizen = tokens.get((req.headers.authorization ?? '').replace(/^Bearer /, ''))
    if (!citizen) return void res.status(401).end()
    const who = Object.keys(CITIZENS).find((name) => CITIZENS[name] === citizen)!
    res.json({ ...citizen, ...(fake.cardKeys[who] ? { card_key: fake.cardKeys[who] } : {}) })
  })
  await new Promise<void>((resolve) => (fake.server = app.listen(port, () => resolve())))
  return fake
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { issuer } = await startFakeId({ port: 4111, clientId: process.env.UTOPIA_ID_CLIENT_ID ?? 'utopia-delegate', clientSecret: process.env.UTOPIA_ID_CLIENT_SECRET ?? 'development-only-secret-of-32-characters' })
  console.log(`*** FAKE Utopia ID on ${issuer}: anyone can sign in as anyone ***`)
}
