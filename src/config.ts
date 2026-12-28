// Everything the service is told: environment variables, and the key files two of them name.
import { readFileSync } from 'node:fs'

import { loadServiceKey, loadStatusKey } from './key'

type Env = Record<string, string | undefined>
const isLocal = (url: URL) => ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)

function required(env: Env, name: string, minLength = 1): string {
  const value = env[name]?.trim()
  if (!value) throw new Error(`${name} is not set`)
  if (value.length < minLength) throw new Error(`${name} must be at least ${minLength} characters`)
  return value
}

export type Config = Awaited<ReturnType<typeof loadConfig>>

export async function loadConfig(env: Env = process.env) {
  // Anything that doesn't say it is development or a test is production
  const production = env.NODE_ENV !== 'development' && env.NODE_ENV !== 'test'
  const origin = (name: string) => {
    const url = new URL(required(env, name))
    if (url.pathname !== '/' || url.search || url.hash) throw new Error(`${name} must be an origin, with no path`)
    if (url.protocol !== 'https:' && (production || !isLocal(url))) throw new Error(`${name} must be https`)
    return url
  }
  const publicUrl = origin('PUBLIC_URL')
  if (production && env.SERVICE_DID) throw new Error('SERVICE_DID is for development: in production the DID is that of PUBLIC_URL')
  const did = env.SERVICE_DID ?? `did:web:${publicUrl.host.replace(':', '%3A')}`
  const key = await loadServiceKey(readFileSync(required(env, 'SIGNING_KEY_FILE'), 'utf8'), did)
  return {
    production,
    port: Number(env.PORT ?? 4110),
    publicUrl: publicUrl.origin,
    mongoUri: required(env, 'MONGODB_URI'),
    key,
    statusKey: loadStatusKey(readFileSync(required(env, 'STATUS_KEY_FILE'), 'utf8'), key, publicUrl.host),
    utopiaId: { issuer: origin('UTOPIA_ID_URL').origin, clientId: required(env, 'UTOPIA_ID_CLIENT_ID'), clientSecret: required(env, 'UTOPIA_ID_CLIENT_SECRET', 32) },
    /** The cards a wallet can answer with, and who checks them. */
    cards: {
      verifierUrl: origin('VERIFIER_URL').origin,
      issuer: env.CARD_ISSUER?.trim() || 'did:web:citizens.utopia-world.dev',
      type: env.CARD_TYPE?.trim() || 'https://citizens.utopia-world.dev/credentials/CitizenCard/v1',
    },
    /** An RFC 3161 time-stamping authority. Its answers are signed, so http is fine and usual. */
    timeStampUrl: new URL(required(env, 'TIME_STAMP_URL')).href,
  }
}
