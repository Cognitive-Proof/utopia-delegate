// Signing in with a Citizen Card, through Utopia ID (OpenID Connect). The wallet is asked for the card every time: Utopia
// ID keeps no session. We learn the name on the card, an identifier that is only
// for this service, and which key presented the card: it ties what was signed in a wallet to the person.
import * as client from 'openid-client'

import type { Config } from './config'
import { isDidKey } from './zcap/proof'

export type Login = { state: string; nonce: string; verifier: string }

export function createLogin({ utopiaId, publicUrl }: Pick<Config, 'utopiaId' | 'publicUrl'>) {
  const redirectUri = `${publicUrl}/callback`
  let found: Promise<client.Configuration> | undefined
  let woken = 0
  const configuration = () => {
    found ??= client.discovery(new URL(utopiaId.issuer), utopiaId.clientId, undefined, client.ClientSecretPost(utopiaId.clientSecret), {
      // loadConfig allows http only on localhost, outside production
      // Utopia ID stops when nobody uses it, and has taken 48 seconds to start again
      timeout: 90,
      execute: utopiaId.issuer.startsWith('http:') ? [client.allowInsecureRequests] : [],
    })
    found.catch(() => (found = undefined))
    return found
  }
  return {
    /** Somebody opened the page: have Utopia ID start now, not when they have filled it in. Once a minute is enough. */
    wake() {
      if (Date.now() - woken < 60_000) return
      woken = Date.now()
      fetch(`${utopiaId.issuer}/health`, { signal: AbortSignal.timeout(90_000) }).then((answer) => answer.body?.cancel(), () => undefined)
    },
    async begin(): Promise<{ login: Login; location: string }> {
      const login = { state: client.randomState(), nonce: client.randomNonce(), verifier: client.randomPKCECodeVerifier() }
      const location = client.buildAuthorizationUrl(await configuration(), {
        redirect_uri: redirectUri,
        scope: 'openid profile card_key',
        state: login.state,
        nonce: login.nonce,
        code_challenge: await client.calculatePKCECodeChallenge(login.verifier),
        code_challenge_method: 'S256',
      })
      return { login, location: location.href }
    },
    async finish(query: string, login: Login): Promise<{ sub: string; name: string; cardKey?: string }> {
      const config = await configuration()
      const tokens = await client.authorizationCodeGrant(config, new URL(`${redirectUri}${query}`), {
        pkceCodeVerifier: login.verifier,
        expectedState: login.state,
        expectedNonce: login.nonce,
        idTokenExpected: true,
      })
      const { sub } = tokens.claims()!
      const card = await client.fetchUserInfo(config, tokens.access_token, sub)
      const name = [card.given_name, card.family_name].filter((part) => typeof part === 'string' && part).join(' ')
      if (!name) throw new Error('Utopia ID sent no name')
      return { sub, name, ...(isDidKey(card.card_key) ? { cardKey: card.card_key } : {}) }
    },
  }
}
