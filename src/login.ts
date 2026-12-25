// Signing in with a Citizen Card, through Utopia ID (OpenID Connect). The wallet is asked for the card every time: Utopia
// ID keeps no session. We learn the name on the card and an identifier that is only for this service.
import * as client from 'openid-client'

import type { Config } from './config'

export type Login = { state: string; nonce: string; verifier: string }

export function createLogin({ utopiaId, publicUrl }: Pick<Config, 'utopiaId' | 'publicUrl'>) {
  const redirectUri = `${publicUrl}/callback`
  let found: Promise<client.Configuration> | undefined
  const configuration = () => {
    found ??= client.discovery(new URL(utopiaId.issuer), utopiaId.clientId, undefined, client.ClientSecretPost(utopiaId.clientSecret), {
      // loadConfig allows http only on localhost, outside production
      execute: utopiaId.issuer.startsWith('http:') ? [client.allowInsecureRequests] : [],
    })
    found.catch(() => (found = undefined))
    return found
  }
  return {
    async begin(): Promise<{ login: Login; location: string }> {
      const login = { state: client.randomState(), nonce: client.randomNonce(), verifier: client.randomPKCECodeVerifier() }
      const location = client.buildAuthorizationUrl(await configuration(), {
        redirect_uri: redirectUri,
        scope: 'openid profile',
        state: login.state,
        nonce: login.nonce,
        code_challenge: await client.calculatePKCECodeChallenge(login.verifier),
        code_challenge_method: 'S256',
      })
      return { login, location: location.href }
    },
    async finish(query: string, login: Login): Promise<{ sub: string; name: string }> {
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
      return { sub, name }
    },
  }
}
