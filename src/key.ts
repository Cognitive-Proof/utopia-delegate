// The service's own key: Ed25519, because c2pa-rs accepts no other kind for ICA credentials.
import { createPrivateKey, hkdfSync, sign } from 'node:crypto'

import { type Bytes, type Json, multikey, type Signer } from './zcap/proof'

const MULTIKEY = 'https://w3id.org/security/multikey/v1'
function readKey(pem: string, what: string) {
  const privateKey = createPrivateKey(pem)
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error(`${what} must be Ed25519`)
  const jwk = privateKey.export({ format: 'jwk' })
  return { x: jwk.x!, seed: Buffer.from(jwk.d!, 'base64url'), publicKeyMultibase: multikey(Buffer.from(jwk.x!, 'base64url')), sign: async (data: Bytes) => new Uint8Array(sign(null, data, privateKey)) as Bytes }
}

/** Signs status lists, and nothing else, as a did:web of its own: so whoever holds one key can't do what the other may. */
export type StatusKey = Signer & { didDocument: Json }
export function loadStatusKey(pem: string, service: ServiceKey, host: string): StatusKey {
  const { publicKeyMultibase, sign, x } = readKey(pem, 'the status key')
  if (x === service.x) throw new Error('the status key must not be the signing key')
  // A did:web on the service's host. A service made for a test may have a did:jwk, which has none
  const did = `${service.did.startsWith('did:web:') ? service.did : `did:web:${host.replace(':', '%3A')}`}:status`
  const verificationMethod = `${did}#key-1`
  return {
    did,
    verificationMethod,
    sign,
    didDocument: { '@context': ['https://www.w3.org/ns/did/v1', MULTIKEY], id: did, assertionMethod: [{ id: verificationMethod, type: 'Multikey', controller: did, publicKeyMultibase }] },
  }
}

export type ServiceKey = Signer & {
  didDocument: Json
  /** The public key, base64url. */
  x: string
  /** A secret for one use, from which the key can't be found. */
  derive(use: string): Buffer
}

export async function loadServiceKey(pem: string, did: string): Promise<ServiceKey> {
  const { x, seed, publicKeyMultibase, sign } = readKey(pem, 'the signing key')
  const multikeyId = `${did}#multikey-1`
  return {
    did,
    // Proofs of who asks a wallet name the Multikey
    verificationMethod: multikeyId,
    sign,
    x,
    derive: (use) => Buffer.from(hkdfSync('sha256', seed, 'utopia-delegate', use, 32)),
    didDocument: {
      '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/suites/jws-2020/v1', MULTIKEY],
      id: did,
      // c2pa-rs reads only the first entry, and only a JWK written out here, not a reference to one
      assertionMethod: [
        { id: `${did}#key-1`, type: 'JsonWebKey2020', controller: did, publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x } },
        { id: multikeyId, type: 'Multikey', controller: did, publicKeyMultibase },
      ],
    },
  }
}
