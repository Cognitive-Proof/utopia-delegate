// The service's own key: Ed25519, because c2pa-rs accepts no other kind for ICA credentials.
import { createPrivateKey, createPublicKey, sign } from 'node:crypto'

import { type Bytes, type Json, multikey, type Signer } from './zcap/proof'

export type ServiceKey = Signer & { didDocument: Json }

export async function loadServiceKey(pem: string, did: string): Promise<ServiceKey> {
  const privateKey = createPrivateKey(pem)
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('the signing key must be Ed25519')
  const { kty, crv, x } = createPublicKey(privateKey).export({ format: 'jwk' })
  const multikeyId = `${did}#multikey-1`
  return {
    did,
    // Data Integrity proofs (the status list) name the Multikey
    verificationMethod: multikeyId,
    sign: async (data) => new Uint8Array(sign(null, data, privateKey)) as Bytes,
    didDocument: {
      '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/suites/jws-2020/v1', 'https://w3id.org/security/multikey/v1'],
      id: did,
      // c2pa-rs reads only the first entry, and only a JWK written out here, not a reference to one
      assertionMethod: [
        { id: `${did}#key-1`, type: 'JsonWebKey2020', controller: did, publicKeyJwk: { kty, crv, x } },
        { id: multikeyId, type: 'Multikey', controller: did, publicKeyMultibase: multikey(Buffer.from(x!, 'base64url')) },
      ],
    },
  }
}
