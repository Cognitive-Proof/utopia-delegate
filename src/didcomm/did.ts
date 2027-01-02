// The DIDs of a wallet and this service in one exchange: did:peer:2 and did:peer:4, which hold their own keys.
import { createHash } from 'node:crypto'

import { fromBase58, toBase58 } from '../zcap/proof'

const X25519 = [0xec, 0x01]
const JSON_DOC = [0x80, 0x04]
const SHA_256 = [0x12, 0x20]
/** Longer than any wallet's: they have two keys, and seldom an address. */
const LONGEST = 4000

const multibase = (code: number[], data: Uint8Array) => `z${toBase58(new Uint8Array([...code, ...data]))}`
function readMultibase(value: unknown, code: number[]) {
  if (typeof value !== 'string' || !value.startsWith('z')) throw new Error('not base58 multibase')
  const bytes = fromBase58(value.slice(1), LONGEST)
  if (!code.every((byte, i) => bytes[i] === byte)) throw new Error('another kind of key')
  return bytes.slice(code.length)
}

/** Our DID in one exchange. The Ed25519 key is there because DIDs for DIDComm have one: it signs nothing. */
export function createPeerDid(keyAgreement: Uint8Array, authentication: string, uri: string) {
  const service = Buffer.from(JSON.stringify({ t: 'dm', s: { uri, a: ['didcomm/v2'] } })).toString('base64url')
  const did = `did:peer:2.E${multibase(X25519, keyAgreement)}.V${authentication}.S${service}`
  return { did, kid: `${did}#key-1` }
}

/** A did:peer:4 without its document: the form its owner uses once we have seen the long one. */
export const shortForm = (did: string) => (did.startsWith('did:peer:4') ? `did:peer:4${did.slice('did:peer:4'.length).split(':')[0]}` : did)
export const sameDid = (a: unknown, b: unknown) => typeof a === 'string' && typeof b === 'string' && shortForm(a) === shortForm(b)

export type Peer = { did: string; /** X25519 keys by fragment. */ keys: Record<string, Uint8Array> }

export function resolvePeer(did: string): Peer {
  if (did.length > LONGEST) throw new Error('the DID is too long')
  const keys: Peer['keys'] = {}
  const add = (id: unknown, key: Uint8Array) => {
    if (typeof id !== 'string' || key.length !== 32) throw new Error('a malformed key')
    keys[id.slice(id.indexOf('#') + 1)] = key
  }
  if (did.startsWith('did:peer:2.')) {
    let n = 0
    for (const part of did.slice('did:peer:2.'.length).split('.')) {
      if (part[0] === 'S') continue
      n++
      if (part[0] === 'E') add(`#key-${n}`, readMultibase(part.slice(1), X25519))
    }
  } else if (did.startsWith('did:peer:4')) {
    const [hash, encoded, more] = did.slice('did:peer:4'.length).split(':')
    if (!encoded || more !== undefined) throw new Error('the short form of a DID we have not seen')
    if (multibase(SHA_256, createHash('sha256').update(encoded).digest()) !== hash) throw new Error('the DID’s hash doesn’t match')
    const document = JSON.parse(Buffer.from(readMultibase(encoded, JSON_DOC)).toString('utf8'))
    const methods = new Map([document.verificationMethod ?? []].flat().map((method: any) => [method?.id, method]))
    for (const entry of [document.keyAgreement ?? []].flat()) {
      const method = typeof entry === 'string' ? methods.get(entry) : entry
      if (method?.publicKeyMultibase) add(method.id, readMultibase(method.publicKeyMultibase, X25519))
      else if (method?.type === 'X25519KeyAgreementKey2019') add(method.id, fromBase58(String(method.publicKeyBase58)))
    }
  } else throw new Error('not a did:peer:2 or 4')
  if (!Object.keys(keys).length) throw new Error('the DID has no X25519 key')
  return { did, keys }
}
