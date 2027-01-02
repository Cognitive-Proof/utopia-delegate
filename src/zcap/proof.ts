// did:key with Ed25519, and the eddsa-jcs-2022 Data Integrity cryptosuite. WebCrypto only, so the page, the service and
// the tests run the same code. Knows nothing of ICA credentials: the permission must outlive them if CAWG drops ICA.
import canonicalize from 'canonicalize'

export type Bytes = Uint8Array<ArrayBuffer>
export type Json = Record<string, unknown>
export type Proof = Json & { verificationMethod: string; proofValue: string }

const subtle = globalThis.crypto.subtle
const ED25519 = [0xed, 0x01]
const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

export const utf8 = (text: string): Bytes => new TextEncoder().encode(text) as Bytes

export function toBase58(bytes: Uint8Array): string {
  let n = 0n
  for (const byte of bytes) n = (n << 8n) | BigInt(byte)
  let out = ''
  for (; n > 0n; n /= 58n) out = ALPHABET[Number(n % 58n)] + out
  for (const byte of bytes) {
    if (byte !== 0) break
    out = `1${out}`
  }
  return out
}

export function fromBase58(text: string, longest = 128): Bytes {
  // Most of what is read here is no longer than a signature. Without a limit, a long text would cost quadratic time
  if (text.length > longest) throw new Error('too long for base58')
  let n = 0n
  for (const char of text) {
    const digit = ALPHABET.indexOf(char)
    if (digit < 0) throw new Error('not base58')
    n = n * 58n + BigInt(digit)
  }
  const bytes: number[] = []
  for (; n > 0n; n >>= 8n) bytes.unshift(Number(n & 0xffn))
  for (const char of text) {
    if (char !== '1') break
    bytes.unshift(0)
  }
  return new Uint8Array(bytes)
}

/** The text that is signed: equal values give equal texts. */
export function jcs(value: unknown): string {
  const text = canonicalize(value)
  if (text === undefined) throw new Error('not JSON')
  return text
}
export const sameJson = (a: unknown, b: unknown) => a !== undefined && b !== undefined && jcs(a) === jcs(b)

export const multikey = (publicKey: Uint8Array) => `z${toBase58(new Uint8Array([...ED25519, ...publicKey]))}`
export const didOf = (publicKey: Uint8Array) => `did:key:${multikey(publicKey)}`
export const methodOf = (did: string) => `${did}#${did.slice('did:key:'.length)}`

/** The Ed25519 key of a did:key. Throws for anything else, and for a second way of writing the same key. */
export function publicKeyOf(did: string): Bytes {
  if (!did.startsWith('did:key:z')) throw new Error('not a did:key')
  const bytes = fromBase58(did.slice('did:key:z'.length))
  if (bytes.length !== 34 || bytes[0] !== ED25519[0] || bytes[1] !== ED25519[1] || didOf(bytes.slice(2)) !== did) throw new Error('not an Ed25519 did:key')
  return bytes.slice(2)
}
export const isDidKey = (did: unknown): did is string => {
  try {
    return typeof did === 'string' && Boolean(publicKeyOf(did))
  } catch {
    return false
  }
}

export type Signer = { did: string; verificationMethod: string; sign(data: Bytes): Promise<Bytes> }

/** A signer with a did:key of its own, for a key pair wherever it is kept. */
export async function signerFor(keys: CryptoKeyPair): Promise<Signer> {
  const did = didOf(new Uint8Array(await subtle.exportKey('raw', keys.publicKey)))
  return { did, verificationMethod: methodOf(did), sign: async (data) => new Uint8Array(await subtle.sign('Ed25519', keys.privateKey, data)) }
}

/** A new key in memory. It can sign, but nothing can read it out, not even this code. */
export const newSigner = async () => signerFor((await subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify'])) as CryptoKeyPair)

export async function verifyBytes(publicKey: Bytes, signature: Bytes, data: Bytes): Promise<boolean> {
  if (signature.length !== 64) return false
  const key = await subtle.importKey('raw', publicKey, { name: 'Ed25519' }, false, ['verify'])
  return subtle.verify('Ed25519', key, signature, data)
}

async function hashData(options: Json, document: Json): Promise<Bytes> {
  const hash = async (value: Json) => new Uint8Array(await subtle.digest('SHA-256', utf8(jcs(value))))
  return new Uint8Array([...(await hash(options)), ...(await hash(document))])
}

/** The document with a proof added. `extra` is the rest of the proof: purpose, chain, and so on. */
export async function addProof<T extends Json>(document: T, signer: Signer, created: string, extra: Json & { proofPurpose: string }): Promise<T & { proof: Proof }> {
  const options = {
    ...(document['@context'] === undefined ? {} : { '@context': document['@context'] }),
    type: 'DataIntegrityProof',
    cryptosuite: 'eddsa-jcs-2022',
    created,
    ...extra,
    verificationMethod: signer.verificationMethod,
  }
  const signature = await signer.sign(await hashData(options, document))
  return { ...document, proof: { ...options, proofValue: `z${toBase58(signature)}` } }
}

/** Whether the document's one proof is a good signature by `publicKey`. What the proof says is for the caller to check. */
export async function proofHolds(document: Json, publicKey: Bytes): Promise<boolean> {
  const { proof, ...unsecured } = document
  if (!proof || typeof proof !== 'object' || Array.isArray(proof)) return false
  const { proofValue, ...options } = proof as Json
  if (options.type !== 'DataIntegrityProof' || options.cryptosuite !== 'eddsa-jcs-2022') return false
  if (typeof proofValue !== 'string' || !proofValue.startsWith('z')) return false
  if (options['@context'] !== undefined ? !sameJson(options['@context'], unsecured['@context']) : unsecured['@context'] !== undefined) return false
  try {
    return await verifyBytes(publicKey, fromBase58(proofValue.slice(1)), await hashData(options, unsecured))
  } catch {
    return false
  }
}
