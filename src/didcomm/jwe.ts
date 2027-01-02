// DIDComm v2 authcrypt: the one kind of encryption used here. ECDH-1PU+A256KW with A256CBC-HS512 and X25519 keys, in the
// General JSON serialization (draft-madden-jose-ecdh-1pu-04), with Node's own crypto.
import { createCipheriv, createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync, type KeyObject, randomBytes, timingSafeEqual } from 'node:crypto'

export const ENCRYPTED = 'application/didcomm-encrypted+json'
const ALG = 'ECDH-1PU+A256KW'
const ENC = 'A256CBC-HS512'
const KW_IV = Buffer.alloc(8, 0xa6)

export type KeyPair = { privateKey: KeyObject; publicKey: Buffer }
const text = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url')
const bytes = (value: unknown) => {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]*$/.test(value)) throw new Error('not base64url')
  return Buffer.from(value, 'base64url')
}
const rawOf = (publicKey: KeyObject) => Buffer.from(publicKey.export({ format: 'jwk' }).x!, 'base64url')
const publicOf = (raw: Uint8Array) => createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: text(raw) }, format: 'jwk' })

/** An X25519 key from its 32 secret bytes. */
export function keyPairOf(secret: Buffer): KeyPair {
  // PKCS#8, up to the key itself
  const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), secret]), format: 'der', type: 'pkcs8' })
  return { privateKey, publicKey: rawOf(createPublicKey(privateKey)) }
}

const length = (n: number) => {
  const out = Buffer.alloc(4)
  out.writeUInt32BE(n)
  return out
}
const field = (value: Uint8Array) => [length(value.length), value]
/** NIST SP 800-56A's Concat KDF: one round of SHA-256 is as long as the key. */
const kdf = (z: Buffer[], apu: Buffer, apv: Buffer, tag: Buffer) =>
  createHash('sha256').update(Buffer.concat([length(1), ...z, ...field(Buffer.from(ALG)), ...field(apu), ...field(apv), length(256), ...field(tag)])).digest()

/** RFC 7518, 5.2.2.1. */
function macOf(key: Buffer, aad: string, iv: Buffer, ciphertext: Buffer) {
  const bits = Buffer.alloc(8)
  bits.writeBigUInt64BE(BigInt(Buffer.byteLength(aad)) * 8n)
  return createHmac('sha512', key).update(aad).update(iv).update(ciphertext).update(bits).digest().subarray(0, 32)
}
const apvOf = (kids: string[]) => createHash('sha256').update([...kids].sort().join('.')).digest()

export function encrypt(plaintext: string, from: { kid: string; privateKey: KeyObject }, to: { kid: string; publicKey: Uint8Array }): string {
  const ephemeral = generateKeyPairSync('x25519')
  const [apu, apv] = [Buffer.from(from.kid), apvOf([to.kid])]
  const epk = { kty: 'OKP', crv: 'X25519', x: text(rawOf(ephemeral.publicKey)) }
  const header = text(Buffer.from(JSON.stringify({ typ: ENCRYPTED, alg: ALG, enc: ENC, skid: from.kid, apu: text(apu), apv: text(apv), epk })))
  const [cek, iv] = [randomBytes(64), randomBytes(16)]
  const cipher = createCipheriv('aes-256-cbc', cek.subarray(32), iv)
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()])
  const tag = macOf(cek.subarray(0, 32), header, iv, ciphertext)
  const publicKey = publicOf(to.publicKey)
  const kek = kdf([diffieHellman({ privateKey: ephemeral.privateKey, publicKey }), diffieHellman({ privateKey: from.privateKey, publicKey })], apu, apv, tag)
  const wrap = createCipheriv('id-aes256-wrap', kek, KW_IV)
  const key = Buffer.concat([wrap.update(cek), wrap.final()])
  return JSON.stringify({ protected: header, recipients: [{ header: { kid: to.kid }, encrypted_key: text(key) }], iv: text(iv), ciphertext: text(ciphertext), tag: text(tag) })
}

export type Envelope = { from: string; to: string; open(ours: KeyPair, sender: Uint8Array): string }
/** Read who an encrypted message is from and for: claims until `open` succeeds with the sender's key. */
export function readEnvelope(message: string): Envelope {
  const jwe = JSON.parse(message)
  const header = JSON.parse(bytes(jwe?.protected).toString('utf8'))
  if (header.alg !== ALG || header.enc !== ENC || header.crit !== undefined) throw new Error('not authcrypt')
  if (header.epk?.kty !== 'OKP' || header.epk.crv !== 'X25519') throw new Error('not X25519')
  const apu = bytes(header.apu)
  const from = apu.toString('utf8')
  if (header.skid !== undefined && header.skid !== from) throw new Error('apu does not match skid')
  // For us alone
  if (!Array.isArray(jwe.recipients) || jwe.recipients.length !== 1 || typeof jwe.recipients[0]?.header?.kid !== 'string') throw new Error('one recipient expected')
  const [{ header: { kid: to }, encrypted_key }] = jwe.recipients
  const apv = bytes(header.apv)
  if (!apv.equals(apvOf([to]))) throw new Error('apv does not match the recipient')
  const [epk, key, iv, ciphertext, tag] = [header.epk.x, encrypted_key, jwe.iv, jwe.ciphertext, jwe.tag].map(bytes) as [Buffer, Buffer, Buffer, Buffer, Buffer]
  if (epk.length !== 32 || key.length !== 72 || iv.length !== 16 || tag.length !== 32) throw new Error('malformed')
  return {
    from,
    to,
    open({ privateKey }, sender) {
      const kek = kdf([diffieHellman({ privateKey, publicKey: publicOf(epk) }), diffieHellman({ privateKey, publicKey: publicOf(sender) })], apu, apv, tag)
      const unwrap = createDecipheriv('id-aes256-wrap', kek, KW_IV)
      const cek = Buffer.concat([unwrap.update(key), unwrap.final()])
      if (!timingSafeEqual(macOf(cek.subarray(0, 32), jwe.protected, iv, ciphertext), tag)) throw new Error('the message was changed')
      const decipher = createDecipheriv('aes-256-cbc', cek.subarray(32), iv)
      return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8')
    },
  }
}
