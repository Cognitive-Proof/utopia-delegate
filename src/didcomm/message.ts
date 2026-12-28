// Messages of CAWG Sign-off 1.0, draft revision 3, and the proofs in them: did-com-o-tron,
// docs/protocols/cawg-didcomm-common-1.0.md.
import { createHash } from 'node:crypto'

import { type Bytes, isDidKey, jcs, type Json, methodOf, publicKeyOf, sameJson, type Signer, utf8, verifyBytes } from '../zcap/proof'

export const PIURI = 'https://cawg.io/protocols/cawg-signoff/1.0'
export const PING = 'https://didcomm.org/trust-ping/2.0/ping'
export const PING_RESPONSE = 'https://didcomm.org/trust-ping/2.0/ping-response'
export const PROBLEM_REPORT = 'https://didcomm.org/report-problem/2.0/problem-report'
export const DAY = 86_400
const SKEW = 60

export type Attachment = { id: string; media_type?: string; data: Json }
export type Message = {
  id: string
  type: string
  from: string
  to: string[]
  created_time: number
  expires_time: number
  thid?: string
  pthid?: string
  body: Json
  attachments?: Attachment[]
}

export type ProblemCode = 'expired' | 'invalid-challenge' | 'key-binding' | 'untrusted-cert' | 'delegation-invalid' | 'status-unavailable' | 'payload-mismatch'
/** Why a message is refused, with the protocol's code. */
export class Problem extends Error {
  constructor(readonly code: ProblemCode, message: string) {
    super(message)
  }
}

const sha256 = (value: unknown) => createHash('sha256').update(jcs(value)).digest('base64url')
/** The same for the same message, however it is written. */
export const digestOf = (message: Message) => sha256(message)
const isObject = (value: unknown): value is Json => Boolean(value) && typeof value === 'object' && !Array.isArray(value)
const isText = (value: unknown): value is string => typeof value === 'string' && value.length > 0 && value.length <= 8000

/** A decrypted message with the parts every message has. */
export function readMessage(plaintext: string): Message {
  const message = JSON.parse(plaintext)
  const { id, type, from, to, thid, pthid, body, attachments } = message ?? {}
  const ok =
    [id, type, from].every(isText) &&
    Array.isArray(to) &&
    to.length === 1 &&
    isText(to[0]) &&
    [thid, pthid].every((value) => value === undefined || isText(value)) &&
    isObject(body) &&
    (attachments === undefined || (Array.isArray(attachments) && attachments.every((a) => isObject(a) && isText(a.id) && isObject(a.data))))
  if (!ok) throw new Error('not a DIDComm message')
  return message
}

/** Its times, its fields and its attachments. `deadline` is the end of the exchange it belongs to. */
export function checkMessage(message: Message, allowed: { fields: string[]; attachments?: string[]; deadline?: number }, now: number) {
  const bad = (why: string) => new Problem('payload-mismatch', why)
  const { created_time: created, expires_time: expires } = message
  if (!Number.isSafeInteger(created) || !Number.isSafeInteger(expires)) throw bad('the message doesn’t say when it was made and when it expires')
  if (created > now + SKEW) throw bad('the message is from the future')
  if (now >= expires) throw new Problem('expired', 'the message has expired')
  if (expires > (allowed.deadline ?? created + DAY)) throw bad('the message lasts too long')
  for (const field of Object.keys(message.body)) if (!allowed.fields.includes(field)) throw bad(`the message has an unknown field ${field}`)
  const ids = (message.attachments ?? []).map(({ id }) => id)
  for (const id of ids) if (!allowed.attachments?.includes(id)) throw bad(`the message has an unknown attachment ${id}`)
  if (new Set(ids).size !== ids.length) throw bad('the message has an attachment twice')
}

/** What the proofs of a message sign: all of it but those proofs. */
function statement(message: Message, proofs: string[]): Json {
  const { id, type, from, to, created_time, expires_time, thid, pthid } = message
  return {
    type: `${PIURI}/proof`,
    revision: 3,
    message: { id, type, from, to, created_time, expires_time, ...(thid === undefined ? {} : { thid }), ...(pthid === undefined ? {} : { pthid }) },
    body_sha256: sha256(message.body),
    attachments_sha256: Object.fromEntries((message.attachments ?? []).filter((a) => !proofs.includes(a.id)).map((a) => [a.id, sha256(a.data)])),
  }
}
const base64url = (value: string | Uint8Array) => Buffer.from(value).toString('base64url')
const signingInput = (header: string, json: Json) => utf8(`${header}.${base64url(jcs(json))}`)

/** The message with a proof by `signer` as its attachment `id`. Nothing in it may change after that. */
export async function addMessageProof(message: Message, id: string, signer: Signer): Promise<Message> {
  const json = statement(message, [id])
  const header = base64url(JSON.stringify({ alg: 'EdDSA', kid: signer.verificationMethod }))
  const jws = `${header}..${base64url(await signer.sign(signingInput(header, json)))}`
  return { ...message, attachments: [...(message.attachments ?? []), { id, media_type: 'application/json', data: { json, jws } }] }
}

/** Whether the attachment `id` is a good proof of this message by a did:key. `proofs` are all the proofs it must carry. */
export async function messageProofHolds(message: Message, id: string, proofs: string[], did: unknown): Promise<boolean> {
  const data = message.attachments?.find((a) => a.id === id)?.data
  if (!data || !isDidKey(did) || !sameJson(data.json, statement(message, proofs))) return false
  const parts = typeof data.jws === 'string' ? /^([A-Za-z0-9_-]+)\.\.([A-Za-z0-9_-]{86})$/.exec(data.jws) : null
  if (!parts) return false
  try {
    const header = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString('utf8'))
    if (header.alg !== 'EdDSA' || header.kid !== methodOf(did) || 'crit' in header) return false
    return await verifyBytes(publicKeyOf(did), new Uint8Array(Buffer.from(parts[2]!, 'base64url')) as Bytes, signingInput(parts[1]!, data.json as Json))
  } catch {
    return false
  }
}
