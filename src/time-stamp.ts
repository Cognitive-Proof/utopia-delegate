// RFC 3161 time stamps: enough DER to ask for one, and to take the token and its time out of the answer. The token's
// signature isn't checked here. Validators do that, and decide which authorities they trust.
import { createHash, randomBytes } from 'node:crypto'

export type TimeStamp = { token: Uint8Array; time: number }
export type TimeStamper = (data: Uint8Array) => Promise<TimeStamp>

const SHA256 = Buffer.from('300d06096086480165030402010500', 'hex')

export function timeStampRequest(hash: Buffer, nonce: Buffer): Buffer {
  const der = (tag: number, ...parts: Buffer[]) => {
    const body = Buffer.concat(parts)
    return Buffer.concat([Buffer.from([tag, body.length]), body]) // always under 128 bytes here
  }
  return der(0x30, der(0x02, Buffer.from([1])), der(0x30, SHA256, der(0x04, hash)), der(0x02, nonce), der(0x01, Buffer.from([0xff])))
}

/** One DER element: its tag, its contents, and where the next starts. */
function read(der: Buffer, at: number) {
  const tag = der[at]
  let length = der[at + 1]
  if (tag === undefined || length === undefined) throw new Error('cut short')
  let start = at + 2
  if (length & 0x80) {
    const size = length & 0x7f
    if (size < 1 || size > 4) throw new Error('bad length')
    length = der.readUIntBE(start, size)
    start += size
  }
  const end = start + length
  if (end > der.length) throw new Error('cut short')
  return { tag, body: der.subarray(start, end), end }
}

export function readTimeStampResponse(response: Buffer, hash: Buffer, nonce: Buffer): TimeStamp {
  const outer = read(response, 0)
  const info = read(outer.body, 0)
  const status = read(info.body, 0)
  // 0 granted, 1 granted with changes
  if (outer.tag !== 0x30 || status.tag !== 0x02 || status.body.length !== 1 || status.body[0]! > 1) throw new Error('the time stamp was refused')
  const token = outer.body.subarray(info.end)
  // In TSTInfo the hash comes just before the serial number and the time
  const octets = Buffer.concat([Buffer.from([0x04, 0x20]), hash])
  const imprint = token.indexOf(octets)
  if (imprint < 0 || !token.includes(nonce)) throw new Error('the time stamp is for something else')
  const serial = read(token, imprint + octets.length)
  const time = read(token, serial.end)
  const text = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\.\d+)?Z$/.exec(time.body.toString('latin1'))
  if (time.tag !== 0x18 || !text) throw new Error('the time stamp has no time')
  const [, year, month, day, hour, minute, second, fraction] = text
  return { token: new Uint8Array(token), time: Date.parse(`${year}-${month}-${day}T${hour}:${minute}:${second}${(fraction ?? '').slice(0, 4)}Z`) }
}

export const timeStamper = (url: string): TimeStamper => async (data) => {
  const hash = createHash('sha256').update(data).digest()
  const nonce = randomBytes(8)
  nonce[0] = (nonce[0]! & 0x7f) | 0x40 // positive, and no leading zero to drop
  const response = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/timestamp-query', accept: 'application/timestamp-reply' },
    body: new Uint8Array(timeStampRequest(hash, nonce)),
    signal: AbortSignal.timeout(15_000),
  })
  if (!response.ok) throw new Error(`the time-stamping authority answered ${response.status}`)
  return readTimeStampResponse(Buffer.from(await response.arrayBuffer()), hash, nonce)
}
