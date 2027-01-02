// Identity claims aggregation credentials (CAWG Identity Assertion, section 8.1): a W3C credential in a COSE_Sign1,
// which is the `signature` of a cawg.identity assertion. The delegation travels in it as evidence.
import { encode } from 'cborg'

import type { ServiceKey } from './key'
import type { TimeStamper } from './time-stamp'
import { checkEvidence, CONTEXT, timeText, type Invocation, type Use } from './zcap/profile'
import { utf8 } from './zcap/proof'

/** Who looked at the person's document. Utopia treats the Citizen Card as a verified one (PLAN.md, phase 6). */
export const CITIZENSHIP_OFFICE = { id: 'https://citizens.utopia-world.dev', name: 'Utopia Citizenship Office' }
/** `name`: not there if they are not to be named. `issuer` then says no more than that it knows who holds the key. */
export type Person = { name?: string; verifiedAt: number }
const PSEUDONYM = 'dev.utopia-world.pseudonym'

export function icaCredential({ issuer, service, person, use, invocation, now }: { issuer: string; service: string; person: Person; use: Use; invocation: Invocation; now: number }) {
  return {
    '@context': ['https://www.w3.org/ns/credentials/v2', 'https://cawg.io/identity/1.1/ica/context/', CONTEXT[2]!],
    type: ['VerifiableCredential', 'IdentityClaimsAggregationCredential'],
    issuer,
    // No later than the time stamp, whose clock may be a little behind ours. And no validUntil: validators compare it
    // with today, and the file would stop being valid when the permission ends
    validFrom: timeText(Math.min(now, use.invoked)),
    credentialSubject: {
      id: use.permission.principal,
      verifiedIdentities: [
        person.name === undefined
          ? // Not cawg.document_verification: that has to give the name
            { type: PSEUDONYM, provider: { id: service, name: 'Utopia Delegation Service' }, verifiedAt: timeText(person.verifiedAt) }
          : { type: 'cawg.document_verification', name: person.name, provider: CITIZENSHIP_OFFICE, verifiedAt: timeText(person.verifiedAt) },
      ],
      c2paAsset: use.payload,
    },
    evidence: [{ type: ['CawgDelegationEvidence'], invocation }],
  }
}

const bytes = (value: unknown) => encode(value)

/** Sign it and have the signature time-stamped. Throws unless the time is one at which the agent might sign. */
export async function signIca(credential: ReturnType<typeof icaCredential>, key: ServiceKey, timeStamp: TimeStamper): Promise<Uint8Array> {
  const payload = utf8(JSON.stringify(credential))
  const header = bytes(new Map<number, unknown>([[1, -8], [3, 'application/vc']])) // EdDSA
  const none = new Uint8Array()
  const signature = await key.sign(new Uint8Array(bytes(['Signature1', header, none, payload])))
  // sigTst2: the stamp is over a countersignature structure that holds the signature, as C2PA has it
  const { token, time } = await timeStamp(bytes(['CounterSignature', header, none, bytes(signature)]))
  await checkEvidence(credential.evidence[0]!.invocation, { payload: credential.credentialSubject.c2paAsset, subject: credential.credentialSubject.id, signedAt: time })
  const cose = bytes([header, { sigTst2: { tstTokens: [{ val: token }] } }, payload, signature])
  return new Uint8Array([0xd2, ...cose]) // tag 18, COSE_Sign1
}
