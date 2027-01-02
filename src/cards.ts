// Whether an identity card is good, as the Utopia Verifier says: its proof, its issuer, its dates and whether it was revoked.
import type { Config } from './config'
import { Problem } from './didcomm/message'
import type { Json } from './zcap/proof'

type Report = { verified?: boolean; issuer?: string; credentialType?: string; errors?: { status?: string; code?: string }[] }
export type Card = { holder: string; name: string }
export type CheckCard = (card: unknown) => Promise<Card>

/** Throws `untrusted-cert` for a card that is not good, and `status-unavailable` when nobody can say. */
export function cardChecker({ cards }: Pick<Config, 'cards'>): CheckCard {
  return async (card) => {
    const unknown = () => new Problem('status-unavailable', 'the card could not be checked now: try again later')
    let report: Report
    try {
      const response = await fetch(`${cards.verifierUrl}/verify`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ credential: card }),
        signal: AbortSignal.timeout(20_000),
      })
      if (!response.ok) throw new Error(`answered ${response.status}`)
      report = (await response.json()) as Report
    } catch (error) {
      console.error('verifier:', (error as Error).message)
      throw unknown()
    }
    if (report.verified !== true) {
      const errors = (report.errors ?? []).filter(({ status }) => status !== 'skipped')
      console.warn('card refused:', errors.map(({ code }) => code).join(', ') || 'no code')
      if (errors.length && errors.every(({ status }) => status === 'indeterminate')) throw unknown()
      throw new Problem('untrusted-cert', 'the card is not valid')
    }
    if (report.issuer !== cards.issuer || report.credentialType !== cards.type) throw new Problem('untrusted-cert', 'the card is not one that is accepted here')
    const { id, given_name, family_name } = ((card as Json).credentialSubject ?? {}) as Json
    const parts = [given_name, family_name]
    if (typeof id !== 'string' || !parts.every((part) => typeof part === 'string' && part.trim())) throw new Problem('untrusted-cert', 'the card doesn’t show its holder’s name')
    return { holder: id, name: parts.join(' ') }
  }
}
