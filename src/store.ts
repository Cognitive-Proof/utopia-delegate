// What is kept, in MongoDB. Only single-document operations: no transactions, change streams or $lookup, so that
// Firestore's MongoDB compatibility will do.
import { randomInt } from 'node:crypto'
import { gzipSync } from 'node:zlib'

import type { Db } from 'mongodb'

import type { Delegation, DelegateType, Status } from './zcap/profile'
import { timeText } from './zcap/profile'
import { addProof, type Json, type Signer } from './zcap/proof'

export type Draft = { agent: string; name: string; type: DelegateType; role: string; days: number }
export type SignedIn = { sub: string; name: string; at: number }
/** One use of the site by one browser: from its first click, through Utopia ID, to one permission given or a look at them. */
export type Visit = {
  _id: string
  purpose: 'delegate' | 'manage'
  step: 'login' | 'ready' | 'done'
  draft?: Draft
  login?: { state: string; nonce: string; verifier: string }
  person?: SignedIn
  challenge?: string
  status?: Status
  expiresAt: Date
}
export type Stored = {
  _id: string
  /** The person, as Utopia ID names them to this service: the same whatever card or wallet they use. */
  owner: string
  personName: string
  verifiedAt: Date
  /** The temporary did:key. This document is the only link between it and the person. */
  principal: string
  draft: Draft
  delegation: Delegation
  statusIndex: number
  createdAt: Date
  expiresAt: Date
  revokedAt?: Date
}

// The specification's minimum, so that an index hides among others
const LIST_LENGTH = 131_072
/** Ended permissions stay this long, for the person to see. Then the link to them is deleted. */
const KEEP_MS = 30 * 86_400_000
const isDuplicate = (error: unknown) => (error as { code?: number }).code === 11000

export type Store = ReturnType<typeof createStore>
export function createStore(db: Db, publicUrl: string, signer: Signer) {
  const visits = db.collection<Visit>('visits')
  const permissions = db.collection<Stored>('permissions')
  // Numbers and whether they are revoked: nothing about anybody, so these stay
  const indexes = db.collection<{ _id: number; revoked: boolean }>('status')
  const listUrl = `${publicUrl}/status/1`
  let list: { revoked: string; until: number; credential: Promise<Json> } | undefined

  return {
    async prepare() {
      await Promise.all([visits.createIndex({ expiresAt: 1 }), permissions.createIndex({ owner: 1 }), permissions.createIndex({ principal: 1 }, { unique: true }), permissions.createIndex({ expiresAt: 1 }), indexes.createIndex({ revoked: 1 })])
    },
    async sweep(now = Date.now()) {
      await visits.deleteMany({ expiresAt: { $lte: new Date(now) } })
      await permissions.deleteMany({ expiresAt: { $lte: new Date(now - KEEP_MS) } })
    },

    addVisit: (visit: Visit) => visits.insertOne(visit),
    findVisit: (id: string) => visits.findOne({ _id: id, expiresAt: { $gt: new Date() } }),
    dropVisit: (id: string) => visits.deleteOne({ _id: id }),
    /** Take a visit out, so that its sign-in can be used once only. */
    takeVisit: (id: string) => visits.findOneAndDelete({ _id: id, step: 'login', expiresAt: { $gt: new Date() } }),
    /** True for one caller only. */
    finishVisit: async (id: string) => (await visits.updateOne({ _id: id, step: 'ready', expiresAt: { $gt: new Date() } }, { $set: { step: 'done' } })).modifiedCount === 1,

    /** False if the id or the key was used before. */
    async addPermission(permission: Stored): Promise<boolean> {
      try {
        await permissions.insertOne(permission)
        return true
      } catch (error) {
        if (isDuplicate(error)) return false
        throw error
      }
    },
    findPermission: (id: string) => permissions.findOne({ _id: id }),
    permissionsOf: (owner: string) => permissions.find({ owner }).sort({ createdAt: -1 }).toArray(),
    /** One-way, and only by the person who gave it. The list first: it is what stops the agent. */
    async revoke(id: string, owner: string): Promise<boolean> {
      const permission = await permissions.findOne({ _id: id, owner })
      if (!permission) return false
      await indexes.updateOne({ _id: permission.statusIndex }, { $set: { revoked: true } }, { upsert: true })
      await permissions.updateOne({ _id: id, owner, revokedAt: { $exists: false } }, { $set: { revokedAt: new Date() } })
      return true
    },

    async newStatus(): Promise<Status> {
      for (let attempt = 0; attempt < 50; attempt++) {
        const index = randomInt(LIST_LENGTH)
        try {
          await indexes.insertOne({ _id: index, revoked: false })
          return { statusListIndex: String(index), statusListCredential: listUrl }
        } catch (error) {
          if (!isDuplicate(error)) throw error
        }
      }
      throw new Error('the status list is full: start another')
    },
    /** An index that isn't there counts as revoked: something is wrong with it. */
    isRevoked: async (index: number) => (await indexes.findOne({ _id: index }))?.revoked !== false,
    /** The signed Bitstring Status List. Asked of the database each time, so a revocation shows at once. */
    async statusList(now = Date.now()): Promise<Json> {
      const revoked = (await indexes.find({ revoked: true }).toArray()).map(({ _id }) => _id).sort((a, b) => a - b)
      const key = revoked.join()
      if (!list || list.revoked !== key || now >= list.until) {
        const bits = new Uint8Array(LIST_LENGTH / 8)
        for (const index of revoked) bits[index >> 3]! |= 0x80 >> (index & 7)
        const credential = addProof(
          {
            '@context': ['https://www.w3.org/ns/credentials/v2'],
            id: listUrl,
            type: ['VerifiableCredential', 'BitstringStatusListCredential'],
            issuer: signer.did,
            validFrom: timeText(now),
            validUntil: timeText(now + 86_400_000),
            credentialSubject: { id: `${listUrl}#list`, type: 'BitstringStatusList', statusPurpose: 'revocation', encodedList: `u${gzipSync(bits).toString('base64url')}` },
          },
          signer,
          timeText(now),
          { proofPurpose: 'assertionMethod' },
        )
        list = { revoked: key, until: now + 3_600_000, credential }
      }
      return list.credential
    },
  }
}
