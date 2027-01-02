// What is kept, in MongoDB. Only single-document operations: no transactions, change streams or $lookup, so that
// Firestore's MongoDB compatibility will do.
import { createHash, randomInt } from 'node:crypto'
import { gzipSync } from 'node:zlib'

import type { Db } from 'mongodb'

import type { Message } from './didcomm/message'
import type { StatusKey } from './key'
import type { Delegation, DelegateType, Status } from './zcap/profile'
import { timeText } from './zcap/profile'
import { addProof, type Json } from './zcap/proof'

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
  /**
   * The person, as Utopia ID names them to this service: the same whatever card or wallet they use. Not there if a wallet
   * gave the permission: then it is whoever signs in with the key of the card, `holder`.
   */
  owner?: string
  /** Not there if they are not to be named. */
  personName?: string
  verifiedAt: Date
  /** The did:key that the files name: a temporary one, or for a wallet's public permission the card's own. */
  principal: string
  draft: Draft
  delegation: Delegation
  statusIndex: number
  createdAt: Date
  expiresAt: Date
  revokedAt?: Date

  // Of a permission given in a wallet
  attribution?: 'public' | 'pseudonymous'
  exchange?: string
  requestId?: string
  signerKey?: string
  /** The hash of `signerKey`: see `nameOfKey`. */
  holder?: string
  /** Checked again at each use. Shows the person's name and nothing else. */
  card?: Json
  receipt?: Receipt
  revocation?: Receipt & { message: Message }
}
/** A message that was dealt with, and our answer: the same message again gets the same one. */
export type Receipt = { messageId: string; digest: string; answer: Message }
/** One permission asked of a wallet. The connection stays for as long as the permission does. */
export type Exchange = {
  /** The invitation's id. */
  _id: string
  did: string
  draft: Draft
  state: 'waiting' | 'asked' | 'granted' | 'declined' | 'refused'
  /** The wallet's DID: the first to answer the invitation. */
  peer?: string
  request?: Message
  refusal?: Receipt
  expiresAt: Date
  keepUntil: Date
}
export type News = { _id: string; exchange: string; at: Date; type: 'notice' | 'revoke'; body: Json }

// The specification's minimum, so that an index hides among others
const LIST_LENGTH = 131_072
/** Ended permissions stay this long, for the person to see. Then the link to them is deleted. */
const KEEP_MS = 30 * 86_400_000
const isDuplicate = (error: unknown) => (error as { code?: number }).code === 11000

export type Store = ReturnType<typeof createStore>
export function createStore(db: Db, publicUrl: string, signer: StatusKey) {
  const visits = db.collection<Visit>('visits')
  const permissions = db.collection<Stored>('permissions')
  // Numbers and whether they are revoked: nothing about anybody, so these stay
  const indexes = db.collection<{ _id: number; revoked: boolean }>('status')
  const exchanges = db.collection<Exchange>('exchanges')
  const news = db.collection<News>('news')
  // Whose card's key it is. Never moved to somebody else
  const holders = db.collection<{ _id: string; owner: string }>('holders')
  // Every key seen, so that one made for a single permission (`once`) is never anything else
  const keys = db.collection<{ _id: string; once: string | null }>('keys')
  /** Keys are kept as hashes: this service has no use for a list of them. */
  const nameOfKey = (did: string) => createHash('sha256').update(did).digest('base64url')
  const listUrl = `${publicUrl}/status/1`
  let list: { revoked: string; until: number; credential: Promise<Json> } | undefined

  return {
    async prepare() {
      // From when every permission had a key of its own
      await permissions.dropIndex('principal_1').catch(() => undefined)
      await Promise.all([
        visits.createIndex({ expiresAt: 1 }),
        permissions.createIndex({ owner: 1 }),
        permissions.createIndex({ holder: 1 }),
        // One answer to each request
        permissions.createIndex({ exchange: 1 }, { unique: true, sparse: true }),
        permissions.createIndex({ expiresAt: 1 }),
        indexes.createIndex({ revoked: 1 }),
        exchanges.createIndex({ did: 1 }, { unique: true }),
        exchanges.createIndex({ keepUntil: 1 }),
        news.createIndex({ exchange: 1 }),
        holders.createIndex({ owner: 1 }),
      ])
    },
    async sweep(now = Date.now()) {
      await visits.deleteMany({ expiresAt: { $lte: new Date(now) } })
      await permissions.deleteMany({ expiresAt: { $lte: new Date(now - KEEP_MS) } })
      for (const { _id, request } of await exchanges.find({ keepUntil: { $lte: new Date(now) } }).limit(1000).toArray()) {
        // The service may have stopped between keeping a permission and noting that it did
        if (await permissions.findOne({ exchange: _id })) continue
        // Nobody signed anything with its number, or it was over long ago
        if (request) await this.freeStatus((request.body.delegation as { status: Status }).status.statusListIndex, _id)
        await news.deleteMany({ exchange: _id })
        await exchanges.deleteOne({ _id })
      }
    },

    // ---- Wallets ----

    addExchange: (exchange: Exchange) => exchanges.insertOne(exchange),
    findExchange: (by: { _id: string } | { did: string }) => exchanges.findOne(by),
    /** For the first wallet only. */
    askExchange: (id: string, peer: string, request: Message) => exchanges.findOneAndUpdate({ _id: id, state: 'waiting' }, { $set: { state: 'asked', peer, request } }, { returnDocument: 'after' }),
    async endExchange(id: string, state: 'granted' | 'declined' | 'refused', permissionEnds?: Date, refusal?: Receipt) {
      await exchanges.updateOne({ _id: id, state: 'asked' }, { $set: { state, ...(refusal ? { refusal } : {}), ...(permissionEnds ? { keepUntil: new Date(permissionEnds.getTime() + KEEP_MS) } : {}) } })
    },
    grantIn: (exchange: string) => permissions.findOne({ exchange }),
    addNews: (item: News) => news.insertOne(item),
    newsFor: (exchange: string) => news.find({ exchange }).sort({ at: 1 }).limit(100).toArray(),
    dropNews: (id: string) => news.deleteOne({ _id: id }),

    // ---- Keys ----

    nameOfKey,
    /** A key made for one permission: false if it was seen before, in anything else. */
    async claimKey(did: string, permission: string): Promise<boolean> {
      const _id = nameOfKey(did)
      await keys.updateOne({ _id }, { $setOnInsert: { once: permission } }, { upsert: true }).catch((error) => {
        if (!isDuplicate(error)) throw error
      })
      return (await keys.findOne({ _id }))?.once === permission
    },
    /** A key that may be seen often, a person's or an agent's: false if it was made for one permission. */
    async noteKey(did: string): Promise<boolean> {
      const _id = nameOfKey(did)
      await keys.updateOne({ _id }, { $setOnInsert: { once: null } }, { upsert: true }).catch((error) => {
        if (!isDuplicate(error)) throw error
      })
      return (await keys.findOne({ _id }))?.once === null
    },
    /** The key of a card, as Utopia ID reports it at sign-in: never from anywhere else. False if it is another person's. */
    async linkHolder(did: string, owner: string): Promise<boolean> {
      if (!(await this.noteKey(did))) return false
      const _id = nameOfKey(did)
      await holders.updateOne({ _id }, { $setOnInsert: { owner } }, { upsert: true }).catch((error) => {
        if (!isDuplicate(error)) throw error
      })
      return (await holders.findOne({ _id }))?.owner === owner
    },
    ownerOf: async ({ owner, holder }: Pick<Stored, 'owner' | 'holder'>) => owner ?? (holder ? (await holders.findOne({ _id: holder }))?.owner : undefined),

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
    async permissionsOf(owner: string) {
      const theirs = (await holders.find({ owner }).toArray()).map(({ _id }) => _id)
      return permissions.find({ $or: [{ owner }, { holder: { $in: theirs } }] }).sort({ createdAt: -1 }).toArray()
    },
    /** One-way, and only by the person who gave it. The list first: it is what stops the agent. */
    async revoke(id: string, owner: string): Promise<{ permission: Stored; now: boolean } | undefined> {
      const permission = await permissions.findOne({ _id: id })
      if (!permission || (await this.ownerOf(permission)) !== owner) return undefined
      return { permission, now: await this.setRevoked(permission) }
    },
    /** True if it wasn't yet. */
    async setRevoked({ _id, statusIndex }: Stored): Promise<boolean> {
      await indexes.updateOne({ _id: statusIndex }, { $set: { revoked: true } }, { upsert: true })
      return (await permissions.updateOne({ _id, revokedAt: { $exists: false } }, { $set: { revokedAt: new Date() } })).modifiedCount === 1
    },
    /** By the wallet that gave it, whose signed message is kept. */
    async revokeGrant(permission: Stored, revocation: NonNullable<Stored['revocation']>) {
      await this.setRevoked(permission)
      await permissions.updateOne({ _id: permission._id, revocation: { $exists: false } }, { $set: { revocation } })
    },

    async newStatus(): Promise<Status> {
      for (let attempt = 0; attempt < 50; attempt++) {
        const index = randomInt(LIST_LENGTH)
        try {
          await indexes.insertOne({ _id: index, revoked: false })
          return { statusListCredential: listUrl, statusListIssuer: signer.did, statusListIndex: String(index) }
        } catch (error) {
          if (!isDuplicate(error)) throw error
        }
      }
      throw new Error('the status list is full: start another')
    },
    /** Give back a number that no permission here has. One that was revoked stays. */
    async freeStatus(index: string, exchange?: string) {
      if (exchange && (await permissions.findOne({ exchange }))) return
      if (!(await permissions.findOne({ statusIndex: Number(index) }))) await indexes.deleteOne({ _id: Number(index), revoked: false })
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
