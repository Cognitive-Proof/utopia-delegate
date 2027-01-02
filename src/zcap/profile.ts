// The delegation profile: sections 5 and 8 of the CAWG proposal "Delegated signing for CAWG identity assertions using
// ZCAP" (cawg-certificate-policy, proposals/zcap-delegated-signing.md), a draft, as changed by revision 3 of the CAWG ZCAP
// Delegation Profile (did-com-o-tron, docs/protocols/cawg-zcap-delegation-1.0.md): a context of exactly four entries, and
// a status entry that says who signs its list. What they don't list is refused.
import { addProof, isDidKey, type Json, methodOf, type Proof, proofHolds, publicKeyOf, sameJson, type Signer } from './proof'

export const CONTEXT = [
  'https://w3id.org/zcap/v1',
  'https://w3id.org/security/data-integrity/v2',
  // Placeholders: nothing is published there yet
  'https://cawg.io/identity/1.5/delegation/context/',
  'https://cawg.io/delegation/status/v3',
]
/** A permission that says what may be published about the person. The service can't serve these yet: see `Reading`. */
export const DISCLOSURE_CONTEXT = [...CONTEXT, 'https://cawg.io/delegation/disclosure/v3']
export const ICA = 'cawg.identity_claims_aggregation'

/** Named actor roles of Identity Assertion 1.x: the only ones that can be granted here. */
export const ROLES = ['cawg.creator', 'cawg.contributor', 'cawg.editor', 'cawg.producer', 'cawg.publisher', 'cawg.sponsor', 'cawg.translator'] as const
export const DELEGATE_TYPES = ['cawg.ai_agent', 'cawg.human', 'cawg.organization'] as const
export type DelegateType = (typeof DELEGATE_TYPES)[number]
export const MAX_DAYS: Record<DelegateType, number> = { 'cawg.ai_agent': 7, 'cawg.human': 90, 'cawg.organization': 90 }
const DAY_MS = 86_400_000

/** `statusListIssuer` is the did:web that signs the list, and does nothing else. */
export type Status = { statusListCredential: string; statusListIssuer: string; statusListIndex: string }
/** What the person lets be published, signed by them, and the one service that may do it. */
export type Disclosure =
  | { delegationService: string; attribution: 'pseudonymous' }
  | { delegationService: string; attribution: 'public'; evidenceType: 'card' | 'x5c'; evidenceDigest: string }
/** `disclosure`: also take permissions with a disclosure caveat. Only for a reader that acts on `Permission.disclosure`. */
export type Reading = { disclosure?: boolean }
export type Delegation = {
  '@context': string[]
  id: string
  parentCapability: string
  controller: string
  invocationTarget: string
  allowedAction: string[]
  expires: string
  caveat: [
    { type: 'CawgDelegatePolicy'; delegateType: DelegateType; delegateName: string },
    { type: 'CawgDelegationStatus'; statusPurpose: 'revocation' } & Status,
  ]
  proof: Proof
}
export type SignerPayload = { referenced_assertions: { url: string; hash: string; alg?: string }[]; sig_type: string; role: string[] }
export type Invocation = { '@context': string[]; id: string; type: string; c2paAsset: SignerPayload; proof: Proof & { created: string; capability: Delegation } }

export type Problem =
  | 'malformed'
  | 'unsupported'
  | 'proof_invalid'
  | 'principal_mismatch'
  | 'asset_mismatch'
  | 'action_not_allowed'
  | 'expired'
  | 'revoked'
  | 'status_missing'
  | 'time_stamp_missing'

/** Why a delegation doesn't count, with the proposal's status code. */
export class DelegationError extends Error {
  readonly code: `cawg.delegation.${Problem}`
  constructor(problem: Problem, message: string) {
    super(message)
    this.code = `cawg.delegation.${problem}`
  }
}
const refuse = (problem: Problem, message: string): never => {
  throw new DelegationError(problem, message)
}

// ---- Times and shapes ----

/** Whole seconds in UTC, the one way of writing a time here. */
export const timeText = (ms: number) => new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z')
function readTime(value: unknown, what: string): number {
  const ms = typeof value === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(value) ? Date.parse(value) : NaN
  // Date.parse accepts some dates that don't exist, such as 30 February
  if (Number.isNaN(ms) || timeText(ms) !== value) refuse('malformed', `${what} is not a time`)
  return ms
}
function object(value: unknown, what: string, required: string[], optional: string[] = []): Json {
  if (!value || typeof value !== 'object' || Array.isArray(value)) refuse('malformed', `${what} is not an object`)
  const keys = Object.keys(value as Json)
  for (const key of required) if (!keys.includes(key)) refuse('malformed', `${what} has no ${key}`)
  for (const key of keys) if (!required.includes(key) && !optional.includes(key)) refuse('malformed', `${what} has an unknown ${key}`)
  return value as Json
}
const UUID = /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
export const isUrnUuid = (value: unknown): value is string => typeof value === 'string' && UUID.test(value)

/** A name that shows as it is: one line, with no invisible or direction-changing characters. */
export const isPlainName = (value: unknown): value is string =>
  typeof value === 'string' && value.length > 0 && value.length <= 80 && value.trim() === value && !/[\p{C}\p{Zl}\p{Zp}]/u.test(value)

function checkContext(value: unknown, what: string, contexts = [CONTEXT]) {
  if (!contexts.some((context) => sameJson(value, context))) refuse('malformed', `${what} doesn’t have the ZCAP contexts of this profile`)
}
function checkDid(value: unknown, what: string): string {
  if (typeof value !== 'string' || !value.startsWith('did:')) refuse('malformed', `${what} is not a DID`)
  if (!isDidKey(value)) refuse('unsupported', `${what} is not an Ed25519 did:key`)
  return value as string
}
function checkSuite(proof: Json) {
  if (proof.type !== 'DataIntegrityProof' || proof.cryptosuite !== 'eddsa-jcs-2022') refuse('unsupported', 'the proof is not eddsa-jcs-2022')
}

/** The host of a did:web, with any port. */
export const didWebHost = (did: string) => /^did:web:([a-z0-9.-]+(?:%3A\d{1,5})?)(?::[A-Za-z0-9._-]+)*$/.exec(did)?.[1]?.replace('%3A', ':')
/** A did:web with a path: one of its own, beside that of the service it is for. */
const isStatusDid = (did: string) => didWebHost(did) !== undefined && did.split(':').length > 3

export const rootOf = (did: string) => `urn:zcap:root:${encodeURIComponent(did)}`

// ---- The delegation ----

export type Terms = { agent: string; name: string; type: DelegateType; role: string; days: number; status: Status }

/** What a permission by `principal` says: all of it but the signature. */
export function capability({ agent, name, type, role, status }: Omit<Terms, 'days'>, about: { id: string; principal: string; expires: string }): Omit<Delegation, 'proof'> {
  const { statusListCredential, statusListIssuer, statusListIndex } = status
  return {
    '@context': CONTEXT,
    id: about.id,
    parentCapability: rootOf(about.principal),
    controller: agent,
    invocationTarget: about.principal,
    allowedAction: [role],
    expires: about.expires,
    caveat: [
      { type: 'CawgDelegatePolicy', delegateType: type, delegateName: name },
      { type: 'CawgDelegationStatus', statusPurpose: 'revocation', statusListCredential, statusListIssuer, statusListIndex },
    ],
  }
}

/** The principal signs a permission. */
export function delegate(terms: Terms, principal: Signer, now: number): Promise<Delegation> {
  const created = Math.floor(now / 1000) * 1000
  const unsigned = capability(terms, { id: `urn:uuid:${crypto.randomUUID()}`, principal: principal.did, expires: timeText(created + terms.days * DAY_MS) })
  return addProof(unsigned, principal, timeText(created), { proofPurpose: 'capabilityDelegation', capabilityChain: [unsigned.parentCapability] })
}

export type Permission = {
  id: string
  principal: string
  agent: string
  name: string
  type: DelegateType
  roles: string[]
  created: number
  expires: number
  status: Status
  /** Not there in a permission without the caveat. */
  disclosure?: Disclosure
}

function readDisclosure(value: Json): Disclosure {
  const open = value.attribution === 'public'
  const caveat = object(value, 'the disclosure', ['type', 'delegationService', 'attribution', ...(open ? ['evidenceType', 'evidenceDigest'] : [])])
  const { delegationService, attribution, evidenceType, evidenceDigest } = caveat as Record<string, string>
  if (typeof delegationService !== 'string' || !didWebHost(delegationService)) refuse('malformed', 'the disclosure names no service')
  if (!open && attribution !== 'pseudonymous') refuse('malformed', 'the disclosure is neither public nor pseudonymous')
  if (open && (!['card', 'x5c'].includes(evidenceType!) || typeof evidenceDigest !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(evidenceDigest))) refuse('malformed', 'the disclosure names no evidence')
  return (open ? { delegationService, attribution, evidenceType, evidenceDigest } : { delegationService, attribution }) as Disclosure
}

/** Check a delegation and say what it permits. Not whether it is over, or revoked: that depends on when. */
export async function readDelegation(value: unknown, { disclosure: disclosing = false }: Reading = {}): Promise<Permission> {
  const zcap = object(value, 'the delegation', ['@context', 'id', 'parentCapability', 'controller', 'invocationTarget', 'allowedAction', 'expires', 'caveat', 'proof'])
  checkContext(zcap['@context'], 'the delegation', disclosing ? [CONTEXT, DISCLOSURE_CONTEXT] : undefined)
  const discloses = sameJson(zcap['@context'], DISCLOSURE_CONTEXT)
  if (!isUrnUuid(zcap.id)) refuse('malformed', 'the delegation’s id is not a urn:uuid')
  const principal = checkDid(zcap.invocationTarget, 'the principal')
  const agent = checkDid(zcap.controller, 'the agent')
  if (agent === principal) refuse('malformed', 'the agent is the principal')
  const root = rootOf(principal)
  if (zcap.parentCapability !== root) refuse('malformed', 'the delegation is not made directly by the principal')

  const roles = zcap.allowedAction as string[]
  if (!Array.isArray(roles) || !roles.length || new Set(roles).size !== roles.length) refuse('malformed', 'the delegation has no list of roles')
  for (const role of roles) if (!(ROLES as readonly unknown[]).includes(role)) refuse('unsupported', `unknown role ${JSON.stringify(role)}`)

  const caveats = zcap.caveat as Json[]
  if (!Array.isArray(caveats)) refuse('malformed', 'the delegation has no caveats')
  for (const caveat of caveats) if (!['CawgDelegatePolicy', 'CawgDelegationStatus', ...(discloses ? ['CawgDelegationDisclosure'] : [])].includes(caveat?.type as string)) refuse('unsupported', 'unknown caveat')
  const only = (type: string) => {
    const found = caveats.filter((caveat) => caveat.type === type)
    if (found.length !== 1) refuse('malformed', `the delegation needs one ${type}`)
    return found[0]
  }
  const policy = object(only('CawgDelegatePolicy'), 'the agent’s description', ['type', 'delegateType', 'delegateName'])
  if (!(DELEGATE_TYPES as readonly unknown[]).includes(policy.delegateType)) refuse('malformed', 'unknown kind of agent')
  if (!isPlainName(policy.delegateName)) refuse('malformed', 'the agent’s name can’t be shown')
  const type = policy.delegateType as DelegateType
  const status = object(only('CawgDelegationStatus'), 'the status', ['type', 'statusPurpose', 'statusListCredential', 'statusListIssuer', 'statusListIndex'])
  if (status.statusPurpose !== 'revocation' || !/^(0|[1-9]\d{0,9})$/.test(String(status.statusListIndex)) || typeof status.statusListIndex !== 'string') refuse('malformed', 'the status is not a revocation entry')
  if (typeof status.statusListCredential !== 'string' || !URL.canParse(status.statusListCredential)) refuse('malformed', 'the status list has no address')
  if (typeof status.statusListIssuer !== 'string' || !isStatusDid(status.statusListIssuer)) refuse('malformed', 'the status doesn’t say who signs its list')

  const disclosure = discloses ? readDisclosure(only('CawgDelegationDisclosure')!) : undefined

  const proof = object(zcap.proof, 'the delegation’s proof', ['@context', 'type', 'cryptosuite', 'created', 'proofPurpose', 'capabilityChain', 'verificationMethod', 'proofValue'])
  checkSuite(proof)
  if (proof.proofPurpose !== 'capabilityDelegation' || !sameJson(proof.capabilityChain, [root])) refuse('malformed', 'the proof is not for a delegation by the principal')
  if (proof.verificationMethod !== methodOf(principal)) refuse('proof_invalid', 'the delegation is signed by another key')
  if (!(await proofHolds(zcap, publicKeyOf(principal)))) refuse('proof_invalid', 'the delegation’s signature doesn’t match')

  const created = readTime(proof.created, 'the delegation’s time')
  const expires = readTime(zcap.expires, 'the end')
  if (expires <= created) refuse('expired', 'the delegation ends before it starts')
  if (expires - created > MAX_DAYS[type] * DAY_MS) refuse('expired', `the delegation is for more than ${MAX_DAYS[type]} days`)
  return {
    id: zcap.id as string,
    principal,
    agent,
    name: policy.delegateName as string,
    type,
    roles,
    created,
    expires,
    status: { statusListCredential: status.statusListCredential as string, statusListIssuer: status.statusListIssuer as string, statusListIndex: status.statusListIndex as string },
    ...(disclosure && { disclosure }),
  }
}

// ---- The invocation ----

/** The agent uses a permission for one file. */
export function invoke(capability: Delegation, payload: SignerPayload, agent: Signer, now: number): Promise<Invocation> {
  const document = { '@context': CONTEXT, id: `urn:uuid:${crypto.randomUUID()}`, type: 'CawgSignerPayloadInvocation', c2paAsset: payload }
  return addProof(document, agent, timeText(now), {
    proofPurpose: 'capabilityInvocation',
    invocationTarget: capability.invocationTarget,
    capabilityAction: payload.role[0],
    capability,
  }) as Promise<Invocation>
}

function readPayload(value: unknown): SignerPayload {
  const payload = object(value, 'c2paAsset', ['referenced_assertions', 'sig_type', 'role'])
  const references = payload.referenced_assertions as Json[]
  if (!Array.isArray(references) || !references.length || references.length > 200) refuse('malformed', 'c2paAsset refers to no assertions')
  for (const reference of references) {
    const { url, hash, alg } = object(reference, 'a referenced assertion', ['url', 'hash'], ['alg'])
    if (typeof url !== 'string' || !url.startsWith('self#jumbf=') || url.length > 500) refuse('malformed', 'a referenced assertion has no address')
    if (typeof hash !== 'string' || !/^[A-Za-z0-9+/]{43,86}={0,2}$/.test(hash) || hash.length % 4) refuse('malformed', 'a referenced assertion has no hash')
    if (alg !== undefined && !['sha256', 'sha384', 'sha512'].includes(alg as string)) refuse('malformed', 'a referenced assertion has an unknown hash algorithm')
  }
  // What ties the signature to one file. Without it the credential would fit any file
  if (!references.some(({ url }) => /\/c2pa\.hash\.[a-z0-9_.]+$/.test(url as string))) refuse('malformed', 'c2paAsset has no hard binding')
  if (new Set(references.map(({ url }) => url)).size !== references.length) refuse('malformed', 'c2paAsset refers to an assertion twice')
  if (typeof payload.sig_type !== 'string') refuse('malformed', 'c2paAsset has no sig_type')
  const role = payload.role as unknown[]
  if (!Array.isArray(role) || role.length !== 1 || typeof role[0] !== 'string') refuse('malformed', 'c2paAsset must have one role')
  return payload as SignerPayload
}

export type Use = { id: string; permission: Permission; capability: Delegation; payload: SignerPayload; role: string; invoked: number }

/** Check an invocation and the delegation in it: steps 1, 3 and 5 of section 8.1, and that it was made in time. */
export async function readInvocation(value: unknown, reading?: Reading): Promise<Use> {
  const invocation = object(value, 'the invocation', ['@context', 'id', 'type', 'c2paAsset', 'proof'])
  if (!isUrnUuid(invocation.id) || invocation.type !== 'CawgSignerPayloadInvocation') refuse('malformed', 'not an invocation')
  const payload = readPayload(invocation.c2paAsset)
  const proof = object(invocation.proof, 'the invocation’s proof', [
    '@context', 'type', 'cryptosuite', 'created', 'proofPurpose', 'invocationTarget', 'capabilityAction', 'capability', 'verificationMethod', 'proofValue',
  ])
  checkSuite(proof)
  if (proof.proofPurpose !== 'capabilityInvocation') refuse('malformed', 'the proof is not for an invocation')
  const permission = await readDelegation(proof.capability, reading)
  checkContext(invocation['@context'], 'the invocation', [(proof.capability as Delegation)['@context']])

  if (proof.invocationTarget !== permission.principal) refuse('principal_mismatch', 'the invocation is for another principal')
  if (proof.verificationMethod !== methodOf(permission.agent)) refuse('proof_invalid', 'the invocation is signed by another key than the agent’s')
  if (!(await proofHolds(invocation, publicKeyOf(permission.agent)))) refuse('proof_invalid', 'the invocation’s signature doesn’t match')
  const role = payload.role[0]!
  if (proof.capabilityAction !== role || !permission.roles.includes(role)) refuse('action_not_allowed', `${role} was not delegated`)

  const invoked = readTime(proof.created, 'the invocation’s time')
  if (invoked < permission.created || invoked >= permission.expires) refuse('expired', 'the invocation was made outside the delegation’s time')
  return { id: invocation.id as string, permission, capability: proof.capability as Delegation, payload, role, invoked }
}

/**
 * The rest of section 8.1, for a validator that has already checked the identity assertion: the evidence in an ICA
 * credential against that assertion's signer_payload, the credential's subject and the trusted time of signing.
 */
export async function checkEvidence(invocation: unknown, file: { payload: unknown; subject: unknown; signedAt?: number }, reading?: Reading): Promise<Use> {
  const use = await readInvocation(invocation, reading)
  if (!sameJson(use.payload, file.payload)) refuse('asset_mismatch', 'the invocation is for another file')
  if (use.permission.principal !== file.subject) refuse('principal_mismatch', 'the credential is about somebody else')
  if (file.signedAt === undefined) return refuse('time_stamp_missing', 'there is no trusted time of signing')
  if (use.invoked > file.signedAt || file.signedAt >= use.permission.expires) refuse('expired', 'the file was signed outside the delegation’s time')
  return use
}
