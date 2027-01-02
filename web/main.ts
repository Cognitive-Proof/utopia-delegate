// The delegation page. The person chooses, shows their Citizen Card, and approves. Only then is a key made: in memory, for
// this one permission, and never stored. When `give` returns, nothing refers to it any more.
import { toCanvas } from 'qrcode'

import { bindingMessage } from '../src/binding'
import { delegate, DELEGATE_TYPES, type DelegateType, MAX_DAYS, type Status } from '../src/zcap/profile'
import { newSigner, toBase58 } from '../src/zcap/proof'

type Draft = { agent: string; name: string; type: DelegateType; role: string; days: number }
type Visit = { service: string; name: string; draft: Draft; challenge: string; status: Status; now: number }
type Permission = { id: string; name: string; type: DelegateType; role: string; agent: string; created: number; expires: number; state: 'active' | 'ended' | 'revoked'; url: string; delegation: unknown; attribution?: 'public' | 'pseudonymous' }
type Exchange = { state: 'waiting' | 'asked' | 'granted' | 'declined' | 'failed' | 'expired'; permission?: Permission; linked?: boolean }

const TYPES: Record<DelegateType, string> = { 'cawg.ai_agent': 'AI agent', 'cawg.human': 'Person', 'cawg.organization': 'Organization' }
const ROLES: Record<string, [name: string, does: string]> = {
  'cawg.editor': ['Editor', 'changed or approved the work'],
  'cawg.creator': ['Creator', 'made the work'],
  'cawg.contributor': ['Contributor', 'made part of the work'],
  'cawg.producer': ['Producer', 'oversaw the making of the work'],
  'cawg.publisher': ['Publisher', 'published the work'],
  'cawg.sponsor': ['Sponsor', 'paid for the work'],
  'cawg.translator': ['Translator', 'translated the work'],
}
const PROBLEMS: Record<string, string> = {
  expired: 'That took too long, or was started in another browser. Start again.',
  cancelled: 'You didn’t show your Citizen Card, so nothing was signed.',
  sign_in: 'Utopia ID couldn’t confirm your Citizen Card. Try again.',
}

// ---- Small tools ----

type Child = Node | string | false | undefined
/** An element. Text goes in as text: nothing here is ever read as HTML. */
function h<K extends keyof HTMLElementTagNameMap>(tag: K, attributes: Record<string, unknown> = {}, ...children: Child[]): HTMLElementTagNameMap[K] {
  const element = document.createElement(tag)
  for (const [name, value] of Object.entries(attributes)) {
    if (name.startsWith('on')) element.addEventListener(name.slice(2), value as EventListener)
    else if (value === true) element.setAttribute(name, '')
    else if (value !== false && value !== undefined) element.setAttribute(name, String(value))
  }
  element.append(...children.filter((child): child is Node | string => child !== false && child !== undefined))
  return element
}
const main = document.querySelector<HTMLElement>('#main')!
function show(title: string, ...children: Child[]) {
  document.title = `${title} · Utopia Delegation Service`
  main.replaceChildren(h('h1', {}, title), ...children.filter((child): child is Node | string => child !== false && child !== undefined))
  main.focus({ preventScroll: true })
  scrollTo(0, 0)
}
class Failed extends Error {
  constructor(readonly code: string, message: string) {
    super(message)
  }
}
async function api<T>(path: string, body?: unknown): Promise<T> {
  const response = await fetch(`/api/${path}`, body === undefined ? {} : { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }).catch(() => {
    throw new Failed('offline', 'The service can’t be reached. Check your connection and try again.')
  })
  const answer = response.status === 204 ? undefined : await response.json().catch(() => undefined)
  if (!response.ok) throw new Failed(answer?.error ?? 'failed', answer?.message ?? 'Something went wrong. Try again.')
  return answer as T
}
/** Run a button's work once at a time, and say on the page if it fails. */
async function busy(button: HTMLButtonElement, work: () => Promise<unknown>) {
  const label = button.textContent
  main.querySelector('.problem')?.remove()
  button.disabled = true
  try {
    await work()
  } catch (error) {
    if (!(error instanceof Failed)) console.error(error)
    main.querySelector('h1')!.after(problem(error instanceof Failed ? error.message : 'Something went wrong in this page. Try again.'))
    scrollTo(0, 0)
  } finally {
    button.disabled = false
    button.textContent = label
  }
}
const problem = (text: string) => h('p', { class: 'problem', role: 'alert' }, text)
const when = (ms: number) => new Date(ms).toLocaleString(undefined, { dateStyle: 'long', timeStyle: 'short' })
const terms = (...rows: [string, Child][]) => h('dl', {}, ...rows.flatMap(([name, value]) => [h('dt', {}, name), h('dd', {}, value)]))
const roleOf = (role: string) => `${ROLES[role]?.[0] ?? role}: says you ${ROLES[role]?.[1] ?? 'took this role'}`
const options = (entries: [string, string][], chosen: string) => entries.map(([value, text]) => h('option', { value, selected: value === chosen }, text))

// ---- Choose ----

async function signIn(body: { purpose: 'manage' } | { purpose: 'delegate'; draft: Draft }) {
  const { location: to } = await api<{ location: string }>('visits', body)
  location.assign(to)
}

function choose() {
  // An agent can link here with its details filled in: ?agent=did:key:…&name=…&role=cawg.editor&type=cawg.ai_agent
  const asked = new URLSearchParams(location.search)
  const type = DELEGATE_TYPES.find((known) => known === asked.get('type')) ?? 'cawg.ai_agent'
  const role = asked.get('role') ?? 'cawg.editor'

  const days = h('select', { name: 'days', required: true })
  const fillDays = (kind: DelegateType) => {
    const longest = MAX_DAYS[kind]
    days.replaceChildren(...options([1, 3, 7, 30, 90].filter((n) => n <= longest).map((n) => [String(n), n === 1 ? '1 day' : `${n} days`]), '3'))
  }
  fillDays(type)
  const form = h(
    'form',
    {
      onsubmit: (event: SubmitEvent) => {
        event.preventDefault()
        const data = new FormData(form)
        const text = (name: string) => String(data.get(name) ?? '').trim()
        const draft = { agent: text('agent'), name: text('name'), type: text('type') as DelegateType, role: text('role'), days: Number(text('days')) }
        const button = event.submitter as HTMLButtonElement
        void busy(button, () => (button.value === 'wallet' ? askWallet(draft) : signIn({ purpose: 'delegate', draft })))
      },
    },
    h('label', {}, 'Agent’s name', h('input', { name: 'name', required: true, maxlength: 80, autocomplete: 'off', value: asked.get('name') ?? '' })),
    h(
      'label',
      {},
      'Agent’s ID',
      h('input', { name: 'agent', class: 'id', required: true, autocomplete: 'off', spellcheck: 'false', placeholder: 'did:key:z6Mk…', value: asked.get('agent') ?? '' }),
      h('span', { class: 'hint' }, 'The agent gives you this. Only the holder of its key can use your permission.'),
    ),
    h(
      'div',
      { class: 'pair' },
      h('label', {}, 'What it is', h('select', { name: 'type', onchange: (event: Event) => fillDays((event.target as HTMLSelectElement).value as DelegateType) }, ...options(Object.entries(TYPES), type))),
      h('label', {}, 'How long', days),
    ),
    h('label', {}, 'Role it can sign in', h('select', { name: 'role' }, ...options(Object.entries(ROLES).map(([value, [name, does]]) => [value, `${name} (${does})`]), role))),
    h('div', { class: 'actions' }, h('button', {}, 'Continue with your Citizen Card'), h('button', { class: 'second', value: 'wallet' }, 'Approve in your wallet')),
    h('p', { class: 'hint' }, 'In your wallet, the permission is signed on your own device, and you choose whether files say your name.'),
  )
  const trouble = PROBLEMS[asked.get('problem') ?? '']
  show('Let an agent sign for you', trouble && problem(trouble), h('p', { class: 'lead' }, 'It can then sign files in your name, in one role, until the time you choose. Every file says that the agent signed.'), form)
}

// ---- Approve in a wallet ----

async function askWallet(draft: Draft) {
  const { id, invitation, expires } = await api<{ id: string; invitation: string; expires: number }>('wallet', { draft })
  const code = h('canvas', { class: 'code', role: 'img', 'aria-label': 'QR code of the request' })
  await toCanvas(code, invitation, { errorCorrectionLevel: 'L', margin: 2, width: 300 })
  const state = h('p', { class: 'hint', role: 'status' }, 'Waiting for your wallet.')
  const copy = copyButton('Copy the request', invitation, 'second')
  show(
    'Approve in your wallet',
    h('p', { class: 'lead' }, `Scan this with your wallet to let ${draft.name} sign for you, or paste it there.`),
    h('section', { class: 'card' }, code, state, h('div', { class: 'actions' }, copy, h('a', { class: 'button second', href: '/' }, 'Cancel')), h('p', { class: 'hint' }, `Good until ${when(expires)}, for one wallet.`)),
  )
  while (code.isConnected) {
    await new Promise((resolve) => setTimeout(resolve, 1500))
    // A connection that drops for a moment changes nothing
    const now = await api<Exchange>(`wallet/${id}`).catch((error: Failed) => {
      if (error.code === 'offline') return undefined
      throw error
    })
    if (!now || !code.isConnected || now.state === 'waiting') continue
    if (now.state === 'asked') state.textContent = 'Your wallet has the request. Approve it there.'
    else if (now.state === 'granted') return given(now.permission!, now.linked ? 'wallet' : 'unlinked')
    else return show('No permission was given', problem({ declined: 'You declined it in your wallet.', expired: 'Your wallet didn’t answer in time.', failed: 'Your wallet’s answer wasn’t accepted. The wallet says why.' }[now.state]), h('div', { class: 'actions' }, h('a', { class: 'button', href: '/' }, 'Start again')))
  }
}

/** Where an invitation leads that was opened in a browser, not a wallet. */
function inWallet() {
  const text = h('p', { class: 'id' }, location.href)
  show(
    'Open this in your wallet',
    h('p', { class: 'lead' }, 'Someone wants you to let an agent sign for you. Only a wallet can show what it is, and answer.'),
    h('section', { class: 'card' }, h('p', {}, 'Paste this in your wallet:'), text, h('div', { class: 'actions' }, copyButton('Copy the request', location.href))),
  )
}

/** After a permission given in a wallet with a card we haven't seen: whose card is it? */
function link() {
  const button: HTMLButtonElement = h('button', { type: 'button', onclick: () => busy(button, () => signIn({ purpose: 'manage' })) }, 'Continue with your Citizen Card')
  show(
    'One more step',
    h('p', { class: 'lead' }, 'Your permission doesn’t work yet. Show the same Citizen Card, from the same wallet, once.'),
    h('section', { class: 'card' }, h('p', {}, 'Then you can see and revoke here all that you gave with this card, even if you lose your wallet.'), h('div', { class: 'actions' }, button)),
  )
}

// ---- Approve ----

/** Make the key, sign with it, and forget it. */
async function give(visit: Visit, now: number): Promise<Permission> {
  const { agent, name, type, role, days } = visit.draft
  const signer = await newSigner()
  const delegation = await delegate({ agent, name, type, role, days, status: visit.status }, signer, now)
  const binding = toBase58(await signer.sign(bindingMessage({ service: visit.service, challenge: visit.challenge, principal: signer.did, delegation: delegation.id })))
  return api<Permission>('permissions', { delegation, binding })
}

async function approve() {
  const visit = await api<Visit>('visit')
  const loaded = performance.now()
  const now = () => visit.now + (performance.now() - loaded)
  const { agent, name, type, role, days } = visit.draft
  const button: HTMLButtonElement = h(
    'button',
    {
      type: 'button',
      onclick: () =>
        busy(button, async () => {
          button.textContent = 'Signing…'
          given(await give(visit, now()))
        }),
    },
    'Give permission',
  )
  show(
    `Let ${name} sign for you?`,
    h('p', { class: 'lead' }, `You showed the Citizen Card of ${visit.name}.`),
    h(
      'section',
      { class: 'card' },
      terms(['Agent', name], ['What it is', TYPES[type]], ['Role', roleOf(role)], ['Ends', `${when(now() + days * 86_400_000)}, or when you revoke it`], ['Agent’s ID', h('span', { class: 'id' }, agent)]),
      h('p', { class: 'public' }, `Anyone with a file it signs can see your name (${visit.name}), and everything above. Nobody has checked that the agent is what it says it is.`),
      h('div', { class: 'actions' }, button, h('button', { type: 'button', class: 'second', onclick: () => leave() }, 'Don’t give it')),
    ),
  )
}

function copyButton(label: string, text: string, kind?: string): HTMLButtonElement {
  const copy: HTMLButtonElement = h(
    'button',
    {
      type: 'button',
      class: kind,
      onclick: () =>
        busy(copy, async () => {
          await navigator.clipboard.writeText(text).catch(() => {
            throw new Failed('clipboard', 'This browser didn’t allow copying. Select the text and copy it.')
          })
          copy.textContent = 'Copied'
          await new Promise((resolve) => setTimeout(resolve, 1500))
        }),
    },
    label,
  )
  return copy
}

function given(permission: Permission, by: 'page' | 'wallet' | 'unlinked' = 'page') {
  history.replaceState(null, '', '/')
  show(
    `${permission.name} can sign for you`,
    h('p', { class: 'lead' }, `Until ${when(permission.expires)}. ${by === 'page' ? 'The key you signed with is gone; nobody can use it again.' : permission.attribution === 'public' ? 'Files say your name.' : 'Files don’t say your name.'}`),
    by === 'unlinked' && problem('It doesn’t work yet: sign in once with the same Citizen Card, on the page that your wallet opened, or with “Your permissions” above.'),
    h(
      'section',
      { class: 'card' },
      h('p', {}, 'Give the agent this link to your permission:'),
      h('a', { class: 'id', href: permission.url }, permission.url),
      h('div', { class: 'actions' }, copyButton('Copy the link', permission.url)),
      h('p', { class: 'hint' }, 'To revoke it, choose “Your permissions” and show your Citizen Card again.'),
    ),
  )
}

async function leave() {
  await api('leave', {}).catch(() => undefined)
  location.assign('/')
}

// ---- Permissions ----

async function permissions() {
  const { name, permissions: all } = await api<{ name: string; permissions: Permission[] }>('permissions')
  const card = (permission: Permission): HTMLElement => {
    const { state } = permission
    const revoke: HTMLButtonElement = h(
      'button',
      {
        type: 'button',
        class: 'danger',
        onclick: () => {
          if (!confirm(`Revoke this permission?\n\n${permission.name} can’t sign for you any more. Files it already signed stay valid.`)) return
          void busy(revoke, async () => article.replaceWith(card(await api<Permission>('permissions/revoke', { id: permission.id }))))
        },
      },
      'Revoke',
    )
    const article = h(
      'article',
      { class: 'card' },
      h('div', { class: 'row' }, h('h2', {}, permission.name), h('span', { class: `state ${state}` }, { active: 'Active', ended: 'Ended', revoked: 'Revoked' }[state])),
      terms(['Role', ROLES[permission.role]?.[0] ?? permission.role], ['Given', when(permission.created)], ...(permission.attribution ? [['Files', permission.attribution === 'public' ? 'say your name' : 'don’t say your name'] as [string, Child]] : []), [permission.expires > Date.now() ? 'Ends' : 'Ended', when(permission.expires)], ['Agent’s ID', h('span', { class: 'id' }, permission.agent)]),
      state === 'active' && h('div', { class: 'actions' }, revoke),
    )
    return article
  }
  show(
    'Your permissions',
    h('p', { class: 'lead' }, all.length ? `Given by ${name}. Permissions are listed for 30 days after they end.` : `${name}, you haven’t let any agent sign for you.`),
    ...all.map(card),
    h('div', { class: 'actions' }, h('a', { class: 'button', href: '/' }, 'Give a permission'), h('button', { type: 'button', class: 'second', onclick: () => leave() }, 'Done')),
  )
}

// ---- Start ----

const mine = document.querySelector<HTMLButtonElement>('#mine')!
mine.addEventListener('click', () => busy(mine, () => signIn({ purpose: 'manage' })))

const pages: Record<string, () => unknown> = { '/approve': approve, '/permissions': permissions, '/wallet': inWallet, '/link': link }
try {
  await (pages[location.pathname] ?? choose)()
} catch (error) {
  const text = error instanceof Failed ? error.message : 'Something went wrong in this page.'
  show('Start again', problem(text), h('div', { class: 'actions' }, h('a', { class: 'button', href: '/' }, 'Go to the start')))
}
