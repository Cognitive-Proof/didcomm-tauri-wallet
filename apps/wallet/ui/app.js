// Open Wallet window. Everything a peer sends (labels, messages, claims) is inserted as text, never as HTML.
'use strict'

const { invoke } = window.__TAURI__.core
const { listen } = window.__TAURI__.event
const dialog = window.__TAURI__.dialog

const $ = (id) => document.getElementById(id)

/** An element with text and classes; children appended. */
function el(tag, { text, cls, attrs } = {}, ...children) {
  const node = document.createElement(tag)
  if (text !== undefined && text !== null) node.textContent = String(text)
  if (cls) node.className = cls
  for (const [k, v] of Object.entries(attrs ?? {})) node.setAttribute(k, v)
  for (const child of children) if (child) node.append(child)
  return node
}

function button(label, onClick, cls) {
  const b = el('button', { text: label, cls, attrs: { type: 'button' } })
  b.addEventListener('click', async () => {
    b.disabled = true
    try {
      await onClick()
    } catch (e) {
      notify(String(e), true)
    } finally {
      b.disabled = false
    }
  })
  return b
}

let noticeTimer
function notify(text, bad = false) {
  const n = $('notice')
  n.textContent = text
  n.classList.toggle('bad', bad)
  n.hidden = false
  clearTimeout(noticeTimer)
  noticeTimer = setTimeout(() => (n.hidden = true), bad ? 8000 : 4000)
}

const when = (seconds) => (seconds ? new Date(seconds * 1000).toLocaleString() : '')
const short = (id) => (id ? id.slice(0, 8) : '')
const shortDid = (did) => (did && did.length > 40 ? `${did.slice(0, 24)}…${did.slice(-8)}` : did ?? '')
const formatName = { 'sd-jwt-vc': 'SD-JWT VC', 'json-ld': 'W3C JSON-LD', dcql: 'DCQL', 'presentation-exchange': 'Presentation Exchange' }

function scalarClaims(object) {
  const dl = el('dl', { cls: 'claims' })
  for (const [key, value] of Object.entries(object ?? {})) {
    if (key.startsWith('_') || key === 'cnf' || key === 'status') continue
    const shown = value !== null && typeof value === 'object' ? JSON.stringify(value) : value
    dl.append(el('dt', { text: key }), el('dd', { text: shown }))
  }
  return dl
}

function showDetail(title, value) {
  $('detail-title').textContent = title
  const body = $('detail-body')
  body.replaceChildren(el('pre', { text: typeof value === 'string' ? value : JSON.stringify(value, null, 2) }))
  $('detail').showModal()
}

// ---- State

const state = {
  connections: [],
  selected: null,
  credentials: [],
  status: null,
}

function connectionName(id) {
  const c = state.connections.find((c) => c.id === id)
  return c ? c.label || `Connection ${short(c.id)}` : `Connection ${short(id)}`
}

// ---- Lock screen

async function showLock() {
  const status = await invoke('status')
  $('app').hidden = true
  $('lock').hidden = false
  $('lock-path').textContent = status.path
  $('lock-intro').textContent = status.exists
    ? 'Your wallet is locked. It opens from the keychain, or with its passphrase.'
    : 'No wallet yet. Open makes one, with its key in the keychain. Give a passphrase instead to keep the key behind it only.'
  $('lock-submit').textContent = status.exists ? 'Open' : 'Create wallet'
  $('restore').hidden = status.exists
  return status
}

async function openWallet(passphrase) {
  $('lock-error').textContent = ''
  $('lock-submit').disabled = true
  try {
    const status = await invoke('open_wallet', { passphrase: passphrase || null })
    $('lock-passphrase').value = ''
    await enter(status)
  } catch (e) {
    $('lock-error').textContent = String(e)
    $('lock-passphrase').focus()
  } finally {
    $('lock-submit').disabled = false
  }
}

$('lock-form').addEventListener('submit', (e) => {
  e.preventDefault()
  openWallet($('lock-passphrase').value)
})

$('restore-choose').addEventListener('click', async () => {
  const file = await dialog.open({ title: 'Choose a backup', filters: [{ name: 'Open Wallet backup', extensions: ['owtbackup'] }] })
  if (file) $('restore-file').value = file
})

$('restore-form').addEventListener('submit', async (e) => {
  e.preventDefault()
  $('lock-error').textContent = ''
  const file = $('restore-file').value
  const recoveryKey = $('restore-key').value.trim()
  if (!file || !recoveryKey) return ($('lock-error').textContent = 'Choose the backup file and type its recovery key.')
  $('restore-submit').disabled = true
  try {
    const status = await invoke('restore_backup', { file, recoveryKey, passphrase: $('restore-passphrase').value || null })
    $('restore-key').value = $('restore-passphrase').value = ''
    await enter(status)
    notify('Wallet restored. Its connections and credentials are back; messages waiting at the mediator arrive shortly.')
  } catch (err) {
    $('lock-error').textContent = String(err)
  } finally {
    $('restore-submit').disabled = false
  }
})

async function enter(status) {
  state.status = status
  $('lock').hidden = true
  $('app').hidden = false
  if (status.migrated) notify('This wallet was stored unencrypted by an earlier version. It is encrypted now; old backups still hold its keys.')
  await refreshAll()
}

// ---- Tabs

function showTab(name) {
  for (const t of document.querySelectorAll('.tab')) t.classList.toggle('active', t.dataset.tab === name)
  for (const p of document.querySelectorAll('.tab-page')) p.hidden = p.id !== `tab-${name}`
}
for (const t of document.querySelectorAll('.tab')) t.addEventListener('click', () => showTab(t.dataset.tab))

async function refreshAll() {
  await Promise.all([refreshConnections(), refreshInbox(), refreshCredentials(), refreshSettings()])
}

// ---- Connections

async function refreshConnections() {
  state.connections = await invoke('connections')
  const list = $('connection-list')
  list.replaceChildren()
  for (const c of [...state.connections].sort((a, b) => b.created_at - a.created_at)) {
    const item = el(
      'li',
      { cls: c.id === state.selected ? 'active' : '' },
      el('div', { cls: 'row' }, el('span', { cls: 'title', text: c.label || `Connection ${short(c.id)}` }), el('span', { cls: 'state', text: c.state })),
      el('div', { cls: 'muted small mono', text: shortDid(c.their_did) }),
    )
    item.addEventListener('click', () => selectConnection(c.id))
    list.append(item)
  }
  $('no-connections').hidden = state.connections.length > 0
  if (state.selected && !state.connections.some((c) => c.id === state.selected)) state.selected = null
  $('conversation').hidden = !state.selected
  if (state.selected) await refreshMessages()
}

async function selectConnection(id) {
  state.selected = id
  for (const li of $('connection-list').children) li.classList.remove('active')
  await refreshConnections()
  $('message-input').focus()
}

async function refreshMessages() {
  const c = state.connections.find((c) => c.id === state.selected)
  if (!c) return
  $('conv-title').textContent = c.label || `Connection ${short(c.id)}`
  $('conv-did').textContent = c.their_did
  const messages = await invoke('messages', { connectionId: c.id })
  const list = $('message-list')
  list.replaceChildren(
    ...messages.map((m) => el('li', { cls: m.sent ? 'mine' : '', text: m.content }, el('span', { cls: 'when', text: when(m.created_time) }))),
  )
  list.scrollTop = list.scrollHeight
}

$('message-form').addEventListener('submit', async (e) => {
  e.preventDefault()
  const input = $('message-input')
  const content = input.value.trim()
  if (!content || !state.selected) return
  try {
    await invoke('send_message', { connectionId: state.selected, content })
    input.value = ''
    await refreshMessages()
  } catch (err) {
    notify(String(err), true)
  }
})

$('conv-ping').addEventListener('click', async () => {
  try {
    await invoke('ping', { connectionId: state.selected })
    notify('Ping sent')
  } catch (e) {
    notify(String(e), true)
  }
})

$('conv-delete').addEventListener('click', async () => {
  if (!state.selected || !confirm(`Forget ${connectionName(state.selected)}? Its messages go too.`)) return
  try {
    await invoke('delete_connection', { connectionId: state.selected })
    state.selected = null
    await refreshConnections()
  } catch (e) {
    notify(String(e), true)
  }
})

$('show-accept').addEventListener('click', () => {
  $('accept-form').hidden = !$('accept-form').hidden
  $('invite-form').hidden = true
  $('accept-input').focus()
})
$('show-invite').addEventListener('click', () => {
  $('invite-form').hidden = !$('invite-form').hidden
  $('accept-form').hidden = true
  $('invite-result').hidden = true
})

const isOfferLink = (text) => /^openid-credential-offer:/.test(text) || /[?&]credential_offer(_uri)?=/.test(text)
const isRequestLink = (text) =>
  /^(openid4vp|haip-vp|eudi-openid4vp|mdoc-openid4vp):/.test(text) || (/[?&]client_id=/.test(text) && /[?&](request_uri|request|dcql_query)=/.test(text))

async function openOfferLink(link) {
  if (isRequestLink(link)) await invoke('receive_openid_request', { link })
  else await invoke('receive_openid_offer', { link })
  showTab('inbox')
  await refreshInbox()
}

$('show-link').addEventListener('click', () => {
  $('link-form').hidden = !$('link-form').hidden
  if (!$('link-form').hidden) $('link-input').focus()
})
$('link-form').addEventListener('submit', async (e) => {
  e.preventDefault()
  const link = $('link-input').value.trim()
  if (!link) return
  try {
    await openOfferLink(link)
    $('link-input').value = ''
    $('link-form').hidden = true
  } catch (err) {
    notify(String(err), true)
  }
})

$('accept-form').addEventListener('submit', async (e) => {
  e.preventDefault()
  const invitation = $('accept-input').value.trim()
  if (!invitation) return
  if (isOfferLink(invitation) || isRequestLink(invitation)) {
    try {
      await openOfferLink(invitation)
      $('accept-input').value = ''
      $('accept-form').hidden = true
    } catch (err) {
      notify(String(err), true)
    }
    return
  }
  try {
    const c = await invoke('accept_invitation', { invitation })
    $('accept-input').value = ''
    $('accept-form').hidden = true
    notify('Connected')
    state.selected = c.id
    await refreshConnections()
  } catch (err) {
    notify(String(err), true)
  }
})

$('invite-form').addEventListener('submit', async (e) => {
  e.preventDefault()
  try {
    const invitation = await invoke('create_invitation', { goal: $('invite-goal').value.trim() || null, reusable: $('invite-reusable').checked })
    $('invite-url').value = invitation.url
    $('invite-result').hidden = false
    $('invite-url').select()
  } catch (err) {
    notify(String(err), true)
  }
})

$('copy-invite').addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText($('invite-url').value)
    notify('Copied')
  } catch {
    $('invite-url').select()
    document.execCommand('copy')
    notify('Copied')
  }
})

// ---- Offers and proof requests

function offerCard(exchange) {
  const offered = exchange.offer?.credential ?? exchange.offer
  const subject = offered?.credentialSubject ?? offered
  const type = Array.isArray(offered?.type) ? offered.type.filter((t) => t !== 'VerifiableCredential').join(', ') : offered?.vct
  return el(
    'li',
    { cls: 'card' },
    el('span', { cls: 'kind', text: `Credential offer · ${formatName[exchange.format] ?? exchange.format}` }),
    el('div', { cls: 'title', text: type || 'Credential' }),
    el('div', { cls: 'muted small', text: `From ${connectionName(exchange.connection_id)} · ${when(exchange.created_at)}` }),
    exchange.comment ? el('div', { text: exchange.comment }) : null,
    scalarClaims(subject),
    el(
      'div',
      { cls: 'actions' },
      button('Details', () => showDetail('Offer', exchange.offer)),
      button('Decline', async () => {
        await invoke('decline_offer', { id: exchange.id })
        await refreshInbox()
      }, 'danger'),
      button('Accept', async () => {
        await invoke('accept_offer', { id: exchange.id })
        notify('Asked for the credential')
        await refreshInbox()
      }, 'primary'),
    ),
  )
}

const hostOf = (url) => {
  try {
    return new URL(url).host
  } catch {
    return url
  }
}

function openidOfferCard(offer) {
  const from = offer.issuer_name ? `${offer.issuer_name} (${hostOf(offer.credential_issuer)})` : hostOf(offer.credential_issuer)
  const code = offer.tx_code
    ? el('input', {
        attrs: {
          inputmode: offer.tx_code.input_mode === 'numeric' ? 'numeric' : 'text',
          autocomplete: 'one-time-code',
          placeholder: offer.tx_code.length ? `${offer.tx_code.length} characters` : 'Code',
          'aria-label': 'Transaction code',
        },
      })
    : null
  const takeable = offer.credentials.some((c) => !c.unsupported)
  return el(
    'li',
    { cls: 'card' },
    el('span', { cls: 'kind', text: 'Credential offer · OpenID4VCI' }),
    el('div', { cls: 'title', text: offer.credentials.map((c) => c.name || c.vct || c.configuration_id).join(', ') }),
    el('div', { cls: 'muted small', text: `From ${from} · ${when(offer.created_at)}` }),
    ...offer.credentials.filter((c) => c.unsupported).map((c) => el('div', { cls: 'warn', text: `${c.name || c.vct || c.configuration_id}: ${c.unsupported}` })),
    code ? el('label', { text: offer.tx_code.description || 'The code the issuer sent you' }) : null,
    code,
    el(
      'div',
      { cls: 'actions' },
      button('Decline', async () => {
        await invoke('decline_openid_offer', { id: offer.id })
        await refreshInbox()
      }, 'danger'),
      takeable
        ? button('Accept', async () => {
            const txCode = code ? code.value.trim() : null
            if (code && !txCode) {
              code.focus()
              throw 'Type the code the issuer sent you'
            }
            await invoke('accept_openid_offer', { id: offer.id, txCode })
            notify('Credential received')
            await refreshInbox()
          }, 'primary')
        : null,
    ),
  )
}

async function openidRequestCard(request) {
  const who = request.signed ? shortDid(request.verifier) : request.verifier
  const card = el(
    'li',
    { cls: 'card' },
    el('span', { cls: 'kind', text: 'Presentation request · OpenID4VP' }),
    el('div', { cls: 'title', text: request.verifier_name ? `${request.verifier_name} asks for a proof` : 'A verifier asks for a proof' }),
    el('div', { cls: 'muted small', text: `${request.signed ? 'Signed by' : 'Unsigned; answers go to'} ${who} · ${when(request.created_at)}` }),
    request.verifier_name ? el('div', { cls: 'muted small', text: `"${request.verifier_name}" is the name the verifier gives itself.` }) : null,
  )
  let preview = null
  try {
    preview = await invoke('openid_request_preview', { id: request.id })
  } catch (e) {
    card.append(el('div', { cls: 'warn', text: `You can't answer this: ${e}` }))
  }
  if (preview) {
    card.append(el('div', { text: 'Answering shares:' }))
    for (const [query, shared] of Object.entries(preview)) {
      const dl = el('dl', { cls: 'claims' })
      for (const [path, value] of shared.disclosed) {
        dl.append(el('dt', { text: pathText(path) }), el('dd', { text: typeof value === 'object' ? JSON.stringify(value) : value }))
      }
      card.append(el('div', { cls: 'small muted', text: `${query}: ${shared.credential_type} from ${shortDid(shared.issuer)}` }), dl)
    }
  }
  card.append(
    el(
      'div',
      { cls: 'actions' },
      button('Query', () => showDetail('DCQL query', request.dcql_query)),
      button('Decline', async () => {
        await invoke('decline_openid_request', { id: request.id })
        await refreshInbox()
      }, 'danger'),
      preview
        ? button('Share', async () => {
            const sent = await invoke('present_openid_request', { id: request.id })
            notify(sent.redirect_uri ? `Presentation sent. The verifier continues at ${sent.redirect_uri}` : 'Presentation sent')
            await refreshInbox()
          }, 'primary')
        : null,
    ),
  )
  return card
}

const pathText = (path) => path.map((p) => (typeof p === 'number' ? `[${p}]` : p === null ? '[*]' : p)).join('.').replaceAll('.[', '[')

async function proofCard(exchange, canAnswer) {
  const card = el(
    'li',
    { cls: 'card' },
    el('span', { cls: 'kind', text: `Proof request · ${formatName[exchange.format] ?? exchange.format}` }),
    el('div', { cls: 'title', text: exchange.comment || `${connectionName(exchange.connection_id)} asks for a proof` }),
    el('div', { cls: 'muted small', text: `From ${connectionName(exchange.connection_id)} · ${when(exchange.created_at)}` }),
  )
  let preview = null
  try {
    preview = await invoke('proof_preview', { id: exchange.id, chosen: null })
  } catch (e) {
    card.append(el('div', { cls: 'warn', text: `You can't answer this: ${e}` }))
  }
  if (preview) {
    card.append(el('div', { text: 'Answering shares:' }))
    for (const [query, shared] of Object.entries(preview)) {
      const dl = el('dl', { cls: 'claims' })
      for (const [path, value] of shared.disclosed) {
        dl.append(el('dt', { text: pathText(path) }), el('dd', { text: typeof value === 'object' ? JSON.stringify(value) : value }))
      }
      card.append(el('div', { cls: 'small muted', text: `${query}: ${shared.credential_type} from ${shortDid(shared.issuer)}` }), dl)
    }
  }
  card.append(
    el(
      'div',
      { cls: 'actions' },
      button('Request', () => showDetail('Proof request', exchange.request)),
      button('Decline', async () => {
        await invoke('decline_proof', { id: exchange.id })
        await refreshInbox()
      }, 'danger'),
      preview && canAnswer !== false
        ? button('Share', async () => {
            await invoke('present_proof', { id: exchange.id, chosen: null })
            notify('Presentation sent')
            await refreshInbox()
          }, 'primary')
        : null,
    ),
  )
  return card
}

async function refreshInbox() {
  const [offers, proofs, openid, vp] = await Promise.all([
    invoke('credential_exchanges'),
    invoke('proof_exchanges'),
    invoke('openid_offers'),
    invoke('openid_requests'),
  ])
  const waiting = [
    ...offers.filter((o) => o.state === 'offer-received').map((o) => ({ kind: 'offer', at: o.created_at, x: o })),
    ...openid.filter((o) => o.state === 'offer-received').map((o) => ({ kind: 'openid', at: o.created_at, x: o })),
    ...vp.filter((r) => r.state === 'request-received').map((r) => ({ kind: 'vp', at: r.created_at, x: r })),
    ...proofs.filter((p) => p.state === 'request-received').map((p) => ({ kind: 'proof', at: p.created_at, x: p })),
  ].sort((a, b) => b.at - a.at)
  const cards = await Promise.all(waiting.map((w) => (w.kind === 'offer' ? offerCard(w.x) : w.kind === 'openid' ? openidOfferCard(w.x) : w.kind === 'vp' ? openidRequestCard(w.x) : proofCard(w.x))))
  $('inbox-list').replaceChildren(...cards)
  $('inbox-empty').hidden = waiting.length > 0
  $('inbox-count').hidden = waiting.length === 0
  $('inbox-count').textContent = String(waiting.length)

  const history = [
    ...offers.filter((o) => o.state !== 'offer-received').map((o) => ({ at: o.created_at, text: `Credential · ${formatName[o.format]} · ${o.state}`, x: o })),
    ...proofs.filter((p) => p.state !== 'request-received').map((p) => ({ at: p.created_at, text: `Proof · ${formatName[p.format]} · ${p.state}`, x: p })),
    ...openid
      .filter((o) => o.state !== 'offer-received')
      .map((o) => ({ at: o.created_at, text: `Credential · OpenID4VCI · ${o.state}`, from: o.issuer_name || hostOf(o.credential_issuer), x: o })),
    ...vp
      .filter((r) => r.state !== 'request-received')
      .map((r) => ({ at: r.created_at, text: `Proof · OpenID4VP · ${r.state}`, from: r.verifier_name || (r.signed ? shortDid(r.verifier) : r.verifier), x: r })),
  ].sort((a, b) => b.at - a.at)
  $('history-list').replaceChildren(
    ...history.map((h) =>
      el(
        'li',
        {},
        el('div', { cls: 'row' }, el('span', { text: `${h.text} · ${h.from ?? connectionName(h.x.connection_id)}` }), el('span', { cls: 'state', text: when(h.at) })),
        h.x.error ? el('div', { cls: 'warn', text: h.x.error }) : null,
      ),
    ),
  )
}

// ---- Credentials

async function refreshCredentials() {
  state.credentials = await invoke('credentials')
  $('credential-list').replaceChildren(
    ...state.credentials
      .sort((a, b) => b.received_at - a.received_at)
      .map((c) =>
        el(
          'li',
          { cls: 'card' },
          el('span', { cls: 'kind', text: formatName[c.format] ?? c.format }),
          el('div', { cls: 'title', text: c.credential_type }),
          el('div', { cls: 'muted small mono', text: `Issuer ${shortDid(c.issuer)}` }),
          scalarClaims(c.claims),
          el('div', { cls: 'muted small', text: `Received ${when(c.received_at)}` }),
          el(
            'div',
            { cls: 'actions' },
            button('As issued', async () => showDetail(c.credential_type, await invoke('credential_detail', { id: c.id }))),
            button('Delete', async () => {
              if (!confirm(`Delete this ${c.credential_type}? It can't be presented again.`)) return
              await invoke('delete_credential', { id: c.id })
              await refreshCredentials()
            }, 'danger'),
          ),
        ),
      ),
  )
  $('credentials-empty').hidden = state.credentials.length > 0
}

// ---- Settings

async function refreshSettings() {
  const status = await invoke('status')
  state.status = status
  const m = status.mediation
  $('live-toggle').hidden = !m
  $('live-toggle').textContent = m?.live_delivery ? 'Use periodic pickup' : 'Enable live delivery'
  $('mediator-status').textContent = m
    ? `Using a mediator since ${when(m.granted_at)} (${m.live_delivery ? 'live delivery enabled with periodic pickup during reconnects' : 'periodic pickup enabled'}).`
    : 'No mediator: peers can only reply on connections this wallet opened.'
  $('reach').textContent = status.endpoint ? `Listening on ${status.endpoint}` : m ? 'Reachable through the mediator' : 'Not reachable: set a mediator'
  const methods = status.unlock_methods
  const words = { keychain: "this computer's keychain", passphrase: 'its passphrase' }
  $('unlock-status').textContent = `Opens with ${methods.map((k) => words[k] ?? k).join(' or ')}.`
  const inKeychain = methods.includes('keychain')
  $('keychain-toggle').textContent = inKeychain ? 'Take the key out of the keychain' : 'Keep the key in the keychain'
  $('keychain-toggle').disabled = inKeychain && methods.length === 1
  $('passphrase-remove').disabled = !methods.includes('passphrase') || methods.length === 1
  $('wallet-path').textContent = status.path
  renderBackup(status.backup)
}

// ---- Backups

function renderBackup(backup) {
  const on = Boolean(backup)
  let text = 'Not backed up. If this computer is lost, so is the wallet.'
  if (backup?.error) text = `The last backup failed: ${backup.error}`
  else if (backup?.file) text = `Backed up to ${backup.file}${backup.last_backup_at ? `, last at ${when(backup.last_backup_at)}` : ''}.`
  else if (on) text = 'Backups are set up, with no folder: export a backup file, or choose a folder to keep one up to date.'
  $('backup-status').textContent = text
  $('backup-status').classList.toggle('error', Boolean(backup?.error))
  $('backup-off').hidden = $('backup-folder').hidden = $('backup-export').hidden = !on
  $('backup-folder').textContent = backup?.folder ? 'Change folder…' : 'Choose folder…'
  $('backup-setup').textContent = on ? 'New recovery key…' : 'Set up backups…'
  $('backup-setup').classList.toggle('primary', !on)
}

function showRecoveryKey(key) {
  $('recovery-key').textContent = key
  $('recovery-box').hidden = false
}

$('recovery-done').addEventListener('click', () => {
  $('recovery-key').textContent = ''
  $('recovery-box').hidden = true
})

$('backup-setup').addEventListener('click', async () => {
  const replacing = Boolean(state.status?.backup)
  if (replacing && !confirm('Make a new recovery key? New backups need it; backups made before still open with the old one.')) return
  let folder = state.status?.backup?.folder ?? null
  if (!replacing) {
    folder = await dialog.open({ directory: true, title: 'Keep an up-to-date backup in this folder (cancel to skip)' })
  }
  try {
    showRecoveryKey(await invoke('set_up_backup', { folder }))
    await refreshSettings()
  } catch (e) {
    notify(String(e), true)
  }
})

$('backup-folder').addEventListener('click', async () => {
  const folder = await dialog.open({ directory: true, title: 'Keep an up-to-date backup in this folder' })
  if (!folder) return
  try {
    await invoke('set_backup_folder', { folder })
    notify('Backed up')
  } catch (e) {
    notify(String(e), true)
  }
  await refreshSettings()
})

$('backup-export').addEventListener('click', async () => {
  const path = await dialog.save({ defaultPath: 'Open Wallet.owtbackup', filters: [{ name: 'Open Wallet backup', extensions: ['owtbackup'] }] })
  if (!path) return
  try {
    await invoke('export_backup', { path })
    notify(`Backup written to ${path}. It opens with your recovery key.`)
  } catch (e) {
    notify(String(e), true)
  }
})

$('backup-off').addEventListener('click', async () => {
  if (!confirm('Turn off backups? Backup files already written still open with their recovery key.')) return
  try {
    await invoke('turn_off_backup')
    await refreshSettings()
  } catch (e) {
    notify(String(e), true)
  }
})

$('mediator-form').addEventListener('submit', async (e) => {
  e.preventDefault()
  const invitation = $('mediator-input').value.trim()
  if (!invitation) return
  try {
    const migration = await invoke('connect_mediator', { invitation })
    $('mediator-input').value = ''
    const failed = migration.failed.length ? `; ${migration.failed.length} could not move` : ''
    notify(`Mediator set; ${migration.moved.length} connection(s) moved to it${failed}`)
    await refreshSettings()
  } catch (err) {
    notify(String(err), true)
  }
})

$('live-toggle').addEventListener('click', async (event) => {
  const toggle = event.currentTarget
  const mediation = state.status?.mediation
  if (!mediation) return
  toggle.disabled = true
  try {
    await invoke('set_live_delivery', { on: !mediation.live_delivery })
  } catch (err) {
    notify(String(err), true)
  } finally {
    toggle.disabled = false
    await refreshSettings()
  }
})

$('pickup').addEventListener('click', async () => {
  try {
    const count = await invoke('pickup')
    notify(count ? `${count} message(s)` : 'No new messages')
  } catch (e) {
    notify(String(e), true)
  }
})

$('passphrase-form').addEventListener('submit', async (e) => {
  e.preventDefault()
  const passphrase = $('passphrase-new').value
  if (passphrase !== $('passphrase-again').value) return notify('The passphrases differ', true)
  try {
    await invoke('set_passphrase', { passphrase })
    $('passphrase-new').value = $('passphrase-again').value = ''
    notify('Passphrase set')
    await refreshSettings()
  } catch (err) {
    notify(String(err), true)
  }
})

$('passphrase-remove').addEventListener('click', async () => {
  if (!confirm('Remove the passphrase? The wallet then opens only on this computer, from its keychain.')) return
  try {
    await invoke('remove_passphrase')
    await refreshSettings()
  } catch (e) {
    notify(String(e), true)
  }
})

$('keychain-toggle').addEventListener('click', async () => {
  const on = !state.status.unlock_methods.includes('keychain')
  if (!on && !confirm('Take the key out of the keychain? The wallet then asks for its passphrase each time it opens.')) return
  try {
    await invoke('use_keychain', { on })
    await refreshSettings()
  } catch (e) {
    notify(String(e), true)
  }
})

// ---- Agent events

let refreshTimer
function refreshSoon() {
  clearTimeout(refreshTimer)
  refreshTimer = setTimeout(() => refreshAll().catch((e) => notify(String(e), true)), 150)
}

listen('agent-event', ({ payload: event }) => {
  switch (event.kind) {
    case 'basic-message-received':
      if (event.message.connection_id !== state.selected) notify(`Message from ${connectionName(event.message.connection_id)}`)
      break
    case 'credential-offered':
      notify(`Credential offer from ${connectionName(event.exchange.connection_id)}`)
      break
    case 'open-id-offer-updated':
      break
    case 'open-id-request-updated':
      break
    case 'credential-received':
      notify(`New credential: ${event.credential.credential_type}`)
      break
    case 'proof-requested':
      notify(`Proof request from ${connectionName(event.exchange.connection_id)}`)
      break
    case 'problem-report':
      notify(`Problem from ${event.connection_id ? connectionName(event.connection_id) : 'a peer'}: ${event.body?.comment ?? event.body?.code ?? ''}`, true)
      break
    case 'error':
      notify(event.error, true)
      break
  }
  refreshSoon()
})

// ---- Start: open from the keychain if the wallet is there, else show the lock screen

;(async () => {
  showTab('connections')
  const status = await showLock()
  if (status.open) return enter(status)
  if (status.exists) {
    try {
      await enter(await invoke('open_wallet', { passphrase: null }))
    } catch (e) {
      // Passphrase-only wallet, or a keychain without its key: ask
      $('lock-intro').textContent = String(e).includes('has no passphrase') ? String(e) : 'Enter the wallet passphrase.'
      $('lock-passphrase').placeholder = 'Passphrase'
      $('lock-passphrase').focus()
    }
  }
})()
