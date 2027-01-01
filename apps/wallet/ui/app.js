// Open Wallet window. Everything a peer sends (labels, messages, claims) is inserted as text, never as HTML.
// Messages with Markdown too: see markdown.js.
'use strict'

const { invoke } = window.__TAURI__.core
const { listen } = window.__TAURI__.event
const dialog = window.__TAURI__.dialog

const $ = (id) => document.getElementById(id)

/** Bytes to a command. Android's web view can't pass them on as they are: they would go as a list of numbers in JSON. */
async function invokeBytes(command, bytes, options) {
  if (!/Android/.test(navigator.userAgent)) return invoke(command, bytes, options)
  const url = await new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => resolve(reader.result)
    reader.onerror = () => reject(reader.error)
    reader.readAsDataURL(new Blob([bytes]))
  })
  return invoke(command, { base64: url.slice(url.indexOf(',') + 1) }, options)
}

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
const formatName = { mso_mdoc: 'ISO mdoc', 'sd-jwt-vc': 'SD-JWT VC', 'json-ld': 'W3C JSON-LD', 'sd-vc': 'W3C selective disclosure', 'sd-vp': 'W3C selective disclosure', dcql: 'DCQL', 'presentation-exchange': 'Presentation Exchange' }

function scalarClaims(object, format) {
  const dl = el('dl', { cls: 'claims' })
  const add = (key, value) => dl.append(el('dt', { text: key }), el('dd', {}, claimValue(value)))
  for (const [key, value] of Object.entries(object ?? {})) {
    if (key.startsWith('_') || key === 'cnf' || key === 'status') continue
    // An mdoc's claims are grouped by namespace: list each namespace's data elements
    if (format === 'mso_mdoc' && value !== null && typeof value === 'object' && !Array.isArray(value)) {
      dl.append(el('dt', { cls: 'namespace', text: key }))
      for (const [element, v] of Object.entries(value)) add(element, v)
      continue
    }
    add(key, value)
  }
  return dl
}

// ---- Images in claims: a portrait as a data: URI (JSON-LD, SD-JWT) or as bytes (an mdoc's, base64url here)

const IMAGE_TYPES = ['image/jpeg', 'image/png', 'image/webp', 'image/gif']
const MAX_IMAGE_CHARS = 4_000_000

/** A raster image in a claim value, as a data: URI, or null. SVG is never shown: it can carry script. */
function imageUri(value) {
  if (typeof value !== 'string' || value.length < 64 || value.length > MAX_IMAGE_CHARS) return null
  const uri = /^data:(image\/[a-z]+);base64,([A-Za-z0-9+/]+={0,2})$/.exec(value)
  if (uri) return IMAGE_TYPES.includes(uri[1]) && sniffImage(uri[2]) === uri[1] ? value : null
  if (!/^[A-Za-z0-9_-]+={0,2}$/.test(value)) return null
  const base64 = value.replaceAll('-', '+').replaceAll('_', '/').replace(/=+$/, '')
  const type = sniffImage(base64)
  return type ? `data:${type};base64,${base64}${'='.repeat((4 - (base64.length % 4)) % 4)}` : null
}

/** The image type the first bytes of base64 data say, or null. */
function sniffImage(base64) {
  let head
  try {
    head = atob(base64.slice(0, 16))
  } catch {
    return null
  }
  const bytes = Array.from(head, (c) => c.charCodeAt(0))
  const starts = (...b) => b.every((x, i) => bytes[i] === x)
  if (starts(0xff, 0xd8, 0xff)) return 'image/jpeg'
  if (starts(0x89, 0x50, 0x4e, 0x47)) return 'image/png'
  if (starts(0x47, 0x49, 0x46, 0x38)) return 'image/gif'
  if (starts(0x52, 0x49, 0x46, 0x46) && head.slice(8, 12) === 'WEBP') return 'image/webp'
  return null
}

/** A claim's value as a node: a picture for an image, else text (objects as JSON). */
function claimValue(value) {
  const uri = imageUri(value)
  if (uri) {
    const img = el('img', { cls: 'claim-image', attrs: { src: uri, alt: 'Image from the credential' } })
    img.addEventListener('click', () => showImage(uri))
    return img
  }
  // A list: one line per item (driving_privileges, say)
  if (Array.isArray(value)) return el('div', { cls: 'claim-list' }, ...value.map((v) => el('div', {}, claimValue(v))))
  // An object: its entries on one line, "key: value · key: value"
  if (value !== null && typeof value === 'object') {
    const line = el('span')
    Object.entries(value).forEach(([k, v], i) => {
      if (i) line.append(' · ')
      line.append(el('span', { cls: 'muted', text: `${k}: ` }), claimValue(v))
    })
    return line
  }
  return document.createTextNode(String(value))
}

function showImage(uri) {
  $('detail-title').textContent = 'Image'
  $('detail-body').replaceChildren(el('img', { cls: 'detail-image', attrs: { src: uri, alt: 'Image from the credential' } }))
  $('detail').showModal()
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
  await takeLinks()
  // Revocation: check the credentials that have a status, in the background
  invoke('check_credential_statuses').then(refreshCredentials, () => {})
  // Credentials that issuers give later: ask for those that are due, now and while the wallet is open
  const collect = () => invoke('collect_openid_offers').catch(() => {})
  collect()
  clearInterval(state.collecting)
  state.collecting = setInterval(collect, 30_000)
  // Trust registries: ask about the issuers again, in the background
  invoke('check_credential_issuers').then(refreshCredentials, () => {})
}

// ---- Tabs

function showTab(name) {
  for (const t of document.querySelectorAll('.tab')) t.classList.toggle('active', t.dataset.tab === name)
  for (const p of document.querySelectorAll('.tab-page')) p.hidden = p.id !== `tab-${name}`
}
for (const t of document.querySelectorAll('.tab')) t.addEventListener('click', () => showTab(t.dataset.tab))

async function refreshAll() {
  await Promise.all([refreshConnections(), refreshInbox(), refreshAgents(), refreshCredentials(), refreshEnrollments(), refreshSignoffs(), refreshSettings()])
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
    // What the person wrote themselves stays as they wrote it
    ...messages.map((m) => el('li', { cls: m.sent ? 'mine' : '' }, m.sent ? el('div', { cls: 'text', text: m.content }) : markdown(m.content), el('span', { cls: 'when', text: when(m.created_time) }))),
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

// Whether a link has one of these schemes, or an https link's parameters pass `test` (as the wallet itself decides)
function linkIs(text, schemes, test) {
  try {
    const url = new URL(text.trim())
    return schemes.includes(url.protocol.slice(0, -1)) || test((name) => url.searchParams.has(name))
  } catch {
    return false
  }
}
const isOfferLink = (text) => linkIs(text, ['openid-credential-offer', 'haip-vci'], (has) => has('credential_offer') || has('credential_offer_uri'))
const isRequestLink = (text) =>
  linkIs(text, ['openid4vp', 'haip-vp', 'eudi-openid4vp', 'mdoc-openid4vp'], (has) => has('client_id') && (has('request_uri') || has('request') || has('dcql_query')))

// A credential offer, a presentation request, or the issuer's answer to a sign-in: whatever the link is
async function openOfferLink(link) {
  const opened = await invoke('open_link', { link })
  if (opened.kind === 'enrollment') return startEnrollment(opened.invitation, opened.ca)
  if (opened.kind === 'signoff') {
    showTab('certificates')
    notify('Connected. Waiting for the request…')
    return refreshSignoffs()
  }
  if (opened.kind === 'signed-in') notify('Signed in. Credential received')
  if (opened.kind === 'connected') notify(`${opened.connection.label || 'Connected'}. Waiting for the service…`)
  showTab('inbox')
  await refreshInbox()
}

// Links from the OS (a clicked openid-credential-offer:// or openid4vp:// link) wait until the wallet is open
async function takeLinks() {
  if (!state.status?.open) return
  for (const link of await invoke('take_links')) {
    try {
      await openOfferLink(link)
    } catch (e) {
      notify(String(e), true)
    }
  }
}
listen('links-waiting', () => takeLinks())

listen('sign-in-finished', ({ payload }) => {
  if (payload.ok) notify(`Signed in. ${openidOutcome(payload.offer)}`)
  else notify(`Sign-in: ${payload.error}`, true)
  refreshSoon()
})

// ---- QR codes: camera frames (or an image) go to the wallet, which reads the code

let scanStream = null
let scanTimer = null
async function scanned(text) {
  stopScan()
  $('scan-panel').hidden = true
  try {
    await openOfferLink(text)
  } catch (e) {
    notify(String(e), true)
  }
}
function stopScan() {
  clearInterval(scanTimer)
  scanTimer = null
  for (const track of scanStream?.getTracks() ?? []) track.stop()
  scanStream = null
  $('scan-video').srcObject = null
}
async function startScan() {
  $('scan-panel').hidden = false
  $('link-form').hidden = true
  $('scan-status').textContent = 'Starting the camera…'
  $('scan-video').hidden = false
  try {
    scanStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment', width: { ideal: 1920 }, height: { ideal: 1080 } }, audio: false })
  } catch (e) {
    $('scan-status').textContent = `No camera (${e.message ?? e}). Choose an image of the QR code instead.`
    $('scan-video').hidden = true
    return
  }
  const video = $('scan-video')
  video.srcObject = scanStream
  $('scan-status').textContent = 'Looking for a QR code…'
  const canvas = document.createElement('canvas')
  const context = canvas.getContext('2d', { willReadFrequently: true })
  let busy = false
  scanTimer = setInterval(async () => {
    if (busy || !video.videoWidth) return
    busy = true
    try {
      // The invitations of DIDComm services make dense codes (100 modules and more across): keep the pixels
      const scale = Math.min(1, 1920 / video.videoWidth)
      const width = Math.round(video.videoWidth * scale)
      const height = Math.round(video.videoHeight * scale)
      canvas.width = width
      canvas.height = height
      context.drawImage(video, 0, 0, width, height)
      const rgba = context.getImageData(0, 0, width, height).data
      const luma = new Uint8Array(width * height)
      for (let i = 0; i < luma.length; i++) luma[i] = (rgba[4 * i] * 77 + rgba[4 * i + 1] * 150 + rgba[4 * i + 2] * 29) >> 8
      const text = await invokeBytes('scan_frame', luma, { headers: { width: String(width), height: String(height) } })
      if (text && scanTimer) await scanned(text)
    } catch (e) {
      $('scan-status').textContent = String(e)
    } finally {
      busy = false
    }
  }, 300)
}
async function scanImageBytes(bytes) {
  const text = await invokeBytes('scan_image', bytes)
  if (!text) throw 'No QR code found in the image'
  await scanned(text)
}
$('show-scan').addEventListener('click', () => (scanStream ? (stopScan(), ($('scan-panel').hidden = true)) : startScan()))
$('scan-stop').addEventListener('click', () => {
  stopScan()
  $('scan-panel').hidden = true
})
$('scan-image').addEventListener('click', () => {
  const input = el('input', { attrs: { type: 'file', accept: 'image/png,image/jpeg' } })
  input.addEventListener('change', async () => {
    const file = input.files?.[0]
    if (!file) return
    try {
      await scanImageBytes(new Uint8Array(await file.arrayBuffer()))
    } catch (e) {
      notify(String(e), true)
    }
  })
  input.click()
})
// A QR code image pasted into the link box
$('link-input').addEventListener('paste', async (e) => {
  const file = [...(e.clipboardData?.files ?? [])].find((f) => f.type.startsWith('image/'))
  if (!file) return
  e.preventDefault()
  try {
    await scanImageBytes(new Uint8Array(await file.arrayBuffer()))
    $('link-form').hidden = true
  } catch (err) {
    notify(String(err), true)
  }
})

$('show-link').addEventListener('click', () => {
  stopScan()
  $('scan-panel').hidden = true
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
  if (isOfferLink(invitation) || isRequestLink(invitation) || isEnrollmentInvitation(invitation) || isSignoffInvitation(invitation) || isCredentialInvitation(invitation)) {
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
  if (exchange.format === 'sd-vc') return sdOfferCard(exchange)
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

const openidOutcome = (offer) =>
  offer.state === 'waiting' ? 'The issuer gives the credential later: the wallet asks for it now and then' : 'Credential received'

const openidOfferTitle = (offer) => offer.credentials.map((c) => c.name || c.vct || c.configuration_id).join(', ')
const openidOfferFrom = (offer) => (offer.issuer_name ? `${offer.issuer_name} (${hostOf(offer.credential_issuer)})` : hostOf(offer.credential_issuer))

// An accepted offer whose issuer gives (some of) its credentials later
function openidWaitingCard(offer) {
  const came = offer.credential_ids.length
  return el(
    'li',
    { cls: 'card' },
    el('span', { cls: 'kind', text: 'Waiting for the issuer · OpenID4VCI' }),
    el('div', { cls: 'title', text: openidOfferTitle(offer) }),
    el('div', { cls: 'muted small', text: `From ${openidOfferFrom(offer)} · ${when(offer.created_at)}` }),
    el('div', { cls: 'small', text: `The issuer gives ${came ? 'the rest' : 'this'} later. While the wallet is open it asks again by itself, next ${when(offer.check_at)}.` }),
    came ? el('div', { cls: 'small', text: `${came} of ${offer.credentials.length} received` }) : null,
    offer.error ? el('div', { cls: 'warn', text: offer.error }) : null,
    el(
      'div',
      { cls: 'actions' },
      button('Stop waiting', async () => {
        if (!confirm('Stop waiting? What the issuer has not given yet will not come.')) return
        await invoke('decline_openid_offer', { id: offer.id })
        await refreshInbox()
      }, 'danger'),
      button('Ask now', async () => {
        const now = await invoke('collect_openid_offer', { id: offer.id })
        notify(now.error || (now.state === 'waiting' ? 'Not ready yet' : 'Credential received'), !!now.error)
        await refreshInbox()
      }, 'primary'),
    ),
  )
}

function openidOfferCard(offer) {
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
    el('div', { cls: 'title', text: openidOfferTitle(offer) }),
    el('div', { cls: 'muted small', text: `From ${openidOfferFrom(offer)} · ${when(offer.created_at)}` }),
    offer.sign_in ? el('div', { cls: 'small', text: 'The issuer asks you to sign in with it first. Its sign-in page opens in your browser.' }) : null,
    offer.error ? el('div', { cls: 'warn', text: offer.error }) : null,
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
      takeable && offer.sign_in
        ? button('Sign in…', async () => {
            await invoke('sign_in_openid_offer', { id: offer.id })
            notify('Continue in your browser. The wallet fetches the credential when you are signed in.')
          }, 'primary')
        : takeable
        ? button('Accept', async () => {
            const txCode = code ? code.value.trim() : null
            if (code && !txCode) {
              code.focus()
              throw 'Type the code the issuer sent you'
            }
            notify(openidOutcome(await invoke('accept_openid_offer', { id: offer.id, txCode })))
            await refreshInbox()
          }, 'primary')
        : null,
    ),
  )
}

async function openidRequestCard(request) {
  const cert = request.certificate
  const who = cert ? request.verifier : request.signed ? shortDid(request.verifier) : request.verifier
  const card = el(
    'li',
    { cls: 'card' },
    el('span', { cls: 'kind', text: 'Presentation request · OpenID4VP' }),
    el('div', { cls: 'title', text: request.verifier_name ? `${request.verifier_name} asks for a proof` : 'A verifier asks for a proof' }),
    el('div', { cls: 'muted small', text: `${request.signed ? 'Signed by' : 'Unsigned; answers go to'} ${who} · ${when(request.created_at)}` }),
    cert ? el('div', { cls: 'small', text: `Certificate ${cert.subject}, issued under ${cert.trusted_via}, which you trust` }) : null,
    request.verifier_name ? el('div', { cls: 'muted small', text: `"${request.verifier_name}" is the name the verifier gives itself.` }) : null,
  )
  // Shown whether or not we can answer: it is what the request is about
  const transactions = request.transactions ?? []
  for (const { title, details } of transactions) {
    const dl = el('dl', { cls: 'claims' })
    for (const [label, value] of details) dl.append(el('dt', { text: label }), el('dd', { text: value }))
    card.append(el('div', { cls: 'transaction' }, el('div', { cls: 'title', text: `You are asked to agree to: ${title}` }), dl))
  }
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
        dl.append(el('dt', { text: pathText(path) }), el('dd', {}, claimValue(value)))
      }
      card.append(el('div', { cls: 'small muted', text: `${query}: ${shared.credential_type} from ${shortDid(shared.issuer)}` }), dl)
      const agreed = (shared.agrees_to ?? []).map((place) => transactions[place].title)
      if (agreed.length) card.append(el('div', { cls: 'small', text: `Used to agree to: ${agreed.join(', ')}` }))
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
        ? button(transactions.length ? 'Agree and share' : 'Share', async () => {
            const sent = await invoke('present_openid_request', { id: request.id, chosen: shownCredentials(preview) })
            notify(sent.redirect_uri ? `Presentation sent. The verifier continues at ${sent.redirect_uri}` : transactions.length ? 'You agreed, and the presentation is sent' : 'Presentation sent')
            await refreshInbox()
          }, 'primary')
        : null,
    ),
  )
  return card
}

const pathText = (path) => path.map((p) => (typeof p === 'number' ? `[${p}]` : p === null ? '[*]' : p)).join('.').replaceAll('.[', '[')

/// The credentials on a card, by query: what the person agrees to share, even if the wallet would pick others by now.
const shownCredentials = (preview) => Object.fromEntries(Object.entries(preview).map(([query, shared]) => [query, shared.credential_id]))

async function proofCard(exchange, canAnswer) {
  if (exchange.format === 'sd-vp') return sdRequestCard(exchange)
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
        dl.append(el('dt', { text: pathText(path) }), el('dd', {}, claimValue(value)))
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
            await invoke('present_proof', { id: exchange.id, chosen: shownCredentials(preview) })
            notify('Presentation sent')
            await refreshInbox()
          }, 'primary')
        : null,
    ),
  )
  return card
}

// ---- Selective disclosure (utopia/sd-…@v1). Every field is shown with its value: none is left out

const didHost = (did) => (did?.startsWith('did:web:') ? did.slice(8).split(':')[0].replace(/%3a/i, ':') : shortDid(did))
/** 'https://host/credentials/CitizenCard/v1' or 'CitizenCardCredential' as 'Citizen Card' */
const credentialName = (type) => {
  const name = /\/credentials\/([^/]+)\/v\d+$/.exec(type)?.[1] ?? String(type).replace(/Credential$/, '')
  return name.replace(/([a-z0-9])([A-Z])/g, '$1 $2')
}
const alwaysNames = { issuer: 'Issuer', validFrom: 'Valid from', validUntil: 'Valid until', credentialStatus: 'Status entry', 'credentialSubject.id': 'Your holder ID (the same wherever you show it)' }

function fieldList(entries, cls = '') {
  return el('dl', { cls: `claims ${cls}` }, ...entries.flatMap(([name, value]) => [el('dt', { text: name }), el('dd', {}, claimValue(value))]))
}

function sdOfferCard(exchange) {
  const { credential, domain } = exchange.offer
  return el(
    'li',
    { cls: 'card wide' },
    el('span', { cls: 'kind', text: `Credential offer · ${formatName[exchange.format]}` }),
    el('div', { cls: 'title', text: `${domain} offers you a ${credentialName(credential.type.at(-1))}` }),
    el('div', { cls: 'muted small', text: `${connectionName(exchange.connection_id)} · ${when(exchange.created_at)}` }),
    exchange.comment ? el('div', { text: exchange.comment }) : null,
    fieldList(Object.entries(credential.credentialSubject)),
    fieldList([['Issuer', didHost(credential.issuer)], ['Valid from', credential.validFrom], ['Valid until', credential.validUntil]], 'muted'),
    el('div', { cls: 'muted small', text: "The wallet checks the issuer's signature when the credential arrives, and refuses it if it differs from what you see here." }),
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
        await refreshInbox()
      }, 'primary'),
    ),
  )
}

async function sdRequestCard(exchange) {
  const { query, domain } = exchange.request
  const agreeing = query[0]?.accept === true
  const approval = approvalOf(exchange.connection_id)
  let preview = null
  let problem = null
  try {
    preview = await invoke('proof_preview', { id: exchange.id, chosen: null })
  } catch (e) {
    problem = String(e)
  }
  const answers = preview ? Object.entries(preview).sort(([a], [b]) => (a < b ? -1 : 1)).map(([, shared]) => shared) : []
  const fieldName = (pointer) => pointer.replace('/credentialSubject/', '').replaceAll('/', '.')
  const sections = query.map((item, i) => {
    const shared = answers[i]
    return el(
      'section',
      { cls: 'asked' },
      el('div', { cls: 'reason', text: item.reason }),
      el('div', { cls: 'small', text: agreeing ? (shared ? `The terms, signed by ${didHost(shared.issuer)}:` : 'The terms are not here.') : shared ? `From your ${credentialName(shared.credential_type)}, issued by ${didHost(shared.issuer)}:` : `Asks for your ${credentialName(item.type)}: ${item.reveal.map(fieldName).join(', ') || 'only that you have one'}` }),
      shared ? fieldList(shared.disclosed.map(([path, value]) => [pathText(path.slice(1)), value])) : null,
      shared?.missing?.length ? el('div', { cls: 'small', text: `Asked for, but not in it: ${shared.missing.map(fieldName).join(', ')}` }) : null,
      shared ? el('div', { cls: 'muted small', text: agreeing ? 'Sent along with your signature:' : 'Shown whenever you show this credential:' }) : null,
      shared ? fieldList(shared.always.map(([path, value]) => [alwaysNames[pathText(path)] ?? pathText(path), value]), 'muted small') : null,
    )
  })
  return el(
    'li',
    { cls: 'card wide' },
    el('span', { cls: 'kind', text: agreeing ? 'Terms to agree to' : `Proof request · ${formatName[exchange.format]}` }),
    el('div', { cls: 'title', text: agreeing ? `${domain} asks you to agree to its terms` : `${domain} asks to see ${query.length > 1 ? 'credentials' : 'a credential'}` }),
    el('div', { cls: 'muted small', text: `${approval ? `${approval.agent_name} asked for this` : connectionName(exchange.connection_id)} · ${when(exchange.created_at)}` }),
    el('div', { cls: 'muted small', text: approval ? `The wallet checked that this is ${approval.site}. Your agent can't see or change what you answer.` : `"${domain}" is the name this service gives itself. Your answer is good only there.` }),
    exchange.comment ? el('div', { text: exchange.comment }) : null,
    ...sections,
    problem ? el('div', { cls: 'warn', text: `You can't answer this: ${problem}` }) : null,
    el(
      'div',
      { cls: 'actions' },
      button('Request', () => showDetail('Proof request', exchange.request)),
      button('Decline', async () => {
        await invoke('decline_proof', { id: exchange.id })
        notify(agreeing ? 'Declined. You agreed to nothing' : 'Declined. Nothing was shown')
        await refreshInbox()
      }, 'danger'),
      preview
        ? button(agreeing ? 'I agree' : 'Approve', async () => {
            await invoke('present_proof', { id: exchange.id, chosen: shownCredentials(preview) })
            await refreshInbox()
          }, 'primary')
        : null,
    ),
  )
}

async function refreshInbox() {
  const [offers, proofs, openid, vp, asked] = await Promise.all([
    invoke('credential_exchanges'),
    invoke('proof_exchanges'),
    invoke('openid_offers'),
    invoke('openid_requests'),
    invoke('agents'),
  ])
  state.agents = asked
  const waiting = [
    ...asked.agents.filter((a) => !a.allowed).map((a) => ({ kind: 'agent', at: a.created_at, x: a })),
    ...asked.questions.map((q) => ({ kind: 'site', at: q.created_at, x: q })),
    ...offers.filter((o) => o.state === 'offer-received').map((o) => ({ kind: 'offer', at: o.created_at, x: o })),
    ...openid.filter((o) => o.state === 'offer-received').map((o) => ({ kind: 'openid', at: o.created_at, x: o })),
    ...vp.filter((r) => r.state === 'request-received').map((r) => ({ kind: 'vp', at: r.created_at, x: r })),
    ...proofs.filter((p) => p.state === 'request-received').map((p) => ({ kind: 'proof', at: p.created_at, x: p })),
  ].sort((a, b) => b.at - a.at)
  const cards = await Promise.all(waiting.map((w) => (w.kind === 'agent' ? agentCard(w.x) : w.kind === 'site' ? siteCard(w.x) : w.kind === 'offer' ? offerCard(w.x) : w.kind === 'openid' ? openidOfferCard(w.x) : w.kind === 'vp' ? openidRequestCard(w.x) : proofCard(w.x))))
  // Offers that wait for the issuer come last, and aren't counted: they ask nothing of the user
  const later = openid.filter((o) => o.state === 'waiting').sort((a, b) => b.created_at - a.created_at)
  $('inbox-list').replaceChildren(...cards, ...later.map(openidWaitingCard))
  $('inbox-empty').hidden = waiting.length + later.length > 0
  $('inbox-count').hidden = waiting.length === 0
  $('inbox-count').textContent = String(waiting.length)

  const history = [
    ...offers.filter((o) => o.state !== 'offer-received').map((o) => ({ at: o.created_at, text: `Credential · ${formatName[o.format]} · ${o.state}`, x: o })),
    ...proofs.filter((p) => p.state !== 'request-received').map((p) => ({ at: p.created_at, text: `Proof · ${formatName[p.format]} · ${p.state}`, x: p })),
    ...openid
      .filter((o) => o.state !== 'offer-received' && o.state !== 'waiting')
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

// ---- Agents that act for the person

// Who asks on a connection that an agent's request opened: the wallet checked that the site signed the invitation
const approvalOf = (connectionId) => (state.agents?.approvals ?? []).find((a) => a.site_connection_id === connectionId)

function agentCard(a) {
  return el(
    'li',
    { cls: 'card wide' },
    el('span', { cls: 'kind', text: 'Agent' }),
    el('div', { cls: 'title', text: `Let "${a.name}" act for you?` }),
    el('div', { cls: 'muted small', text: `That is the name it gives itself. Only say yes if you just asked to connect it · ${when(a.created_at)}` }),
    el('div', { text: 'It will ask you before it deals with a site for the first time. It can\'t agree to terms or show your credentials: each site asks you for that itself, here.' }),
    el(
      'div',
      { cls: 'actions' },
      button('No', async () => {
        await invoke('answer_agent', { connectionId: a.connection_id, allowed: false })
        await refreshAll()
      }, 'danger'),
      button('Let it act for me', async () => {
        await invoke('answer_agent', { connectionId: a.connection_id, allowed: true })
        await refreshAll()
      }, 'primary'),
    ),
  )
}

function siteCard(q) {
  const name = state.agents.agents.find((a) => a.connection_id === q.connection_id)?.name ?? 'Your agent'
  const answer = async (allowed) => {
    await invoke('answer_site', { id: q.id, allowed })
    await refreshAll()
  }
  return el(
    'li',
    { cls: 'card wide' },
    el('span', { cls: 'kind', text: `Agent · ${name}` }),
    el('div', { cls: 'title', text: `May ${name} deal with ${q.site} for you?` }),
    el('div', { text: `It can then sign in there as your agent and send things, whenever you ask it to. You can take this back under Agents.` }),
    el('div', { cls: 'muted small', text: when(q.created_at) }),
    el('div', { cls: 'actions' }, button('No', () => answer(false), 'danger'), button(`Allow ${q.site}`, () => answer(true), 'primary')),
  )
}

async function refreshAgents() {
  state.agents = await invoke('agents')
  const allowed = state.agents.agents.filter((a) => a.allowed)
  $('agent-list').replaceChildren(
    ...allowed.map((a) =>
      el(
        'li',
        { cls: 'card wide' },
        el('span', { cls: 'kind', text: 'Agent' }),
        el('div', { cls: 'title', text: a.name }),
        el('div', { cls: 'muted small mono', text: shortDid(a.agent) }),
        el('div', { cls: 'small', text: a.sites.length ? 'May deal with:' : 'May not deal with any site yet: it asks you first' }),
        ...a.sites.map((site) =>
          el(
            'div',
            { cls: 'row' },
            el('span', { text: site }),
            button('Remove', async () => {
              await invoke('remove_agent_site', { connectionId: a.connection_id, site })
              await refreshAgents()
            }),
          ),
        ),
        el(
          'div',
          { cls: 'actions' },
          button('Disconnect', async () => {
            if (!confirm(`${a.name} may not act for you any more?`)) return
            await invoke('disconnect_agent', { connectionId: a.connection_id })
            await refreshAgents()
          }, 'danger'),
        ),
      ),
    ),
  )
  $('agents-empty').hidden = allowed.length > 0
}

// What the issuer's status list said at the last check
function statusLine(c) {
  if (!c.has_status) return null
  const s = c.status
  const checked = s ? ` · checked ${when(s.checked_at)}` : ''
  const known = s?.status
  const text = !s
    ? 'Status not checked yet'
    : known === 'revoked'
      ? 'Revoked by its issuer: it is not offered to verifiers'
      : known === 'suspended'
        ? 'Suspended by its issuer: it is not offered to verifiers'
        : known === 'valid'
          ? 'Valid (not revoked)'
          : known?.other
            ? `Status ${known.other.value}${known.other.message ? `: ${known.other.message}` : ''}`
            : 'Status unknown'
  const bad = known === 'revoked' || known === 'suspended'
  return el(
    'div',
    {},
    el('div', { cls: bad ? 'warn' : 'small', text: `${text}${checked}` }),
    s?.error ? el('div', { cls: 'muted small', text: `The last check failed: ${s.error}` }) : null,
  )
}

// What trust registries said about an issuer
function issuerTrustLine(t) {
  if (!t) return null
  const by = t.authority_id ?? ''
  const text = {
    authorized: `Issuer authorized by ${by} to ${t.action} ${t.resource}`,
    'not-authorized': 'Issuer not authorized by your trust registries',
    'untrusted-framework': `Issuer governed by a framework you don't trust (${by})`,
    unavailable: 'Issuer not checked: the trust registry could not be asked',
  }[t.state] ?? t.state
  return el(
    'div',
    {},
    el('div', { cls: t.state === 'not-authorized' ? 'warn' : 'small', text: `${text} · checked ${when(t.checked_at)}` }),
    t.message && t.state !== 'authorized' ? el('div', { cls: 'muted small', text: t.message }) : null,
  )
}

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
          c.format === 'sd-vc' ? fieldList(Object.entries(c.claims)) : scalarClaims(c.claims, c.format),
          el('div', { cls: 'muted small', text: `Received ${when(c.received_at)}` }),
          c.copies > 1
            ? el('div', { cls: 'muted small', text: `${c.copies} copies, so that verifiers can't tell by it that they saw the same person · ${c.unused_copies} not shown yet` })
            : null,
          c.key_lost ? el('div', { cls: 'warn', text: 'Its key is not on this device, so it can\'t be used: get it from its issuer again' }) : null,
          statusLine(c),
          issuerTrustLine(c.issuer_trust),
          el(
            'div',
            { cls: 'actions' },
            button('As issued', async () => showDetail(c.credential_type, await invoke('credential_detail', { id: c.id }))),
            c.has_status
              ? button('Check status', async () => {
                  await invoke('check_credential_status', { id: c.id })
                  await refreshCredentials()
                })
              : null,
            c.format === 'sd-vc' && c.claims.withdraw_at && didHost(c.issuer) === hostOf(c.claims.withdraw_at)
              ? button('Take back', async () => {
                  if (!confirm(`Take back your agreement to these terms? ${didHost(c.issuer)} is told.`)) return
                  await invoke('withdraw_agreement', { id: c.id })
                  notify(`${didHost(c.issuer)} took back your agreement`)
                  await refreshCredentials()
                }, 'danger')
              : null,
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

// ---- Signing certificates (CAWG Certificate Enrollment)

// The goal code of an out-of-band invitation link, if it is one
function invitationGoal(text) {
  try {
    const encoded = new URL(text.trim()).searchParams.get('_oob') ?? new URL(text.trim()).searchParams.get('oob')
    if (!encoded) return null
    const json = JSON.parse(atob(encoded.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(encoded.length / 4) * 4, '=')))
    return json?.body?.goal_code ?? null
  } catch {
    return null
  }
}

// An out-of-band invitation whose goal code is a CA's certificate enrollment
const isEnrollmentInvitation = (text) => invitationGoal(text) === 'cawg.cert-enroll'
// A requester's CAWG sign-off or delegation invitation
const isSignoffInvitation = (text) => ['cawg.signoff', 'cawg.delegate'].includes(invitationGoal(text))

// A service's invitation to receive a credential, or to show one
const isCredentialInvitation = (text) => ['issue-vc', 'request-proof', 'utopia.agent'].includes(invitationGoal(text))

function startEnrollment(invitation, ca) {
  showTab('certificates')
  $('enroll-invitation').value = invitation
  notify(`Certificate enrollment${ca ? ` with ${ca}` : ''}: choose what the certificate shows`)
  return findOffers()
}

// What the CA of the form offers, and which of its offers the person chose (null: a certificate for an email address)
const enrolling = { url: '', found: null, chosen: null }

function forgetOffers() {
  Object.assign(enrolling, { url: '', found: null, chosen: null })
  drawOffers()
}

async function findOffers() {
  const url = $('enroll-invitation').value.trim()
  forgetOffers()
  if (!url) return
  let found
  try {
    found = await invoke('ca_offers', { url })
  } catch (err) {
    found = { offers: [], unsupported: [], error: String(err) }
  }
  if ($('enroll-invitation').value.trim() !== url) return
  Object.assign(enrolling, { url, found })
  drawOffers()
}

function drawOffers() {
  const { found, chosen } = enrolling
  $('enroll-email-field').hidden = chosen !== null
  if (!found) return $('enroll-choice').replaceChildren()
  const choice = (offer, text) => {
    const input = el('input', { attrs: { type: 'radio', name: 'enroll-offer' } })
    input.checked = offer === chosen
    input.addEventListener('change', () => {
      enrolling.chosen = offer
      drawOffers()
    })
    return el('label', { cls: 'choice' }, input, el('span', { text }))
  }
  if (!found.offers.length) {
    return $('enroll-choice').replaceChildren(el('div', { cls: 'muted small', text: found.error ? `Couldn't read what the CA offers: ${found.error}` : `${found.ca_host} offers nothing else than a certificate for your email address.` }))
  }
  $('enroll-choice').replaceChildren(el('div', {},
    el('div', { cls: 'muted small', text: `What the certificate from ${found.ca_host} shows:` }),
    choice(null, 'Your email address'),
    ...found.offers.map((o) => choice(o, `${o.title}${o.open ? '' : ' (not open now)'}`)),
    found.unsupported.length ? el('div', { cls: 'muted small', text: `This wallet can't take ${found.unsupported.length === 1 ? 'another offer' : `${found.unsupported.length} other offers`} of this CA.` }) : null,
    chosen && offerPanel(chosen),
  ))
}

// What an offer means for the person: the wallet's own reading, but for what is marked as the CA's words
function offerPanel(o) {
  const list = (title, lines) => [el('h4', { text: title }), el('ul', {}, ...lines.map((text) => el('li', { text })))]
  const page = (label, page) => button(label, () => invoke('open_offer_page', { id: o.id, page }))
  return el('div', { cls: 'offer' },
    o.test ? el('div', { cls: 'warn', text: 'A test: the certificate proves nothing about anyone.' }) : null,
    el('div', { text: `The CA says: “${o.summary}”` }),
    ...list('Public: in every file you sign, for anyone to read', o.public),
    ...list('Private: only the CA sees', o.private),
    el('h4', { text: 'Kept: what the CA says it keeps' }), el('div', { text: `“${o.kept.summary}”` }),
    ...list('Know that', o.notes),
    el('div', { cls: 'muted small', text: `The certificate lasts at most ${o.max_days} days. You see exactly what it says, and approve it, before you get it.` }),
    o.page ? el('div', { text: 'The CA checks your ID on its page first. That page then gives you an invitation.' }) : el('div', { text: 'The CA checks you first, in its own way. It then gives you an invitation.' }),
    el('div', { cls: 'actions' },
      page('What it keeps', 'records'), page('Its rules', 'practices'), page('Agreement', 'agreement'),
      o.page ? page('Go to the CA\'s page', 'page') : null),
  )
}

$('enroll-offers').addEventListener('click', async () => {
  if (!$('enroll-invitation').value.trim()) return notify('Give the CA invitation, or the CA\'s address', true)
  await findOffers()
})
$('enroll-invitation').addEventListener('input', () => {
  // Another invitation of the same CA keeps the choice
  const host = (text) => {
    try {
      return new URL(text).host
    } catch {
      return null
    }
  }
  if (enrolling.found && host($('enroll-invitation').value.trim()) !== host(enrolling.url)) forgetOffers()
})

$('enroll-form').addEventListener('submit', async (e) => {
  e.preventDefault()
  const invitation = $('enroll-invitation').value.trim()
  const email = $('enroll-email').value.trim()
  const offer = enrolling.chosen
  if (offer && !isEnrollmentInvitation(invitation)) return notify('Paste the invitation that the CA gives you after its checks', true)
  if (!invitation || !(offer || email)) return notify('Give the CA invitation and your email', true)
  try {
    if (offer) await invoke('enroll_with_offer', { invitation, offer: offer.id, sha256: offer.sha256 })
    else await invoke('enroll_certificate', { invitation, email, renews: null })
    $('enroll-invitation').value = ''
    forgetOffers()
    await refreshEnrollments()
  } catch (err) {
    notify(String(err), true)
  }
})

const enrollmentState = {
  requested: 'Waiting for the CA',
  'approve-ca': 'Is this your CA?',
  'code-needed': 'Enter the emailed code',
  'confirm-on-site': 'Confirm on the CA\'s site',
  'approve-certificate': 'Check your certificate',
  issued: 'Issued',
  failed: 'Failed',
}

// A field and a button that send a fresh CA invitation (renewal and revocation each need one)
function invitationAction(label, onInvitation, cls) {
  const input = el('input', { attrs: { placeholder: 'A new invitation from the CA' } })
  const form = el('div', { cls: 'row' }, input, button(label, async () => {
    const invitation = input.value.trim()
    if (!invitation) throw new Error('Paste a new invitation from the CA (each one works once)')
    await onInvitation(invitation)
    await refreshEnrollments()
  }, cls))
  form.hidden = true
  const toggle = button(`${label}…`, async () => {
    form.hidden = !form.hidden
    if (!form.hidden) input.focus()
  }, cls)
  return [toggle, form]
}

const certificateFields = (e) => [...e.preview.fields.map((f) => [f.name, f.value]), ['Key', e.key]]

// The certificate that the CA is ready to issue, with its agreement: nothing is approved without a yes to both
function certificateApproval(e) {
  const agreed = el('input', { attrs: { type: 'checkbox' } })
  const approve = button('Approve and get the certificate', async () => {
    await invoke('approve_certificate', { id: e.id, preview: e.preview.sha256 })
    await refreshEnrollments()
  }, 'primary')
  approve.disabled = true
  agreed.addEventListener('change', () => (approve.disabled = !agreed.checked))
  return [
    e.offer?.test ? el('div', { cls: 'warn', text: 'A test: the certificate proves nothing about anyone.' }) : null,
    el('div', { text: `${e.ca_host} will issue exactly this certificate. Everything in it is public, in every file you sign with it:` }),
    dl(certificateFields(e)),
    el('div', { text: `The agreement (version ${e.preview.agreement.version}):` }),
    el('pre', { cls: 'agreement', text: e.preview.agreement.text, attrs: { tabindex: '0' } }),
    el('label', { cls: 'check' }, agreed, el('span', { text: 'What the certificate says is right, and I accept the agreement' })),
    el('div', { cls: 'muted small', text: `Answer by ${when(e.preview.expires)}, and keep the wallet open until then.` }),
    el('div', { cls: 'actions' }, approve, button('Decline', async () => {
      await invoke('decline_enrollment', { id: e.id })
      await refreshEnrollments()
    })),
  ]
}

function enrollmentCard(e) {
  const c = e.certificate
  const parts = [
    el('span', { cls: 'kind', text: e.renews ? 'Renewal' : 'Signing certificate' }),
    el('div', { cls: 'row' }, el('span', { cls: 'title', text: e.name }), el('span', { cls: 'state', text: c?.revoked ? `Revoked (${c.revoked})` : enrollmentState[e.state] ?? e.state })),
    el('div', { cls: 'muted small', text: `${e.ca_host ? `${e.ca_host} (verified) · ` : ''}started ${when(e.created_at)}` }),
    el('div', { cls: 'muted small mono', text: e.key }),
  ]
  if (e.state === 'approve-ca') {
    parts.push(
      el('div', { text: `${e.ca_host} wants to issue this certificate. The wallet checked that it is really that site, not whether you should trust it.` }),
      el('div', { cls: 'fingerprint', text: e.fingerprint }),
      el('div', { cls: 'muted small', text: 'This is the fingerprint of your key. Compare it with the CA\'s page if it shows one.' }),
      el('div', { cls: 'actions' },
        button(`Continue with ${e.ca_host}`, async () => {
          await invoke('approve_enrollment_ca', { id: e.id })
          await refreshEnrollments()
        }, 'primary'),
        button('Stop', async () => {
          await invoke('decline_enrollment', { id: e.id })
          await refreshEnrollments()
        })),
    )
  }
  if (e.state === 'confirm-on-site') {
    parts.push(
      el('div', { text: 'The CA\'s page should show this fingerprint. If it matches, click "Yes, it matches" there:' }),
      el('div', { cls: 'fingerprint', text: e.fingerprint }),
      el('div', { cls: 'muted small', text: 'Keep the wallet open: the certificate arrives when you confirm.' }),
    )
  }
  if (e.state === 'approve-certificate') parts.push(...certificateApproval(e))
  if (e.state === 'code-needed') {
    const input = el('input', { attrs: { autocomplete: 'one-time-code', autocapitalize: 'characters', placeholder: '123456' } })
    const matches = el('input', { attrs: { type: 'checkbox' } })
    parts.push(
      el('div', { text: `A code was emailed to ${e.sent_to ?? e.email}. The email must name this CA and this fingerprint:` }),
      el('div', { cls: 'title', text: e.ca_host }),
      el('div', { cls: 'fingerprint', text: e.fingerprint }),
      el('label', { cls: 'check' }, matches, ' Both are the same in the email'),
      el('div', { cls: 'warn', text: 'If they differ, somebody is trying to get a certificate in your name. Don\'t enter the code.' }),
      e.retry ? el('div', { cls: 'warn', text: e.retry }) : null,
      el('div', { cls: 'row' }, input, button('Send code', async () => {
        await invoke('submit_enrollment_code', { id: e.id, code: input.value, matches: matches.checked })
        await refreshEnrollments()
      }, 'primary'), button('Stop', async () => {
        await invoke('decline_enrollment', { id: e.id })
        await refreshEnrollments()
      })),
    )
  }
  if (e.state === 'requested') parts.push(el('div', { cls: 'muted small', text: 'Keep the wallet open until the CA answers.' }))
  if (e.error) parts.push(el('div', { cls: 'warn', text: e.error }))
  if (c) {
    parts.push(
      el('dl', { cls: 'claims' },
        el('dt', { text: 'Serial' }), el('dd', { cls: 'mono', text: c.serial }),
        el('dt', { text: 'Expires' }), el('dd', { text: when(c.not_after) }),
        el('dt', { text: 'CA' }), el('dd', { text: c.trusted_via }),
        el('dt', { text: 'Checked by' }), el('dd', { text: e.method ?? '' }),
      ),
    )
    const actions = [button('Chain', async () => showDetail(`Certificate ${c.serial}`, c.chain_pem))]
    if (e.preview) {
      actions.unshift(
        button('What it says', async () => showDetail(e.name, certificateFields(e).map(([k, v]) => `${k}: ${v}`).join('\n'))),
        button('Agreement', async () => showDetail(`Agreement, version ${e.preview.agreement.version}`, e.preview.agreement.text)),
      )
    }
    const extra = []
    if (!c.revoked) {
      // One from an offer can't be renewed: the CA checks again, under the offer
      if (!e.offer) {
        const [renew, renewForm] = invitationAction('Renew', (invitation) => invoke('enroll_certificate', { invitation, email: e.email, renews: e.id }))
        actions.push(renew)
        extra.push(renewForm)
      }
      const [revoke, revokeForm] = invitationAction('Revoke', async (invitation) => {
        if (!confirm(`Revoke the certificate ${c.serial}? It can't be undone, and permissions you gave with it stop working.`)) return
        await invoke('revoke_certificate', { id: e.id, invitation, reason: 'keyCompromise' })
        notify('Certificate revoked')
      }, 'danger')
      actions.push(revoke)
      extra.push(revokeForm)
    }
    parts.push(el('div', { cls: 'actions' }, ...actions), ...extra)
  }
  return el('li', { cls: e.state === 'approve-certificate' ? 'card wide' : 'card' }, ...parts)
}

async function refreshEnrollments() {
  const list = await invoke('enrollments')
  list.sort((a, b) => b.created_at - a.created_at)
  $('enrollment-list').replaceChildren(...list.map(enrollmentCard))
  $('enrollments-empty').hidden = list.length > 0
}

// ---- CAWG Sign-off

$('signoff-form').addEventListener('submit', async (e) => {
  e.preventDefault()
  const link = $('signoff-invitation').value.trim()
  if (!link) return
  try {
    await openOfferLink(link)
    $('signoff-invitation').value = ''
  } catch (err) {
    notify(String(err), true)
  }
})

const signoffState = {
  connecting: 'Waiting for the request',
  'request-received': 'Waiting for you',
  approved: 'Approved',
  'signature-sent': 'Signed, waiting for the manifest',
  signed: 'Signed',
  unconfirmed: 'Signed, not confirmed',
  granted: 'Granted',
  accepted: 'Accepted',
  declined: 'Declined',
  failed: 'Failed',
}

const signoffKind = { direct: 'Sign-off', delegate: 'Delegation', accept: 'Delegation to you', delegated: 'Sign as an agent', identify: 'Say who you are', cosign: 'Consent' }

function dl(pairs) {
  const items = []
  for (const [k, v] of pairs) if (v !== undefined && v !== null && v !== '') items.push(el('dt', { text: k }), el('dd', { text: v }))
  return el('dl', { cls: 'claims' }, ...items)
}

function scopeText(scope) {
  return scope ? `${scope.production} · ${scope.domain} · ${(scope.uses ?? []).join(', ')}` : ''
}

/** Who asks: a host only when it is proven, since anyone can say that they are one. */
function requesterLine(s) {
  const claimed = s.request?.requester_did
  if (!s.request) return null
  if (s.requester?.state === 'verified') return el('div', { text: `Asked by ${s.requester.host} · verified` })
  return claimed ? el('div', { cls: 'muted small', text: `Asked by someone who said they are ${claimed} · not proven` }) : null
}

const agentKind = { 'cawg.ai_agent': 'AI agent', 'cawg.human': 'Person', 'cawg.organization': 'Organization' }
const roleName = (role) => role.replace(/^cawg\./, '').replace(/^./, (c) => c.toUpperCase())
const until = (text) => when(Date.parse(text) / 1000)

/** What the person chose for a permission, while they decide: kept when the list is drawn again. */
const grantChoices = new Map()

/** A request to let an agent sign: with what to answer, and whether files say who the person is. */
function permissionChoice(s) {
  const identities = s.identities ?? []
  if (!identities.length) return []
  const box = el('div', {})
  const draw = () => {
    const chosen = grantChoices.get(s.id) ?? { index: 0, attribution: identities[0].default }
    const identity = identities[chosen.index] ?? identities[0]
    const choose = (change) => {
      grantChoices.set(s.id, { ...chosen, ...change })
      draw()
    }
    const radio = (group, checked, text, change) => {
      const input = el('input', { attrs: { type: 'radio', name: `${group}-${s.id}` } })
      input.checked = checked
      input.addEventListener('change', () => choose(change))
      return el('label', { cls: 'choice' }, input, el('span', { text }))
    }
    const label = (i) => `${i.kind === 'card' ? 'Identity card' : 'Certificate'}: ${i.public.filter(([k]) => k !== 'Key').map(([, v]) => v).join(', ')}`
    const parts = []
    if (identities.length > 1) {
      parts.push(el('div', { cls: 'muted small', text: 'Show the service:' }), ...identities.map((i, index) => radio('with', i === identity, label(i), { index, attribution: i.default })))
    } else parts.push(el('div', { cls: 'muted small', text: `You show the service your ${label(identity).replace(/^./, (c) => c.toLowerCase())}` }))
    parts.push(
      el('div', { cls: 'muted small', text: 'Files the agent signs:' }),
      radio('say', chosen.attribution === 'public', `Say who I am. Anyone can read: ${identity.public.map(([k, v]) => `${k}: ${v}`).join(' · ')}`, { attribution: 'public' }),
      radio('say', chosen.attribution === 'pseudonymous', `Don't say who I am. They name a key made for this permission alone: ${s.fresh_key}`, { attribution: 'pseudonymous' }),
      el('div', { cls: 'muted small', text: `Either way, ${s.requester?.host ?? 'the service'} learns who you are, and anyone can see that files under this permission belong together. ${chosen.attribution === 'public' ? 'Files under your other public permissions can be linked too. ' : ''}You can revoke it later: that stops new signatures, but takes nothing back.` }),
    )
    const give = button('Let it sign', async () => {
      await invoke('approve_grant', { id: s.id, evidence: { kind: identity.kind, id: identity.id }, attribution: chosen.attribution })
      grantChoices.delete(s.id)
      await refreshSignoffs()
    }, 'primary')
    give.disabled = !chosen.attribution
    parts.push(el('div', { cls: 'actions' }, give, declineButton(s)))
    box.replaceChildren(...parts)
  }
  draw()
  return [box]
}

const declineButton = (s) => button('Decline', async () => {
  await invoke('decline_signoff', { id: s.id, reason: null })
  await refreshSignoffs()
})

function signoffCard(s) {
  const r = s.request ?? {}
  const d = r.delegation
  const permission = s.mode === 'delegate' && d?.format === 'zcap'
  const parts = [
    el('span', { cls: 'kind', text: signoffKind[s.mode] ?? 'Sign-off' }),
    el('div', { cls: 'row' }, el('span', { cls: 'title', text: r.asset?.title || r.purpose || 'Sign-off request' }), el('span', { cls: 'state', text: signoffState[s.state] ?? s.state })),
    el('div', { cls: 'muted small', text: when(s.created_at) }),
    requesterLine(s),
  ]
  if (s.thumbnail) parts.push(el('img', { cls: 'signoff-thumb', attrs: { src: s.thumbnail, alt: 'The asset' } }))
  if (s.assurance === 'preview') parts.push(el('div', { cls: 'muted small', text: 'Preview only: the picture and descriptions are what the requester shows. The wallet did not check them against the file.' }))
  if (r.purpose && r.asset?.title) parts.push(el('div', { text: r.purpose }))
  const says = (a) => (a.content ? (a.content.registries?.map((g) => g.url).join(', ') ?? JSON.stringify(a.content)) : a.summary)
  const assertions = (r.assertions ?? []).map((a) => `${a.label}${says(a) ? `: ${says(a)}` : ''}`)
  parts.push(dl([
    ['Asset SHA-256', r.asset?.sha256],
    ['Format', r.asset?.format],
    ['Roles', (r.role ?? []).join(', ')],
    ['Agent', permission ? `${d.delegate_name} (${agentKind[d.delegate_type]}). Nobody has checked this name` : null],
    ['Signs as', permission ? d.allowed_action.map(roleName).join(', ') : null],
    [permission ? 'Agent\'s ID' : 'Agent', d && s.mode === 'delegate' ? d.agent : null],
    ['Principal', d?.principal],
    ['Their name', s.principal_name],
    ['Scope', scopeText(d?.scope)],
    ['Valid', d?.valid_until ? (permission ? `until ${until(d.valid_until)}` : `${d.valid_from} to ${d.valid_until}`) : null],
    [permission ? 'Answer by' : 'Expires', s.expires_time ? when(s.expires_time) : null],
  ]))
  if (assertions.length) parts.push(el('div', { cls: 'muted small', text: 'You sign over:' }), el('ul', { cls: 'small' }, ...assertions.map((a) => el('li', { text: a }))))
  if (s.consent) {
    const c = s.consent.credentialSubject ?? {}
    const terms = c.consent ?? {}
    parts.push(el('div', { cls: 'muted small', text: 'You also cosign this consent:' }), dl([
      ['For', c.id],
      ['Uses', (terms.permittedUses ?? []).join(', ')],
      ['Territory', terms.territory],
      ['AI training', terms.aiTraining],
      ['Digital replica', terms.digitalReplica],
    ]))
    parts.push(issuerTrustLine(s.consent_issuer) ?? el('div', { cls: 'muted small', text: `Consent issued by ${shortDid(s.consent.issuer?.id ?? s.consent.issuer)}, which no trust registry of yours vouches for` }))
    if (s.agreement) parts.push(el('div', { cls: 'actions' }, button('Private terms', async () => showDetail('Private terms (only their digest goes in the manifest)', JSON.stringify(s.agreement.agreement, null, 2)))))
  }
  const consents = s.credentials ?? []
  if (consents.length) {
    const asking = !consents[0].proof
    const texts = new Map()
    for (const c of consents) {
      const { contract, statement, ...terms } = c.credentialSubject?.consent ?? {}
      const key = JSON.stringify([statement ?? contract, terms])
      texts.set(key, (texts.get(key) ?? 0) + 1)
    }
    parts.push(el('div', { cls: 'muted small', text: asking ? 'You ask for (or give) these consents:' : 'You consent to this, and it is published with the file:' }))
    for (const [key, count] of texts) {
      const [statement, terms] = JSON.parse(key)
      parts.push(el('div', { text: `“${statement}”${count > 1 ? ` (${count} people)` : ''}` }))
      parts.push(dl(Object.entries(terms).map(([k, v]) => [k, typeof v === 'string' ? v : JSON.stringify(v)])))
    }
    if (!asking) parts.push(dl([['Asked by', shortDid(consents[0].issuer)], ['Record', consents[0].credentialSubject?.consentRecord?.id ?? 'This consent can\'t be withdrawn']]))
    const agreements = (s.agreements ?? []).filter(Boolean)
    if (agreements.length) parts.push(el('div', { text: 'There are private terms too. Only their digest is published. Read them before you sign.' }), el('div', { cls: 'actions' }, button('Private terms', async () => showDetail('Private terms', JSON.stringify(agreements.map((a) => a.agreement), null, 2)))))
    parts.push(el('div', { cls: 'actions' }, button('All that is signed', async () => showDetail('Consent credentials', JSON.stringify(consents, null, 2)))))
  }
  const brief = s.mode === 'identify' || s.mode === 'cosign'
  if (s.state === 'request-received') {
    if (brief && !s.blocker) parts.push(el('div', { cls: 'muted small', text: s.mode === 'cosign' && consents[0]?.proof ? 'Your certificate goes in the file, for anyone to read: your name, and your email if it has one.' : 'Your certificate is sent to the requester.' }))
    if (s.mode === 'accept' && !s.blocker) parts.push(el('div', { cls: 'muted small', text: `If you accept, you can sign files for ${s.principal_name ?? (d?.principal ?? '').replace(/^mailto:/, '')} within this scope. You are still asked each time. Your certificate goes to the requester.` }))
    if (s.blocker) parts.push(el('div', { cls: 'warn', text: s.blocker }))
    if (s.ends_early) parts.push(el('div', { cls: 'warn', text: `Your certificate ends on ${when(s.ends_early)}, before this permission does. The permission stops working then.` }))
    if (permission && s.identities?.length) parts.push(...permissionChoice(s))
    else if (permission) parts.push(el('div', { cls: 'actions' }, declineButton(s)))
    else parts.push(el('div', { cls: 'actions' },
      button({ delegate: 'Grant', accept: 'Accept', identify: 'Continue with certificate', cosign: 'Sign with certificate' }[s.mode] ?? 'Sign', async () => {
        await invoke('approve_signoff', { id: s.id, enrollment: null })
        await refreshSignoffs()
      }, 'primary'),
      ...(s.cards ?? []).map((c) => button(`Use ${credentialName(c.credential_type)} (shows only your name)`, async () => {
        await invoke('approve_signoff_with_card', { id: s.id, credential: c.id })
        await refreshSignoffs()
      })),
      declineButton(s),
    ))
  }
  if (s.ack?.manifest_label) parts.push(dl([['Manifest', s.ack.manifest_label], ['Identity assertion', s.ack.identity_label]]))
  if (s.error) parts.push(el('div', { cls: 'warn', text: s.error }))
  return el('li', { cls: 'card' }, ...parts)
}

function grantCard(g) {
  const subject = g.credential.credentialSubject ?? {}
  const zcap = g.signer_key ? g.credential : null
  const policy = zcap?.caveat?.[0] ?? {}
  const ended = zcap && Date.parse(zcap.expires) <= Date.now()
  const state = g.revoked ? `Revoked ${g.revoked}` : ended ? 'Ended' : g.unconfirmed ? 'May exist' : 'In force'
  const parts = zcap ? [
    el('span', { cls: 'kind', text: 'Permission' }),
    el('div', { cls: 'row' }, el('span', { cls: 'title', text: policy.delegateName }), el('span', { cls: 'state', text: state })),
    dl([
      ['Signs as', zcap.allowedAction.map(roleName).join(', ')],
      ['Files', g.attribution === 'public' ? 'say who you are' : 'don\'t say who you are'],
      ['Until', until(zcap.expires)],
      ['Given', when(g.created_at)],
      ['Agent\'s ID', zcap.controller],
      ['For the agent', g.delegation_url],
    ]),
  ] : [
    el('span', { cls: 'kind', text: 'Delegation' }),
    el('div', { cls: 'row' }, el('span', { cls: 'title', text: scopeText(subject.scope) }), el('span', { cls: 'state', text: g.revoked ? `Revoked ${g.revoked}` : 'In force' })),
    dl([['Agent', subject.id], ['For', subject.principal], ['Until', g.credential.validUntil], ['Granted', when(g.created_at)]]),
  ]
  if (g.unconfirmed && !g.revoked) parts.push(el('div', { cls: 'warn', text: `${g.unconfirmed}. Revoke it here if you don't want it, or look on the service's own page.` }))
  if (g.link_url && !g.revoked && !ended && !g.notices.length) parts.push(el('div', { cls: 'warn', text: 'It doesn\'t work until you have signed in once on the service\'s page, with the same card.' }))
  if (g.notices.length) {
    parts.push(el('div', { cls: 'muted small', text: 'Signed under it:' }), el('ul', { cls: 'small' }, ...g.notices.map((n) => el('li', { text: zcap ? `a file as ${roleName(n.role)}, ${until(n.signed_at)} (${n.hard_binding.hash})` : `${n.manifest_label} at ${n.signed_at}` }))))
  }
  const actions = [button('Credential', async () => showDetail(zcap ? 'Permission' : 'Delegation credential', JSON.stringify(g.credential, null, 2)))]
  if (!g.revoked) {
    if (g.link_url && !ended && !g.notices.length) actions.push(button('Sign in with this card', async () => { await invoke('open_grant_link', { id: g.id }) }, 'primary'))
    actions.push(button('Check for notices', async () => {
      await invoke('check_grant_notices', { id: g.id })
    }))
    actions.push(button('Revoke', async () => {
      if (!confirm('Revoke this delegation? The agent can no longer sign for you under it. It can\'t be undone.')) return
      await invoke('revoke_grant', { id: g.id, reason: null })
      notify('Delegation revoked')
      await refreshSignoffs()
    }, 'danger'))
  }
  parts.push(el('div', { cls: 'actions' }, ...actions))
  return el('li', { cls: 'card' }, ...parts)
}

async function refreshSignoffs() {
  const [list, grants] = await Promise.all([invoke('signoffs'), invoke('grants')])
  list.sort((a, b) => b.created_at - a.created_at)
  await Promise.all(list.filter((s) => s.state === 'request-received').map(async (s) => {
    if (s.request?.delegation?.format === 'zcap') s.identities = await invoke('grant_identities', { id: s.id })
    else s.cards = await invoke('signoff_cards', { id: s.id })
  }))
  $('signoff-list').replaceChildren(...list.map(signoffCard))
  $('signoffs-empty').hidden = list.length > 0
  grants.sort((a, b) => b.created_at - a.created_at)
  $('grant-list').replaceChildren(...grants.map(grantCard))
  $('grants-empty').hidden = grants.length > 0
  const waiting = list.filter((s) => s.state === 'request-received').length
  $('signoff-count').hidden = waiting === 0
  $('signoff-count').textContent = String(waiting)
}

// ---- Settings

async function refreshTrusted() {
  const list = $('trusted-list')
  list.replaceChildren()
  for (const t of await invoke('trusted_certificates')) {
    list.append(
      el(
        'li',
        {},
        el('div', {}, el('div', { text: t.subject }), el('div', { cls: 'muted small', text: `${t.is_ca ? 'CA' : 'Certificate'} for ${trustUses(t.uses)} · expires ${when(t.not_after)} · added ${when(t.added_at)}` })),
        button('Remove', async () => {
          await invoke('untrust_certificate', { sha256: t.sha256 })
          await refreshTrusted()
        }, 'danger'),
      ),
    )
  }
  if (!list.children.length) list.append(el('li', { cls: 'muted', text: 'None yet.' }))
}
function trustUses(uses) {
  return (uses ?? ['verifiers']).map((u) => (u === 'signing' ? 'signing certificates' : u)).join(' and ')
}
async function trust(args) {
  const uses = [$('trust-verifiers').checked && 'verifiers', $('trust-issuers').checked && 'issuers', $('trust-signing').checked && 'signing'].filter(Boolean)
  if (!uses.length) throw new Error('Choose what to trust it for')
  const added = await invoke('trust_certificate', { ...args, uses })
  notify(`Trusting ${trustUses(added.uses)} certified by ${added.subject}`)
  $('trust-input').value = ''
  await refreshTrusted()
}
$('trust-form').addEventListener('submit', async (e) => {
  e.preventDefault()
  const certificate = $('trust-input').value.trim()
  if (!certificate) return
  try {
    await trust({ certificate, path: null })
  } catch (err) {
    notify(String(err), true)
  }
})
$('trust-file').addEventListener('click', async () => {
  const path = await dialog.open({ title: 'Choose a CA certificate', filters: [{ name: 'Certificate', extensions: ['pem', 'crt', 'cer', 'der'] }] })
  if (!path) return
  try {
    await trust({ certificate: null, path })
  } catch (err) {
    notify(String(err), true)
  }
})

async function refreshFrameworks() {
  const list = $('framework-list')
  list.replaceChildren()
  for (const f of await invoke('trust_frameworks')) {
    list.append(
      el(
        'li',
        {},
        el('div', {}, el('div', { text: f.label ? `${f.label} (${f.authority_id})` : f.authority_id }), el('div', { cls: 'muted small mono', text: `Registry ${f.endpoint}${f.governance ? ` · governance ${f.governance}` : ''} · added ${when(f.added_at)}` })),
        button('Remove', async () => {
          await invoke('remove_trust_framework', { authorityId: f.authority_id })
          await refreshFrameworks()
        }, 'danger'),
      ),
    )
  }
  if (!list.children.length) list.append(el('li', { cls: 'muted', text: 'None yet.' }))
}
$('framework-form').addEventListener('submit', async (e) => {
  e.preventDefault()
  const authorityId = $('framework-authority').value.trim()
  if (!authorityId) return
  try {
    const f = await invoke('add_trust_framework', { authorityId, endpoint: $('framework-endpoint').value.trim() || null, label: $('framework-label').value.trim() || null })
    notify(`Trusting ${f.authority_id}'s registry at ${f.endpoint}`)
    $('framework-authority').value = $('framework-endpoint').value = $('framework-label').value = ''
    await refreshFrameworks()
    await invoke('check_credential_issuers')
    await refreshCredentials()
  } catch (err) {
    notify(String(err), true)
  }
})
$('check-issuers').addEventListener('click', async () => {
  try {
    const authorized = await invoke('check_credential_issuers')
    notify(`${authorized} credential issuer${authorized === 1 ? '' : 's'} authorized`)
    await refreshCredentials()
  } catch (err) {
    notify(String(err), true)
  }
})

async function refreshSettings() {
  await refreshTrusted()
  await refreshFrameworks()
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
  const words = { keychain: "this device's keychain", passphrase: 'its passphrase' }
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
  if (!confirm('Remove the passphrase? The wallet then opens only on this device, from its keychain.')) return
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
    case 'agents-updated':
      if (event.asking) {
        notify('Your agent asks you something')
        showTab('inbox')
      }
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
    case 'credential-status-changed': {
      const s = event.credential.status?.status
      if (s === 'revoked' || s === 'suspended') notify(`Your ${event.credential.credential_type} was ${s} by its issuer`, true)
      else notify(`Your ${event.credential.credential_type} is valid again`)
      break
    }
    case 'proof-requested':
      notify(`Proof request from ${connectionName(event.exchange.connection_id)}`)
      break
    case 'proof-exchange-updated': {
      const p = event.exchange
      if (p.format !== 'sd-vp') break
      if (p.state === 'done') notify(`${p.request.domain} accepted your answer`)
      if (p.state === 'abandoned') notify(`${p.request.domain}: ${p.error}`, true)
      break
    }
    case 'enrollment-updated': {
      const e = event.enrollment
      if (e.state === 'issued' && !e.certificate?.revoked) notify(`Signing certificate issued for ${e.name}`)
      if (e.state === 'approve-ca') {
        notify(`${e.ca_host} wants to issue your certificate`)
        showTab('certificates')
      }
      if (e.state === 'code-needed') notify(`Enter the code the CA emailed to ${e.sent_to ?? e.email}`)
      if (e.state === 'confirm-on-site') {
        notify(`Confirm fingerprint ${e.fingerprint} on the CA's site`)
        showTab('certificates')
      }
      if (e.state === 'approve-certificate') {
        notify('Check your certificate before the CA issues it')
        showTab('certificates')
      }
      if (e.state === 'failed') notify(`Certificate enrollment: ${e.error}`, true)
      break
    }
    case 'signoff-updated': {
      const s = event.signoff
      if (s.state === 'request-received') {
        notify(s.mode === 'delegate' ? 'A delegation request is waiting for you' : s.mode === 'accept' ? 'Someone wants you to sign for them' : 'A sign-off request is waiting for you')
        showTab('certificates')
      }
      if (s.state === 'signed') notify('Signed. The identity assertion in the manifest is the one you signed')
      if (s.state === 'accepted') notify('Delegation accepted')
      if (s.state === 'granted' && s.ack?.link_url && !s.error) {
        notify('Permission given. It doesn\'t work yet: sign in with the same card on the page that opens')
        invoke('open_grant_link', { id: s.ack.grant_id }).catch((err) => notify(String(err), true))
      } else if (s.state === 'granted') notify(s.error ? `Permission given, but ${s.error}` : 'Permission given', Boolean(s.error))
      if (s.state === 'failed' || s.state === 'unconfirmed') notify(`Sign-off: ${s.error}`, true)
      break
    }
    case 'grant-updated': {
      const g = event.grant
      if (g.revoked) notify(`Delegation revoked ${g.revoked}`)
      else if (g.notices?.length) notify(`An agent signed under your delegation: ${g.notices[g.notices.length - 1].manifest_label ?? g.credential.caveat?.[0]?.delegateName}`)
      break
    }
    case 'credential-issuer-checked': {
      const t = event.credential.issuer_trust
      if (t?.state === 'not-authorized') notify(`The issuer of your ${event.credential.credential_type} is not authorized by your trust registries`, true)
      break
    }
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
