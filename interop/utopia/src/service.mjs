// A service made with utopia-didcomm-kit, for crates/owt-holder/tests/utopia_interop.rs. It issues and asks as the
// published did:web:citizens.utopia-world.dev, served here, and is driven over a JSON control API on another port.
// Needs MongoDB: MONGODB_URI, default mongodb://127.0.0.1:27100. Each run uses a database of its own, and drops it.
import { generateKeyPairSync, randomUUID } from 'node:crypto'
import { createRequire } from 'node:module'

import { at, contexts, kit, loadIdentity, ROOT, unsigned } from './kit.mjs'

const require = createRequire(at('utopia-didcomm-kit/package.json'))
const express = require('express')
const { MongoClient } = require('mongodb')
const { SdVcFormatService } = await import(at('utopia-didcomm-kit/dist/formats.js'))

const HOST = 'citizens.utopia-world.dev'
const did = `did:web:${HOST}`
const pem = () => generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' })
const privateKeyPem = pem()

const mongo = await new MongoClient(process.env.MONGODB_URI ?? 'mongodb://127.0.0.1:27100', { serverSelectionTimeoutMS: 3000 }).connect()
const db = mongo.db(`owt-interop-${randomUUID()}`)
const listen = async (app) => {
  const server = app.listen(0, '127.0.0.1')
  await new Promise((resolve) => server.once('listening', resolve))
  return { server, url: `http://localhost:${server.address().port}` }
}
const app = express()
const service = await listen(app)
const states = []
const results = []
const agent = await kit.createAgent({
  app,
  publicUrl: service.url,
  db,
  walletKey: randomUUID(),
  label: 'Test Office',
  contexts,
  issuer: { privateKeyPem, did },
  onState: { offer: (event) => states.push(event) },
  onResult: { request: (result) => results.push(result) },
})
const statusList = kit.createStatusList({ db, issuer: did, url: `https://${HOST}/status/1`, sign: agent.sign })
app.get('/status/1', async (_req, res) => res.type('application/vc').send(JSON.stringify(await statusList.credential())))
for (const [url, context] of Object.entries(contexts)) app.get(new URL(url).pathname, (_req, res) => res.type('application/ld+json').send(JSON.stringify(context)))

// ---- What a dishonest issuer could send instead of what it offered
let tamper
const signWith = async (credential, key) => {
  const { signer } = await loadIdentity(service.url, { privateKeyPem: key, did })
  return kit.signCredential(credential, { signer, documentLoader: agent.documentLoader })
}
const TAMPER = {
  // changed after signing
  altered: async (credential) => ({ ...credential, credentialSubject: { ...credential.credentialSubject, given_name: 'Eve' } }),
  // properly signed, but not what was offered
  other: async ({ proof, ...credential }) => signWith({ ...credential, credentialSubject: { ...credential.credentialSubject, given_name: 'Eve' } }, privateKeyPem),
  // properly signed, for somebody else
  holder: async ({ proof, ...credential }) =>
    signWith({ ...credential, credentialSubject: { ...credential.credentialSubject, id: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK' } }, privateKeyPem),
  // what was offered, signed with a key that isn't the issuer's
  key: async ({ proof, ...credential }) => signWith(credential, pem()),
}
const acceptRequest = SdVcFormatService.prototype.acceptRequest
SdVcFormatService.prototype.acceptRequest = async function (...args) {
  const made = await acceptRequest.apply(this, args)
  if (tamper) {
    const credential = await TAMPER[tamper](made.attachment.getDataAsJson())
    made.attachment.data.base64 = undefined
    made.attachment.data.json = credential
  }
  return made
}

// ---- Control
const control = express()
control.use(express.json({ limit: '1mb' }))
const route = (path, run) => control.post(path, (req, res) => run(req.body).then((out) => res.json(out ?? {}), (error) => res.status(500).json({ error: String(error?.stack ?? error) })))
route('/offer', async ({ type = 'card', claims, tamper: how, connectionId, holder }) => {
  tamper = how
  const { index, entry } = await statusList.allocate()
  const offer = await agent.offerCredential({ kind: 'offer', credential: unsigned(type, did, { status: entry, claims }), connectionId, holder })
  return { ...offer, index }
})
route('/request', ({ query, domain = 'id.utopia-world.dev', connectionId }) => agent.requestPresentation({ kind: 'request', query, domain, connectionId }))
route('/revoke', async ({ index }) => void (await statusList.revoke(index)))
route('/states', async ({ id }) => states.filter((s) => s.id === id))
route('/result', async ({ id }) => {
  const result = results.find((r) => r.id === id)
  if (!result || result.declined) return result ?? {}
  const { challenge, domain, presentation } = result
  return { ...result, verified: await kit.verifyPresentation(presentation, { challenge, domain, documentLoader: agent.documentLoader }) }
})
const controls = await listen(control)

const stop = async () => {
  await agent.shutdown().catch(() => undefined)
  await db.dropDatabase().catch(() => undefined)
  process.exit(0)
}
// The test holds our stdin: when it ends, however it ends, so do we
process.stdin.on('end', stop).on('close', stop).resume()
console.log(JSON.stringify({ ready: true, url: service.url, control: controls.url, root: ROOT }))
