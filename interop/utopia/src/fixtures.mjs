// Writes crates/owt-vc/tests/sdvc_fixtures.json: credentials signed, and proofs derived, by utopia-didcomm-kit (Digital
// Bazaar's libraries). The issuer's key is made for the run and not kept.  node src/fixtures.mjs
import { generateKeyPairSync } from 'node:crypto'
import { writeFileSync } from 'node:fs'
import path from 'node:path'

import { contexts, kit, loadIdentity, unsigned } from './kit.mjs'

const privateKeyPem = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' })
const { did, didDocument, signer } = await loadIdentity('https://citizens.utopia-world.dev', { privateKeyPem })
const documentLoader = kit.createDocumentLoader({ contexts, didDocuments: { [did]: didDocument }, resolveDidWeb: false })
// RFC 8032's first test key, as a did:key
const holder = 'did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw'
const sign = (credential) => kit.signCredential(credential, { signer, documentLoader })
const bound = (kind, options) => {
  const credential = unsigned(kind, did, options)
  credential.credentialSubject.id = holder
  return credential
}
const card = await sign(bound('card'))
// Signed by the same key, but with the names made mandatory: showing the number would show them too
const { createSignCryptosuite } = await import(new URL('./node_modules/@digitalbazaar/ecdsa-sd-2023-cryptosuite/lib/index.js', kitRoot()))
const { DataIntegrityProof } = await import(new URL('./node_modules/@digitalbazaar/data-integrity/lib/index.js', kitRoot()))
const { default: jsigs } = await import(new URL('./node_modules/jsonld-signatures/lib/jsonld-signatures.js', kitRoot()))
const greedy = await jsigs.sign(bound('card'), {
  suite: new DataIntegrityProof({ signer, cryptosuite: createSignCryptosuite({ mandatoryPointers: [...kit.MANDATORY_POINTERS, '/credentialSubject/family_name'] }) }),
  purpose: new jsigs.purposes.AssertionProofPurpose(),
  documentLoader,
})
function kitRoot() {
  return new URL(`file://${path.resolve(process.env.UTOPIA_DIR ?? path.resolve(import.meta.dirname, '../../../..'), 'utopia-didcomm-kit')}/`)
}

const list = await kit.signPublicCredential(
  { '@context': ['https://www.w3.org/ns/credentials/v2'], id: 'https://citizens.utopia-world.dev/status/1', type: ['VerifiableCredential', 'BitstringStatusListCredential'], issuer: did, validFrom: '2026-12-22T00:00:00Z', credentialSubject: { id: 'https://citizens.utopia-world.dev/status/1#list', type: 'BitstringStatusList', statusPurpose: 'revocation', encodedList: 'uH4sIAAAAAAAAA-3BMQEAAADCoPVPbQwfoAAAAAAAAAAAAAAAAAAAAIC3AYbSVKsAQAAA' } },
  { signer, documentLoader },
)
const file = path.resolve(import.meta.dirname, '../../../crates/owt-vc/tests/sdvc_fixtures.json')
writeFileSync(file, `${JSON.stringify({ about: 'Made by interop/utopia/src/fixtures.mjs', holder, contexts, didDocument, offered: unsigned('card', did), card, lab: await sign(bound('lab')), greedy, list }, null, 1)}\n`)
console.log(file)
