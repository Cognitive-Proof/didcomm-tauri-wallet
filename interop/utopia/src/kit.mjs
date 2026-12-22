// Where Utopia World's repositories are: beside this one, or in UTOPIA_DIR. Everything comes from their own
// node_modules, so there is nothing to install here.
import { existsSync, readFileSync } from 'node:fs'
import path from 'node:path'

export const ROOT = process.env.UTOPIA_DIR ?? path.resolve(import.meta.dirname, '../../../..')
export const at = (...parts) => path.join(ROOT, ...parts)
export const CARD_CONTEXT = 'https://citizens.utopia-world.dev/contexts/CitizenCard/v1.jsonld'
export const LAB_CONTEXT = 'https://hospital.utopia-world.dev/contexts/LabResult/v1.jsonld'

const json = (file) => JSON.parse(readFileSync(file, 'utf8'))
export const contexts = {
  [CARD_CONTEXT]: json(at('utopia-citizenship/vocab/CitizenCard-v1.jsonld')),
  [LAB_CONTEXT]: json(at('utopia-hospital/vocab/LabResult-v1.jsonld')),
}
if (!existsSync(at('utopia-didcomm-kit/dist/index.js'))) throw new Error('utopia-didcomm-kit is not built')
export const kit = await import(at('utopia-didcomm-kit/dist/index.js'))
export const { loadIdentity } = await import(at('utopia-didcomm-kit/dist/identity.js'))

const PORTRAIT = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=='

/** An unsigned credential: a Citizen Card, or a lab result. */
export function unsigned(kind, issuer, { status, claims = {} } = {}) {
  const host = decodeURIComponent(issuer.slice('did:web:'.length))
  const list = `https://${host}/status/1`
  const subject =
    kind === 'card'
      ? {
          citizen_number: 'UT-12345678', given_name: 'Ada', family_name: 'Štarling', birth_date: '1990-01-31', portrait: PORTRAIT,
          issue_date: '2026-12-22', expiry_date: '2031-12-21', issuing_authority: 'Utopia Citizenship Office', issuing_country: 'UT', self_declared: true,
        }
      : {
          test_code: 'core-temperature', test_name: 'Core body temperature', low: 11.8, high: 46.5, unit: '°C', range_kind: 'survivable extreme',
          finding: 'Human', source_url: 'https://example.org/source?a=b', collected_at: '2026-12-22T10:00:00Z', test_data: true,
        }
  return {
    '@context': ['https://www.w3.org/ns/credentials/v2', kind === 'card' ? CARD_CONTEXT : LAB_CONTEXT],
    type: ['VerifiableCredential', kind === 'card' ? 'CitizenCardCredential' : 'LabResultCredential'],
    issuer,
    validFrom: '2026-12-22T00:00:00Z',
    validUntil: '2031-12-21T23:59:59Z',
    credentialStatus: status ?? { id: `${list}#7`, type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: '7', statusListCredential: list },
    credentialSubject: { ...subject, ...claims },
  }
}
