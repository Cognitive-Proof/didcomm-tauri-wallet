// Canonicalizes JSON-LD documents the way Credo's Linked Data Proof suites do (jsonld.js, RDFC-1.0, safe mode,
// no base IRI, Credo's bundled contexts and nothing from the network), for the Rust implementation's tests.
//
// stdin: a JSON array of documents. stdout: a JSON array of {"nquads": "..."} or {"error": "..."}.

import jsonld from 'jsonld'
import { DEFAULT_CONTEXTS } from '../node_modules/@credo-ts/core/build/modules/vc/jsonld/contexts/defaultContexts.mjs'

const documentLoader = async (url) => {
  const document = DEFAULT_CONTEXTS[url] ?? DEFAULT_CONTEXTS[url.split('#')[0]]
  if (!document) throw new Error(`context ${url} is not bundled`)
  return { contextUrl: null, documentUrl: url, document }
}

let input = ''
for await (const chunk of process.stdin) input += chunk

const results = []
for (const document of JSON.parse(input)) {
  try {
    const nquads = await jsonld.canonize(document, {
      algorithm: 'RDFC-1.0',
      base: null,
      format: 'application/n-quads',
      documentLoader,
      safe: true,
    })
    results.push({ nquads })
  } catch (e) {
    results.push({ error: `${e.message}${e.details?.event ? `: ${e.details.event.code}` : ''}` })
  }
}
process.stdout.write(JSON.stringify(results))
