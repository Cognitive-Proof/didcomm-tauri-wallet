// A Credo DIDComm v2 peer for the Rust agent's interop tests.
//
// It is also an OpenID4VCI issuer (pre-authorized code flow, SD-JWT VC) and an OpenID4VP verifier (DCQL) on its own
// port: `openid` in the ready line.
//
// It runs one Credo agent (@credo-ts/node, Askar in memory) that speaks DIDComm v2 over HTTP, and a small
// JSON control API that the tests call to make the agent create or accept invitations, send messages and
// report what it received. On start it prints one line of JSON to stdout:
//   {"ready":true,"control":"http://127.0.0.1:<port>","didcomm":"http://127.0.0.1:<port>"}
//
// As holder it has credentials that it issues to itself (/hold), and presents them: over DIDComm to whoever asks on a
// connection, and over OpenID4VP to a link (/oid4vp/answer).
//
// As issuer and verifier it offers SD-JWT VC credentials (Issue Credential 2.0, signed with a did:key) and asks for
// DCQL presentations (Present Proof 2.0), issuing and verifying automatically.
//
// With `--holder` it leaves credential offers to the test (/accept-offer), and takes them from OpenID4VCI links too
// (/oid4vci/accept, /oid4vci/sign-in, /oid4vci/collect). /verify checks what it got, as a verifier would; /trust and /map-host say whose
// certificates it trusts, and where hosts of the test's are.
//
// With `--mediator` it is a mediator instead: WebSocket inbound, Coordinate Mediation 2.0 granted automatically, and
// forwarded messages queued for Message Pickup 4.0 (and pushed at once to a wallet in live delivery mode).
//
// Env: CREDO_LOG=Debug|Info|Warn|Error to see Credo's logs (on stderr).
import 'reflect-metadata'

import { createServer as createHttpServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { createServer as createNetServer } from 'node:net'
import { gzipSync } from 'node:zlib'

import { AskarModule } from '@credo-ts/askar'
import { Agent, ConsoleLogger, DidsModule, KeyDidResolver, Kms, LogLevel, PeerDidResolver, X509Certificate, X509ExtendedKeyUsage, X509KeyUsage } from '@credo-ts/core'
import * as credoCore from '@credo-ts/core'
import {
  DidCommAutoAcceptCredential,
  DidCommAutoAcceptProof,
  DidCommBasicMessageEventTypes,
  DidCommCredentialEventTypes,
  type DidCommCredentialStateChangedEvent,
  DidCommCredentialV2Protocol,
  DidCommDcqlProofFormatService,
  DidCommDifPresentationExchangeProofFormatService,
  DidCommJsonLdCredentialFormatService,
  DidCommProofEventTypes,
  type DidCommProofStateChangedEvent,
  DidCommProofV2Protocol,
  DidCommSdJwtVcCredentialFormatService,
  type DidCommBasicMessageV2StateChangedEvent,
  type DidCommBasicMessageStateChangedEvent,
  DidCommConnectionEventTypes,
  type DidCommConnectionDidRotatedEvent,
  DidCommEventTypes,
  type DidCommMessageProcessingFailedEvent,
  DidCommHttpOutboundTransport,
  DidCommMessageForwardingStrategy,
  DidCommModule,
  DidCommTrustPingEventTypes,
  type DidCommTrustPingReceivedEvent,
  type TrustPingResponseReceivedEvent,
  DidCommWsOutboundTransport,
} from '@credo-ts/didcomm'
import { agentDependencies, DidCommHttpInboundTransport, DidCommWsInboundTransport } from '@credo-ts/node'
import { OpenId4VcModule, OpenId4VciCredentialFormatProfile } from '@credo-ts/openid4vc'
import express from 'express'
import { askarNodeJS } from '@openwallet-foundation/askar-nodejs'

// Stdout carries only the ready line: everything else that Credo or this script logs goes to stderr
const printReady = console.log.bind(console)
console.log = console.error.bind(console)
console.info = console.error.bind(console)
console.debug = console.error.bind(console)

async function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const server = createNetServer()
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as { port: number }
      server.close(() => resolve(port))
    })
  })
}

const isMediator = process.argv.includes('--mediator')
const isHolder = process.argv.includes('--holder')
// --didcomm=<port>,<port to tell peers>: for a test that puts something between
const [givenPort, toldPort] = process.argv.find((arg) => arg.startsWith('--didcomm='))?.slice('--didcomm='.length).split(',').map(Number) ?? []
const didcommPort = givenPort ?? (await freePort())
const didcommEndpoint = `${isMediator ? 'ws' : 'http'}://127.0.0.1:${toldPort ?? didcommPort}`
// OpenID4VCI issuer (and OpenID4VP verifier) endpoints, served by Express
const openidPort = await freePort()
// localhost, not 127.0.0.1: the verifier's X.509 certificate names it (a DNS name), and the answer must go there
const openidBase = `http://localhost:${openidPort}`
const openidApp = express()

// Status lists the peer publishes (see /status-list, /bitstring-list)
type TokenList = { token: string | Uint8Array; format: 'jwt' | 'cwt'; signer: ListSigner }
type ListSigner = 'mdoc' | 'did' | 'issuer' | 'delegate' | 'undelegated'
const tokenStatusLists = new Map<string, TokenList>()
type BitstringList = { issuer: string; purpose: string; bits: Uint8Array; uri: string; credential?: unknown }
const bitstringLists = new Map<string, BitstringList>()
openidApp.get('/status/:id', (req, res) => {
  const list = tokenStatusLists.get(req.params.id)
  if (!list) return res.status(404).end()
  res.setHeader('content-type', `application/statuslist+${list.format}`).send(typeof list.token === 'string' ? list.token : Buffer.from(list.token))
})
openidApp.get('/bitstring/:id', (req, res) => {
  const list = bitstringLists.get(req.params.id)
  if (!list) return res.status(404).end()
  res.setHeader('content-type', 'application/vc+ld+json').send(JSON.stringify(list.credential))
})

// Bitstring Status List terms for a VC 1.1 credential (the W3C context for them is VC 2.0's), inline so nothing is
// fetched
const STATUS = 'https://www.w3.org/ns/credentials/status#'
const STATUS_CONTEXT = {
  '@version': 1.1,
  BitstringStatusListCredential: `${STATUS}BitstringStatusListCredential`,
  BitstringStatusList: {
    '@id': `${STATUS}BitstringStatusList`,
    '@context': { statusPurpose: `${STATUS}statusPurpose`, encodedList: { '@id': `${STATUS}encodedList`, '@type': 'https://w3id.org/security#multibase' } },
  },
  BitstringStatusListEntry: {
    '@id': `${STATUS}BitstringStatusListEntry`,
    '@context': {
      statusPurpose: `${STATUS}statusPurpose`,
      statusListIndex: `${STATUS}statusListIndex`,
      statusListCredential: { '@id': `${STATUS}statusListCredential`, '@type': '@id' },
    },
  },
}

async function signBitstringList(list: BitstringList): Promise<unknown> {
  const did = list.issuer
  const credential = credoCore.JsonTransformer.fromJSON(
    {
      '@context': ['https://www.w3.org/2018/credentials/v1', STATUS_CONTEXT],
      id: list.uri,
      type: ['VerifiableCredential', 'BitstringStatusListCredential'],
      issuer: did,
      issuanceDate: new Date().toISOString(),
      credentialSubject: {
        id: `${list.uri}#list`,
        type: 'BitstringStatusList',
        statusPurpose: list.purpose,
        encodedList: `u${gzipSync(list.bits).toString('base64url')}`,
      },
    },
    credoCore.W3cCredential,
  )
  const signed = await agent.w3cCredentials.signCredential({
    format: credoCore.ClaimFormat.LdpVc,
    credential,
    proofType: 'Ed25519Signature2018',
    proofPurpose: new credoCore.CredentialIssuancePurpose({ controller: { id: did }, date: new Date().toISOString() }) as never,
    verificationMethod: `${did}#${did.slice('did:key:'.length)}`,
  })
  return (signed as credoCore.W3cJsonLdVerifiableCredential).toJson()
}

// An identity provider for the sign-in flow, standing in for the issuer's real login: it signs everyone in at once
// as Ann (no page), and answers the code with a token
const idpIssuer = `${openidBase}/idp`
const idpMetadata = () => ({
  issuer: idpIssuer,
  authorization_endpoint: `${idpIssuer}/authorize`,
  token_endpoint: `${idpIssuer}/token`,
  response_types_supported: ['code'],
})
openidApp.get('/.well-known/oauth-authorization-server/idp', (_req, res) => res.json(idpMetadata()))
openidApp.get('/idp/.well-known/oauth-authorization-server', (_req, res) => res.json(idpMetadata()))
openidApp.get('/idp/authorize', (req, res) => {
  const redirect = new URL(String(req.query.redirect_uri))
  redirect.searchParams.set('state', String(req.query.state))
  redirect.searchParams.set('code', crypto.randomUUID())
  res.redirect(redirect.toString())
})
openidApp.post('/idp/token', express.urlencoded({ extended: false }), (_req, res) => {
  res.json({ access_token: crypto.randomUUID(), token_type: 'Bearer', expires_in: 600, scope: 'profile' })
})

// Published https addresses that the test serves elsewhere: `https://status.example` at `http://localhost:1234`, say
const mappedHosts = new Map<string, string>()
const mappedFetch: typeof fetch = (input, init) => {
  const url = new URL(input instanceof Request ? input.url : String(input))
  const to = mappedHosts.get(url.origin)
  return agentDependencies.fetch((to ? `${to}${url.pathname}${url.search}` : input) as never, init as never) as never
}

// What an OpenID4VCI offer says to issue
type Issuance = {
  issuerDidUrl: string
  x509?: boolean
  mdocSigner?: 'P-384' | 'Ed25519'
  claims: Record<string, unknown>
  selectivelyDisclosable?: string[]
  status?: Record<string, unknown>
  defer?: boolean
}
type Configuration = { format: string; doctype?: string; vct?: string }
// What was deferred, by transaction, and the sessions that are ready to give it
const deferred = new Map<string, Configuration>()
const provided = new Set<string>()

/** The credentials of a session, signed with the did:key it names, bound to each proof's key. */
async function signFor(
  session: { issuerId: string; issuanceMetadata?: Record<string, unknown> },
  keys: Array<{ jwk: unknown }>,
  credentialConfiguration: Configuration,
): Promise<never> {
  const meta = (session.issuanceMetadata ?? {}) as Issuance
  if (credentialConfiguration.format === 'mso_mdoc') {
    const status = meta.status?.status_list as { idx: number; uri: string } | undefined
    // The document signer: P-256 (an mDL signer), or a P-384 or Ed25519 one (without the mDL purpose)
    const issuerCertificate = meta.mdocSigner ? await mdocSigner(meta.mdocSigner) : (await issuerCertificates()).mdoc
    return {
      type: 'credentials',
      format: 'mso_mdoc',
      credentials: keys.map((holder) => ({
        docType: credentialConfiguration.doctype,
        namespaces: meta.claims,
        holderKey: holder.jwk,
        issuerCertificate,
        validityInfo: { validUntil: new Date(Date.now() + 86400000) },
        statusInfo: status && { index: status.idx, uri: status.uri },
      })),
    } as never
  }
  const { vct } = credentialConfiguration
  return {
    type: 'credentials',
    format: 'dc+sd-jwt',
    credentials: await Promise.all(keys.map(async (holder) => ({
      // status stays an always-disclosed claim, as Token Status List requires
      payload: { vct, ...meta.claims, ...(meta.status ? { status: meta.status } : {}) },
      holder,
      // An X.509 issuer: its certificate (SAN dNSName localhost) names the issuer URL's host
      issuer: meta.x509
        ? { method: 'x5c', x5c: [(await issuerCertificates()).issuer], issuer: `${openidBase}/oid4vci/${session.issuerId}` }
        : { method: 'did', didUrl: meta.issuerDidUrl },
      disclosureFrame: { _sd: meta.selectivelyDisclosable ?? Object.keys(meta.claims) },
    }))),
  } as never
}

const logLevel = process.env.CREDO_LOG ? LogLevel[process.env.CREDO_LOG as keyof typeof LogLevel] : LogLevel.Off

const agent = new Agent({
  // allowInsecureHttpUrls: the OpenID issuer runs on plain http on 127.0.0.1 (real issuers must use https)
  config: { logger: new ConsoleLogger(logLevel), allowInsecureHttpUrls: true },
  dependencies: { ...agentDependencies, fetch: mappedFetch as never },
  modules: {
    askar: new AskarModule({
      askar: askarNodeJS,
      store: {
        id: `credo-peer-${crypto.randomUUID()}`,
        key: 'credo-peer',
        database: { type: 'sqlite', config: { inMemory: true } },
      },
    }),
    openid4vc: new OpenId4VcModule({
      app: openidApp,
      issuer: {
        baseUrl: `${openidBase}/oid4vci`,
        // Issue what the offer's issuanceMetadata says, or, if that says to defer, once /oid4vci/provide was called
        credentialRequestToCredentialMapper: async ({ issuanceSession, holderBinding, credentialConfiguration }) => {
          if (!(issuanceSession.issuanceMetadata as Partial<Issuance> | undefined)?.defer) {
            return signFor(issuanceSession, holderBinding.keys, credentialConfiguration)
          }
          const transactionId = crypto.randomUUID()
          deferred.set(transactionId, credentialConfiguration)
          return { type: 'deferral', transactionId, interval: 1 }
        },
        deferredCredentialRequestToCredentialMapper: async ({ issuanceSession, transaction: { transactionId, holderBinding } }) =>
          provided.has(issuanceSession.id)
            ? signFor(issuanceSession, holderBinding!.keys, deferred.get(transactionId)!)
            : { type: 'deferral', transactionId, interval: 1 },
      },
      verifier: { baseUrl: `${openidBase}/oid4vp` },
    }),
    dids: new DidsModule({ resolvers: [new PeerDidResolver(), new KeyDidResolver()] }),
    didcomm: new DidCommModule({
      endpoints: [didcommEndpoint],
      didcommVersions: ['v1', 'v2'],
      transports: {
        inbound: [
          isMediator
            ? new DidCommWsInboundTransport({ port: didcommPort })
            : new DidCommHttpInboundTransport({ port: didcommPort }),
        ],
        outbound: [new DidCommHttpOutboundTransport(), new DidCommWsOutboundTransport()],
      },
      // Out-of-band 2.0 has no handshake: the inviter makes the connection when the first message arrives
      connections: { autoAcceptConnections: true, autoCreateConnectionOnFirstMessage: true },
      // Issuer and verifier: SD-JWT VC and W3C JSON-LD credentials (Issue Credential 2.0), DCQL and DIF
      // Presentation Exchange presentations (Present Proof 2.0)
      credentials: {
        autoAcceptCredentials: isHolder ? DidCommAutoAcceptCredential.ContentApproved : DidCommAutoAcceptCredential.Always,
        credentialProtocols: [
          new DidCommCredentialV2Protocol({
            credentialFormats: [new DidCommSdJwtVcCredentialFormatService(), new DidCommJsonLdCredentialFormatService()],
          }),
        ],
      },
      proofs: {
        autoAcceptProofs: DidCommAutoAcceptProof.Always,
        proofProtocols: [
          new DidCommProofV2Protocol({
            proofFormats: [new DidCommDcqlProofFormatService(), new DidCommDifPresentationExchangeProofFormatService()],
          }),
        ],
      },
      mediator: isMediator
        ? {
            autoAcceptMediationRequests: true,
            mediationProtocolVersions: ['v2'],
            messageForwardingStrategy: DidCommMessageForwardingStrategy.QueueAndLiveModeDelivery,
          }
        : false,
    }),
  },
})
await agent.initialize()

// What the agent saw, for the tests to poll
type Received = { at: string; kind: string; connectionId?: string; [key: string]: unknown }
const received: Received[] = []
const note = (entry: Omit<Received, 'at'>) => {
  received.push({ at: new Date().toISOString(), ...entry } as Received)
}

agent.events.on<DidCommBasicMessageV2StateChangedEvent>(
  DidCommBasicMessageEventTypes.DidCommBasicMessageV2StateChanged,
  ({ payload }) => {
    if (payload.basicMessageRecord.role !== 'receiver') return
    note({
      kind: 'basic-message',
      version: 'v2',
      connectionId: payload.basicMessageRecord.connectionId,
      content: payload.basicMessageRecord.content,
      id: payload.message.id,
      threadId: payload.message.threadId,
    })
  }
)
agent.events.on<DidCommBasicMessageStateChangedEvent>(
  DidCommBasicMessageEventTypes.DidCommBasicMessageStateChanged,
  ({ payload }) => {
    if (payload.basicMessageRecord.role !== 'receiver') return
    note({
      kind: 'basic-message',
      version: 'v1',
      connectionId: payload.basicMessageRecord.connectionId,
      content: payload.basicMessageRecord.content,
      id: payload.message.id,
    })
  }
)
agent.events.on<DidCommTrustPingReceivedEvent>(DidCommTrustPingEventTypes.DidCommTrustPingReceivedEvent, ({ payload }) =>
  note({ kind: 'trust-ping', connectionId: payload.connectionRecord?.id, id: payload.message.id })
)
agent.events.on<TrustPingResponseReceivedEvent>(
  DidCommTrustPingEventTypes.DidCommTrustPingResponseReceivedEvent,
  ({ payload }) =>
    note({ kind: 'trust-ping-response', connectionId: payload.connectionRecord?.id, threadId: payload.message.threadId })
)
agent.events.on<DidCommConnectionDidRotatedEvent>(DidCommConnectionEventTypes.DidCommConnectionDidRotated, ({ payload }) =>
  note({ kind: 'did-rotated', connectionId: payload.connectionRecord.id })
)
agent.events.on<DidCommCredentialStateChangedEvent>(DidCommCredentialEventTypes.DidCommCredentialStateChanged, ({ payload }) =>
  note({
    kind: 'credential-state',
    connectionId: payload.credentialExchangeRecord.connectionId,
    id: payload.credentialExchangeRecord.id,
    threadId: payload.credentialExchangeRecord.threadId,
    state: payload.credentialExchangeRecord.state,
    errorMessage: payload.credentialExchangeRecord.errorMessage,
  })
)
agent.events.on<DidCommProofStateChangedEvent>(DidCommProofEventTypes.ProofStateChanged, ({ payload }) =>
  note({
    kind: 'proof-state',
    connectionId: payload.proofRecord.connectionId,
    id: payload.proofRecord.id,
    threadId: payload.proofRecord.threadId,
    state: payload.proofRecord.state,
    isVerified: payload.proofRecord.isVerified,
    errorMessage: payload.proofRecord.errorMessage,
  })
)
agent.events.on<DidCommMessageProcessingFailedEvent>(DidCommEventTypes.DidCommMessageProcessingFailed, ({ payload }) =>
  note({ kind: 'processing-failed', error: String((payload as { error?: unknown }).error ?? 'unknown') })
)

const connectionJson = (c: Awaited<ReturnType<typeof agent.didcomm.connections.getById>>) => ({
  id: c.id,
  state: c.state,
  role: c.role,
  did: c.did,
  theirDid: c.theirDid,
  didcommVersion: c.didcommVersion,
  outOfBandId: c.outOfBandId,
  isReady: c.isReady,
})

type Handler = (body: Record<string, unknown>) => Promise<unknown>
const routes: Record<string, Handler> = {
  'GET /info': async () => ({ didcomm: didcommEndpoint }),

  // An out-of-band 2.0 invitation from the Credo agent
  'POST /invitation': async (body) => {
    const record = await agent.didcomm.oob.createInvitation({
      didCommVersion: 'v2',
      multiUseInvitation: body.reusable === true,
      goal: typeof body.goal === 'string' ? body.goal : 'Credo interop peer',
      goalCode: typeof body.goalCode === 'string' ? body.goalCode : undefined,
    })
    const invitation = record.outOfBandInvitation.v2Invitation ?? record.outOfBandInvitation
    return {
      outOfBandId: record.id,
      invitation: invitation.toJSON(),
      url: invitation.toUrl({ domain: 'https://credo.example' }),
    }
  },

  // Accept an out-of-band 2.0 invitation from the Rust agent
  'POST /receive-invitation': async (body) => {
    const { outOfBandRecord, connectionRecord } = await agent.didcomm.oob.receiveInvitationFromUrl(String(body.url), {
      label: 'Credo interop peer',
    })
    return { outOfBandId: outOfBandRecord.id, connection: connectionRecord ? connectionJson(connectionRecord) : null }
  },

  'GET /connections': async () => (await agent.didcomm.connections.getAll()).map(connectionJson),

  'POST /basic-message': async (body) => {
    const record = await agent.didcomm.basicMessages.sendMessage(String(body.connectionId), String(body.content))
    return { id: record.id, threadId: record.threadId }
  },

  'POST /ping': async (body) => {
    const message = await agent.didcomm.connections.sendPing(String(body.connectionId), {
      responseRequested: body.responseRequested !== false,
    })
    return { id: message.id }
  },

  // Mediator only: its mediation records
  'GET /mediations': async () => {
    const { DidCommMediationRepository } = await import('@credo-ts/didcomm')
    const records = await agent.dependencyManager.resolve(DidCommMediationRepository).getAll(agent.context)
    return records.map((r) => ({
      id: r.id,
      state: r.state,
      role: r.role,
      connectionId: r.connectionId,
      routingDid: r.routingDid,
      recipientDids: r.recipientDids ?? [],
    }))
  },

  // Issuer: a did:key to sign credentials with
  'POST /issuer-did': async () => {
    const result = await agent.dids.create({ method: 'key', options: { createKey: { type: { kty: 'OKP', crv: 'Ed25519' } } } })
    if (!result.didState.did) throw new Error(`could not create a did:key: ${JSON.stringify(result.didState)}`)
    return { did: result.didState.did }
  },
  // Issuer: offer an SD-JWT VC; Credo issues it when the holder asks
  'POST /offer-credential': async (body) => {
    const record = await agent.didcomm.credentials.offerCredential({
      connectionId: String(body.connectionId),
      protocolVersion: 'v2',
      comment: body.comment as string | undefined,
      credentialFormats: {
        sdJwtVc: {
          credential: body.credential as never,
          bindingRequired: body.bindingRequired !== false,
          selectivelyDisclosableClaims: body.selectivelyDisclosableClaims as never,
          didCommSignedAttachmentBinding: (body.binding as never) ?? {},
        },
      },
    })
    return { id: record.id, threadId: record.threadId }
  },
  // Issuer: offer a W3C JSON-LD credential, signed with `proofType` when the holder asks
  'POST /offer-ld-credential': async (body) => {
    const record = await agent.didcomm.credentials.offerCredential({
      connectionId: String(body.connectionId),
      protocolVersion: 'v2',
      comment: body.comment as string | undefined,
      credentialFormats: {
        jsonld: {
          credential: body.credential as never,
          options: { proofType: String(body.proofType ?? 'Ed25519Signature2018'), proofPurpose: 'assertionMethod' },
        },
      },
    })
    return { id: record.id, threadId: record.threadId }
  },
  // Whether this Credo signs Ed25519Signature2020 with a did:key (credo-ts PR 3456, not in the pinned alpha)
  'GET /features': async () => ({ didKeyEd25519Signature2020: 'getKeyDidVerificationMethodOfType' in credoCore }),
  'GET /credentials': async () =>
    (await agent.w3cCredentials.getAll()).map((r) => ({ id: r.id, credential: r.firstCredential.jsonCredential })),
  'GET /credential-exchanges': async () =>
    (await agent.didcomm.credentials.getAll()).map((r) => ({
      id: r.id,
      threadId: r.threadId,
      connectionId: r.connectionId,
      state: r.state,
      errorMessage: r.errorMessage,
    })),
  // Verifier: ask for a DCQL presentation; Credo verifies it when it comes
  'POST /request-proof': async (body) => {
    const record = await agent.didcomm.proofs.requestProof({
      connectionId: String(body.connectionId),
      protocolVersion: 'v2',
      comment: body.comment as string | undefined,
      proofFormats: { dcql: { dcqlQuery: body.dcqlQuery as never } },
    })
    return { id: record.id, threadId: record.threadId }
  },
  // Verifier: ask for a DIF Presentation Exchange presentation (JSON-LD); Credo verifies it when it comes
  'POST /request-pex-proof': async (body) => {
    const record = await agent.didcomm.proofs.requestProof({
      connectionId: String(body.connectionId),
      protocolVersion: 'v2',
      comment: body.comment as string | undefined,
      proofFormats: {
        presentationExchange: {
          presentationDefinition: body.presentationDefinition as never,
          options: { challenge: body.challenge as string | undefined, domain: body.domain as string | undefined },
        },
      },
    })
    return { id: record.id, threadId: record.threadId }
  },
  'GET /proof-exchanges': async () =>
    Promise.all(
      (await agent.didcomm.proofs.getAll()).map(async (r) => ({
        id: r.id,
        threadId: r.threadId,
        connectionId: r.connectionId,
        state: r.state,
        isVerified: r.isVerified,
        errorMessage: r.errorMessage,
        presentation:
          r.state === 'done' || r.state === 'presentation-received'
            ? await agent.didcomm.proofs.getFormatData(r.id).then((d) => d.presentation ?? null).catch(() => null)
            : null,
      }))
    ),

  'GET /received': async () => received,
  // OpenID4VCI issuer: one SD-JWT VC configuration per vct, made on first use
  'POST /oid4vci/offer': async (body) => {
    const vct = String(body.doctype ?? body.vct ?? 'https://example.org/Membership')
    const proofAlgs = (body.proofAlgs as string[] | undefined) ?? (body.doctype ? ['ES256'] : ['EdDSA', 'ES256'])
    const signIn = body.signIn === true
    const extras = { batchSize: body.batchSize as number | undefined, encryption: body.encryption as Extras['encryption'] }
    const issuer = await openidIssuer(vct, proofAlgs, signIn, !!body.doctype, extras)
    const didUrl = await issuerDidUrl(body.issuerKey === 'P-256' ? 'P-256' : 'Ed25519')
    const { credentialOffer, issuanceSession } = await agent.modules.openid4vc.issuer!.createCredentialOffer({
      issuerId: issuer,
      credentialConfigurationIds: [configurationId(vct)],
      ...(signIn
        ? { authorizationCodeFlowConfig: { authorizationServerUrl: idpIssuer, issuerState: crypto.randomUUID() } }
        : {
            preAuthorizedCodeFlowConfig: body.txCode
              ? { txCode: { input_mode: 'numeric', length: String(body.txCode).length, description: 'The code from the issuer' } }
              : {},
          }),
      issuanceMetadata: {
        issuerDidUrl: didUrl,
        x509: body.issuer === 'x509',
        mdocSigner: body.mdocSigner,
        claims: body.claims ?? {},
        selectivelyDisclosable: body.selectivelyDisclosable,
        status: body.status,
        defer: body.defer,
      },
      // Credo's refresh tokens need DPoP
      ...(body.refresh ? { generateRefreshTokens: true, authorization: { requireDpop: true } } : {}),
      version: 'v1',
    })
    return { offer: credentialOffer, sessionId: issuanceSession.id, txCode: issuanceSession.userPin ?? null }
  },
  // The credentials that a session deferred are ready
  'POST /oid4vci/provide': async (body) => {
    provided.add(String(body.id))
    return {}
  },
  // How long access tokens last from now on
  'POST /oid4vci/token-lifetime': async (body) => {
    const config = agent.modules.openid4vc.issuer!.config as unknown as { options: { accessTokenExpiresInSeconds?: number } }
    config.options.accessTokenExpiresInSeconds = Number(body.seconds)
    return {}
  },
  'POST /oid4vci/session': async (body) => {
    const s = await agent.modules.openid4vc.issuer!.getIssuanceSessionById(String(body.id))
    return { id: s.id, state: s.state, errorMessage: s.errorMessage ?? null }
  },

  // OpenID4VP verifier: an authorization request for a DCQL query, signed with a did:key (client_id prefix
  // decentralized_identifier), answered by direct_post.jwt (encrypted) unless responseMode says direct_post
  'POST /oid4vp/request': async (body) => {
    const verifierId = await openidVerifier()
    const didUrl = await issuerDidUrl(body.signerKey === 'P-256' ? 'P-256' : 'Ed25519')
    const { authorizationRequest, verificationSession } = await agent.modules.openid4vc.verifier!.createAuthorizationRequest({
      verifierId,
      requestSigner: body.unsigned
        ? { method: 'none' }
        : body.x509
          ? {
              method: 'x5c',
              x5c: (await verifierCertificates()).chain,
              clientIdPrefix: body.x509 === 'hash' ? 'x509_hash' : 'x509_san_dns',
            }
          : { method: 'did', didUrl },
      dcql: { query: body.dcqlQuery as never },
      transactionData: body.transactionData as never,
      responseMode: (body.responseMode as never) ?? 'direct_post.jwt',
      version: 'v1',
    })
    return { request: authorizationRequest, sessionId: verificationSession.id }
  },
  // The verifier's X.509 root (to trust), and its leaf certificate (SAN dNSName localhost), both P-256
  // Revocation: a Token Status List (for SD-JWT VCs), as a JWT or (format 'cwt') a CWT, served at `uri`. Signed by
  // the OpenID issuer's did:key, or with an X.509 certificate under the issuer CA (see /x509/issuer-root): the
  // issuer's own ('issuer'), one delegated to sign status lists ('delegate'), or one that isn't ('undelegated').
  // Credo signs CWT lists only with X.509. An entry goes in a credential as `status: { status_list: { idx, uri } }`
  'POST /status-list': async (body) => {
    const id = crypto.randomUUID()
    // `base`: a published https address that the test maps to `openid`, for those that fetch https only
    const uri = `${body.base ?? openidBase}/status/${id}`
    const format = body.format === 'cwt' ? 'cwt' : 'jwt'
    const signer = (body.signer as ListSigner | undefined) ?? (format === 'cwt' ? 'issuer' : 'did')
    const { statusList } = await agent.tokenStatusList.createTokenStatusList({
      format,
      statusList: { statusListLength: 1024, bitsPerStatus: Number(body.bits ?? 2) as never },
      statusListUri: uri,
      ...(await listSigner(signer)),
      expiresAt: body.expires ? new Date(Date.now() + 3600000) : undefined,
      timeToLive: body.ttl === undefined ? undefined : Number(body.ttl),
    } as never)
    tokenStatusLists.set(id, { token: statusList as string | Uint8Array, format, signer })
    return { id, uri }
  },
  'POST /status-list/set': async (body) => {
    const id = String(body.id)
    const list = tokenStatusLists.get(id)
    if (!list) throw new Error(`no status list ${id}`)
    const { statusList } = await agent.tokenStatusList.updateTokenStatusList({
      format: list.format,
      token: list.token,
      status: { index: Number(body.index), status: Number(body.status) },
      ...(await listSigner(list.signer)),
    } as never)
    list.token = statusList as string | Uint8Array
    return { id }
  },
  // Revocation for JSON-LD credentials: a Bitstring Status List credential signed by `issuer` (a did:key from
  // /issuer-did), served at `uri`. Credo doesn't check these itself, but signs them like any credential
  'POST /bitstring-list': async (body) => {
    const id = crypto.randomUUID()
    const uri = `${body.base ?? openidBase}/bitstring/${id}`
    const list = { issuer: String(body.issuer), purpose: String(body.purpose ?? 'revocation'), bits: new Uint8Array(16 * 1024), uri }
    bitstringLists.set(id, { ...list, credential: await signBitstringList(list) })
    return { id, uri, context: STATUS_CONTEXT }
  },
  'POST /bitstring-list/set': async (body) => {
    const list = bitstringLists.get(String(body.id))
    if (!list) throw new Error(`no bitstring list ${body.id}`)
    const index = Number(body.index)
    const mask = 0x80 >> index % 8
    list.bits[Math.floor(index / 8)] = body.set === false ? list.bits[Math.floor(index / 8)] & ~mask : list.bits[Math.floor(index / 8)] | mask
    list.credential = await signBitstringList(list)
    return { id: body.id }
  },
  // The X.509 issuer's CA (to trust for issuers)
  'GET /x509/issuer-root': async () => ({ root: (await issuerCertificates()).root.toString('pem') }),
  'GET /x509/verifier-root': async () => {
    const { root, leaf } = await verifierCertificates()
    return { root: root.toString('pem'), leafSha256: Buffer.from(await crypto.subtle.digest('SHA-256', leaf.rawCertificate)).toString('base64url') }
  },
  // Holder: a credential from the issuer's key above, bound to a key of this agent. As SD-JWT VC, bound to a did:key or
  // (binding 'jwk') to a bare P-256 key; as mdoc, by the X.509 issuer; or as JSON-LD, by `credential.issuer`
  'POST /hold': async (body) => {
    const p256 = async () => {
      const key = await agent.kms.createKey({ type: { kty: 'EC', crv: 'P-256' } })
      return { id: key.keyId, jwk: Kms.PublicJwk.fromPublicJwk(key.publicJwk) }
    }
    const newDid = async () => {
      const did = (await agent.dids.create({ method: 'key', options: { createKey: { type: { kty: 'OKP', crv: 'Ed25519' } } } })).didState.did
      if (!did) throw new Error('could not create a did:key')
      return { did, didUrl: `${did}#${did.slice('did:key:'.length)}` }
    }
    if (body.format === 'mso_mdoc') {
      const key = await p256()
      const status = body.status as { idx: number; uri: string } | undefined
      const mdoc = await agent.mdoc.sign({
        docType: String(body.doctype),
        namespaces: body.claims as never,
        holderKey: key.jwk,
        issuerCertificate: (await issuerCertificates()).mdoc,
        validityInfo: { validUntil: new Date(Date.now() + 86400000) },
        statusInfo: status && { index: status.idx, uri: status.uri },
      })
      mdoc.deviceKeyId = key.id
      await agent.mdoc.store({ record: credoCore.MdocRecord.fromMdoc(mdoc) })
      return { issuer: null }
    }
    if (body.format === 'ldp_vc') {
      const holder = await newDid()
      const { issuer, ...rest } = body.credential as { issuer: string; credentialSubject: Record<string, unknown> }
      const signed = await agent.w3cCredentials.signCredential({
        format: credoCore.ClaimFormat.LdpVc,
        credential: credoCore.JsonTransformer.fromJSON(
          { ...rest, issuer, credentialSubject: { id: holder.did, ...rest.credentialSubject } },
          credoCore.W3cCredential,
        ),
        proofType: 'Ed25519Signature2018',
        verificationMethod: `${issuer}#${issuer.slice('did:key:'.length)}`,
      })
      await agent.w3cCredentials.store({ record: credoCore.W3cCredentialRecord.fromCredential(signed) })
      return { issuer, holder: holder.did }
    }
    const didUrl = await issuerDidUrl()
    const claims = body.claims as Record<string, unknown>
    const key = body.binding === 'jwk' ? await p256() : undefined
    const holder = key ? undefined : await newDid()
    const sdJwtVc = await agent.sdJwtVc.sign({
      payload: { vct: String(body.vct), ...claims, ...(body.status ? { status: { status_list: body.status } } : {}) } as never,
      holder: key ? { method: 'jwk', jwk: key.jwk } : { method: 'did', didUrl: holder!.didUrl },
      issuer: { method: 'did', didUrl },
      disclosureFrame: { _sd: Object.keys(claims) } as never,
    })
    if (key) sdJwtVc.kmsKeyId = key.id
    await agent.sdJwtVc.store({ record: credoCore.SdJwtVcRecord.fromSdJwtVc(sdJwtVc) })
    return { issuer: didUrl.split('#')[0], holder: holder?.did ?? null }
  },
  // Holder: answer an OpenID4VP link with the credentials that match, or decline it. `trust`: the verifier's CA (PEM)
  'POST /oid4vp/answer': async (body) => {
    const api = agent.modules.openid4vc.holder
    const resolved = await api.resolveOpenId4VpAuthorizationRequest(String(body.link), {
      trustedCertificates: body.trust ? [String(body.trust)] : undefined,
    })
    const authorizationRequestPayload = resolved.authorizationRequestPayload
    const verifier = (resolved.verifier as { effectiveClientIdPrefix?: string } | undefined) ?? null
    if (body.decline) {
      const declined = await api.declineOpenId4VpAuthorizationRequest({ authorizationRequestPayload })
      return { verifier, declined }
    }
    const answered = await api.acceptOpenId4VpAuthorizationRequest({
      authorizationRequestPayload,
      dcql: { credentials: api.selectCredentialsForDcqlRequest(resolved.dcql!.queryResult) },
      transactionData: resolved.transactionData?.map((entry) => ({ credentialId: entry.matchedCredentialIds[0] })),
    })
    return { verifier, ok: answered.ok, response: answered.serverResponse ?? null, redirectUri: answered.redirectUri ?? null }
  },
  'POST /oid4vp/session': async (body) => {
    const api = agent.modules.openid4vc.verifier!
    const session = await api.getVerificationSessionById(String(body.id))
    let dcql: unknown = null
    let transactionData: unknown = null
    if (session.state === 'ResponseVerified') {
      const verified = await api.getVerifiedAuthorizationResponse(session.id)
      transactionData = verified.transactionData?.map(({ decoded, credentialId }) => ({ decoded, credentialId })) ?? null
      dcql = verified.dcql
        ? {
            presentations: Object.fromEntries(
              Object.entries(verified.dcql.presentations).map(([id, list]) => [
                id,
                (list as Array<{ prettyClaims?: unknown; issuerClaims?: unknown; compact?: string }>).map((p) => ({ claims: p.prettyClaims ?? p.issuerClaims, compact: p.compact })),
              ])
            ),
          }
        : null
    }
    return { id: session.id, state: session.state, errorMessage: session.errorMessage ?? null, dcql, transactionData }
  },

  'POST /map-host': async (body) => {
    mappedHosts.set(String(body.origin), String(body.to))
    return {}
  },
  // Trust credentials by certificates under this CA (PEM)
  'POST /trust': async (body) => {
    agent.x509.config.addTrustedCertificate(String(body.certificate))
    return {}
  },
  // Holder: ask for what was offered on this thread. An SD-JWT VC is bound to a did:key, or (binding 'jwk') to a bare key
  'POST /accept-offer': async (body) => {
    const record = (await agent.didcomm.credentials.getAll()).find((r) => r.threadId === body.threadId && r.state === 'offer-received')
    if (!record) throw new Error(`no offer on thread ${body.threadId}`)
    const didCommSignedAttachment = !body.binding
      ? undefined
      : body.binding === 'jwk'
        ? { jwk: await newHolderKey('P-256') }
        : { kid: await newHolderDid(String(body.binding)) }
    await agent.didcomm.credentials.acceptOffer({
      credentialExchangeRecordId: record.id,
      credentialFormats: (didCommSignedAttachment ? { sdJwtVc: { didCommSignedAttachment } } : { jsonld: {} }) as never,
    })
    return { id: record.id }
  },
  // What a finished exchange brought, by thread: an id for /verify
  'POST /received-credential': async (body) => {
    const exchange = (await agent.didcomm.credentials.getAll()).find((r) => r.threadId === body.threadId)
    const stored = exchange?.credentials[0]
    if (!stored) throw new Error(`no credential on thread ${body.threadId}: ${exchange?.state} ${exchange?.errorMessage}`)
    return keep(
      stored.credentialRecordType === 'sd-jwt-vc'
        ? await agent.sdJwtVc.getById(stored.credentialRecordId)
        : await agent.w3cCredentials.getById(stored.credentialRecordId),
    )
  },
  // Holder: take what an OpenID4VCI link offers, each credential bound to a did:key or (binding 'jwk') a bare key
  'POST /oid4vci/accept': async (body) => {
    const api = agent.modules.openid4vc.holder
    const offer = await api.resolveCredentialOffer(String(body.offer))
    const token = await api.requestToken({ resolvedCredentialOffer: offer, txCode: (body.txCode as string | null) ?? undefined })
    return takeCredentials(offer, token, String(body.binding), undefined, Number(body.copies ?? 1), body.encrypted === true)
  },
  // Come back for what was deferred, with a new access token if there is a refresh token
  'POST /oid4vci/collect': async (body) => {
    const api = agent.modules.openid4vc.holder
    const { offer, token, deferred, encrypted } = waiting.get(String(body.offer))!
    const fresh = token.refreshToken
      ? await api.refreshToken({ refreshToken: token.refreshToken, issuerMetadata: offer.metadata, dpop: token.dpop })
      : token
    const credentials = []
    let dpop = fresh.dpop
    const still = []
    for (const one of deferred) {
      const taken = await api.requestDeferredCredentials({
        ...one,
        issuerMetadata: offer.metadata,
        accessToken: fresh.accessToken,
        dpop,
        credentialResponseEncryption: encrypted ? 'required' : undefined,
      })
      dpop = taken.dpop
      still.push(...taken.deferredCredentials)
      credentials.push(...(await acceptCredentials(offer, fresh.accessToken, taken.credentials, dpop)))
    }
    waiting.set(String(body.offer), { offer, token: { ...token, ...fresh } as Token, deferred: still, encrypted })
    return { credentials, deferred: still.length, refreshed: fresh.accessToken !== token.accessToken }
  },
  // The same after signing in: where to send the user, then the URL they came back to
  'POST /oid4vci/sign-in': async (body) => {
    const api = agent.modules.openid4vc.holder
    const offer = await api.resolveCredentialOffer(String(body.offer))
    const request = await api.resolveOpenId4VciAuthorizationRequest(offer, { clientId: String(body.clientId), redirectUri: String(body.redirectUri) })
    if (!('authorizationRequestUrl' in request)) throw new Error('no URL to sign in at')
    signIns.set(String(body.offer), { offer, request, clientId: String(body.clientId), redirectUri: String(body.redirectUri) })
    return { url: request.authorizationRequestUrl }
  },
  'POST /oid4vci/signed-in': async (body) => {
    const api = agent.modules.openid4vc.holder
    const { offer, request, clientId, redirectUri } = signIns.get(String(body.offer))!
    const { authorizationCode } = await api.parseAuthorizationCodeFromAuthorizationResponse({
      authorizationResponseRedirectUrl: String(body.url),
      resolvedCredentialOffer: offer,
    }) as { authorizationCode: string }
    const token = await api.requestToken({
      resolvedCredentialOffer: offer,
      code: authorizationCode,
      clientId,
      codeVerifier: request.codeVerifier,
      redirectUri,
      dpop: request.dpop,
    })
    return takeCredentials(offer, token, String(body.binding), clientId)
  },
  // Verifier: a credential this agent keeps (`id`, and which `copy` of an SD-JWT VC), or a vc+jwt. Checks its status, where Credo can
  'POST /verify': async (body) => {
    if (body.vcJwt) {
      const { isValid, error } = await agent.w3cV2Credentials.verifyCredential({ credential: String(body.vcJwt) } as never)
      return { isValid, error: error ? String(error) : null }
    }
    const record = kept.get(String(body.id))
    if (record instanceof credoCore.SdJwtVcRecord) {
      const result = await agent.sdJwtVc.verify({ sdJwtVc: record.credentialInstances[Number(body.copy ?? 0)].compactSdJwtVc })
      return { isValid: result.isValid, error: result.isValid ? null : String(result.error) }
    }
    if (record instanceof credoCore.MdocRecord) {
      const result = await agent.mdoc.verify(record.firstCredential, {})
      return { isValid: result.isValid, error: result.isValid ? null : String(result.error) }
    }
    const credential = (record as credoCore.W3cCredentialRecord).firstCredential
    const { isValid, error } = await agent.w3cCredentials.verifyCredential({ credential, verifyCredentialStatus: false } as never)
    return { isValid, error: error ? String(error) : null }
  },

  'POST /reset': async () => {
    received.length = 0
    return {}
  },
}

async function newHolderKey(crv: 'P-256' | 'Ed25519') {
  const type = crv === 'P-256' ? { kty: 'EC', crv } : { kty: 'OKP', crv }
  return Kms.PublicJwk.fromPublicJwk((await agent.kms.createKey({ type: type as never })).publicJwk)
}
/** The DID URL of a new did:key's key. */
async function newHolderDid(crv: string): Promise<string> {
  const type = crv === 'P-256' ? { kty: 'EC', crv } : { kty: 'OKP', crv: 'Ed25519' }
  const did = (await agent.dids.create({ method: 'key', options: { createKey: { type: type as never } } })).didState.did
  if (!did) throw new Error('could not create a did:key')
  return `${did}#${did.slice('did:key:'.length)}`
}

type Holder = typeof agent.modules.openid4vc.holder
type Offer = Awaited<ReturnType<Holder['resolveCredentialOffer']>>
type Token = Awaited<ReturnType<Holder['requestToken']>>
type SignInRequest = { codeVerifier?: string; dpop?: Token['dpop'] }
const signIns = new Map<string, { offer: Offer; request: SignInRequest; clientId: string; redirectUri: string }>()

// Credentials it holds, for /verify
const kept = new Map<string, unknown>()
function keep(record: unknown) {
  const id = crypto.randomUUID()
  kept.set(id, record)
  const credential = (record as { firstCredential: { prettyClaims?: unknown; issuerSignedNamespaces?: unknown; toJson?: () => unknown } }).firstCredential
  return { id, claims: credential.prettyClaims ?? credential.issuerSignedNamespaces ?? credential.toJson?.() }
}

type Taken = Awaited<ReturnType<Holder['requestCredentials']>>
const waiting = new Map<string, { offer: Offer; token: Token; deferred: Taken['deferredCredentials']; encrypted: boolean }>()

/** Ask for everything a token is good for, in so many copies, and tell the issuer that we took it. */
async function takeCredentials(offer: Offer, token: Token, binding: string, clientId?: string, copies = 1, encrypted = false) {
  const api = agent.modules.openid4vc.holder
  const each = <T>(make: () => Promise<T>) => Promise.all(Array.from({ length: copies }, make))
  const taken = await api.requestCredentials({
    resolvedCredentialOffer: offer,
    ...token,
    clientId,
    credentialResponseEncryption: encrypted ? 'required' : undefined,
    credentialBindingResolver: async ({ credentialFormat, supportsJwk }) =>
      supportsJwk && (binding === 'jwk' || credentialFormat === 'mso_mdoc')
        ? { method: 'jwk', keys: await each(() => newHolderKey('P-256')) }
        : { method: 'did', didUrls: await each(() => newHolderDid('Ed25519')) },
  })
  const credentials = await acceptCredentials(offer, token.accessToken, taken.credentials, taken.dpop)
  if (taken.deferredCredentials.length === 0) return { credentials }
  const id = crypto.randomUUID()
  waiting.set(id, { offer, token: { ...token, dpop: taken.dpop }, deferred: taken.deferredCredentials, encrypted })
  return { credentials, waiting: id }
}

async function acceptCredentials(offer: Offer, accessToken: string, taken: Taken['credentials'], dpop: Taken['dpop']) {
  const credentials = []
  for (const { record, credentialConfigurationId, notificationId } of taken) {
    if (notificationId) {
      await agent.modules.openid4vc.holder.sendNotification({
        metadata: offer.metadata,
        notificationId,
        accessToken,
        notificationEvent: 'credential_accepted' as never,
        dpop,
      })
    }
    credentials.push({ kind: credentialConfigurationId, copies: record.credentialInstances.length, ...keep(record) })
  }
  return credentials
}

const openidIssuers = new Map<string, string>()
const configurationId = (vct: string) => vct.replace(/[^A-Za-z0-9]/g, '_')
// One issuer per vct and proof algorithms (an issuer that takes ES256 proofs only, say)
type Extras = { batchSize?: number; encryption?: 'offered' | 'required' }
async function openidIssuer(vct: string, proofAlgs: string[], signIn = false, mdoc = false, { batchSize, encryption }: Extras = {}): Promise<string> {
  const name = `${vct} ${proofAlgs} ${signIn} ${mdoc} ${batchSize} ${encryption}`
  const known = openidIssuers.get(name)
  if (known) return known
  const required = encryption === 'required'
  const encryptionKey = async () => Kms.PublicJwk.fromKmsKey(await agent.kms.createKey({ type: { kty: 'EC', crv: 'P-256' } }))
  const { issuerId } = await agent.modules.openid4vc.issuer!.createIssuer({
    credentialConfigurationsSupported: {
      [configurationId(vct)]: mdoc ? {
        format: 'mso_mdoc',
        doctype: vct,
        proof_types_supported: { jwt: { proof_signing_alg_values_supported: proofAlgs as never } },
        cryptographic_binding_methods_supported: ['cose_key'],
        scope: configurationId(vct),
      } as never : {
        format: OpenId4VciCredentialFormatProfile.SdJwtDc,
        vct,
        proof_types_supported: { jwt: { proof_signing_alg_values_supported: proofAlgs as never } },
        cryptographic_binding_methods_supported: ['did:key', 'jwk'],
        scope: configurationId(vct),
      },
    },
    // Sign-in (authorization code flow): Credo is the authorization server, and sends the user on to the
    // identity provider below
    authorizationServerConfigs: signIn
      ? [
          {
            type: 'chained',
            issuer: idpIssuer,
            dpop: { policy: 'disallowed' },
            clientAuthentication: { type: 'clientSecret', clientId: 'credo', clientSecret: 'credo-secret' },
            scopesMapping: { [configurationId(vct)]: ['profile'] },
          },
        ]
      : undefined,
    batchCredentialIssuance: batchSize ? { batchSize } : undefined,
    credentialRequestEncryption: encryption ? { required, keys: [await encryptionKey()] } : undefined,
    credentialResponseEncryption: encryption ? { required } : undefined,
    display: [{ name: 'Credo test issuer', locale: 'en' }],
  })
  openidIssuers.set(name, issuerId)
  return issuerId
}
let certificates: { root: X509Certificate; leaf: X509Certificate; chain: X509Certificate[] } | undefined
async function verifierCertificates() {
  if (certificates) return certificates
  const p256 = async () => (await agent.kms.createKey({ type: { kty: 'EC', crv: 'P-256' } })).publicJwk
  const rootKey = Kms.PublicJwk.fromPublicJwk(await p256())
  const leafKey = Kms.PublicJwk.fromPublicJwk(await p256())
  const root = await agent.x509.createCertificate({
    authorityKey: rootKey,
    issuer: { commonName: 'Credo test verifier CA', countryName: 'NL' },
    extensions: { basicConstraints: { ca: true, markAsCritical: true }, keyUsage: { usages: [X509KeyUsage.KeyCertSign] } },
  })
  const leaf = await agent.x509.createCertificate({
    authorityKey: rootKey,
    subjectPublicKey: leafKey,
    issuer: { commonName: 'Credo test verifier CA', countryName: 'NL' },
    subject: { commonName: 'Credo test verifier', countryName: 'NL' },
    extensions: {
      subjectAlternativeName: { name: [{ type: 'dns', value: 'localhost' }] },
      keyUsage: { usages: [X509KeyUsage.DigitalSignature] },
    },
  })
  leaf.keyId = leafKey.keyId
  agent.x509.config.addTrustedCertificate(root.toString('base64'))
  certificates = { root, leaf, chain: [leaf] }
  return certificates
}

// An issuer CA, the issuer's certificate (SAN dNSName localhost), one delegated to sign its status lists
// (id-kp-oauthStatusSigning) and one that isn't, all P-256
type IssuerCertificates = { mdoc: X509Certificate; root: X509Certificate; issuer: X509Certificate; delegate: X509Certificate; undelegated: X509Certificate }
let issuerCerts: IssuerCertificates | undefined
let issuerRootKey: Kms.PublicJwk | undefined
async function issuerCertificates(): Promise<IssuerCertificates> {
  if (issuerCerts) return issuerCerts
  const p256 = async () => Kms.PublicJwk.fromPublicJwk((await agent.kms.createKey({ type: { kty: 'EC', crv: 'P-256' } })).publicJwk)
  const rootKey = await p256()
  issuerRootKey = rootKey
  const ca = { commonName: 'Credo test issuer CA', countryName: 'NL' }
  const root = await agent.x509.createCertificate({
    authorityKey: rootKey,
    issuer: ca,
    extensions: { basicConstraints: { ca: true, markAsCritical: true }, keyUsage: { usages: [X509KeyUsage.KeyCertSign] } },
  })
  const leaf = async (commonName: string, statusSigning: boolean, mdoc = false) => {
    const key = await p256()
    const certificate = await agent.x509.createCertificate({
      authorityKey: rootKey,
      subjectPublicKey: key,
      issuer: ca,
      subject: { commonName, countryName: 'NL' },
      extensions: {
        subjectAlternativeName: { name: [{ type: 'dns', value: 'localhost' }] },
        keyUsage: { usages: [X509KeyUsage.DigitalSignature] },
        ...(mdoc ? { extendedKeyUsage: { usages: [X509ExtendedKeyUsage.MdlDs] } } : {}),
        ...(statusSigning ? { extendedKeyUsage: { usages: [X509ExtendedKeyUsage.OauthStatusSigning] } } : {}),
      },
    })
    certificate.keyId = key.keyId
    return certificate
  }
  // Credo's own verifier trusts it too
  agent.x509.config.addTrustedCertificate(root.toString('base64'))
  issuerCerts = {
    root,
    mdoc: await leaf('Credo document signer', false, true),
    issuer: await leaf('Credo test issuer', false),
    delegate: await leaf('Credo test status lists', true),
    undelegated: await leaf('Credo test other service', false),
  }
  return issuerCerts
}
// mdoc document signers with other key types, under the same CA
const mdocSigners = new Map<string, X509Certificate>()
async function mdocSigner(type: 'P-384' | 'Ed25519'): Promise<X509Certificate> {
  const known = mdocSigners.get(type)
  if (known) return known
  await issuerCertificates()
  const key = Kms.PublicJwk.fromPublicJwk(
    (await agent.kms.createKey({ type: (type === 'Ed25519' ? { kty: 'OKP', crv: 'Ed25519' } : { kty: 'EC', crv: 'P-384' }) as never })).publicJwk,
  )
  const certificate = await agent.x509.createCertificate({
    authorityKey: issuerRootKey!,
    subjectPublicKey: key,
    issuer: { commonName: 'Credo test issuer CA', countryName: 'NL' },
    subject: { commonName: `Credo ${type} document signer`, countryName: 'NL' },
    extensions: { keyUsage: { usages: [X509KeyUsage.DigitalSignature] } },
  })
  certificate.keyId = key.keyId
  mdocSigners.set(type, certificate)
  return certificate
}
async function listSigner(signer: ListSigner) {
  if (signer === 'did') return { signer: { method: 'did', didUrl: await issuerDidUrl() }, alg: 'EdDSA' }
  return { signer: { method: 'x5c', x5c: [(await issuerCertificates())[signer]] }, alg: 'ES256' }
}

let openidVerifierId: string | undefined
async function openidVerifier(): Promise<string> {
  if (!openidVerifierId) {
    const verifier = await agent.modules.openid4vc.verifier!.createVerifier({ clientMetadata: { client_name: 'Credo test verifier' } })
    openidVerifierId = verifier.verifierId
  }
  return openidVerifierId
}
// A did:key per key type, to sign credentials (and requests) with
const openidDidUrls = new Map<string, string>()
async function issuerDidUrl(crv: 'Ed25519' | 'P-256' = 'Ed25519'): Promise<string> {
  const known = openidDidUrls.get(crv)
  if (known) return known
  const type = crv === 'P-256' ? { kty: 'EC', crv: 'P-256' } : { kty: 'OKP', crv: 'Ed25519' }
  const result = await agent.dids.create({ method: 'key', options: { createKey: { type: type as never } } })
  const did = result.didState.did
  if (!did) throw new Error('could not create a did:key')
  const didUrl = `${did}#${did.slice('did:key:'.length)}`
  openidDidUrls.set(crv, didUrl)
  return didUrl
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = []
  for await (const chunk of req) chunks.push(chunk as Buffer)
  const text = Buffer.concat(chunks).toString('utf8')
  return text ? (JSON.parse(text) as Record<string, unknown>) : {}
}

function send(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

const control = createHttpServer(async (req, res) => {
  const route = routes[`${req.method} ${req.url?.split('?')[0]}`]
  if (!route) return send(res, 404, { error: `no route ${req.method} ${req.url}` })
  try {
    send(res, 200, await route(await readJson(req)))
  } catch (error) {
    console.error('control request failed', error)
    send(res, 500, { error: error instanceof Error ? `${error.message}\n${error.stack}` : String(error) })
  }
})
const controlPort = await freePort()
control.listen(controlPort, '127.0.0.1', () => {
  printReady(
    JSON.stringify({ ready: true, control: `http://127.0.0.1:${controlPort}`, didcomm: didcommEndpoint, openid: openidBase })
  )
})

const openidServer = openidApp.listen(openidPort, '127.0.0.1')

const shutdown = async () => {
  control.close()
  openidServer.close()
  await agent.shutdown().catch(() => undefined)
  process.exit(0)
}
process.on('SIGTERM', shutdown)
process.on('SIGINT', shutdown)
// Stop when the test that started us goes away
process.stdin.on('end', shutdown)
process.stdin.resume()
