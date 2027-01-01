# Open Wallet Tauri

A DIDComm v2 and OpenID4VC wallet in pure Rust: an agent, a Tauri app over it for the desktop (and
[Android](#android)), and a command line wallet (`owt`). No AnonCreds.

It is tested for interop against [Credo](https://github.com/openwallet-foundation/credo-ts) 0.8
(`@credo-ts/node`), the DIDComm stack under Bifold, at the versions Bifold pins.

## Layout

| Path | What |
| --- | --- |
| `crates/owt-didcomm` | DIDComm v2 without I/O: messages, JWE authcrypt (`ECDH-1PU+A256KW`, `A256CBC-HS512`) and anoncrypt (`ECDH-ES+A256KW`; `A256CBC-HS512`, `A256GCM`, `XC20P`), JWS (EdDSA), forward wrapping and routing, `from_prior`, did:peer:4, did:peer:2, did:key; also the compact `ECDH-ES` JWE to a P-256 key (`A128GCM`, `A256GCM`) that OpenID4VP responses use |
| `crates/owt-vc` | Credentials without I/O: SD-JWT VC (`dc+sd-jwt`) verification, selective presentation with a Key Binding JWT, DCQL matching; W3C JSON-LD credentials with Linked Data Proofs (Ed25519Signature2018/2020 over our own JSON-LD expansion and RDFC-1.0 canonicalization, in safe mode, with Credo's bundled contexts), signed presentations, DIF Presentation Exchange matching; issuing these, mdocs and `vc+jwt`, with the signature made elsewhere if need be; status lists, read and written |
| `crates/owt-agent` | The agent framework, for wallets and services: connections over out-of-band 2.0, Trust Ping 2.0, Basic Message 2.0, Discover Features 2.0, problem reports, HTTP and WebSocket transports both ways, peers with a did:web, events. A service mounts `Agent::router` in its own server (did-com-o-tron and ca-example-cawg do). Other protocols register as a `Protocol`, records go to any `Storage`, and `Hooks` cover how an agent is reached |
| `crates/owt-holder` | The wallet agent on that framework: the wallet file (encrypted at rest, key in the OS keychain or behind a passphrase) and its backups, using a mediator, holding and presenting credentials over DIDComm, OpenID4VCI and OpenID4VP, CAWG enrollment and sign-off. Also the `owt` CLI |
| `crates/owt-verifier` | The verifier's side, for services on that framework: Present Proof 2.0 over DIDComm and OpenID4VP 1.0, and one result for both. See [Verifying presentations](#verifying-presentations) |
| `crates/owt-issuer` | The issuer's side, for services on that framework: Issue Credential 2.0 over DIDComm and OpenID4VCI 1.0, status lists and revocation. See [Issuing credentials](#issuing-credentials) |
| `apps/wallet` | The desktop wallet: a Tauri 2 shell (`src-tauri`, crate `owt-wallet`) over the agent, with a plain HTML/JS UI (`ui`, no build step): unlock, connections and chat, mediator, credential offers and proof requests (DIDComm and OpenID4VC links), credentials, backups, wallet-file security |
| `interop/credo` | A Credo peer (also an issuer, verifier or mediator, over DIDComm and OpenID4VC) with a JSON control API that the interop tests drive |
| `interop/trqp` | A trust registry for the TRQP tests |
| `interop/utopia` | A service made with Utopia World's `utopia-didcomm-kit`, for the [selective disclosure](#selective-disclosure-credentials-utopia-world) tests, and the app's window in a browser, to test it scanning QR codes |

## What works with Credo

The tests in `crates/owt-holder/tests/credo_interop.rs` check each of these against a live Credo agent:

- Rust accepts a Credo out-of-band 2.0 invitation; its first message (a trust ping with the invitation as `pthid`)
  makes the connection on Credo's side
- Credo accepts a Rust invitation; Credo's first message makes the connection on the Rust side
- Basic messages and trust pings both ways
- Credo's DID rotation on a reusable invitation (`from_prior`), which the Rust side verifies and follows
- Discover Features 2.0
- A wallet with no endpoint of its own: Credo answers on the same HTTP exchange (`return_route: all`)
- A Credo mediator (`peer.ts --mediator`): Coordinate Mediation 2.0 grant and keylist updates; our DIDs name its
  routing DID as their endpoint, and Credo peers forward through it
  - Message Pickup 4.0 by polling (status-request, delivery-request, messages-received)
  - Live delivery: the mediator pushes messages over our WebSocket (reopened, with backoff, if it drops). We ping it every
    15 s, and one that doesn't answer is dropped: a connection can die without a sign, when the computer slept or the
    network changed. The app also picks up every 5 minutes, in case the mediator stopped pushing
  - As invitee and as inviter, with the Rust wallet not listening at all
  - Moving existing connections onto a mediator, first or replacement: we rotate our DID (`from_prior`), Credo
    follows, and the DIDs left behind come off the old mediator's keylist once it is drained
  - Keylist query, and keylist removal when a connection is deleted
- The Cloudflare mediator ([didcomm-mediator-durable-object](https://github.com/Cognitive-Proof/didcomm-mediator-durable-object))
  between us and Credo, with the wallet not listening at all: Credo forwards to it over HTTPS, and we pick up
  (polling) or take live delivery over its WebSocket. Credo issues a JSON-LD credential and an SD-JWT VC and
  verifies Presentation Exchange and DCQL presentations this way; as inviter, with a 64 KB message. Skipped unless
  `OWT_TEST_CLOUDFLARE_MEDIATOR` names the mediator's `.mediator/admin.json` (or `dev.json`), from which each test
  mints its own invitation
- Credentials, as holder (Credo issues and verifies):
  - Issue Credential 2.0 with SD-JWT VC (`dc+sd-jwt`, Aries RFC 0884): the credential is checked against the offer
    (claims, promised selective disclosability, issuer signature by an `assertionMethod` key) and bound to a fresh
    did:key per credential (`didcomm_signed_attachment` binding proof)
  - Present Proof 2.0 with DCQL: only the claims asked for are disclosed, with a Key Binding JWT for the verifier's
    `audience` (checked to be the connection's peer) and nonce; Credo verifies it
  - Issue Credential 2.0 with W3C JSON-LD (`aries/ld-proof-vc-detail@v1.0`, Aries RFC 0593), signed by Credo with
    Ed25519Signature2018: checked to be the credential requested, signed as agreed by its issuer's `assertionMethod`
    key. Either Credo offers (a credential with no subject: a bearer credential), or we propose one naming a fresh
    did:key of ours as `credentialSubject.id` and take the offer when it is what we proposed
  - Present Proof 2.0 with DIF Presentation Exchange (`dif/presentation-exchange/*@v1.0`): fields, filters,
    `is_holder`, submission requirements; one JSON-LD presentation, signed by the credentials' subject for the
    verifier's challenge and domain, with the `presentation_submission` in it; Credo verifies it
  - Declining an offer or a request it cannot (or won't) answer

- OpenID4VC, as wallet, against Credo's OpenID4VC issuer and verifier (`@credo-ts/openid4vc`, OpenID4VCI 1.0 and
  OpenID4VP 1.0):
  - ISO mdoc (`mso_mdoc`) as holder: documents signed with ES256, ES384 or EdDSA, P-256 (preferred) or Ed25519
    device keys, SHA-256 item digests. Add the issuer CA under Trusted issuers. The wallet checks the document
    signer certificate (and, for an mDL, its mDL document signer key purpose), the signed validity interval, device
    key and item digests. DCQL requests need a matching `doctype_value` and explicit
    namespace and element paths. The device signs the OpenID4VP transcript for direct_post or direct_post.jwt.
    A referenced token status list must confirm valid status before sharing, subject to the list cache.
    Run `OWT_REQUIRE_INTEROP=1 cargo test -p owt-holder --test credo_interop mdoc_openid` with the Credo peer installed.
  - OpenID4VCI: a credential offer link (`openid-credential-offer://` or `haip-vci://`, by value or
    `credential_offer_uri`) is read, with the issuer's and authorization server's metadata, and kept until the user
    accepts. The pre-authorized code flow, with a transaction code when the issuer sends one (a wrong code may be
    typed again), and the authorization code flow for an offer that needs the user to sign in with the issuer:
    a pushed authorization request (PAR) with PKCE (S256) and the offer's `issuer_state`, the browser sent to the
    issuer and back (to a loopback address in the app and CLI), `state` and the answer's `iss` checked, a cancelled
    sign-in may be tried again. Credo runs it as a chained authorization server in front of a stand-in identity
    provider. DPoP-bound tokens (RFC 9449, a fresh key per offer, with `DPoP-Nonce` retries), the nonce endpoint, a
    `jwt` proof from a fresh did:key (or JWK) per credential, and the notification endpoint. The SD-JWT VC is
    verified and must be the `vct` offered, bound to our key. Credo then also verifies a DIDComm presentation of it
  - Batches: an issuer that gives several copies at once is asked for up to 10, each for a key of its own. They must say
    the same. Each presentation uses the least shown copy that isn't revoked, so that verifiers who compare can't tell
    by its key or signature that they saw the same person. When all were shown, they are used again: the wallet doesn't
    ask for new ones
  - Deferred issuance: an accepted offer waits, in the wallet file, for what the issuer gives later. The wallet asks again
    when the issuer allows it, while it is open (or with `collect`, or Ask now), with a new token if the issuer gave a
    refresh token. Errors that may pass leave it waiting; declining the offer stops it
  - Client authentication by attestation (`attest_jwt_client_auth`), for issuers that only serve genuine wallets: whoever
    builds a wallet with `owt-holder` gives `AgentConfig::attester` what asks their wallet provider to vouch for a key, a new
    one per offer. The app and the CLI have no wallet provider, and say so when an issuer wants one
  - Encrypted requests and answers (`ECDH-ES` with P-256, and AES-GCM), whenever the issuer can, with a new key for each
    answer. An answer in the clear is then refused
  - Key types: credentials are bound to a P-256 key (ES256) when the issuer takes it, as all verifiers of the high
    assurance profile (HAIP) do, else to an Ed25519 one. Verifiers that say which they take aren't given a credential
    bound to another
  - OpenID4VP: a request link (`openid4vp://`, `haip-vp://`…) is read, its request object fetched (`request_uri`,
    GET or POST) and checked: signed with a key of the DID its `client_id` names (`decentralized_identifier:`); or
    by an X.509 certificate (`x509_san_dns:`, whose DNS name the certificate must hold and the `response_uri` must
    be on, or `x509_hash:`, the certificate's hash), whose `x5c` chain must lead to a certificate the user trusts
    (Settings → Trusted certificates, or `owt trust`), checked for validity and CA constraints; or unsigned only from a
    `redirect_uri:` client whose answer goes back to that URI. An untrusted verifier is refused with the CA to
    trust. The DCQL query is answered with
    only the claims asked for and a Key Binding JWT for the verifier's `client_id` and nonce, by `direct_post` or
    `direct_post.jwt` (encrypted with ECDH-ES to the verifier's P-256 key, Credo's default); Credo decrypts and
    verifies it. Declining tells the verifier (`access_denied`) and shares nothing
  - A request may ask the user to agree to something with a credential, such as a payment (`transaction_data`). The app
    shows all that it says, and a hash of it is signed in the Key Binding JWT of the SD-JWT VC used, or by the device key
    of the mdoc. An mdoc can agree only to the types that its issuer allowed in it, and to one of each. The wallet takes
    only types it can show: walt.id's payment and account access in the app and CLI, and those that other apps give in
    `AgentConfig::transaction_types` (by default none). An unknown type or field, or a value that could mislead,
    is refused (`invalid_transaction_data`). In the CLI, agreeing takes `present <id> --agree`
  - Every URL must be https, except on the loopback interface, where the tests' issuer and verifier run

- Revocation (credential status), checked when a credential arrives, when the app opens, and on request:
  - SD-JWT VC: a Token Status List (`status.status_list`), that Credo creates and updates as a `statuslist+jwt` or
    as a CWT (COSE_Sign1, `application/statuslist+cwt`, the form mdoc uses too); checked for its `sub`, signature
    and expiry, 1, 2, 4 or 8-bit statuses (valid, revoked, suspended, the issuer's own). A DID issuer's list is
    signed by a key of its DID. An X.509 issuer's list (`x5c`, `x5chain`) is signed by a certificate under the same
    trusted CA as the issuer's: the issuer's own, or one delegated to sign status lists (id-kp-oauthStatusSigning).
    Credo's verifier also checks the status of what the wallet presents
- SD-JWT VC issuers named by an X.509 certificate (`x5c`): the chain must lead to a CA the user trusts for issuers,
  and the certificate must name the `iss` URL (its URI, or its host as a DNS name). Trusted certificates say what
  they vouch for: verifiers, issuers, or both
  - JSON-LD: a Bitstring Status List (or StatusList2021) entry in `credentialStatus`; the list is a credential that
    Credo signs, verified like any other (Linked Data Proof, issuer, validity), for the entry's purpose
    (revocation, suspension, message). Credo 0.8 alpha won't verify a JSON-LD credential with a `credentialStatus`
    at all, so that part is tested on the wallet side only
  - A credential known to be revoked or suspended isn't offered to verifiers (DCQL, Presentation Exchange,
    OpenID4VP). A list that can't be fetched keeps the last known status and records why. Lists are cached as long as
    the issuer says (`ttl`, `exp`), else five minutes

## Selective-disclosure credentials: Utopia World

The wallet takes and shows W3C VC 2.0 credentials signed with the Data Integrity cryptosuite `ecdsa-sd-2023`, as the
services of [Utopia World](https://utopia-world.dev) issue them (`crates/owt-vc/src/sdvc.rs`, `crates/owt-holder/src/sdvc.rs`):

- Issue Credential 2.0 and Present Proof 2.0 over DIDComm v2, with the `utopia/sd-vc-*@v1` and `utopia/sd-vp-*@v1`
  attachments. The credential must be the one offered
- A presentation shows the fields asked for, plus those that every presentation shows: issuer, validity, status entry and
  holder ID. The wallet lists them all first. It is signed `eddsa-rdfc-2022`
- All of these credentials are bound to one standing did:key of the wallet, so verifiers can link them
- Their services answer through a mediator, so set one up first (Settings → Mediator)

The tests need Utopia World's repositories beside this one, with `utopia-didcomm-kit` built, and a MongoDB. Without them they
are skipped, unless `OWT_REQUIRE_UTOPIA=1`:

```bash
docker run -d --rm --name owt-interop-mongo -p 127.0.0.1:27100:27017 mongo:8
cargo test -p owt-holder --test utopia_interop
```

### Agents

An agent such as [Utopia Agent](https://github.com/Cognitive-Proof/utopia-agent) acts for the person on websites
(`crates/owt-holder/src/agents.rs`, protocol `https://utopia-world.dev/protocols/agent-approval/1.0`). The person lets it act, and
allows each site. When a site wants something of the person, the agent passes the site's signed invitation on. The wallet
connects only if that site signed it, for that agent, and the person allowed the site. It then takes the site's terms, which
agrees to nothing, and shows them. To agree is an `AcceptancePresentation` of all of them, which goes to the site and not to the
agent. It can be taken back under Credentials.

The test needs `utopia-agent` and `utopia-video-rental` beside this repository, and the MongoDBs they name:

```
cargo test -p owt-holder --test utopia_agent
```

## Signing certificates from a CAWG CA

The wallet does the applicant's side of CAWG Certificate Enrollment 1.0, draft revision 3 (`crates/owt-holder/src/cawg.rs`), as
[ca-example-cawg](https://github.com/Cognitive-Proof/ca-example-cawg) runs it: it gets an X.509 certificate for an
Ed25519 key it makes and keeps, for signing CAWG identity assertions (`cawg.x509.cose`) in C2PA manifests.

- Out-of-band invitations with goal code `cawg.cert-enroll`, from a link, a QR code or the app's Certificates tab
  (Connections refuses them, since connecting would use up the single-use invitation). Each exchange gets a DID
  without an endpoint and stays on the CA's WebSocket, where the CA sends `status` and `issue`
- `request` with a PKCS#10 CSR, `challenge`, `response` with a detached EdDSA JWS by the key (`proof`, JCS of the
  message statement), then `status` / `issue` and `ack`. The statement covers the message's addresses, times, body and
  attachments (`crates/owt-holder/src/exchange.rs`)
- The CA proves its did:web in its `challenge`. Where the invitation doesn't already say which CA it is, the wallet shows
  the proven host and goes on only when the person approves it (`owt approve-ca`)
- Proofing: web enrollment (the wallet shows the key's fingerprint to confirm on the CA's site) and email codes
  (with retries after a wrong code). A code is sent only after the person says that the fingerprint in the email is the
  one the wallet shows (`owt code <enrollment> <code> <fingerprint>`), so nobody else's request can get it
- The chain must lead to a CA trusted for signing certificates (Settings, or `owt trust <file> signing`), certify the
  wallet's key, carry digitalSignature and documentSigning, not be a CA, and name the email. Otherwise the wallet
  sends `chain-mismatch` and the CA revokes the certificate
- Offers: a CA lists certificates for more than an email address, such as a verified person, a professional name or a
  member of an organization (Certificate Enrollment Manifest 1.0, `crates/owt-holder/src/offer.rs`). The wallet finds
  them from the CA's did:web document, and shows what will be public, what only the CA sees, what it says it keeps, its
  rules and its agreement. An offer the wallet doesn't fully understand is listed as unsupported, and can't be chosen.
  The CA does its checks on its own page, which may ask for a card over a separate invitation
- Under an offer the CA sends a `preview`: every field of the certificate, and the agreement's text. Nothing is issued
  without the person's yes to both, which the key signs (`approval`). A preview must fit the offer that was shown, and
  the certificate must say exactly what was approved, or the wallet refuses it and the CA revokes it. Such a
  certificate has no email: its key (`did:key`) names the person in a Sign-off. It can't be renewed, only requested again
- Renewal (new key; `prior-proof` by the old key; the old certificate stays in force until it expires) and revocation (`revoke` signed by
  the certificate's key), each with a fresh invitation
- Keys and certificates are kept in the encrypted wallet file. An exchange left open when the app quits fails, and
  starts again with a new invitation

In the app, Certificates → "See what the CA offers" takes the CA's address or its invitation. With `owt`:

```
ca-offers <the CA's address>
enroll-offer <invitation> <offer>
approve-ca <enrollment>
certificate-preview <enrollment>
approve-certificate <enrollment> <code from the preview>     (or decline-enrollment <enrollment>)
```

Test against a running CA (`SIMULATED_PERSON=1 cargo run` in its checkout; without the setting it has no offers, and
their tests are skipped). `tests/enrollment_offer.rs` needs no CA: it has a stand-in, which also misbehaves.

```bash
OWT_CAWG_CA=http://localhost:4011 cargo test -p owt-holder --test cawg_interop
```

```bash
OWT_CAWG_CA=http://localhost:4011 cargo test -p owt-wallet --test ipc cawg_ca
```

## Signing content credentials: CAWG Sign-off

With such a certificate the wallet signs CAWG identity assertions for a requester's C2PA manifests, as the wallet in
CAWG Sign-off 1.0, draft revision 3 ([did-com-o-tron](https://github.com/Cognitive-Proof/did-com-o-tron) `docs/protocols`;
`crates/owt-holder/src/signoff.rs`, with the credential and COSE checks in `crates/owt-vc/src/cawg.rs`):

- Invitations with goal code `cawg.signoff` or `cawg.delegate`, from a link, a QR code or the Certificates tab. The
  wallet connects on the requester's WebSocket, pings, and shows the `request`: the asset (thumbnail, hash), the
  purpose, the assertions it will sign over, the roles, any consent credential and private terms, any delegation
- Who asks: the requester signs its `request` with a key of its did:web (`requester-proof`), and the wallet shows that
  host. A request without a proof, with a wrong one, or from a host that can't be asked for its keys is refused
  (`…requester-unverified`)
- `identify` and `cosign`: a certificate or an identity card answers. A credential may name the person by the email of
  their certificate, by the key, or by a page on the requester's own proven host, and by nothing else. Each must be for the
  file that the request shows
- Every message says when it was made and when it expires, and has only the fields and attachments of its kind. One that
  comes again gets the same answer again and does nothing twice
- `direct`: approving sends `consent` (the certificate chain, a proof by its key, the consent credential cosigned
  with `eddsa-jcs-2022`). The `sign-request` that follows is signed only if its COSE `Sig_structure` is
  `cawg.x509.cose` with EdDSA, references exactly the announced assertions plus a hard binding, has the requested
  roles and no other fields, and names our certificate. The `ack`'s identity assertion is checked against what was
  signed (same `signer_payload`, our signature, detached payload, zero padding)
- `delegate`: approving issues a `CawgDelegationCredential` (scope, at most 31 days, the requester's status list
  entry) signed by the certificate's key; the requester returns it countersigned. Notices of what an agent signed
  under it arrive on the requester's socket (`owt check-grant` or "Check for notices" reconnects for ones kept while
  the wallet was away), and either side can revoke it
- `delegate` with `format: "zcap"` (`crates/owt-holder/src/zcap.rs`): approving signs a capability that lets an agent
  ask the requester's service for identity claims aggregations, for files it signs. A certificate or an identity card
  answers. The person chooses whether files say who they are: a certificate suggests that they do, a card suggests
  nothing. If not, a key made for this request alone signs the capability, and is deleted then. The answer is kept before
  it goes out and repeated, unchanged, until the service confirms it or the request ends; without a confirmation it is
  listed as one that may exist. If the service must still tie a card to an account, the wallet opens its page, on its own
  host only. Certificate or card, the same key revokes it
- `accept`: the wallet as the remote agent of a delegation, which nobody can sign under before: it checks that the
  delegation is to its key and exactly what the request says, that only the principal's certificate signed it, and that
  the certificate leads to a trusted CA, names the principal's email and is not on its CA's CRL. Approving returns it countersigned
- `delegated`: the wallet as the remote agent, signing: it checks the relayed delegation (to its key, from the principal,
  accepted by this wallet, valid now, covering the requested scope), and signs as in `direct`.
  A consent under a delegation must be for the principal, have that same delegation as evidence, and stay within its uses
- Requests are refused with the protocol's problem codes when expired, not tied to the invitation, without Ed25519,
  without a root the wallet's certificate chains to, or with a consent that was tampered with or is for someone else

Test against did-com-o-tron and a CA that issues under its CAWG test root. In ca-example-cawg:

```bash
PORT=4011 CA_CERT=../did-com-o-tron/pki/cawg-root.pem CA_KEY=../did-com-o-tron/pki/cawg-root.key cargo run
```

In did-com-o-tron:

```bash
PORT=8080 STUB_WALLET=0 cargo run -p api --bin did-com-o-tron
```

Then:

```bash
OWT_CAWG_CA=http://localhost:4011 OWT_SIGNOFF_REQUESTER=http://localhost:8080 cargo test -p owt-holder --test signoff_interop
```

```bash
OWT_CAWG_CA=http://localhost:4011 OWT_SIGNOFF_REQUESTER=http://localhost:8080 cargo test -p owt-wallet --test ipc signing_certificate
```

The `zcap` form is tested against the [Utopia Delegation Service](https://github.com/Cognitive-Proof/utopia-delegate) beside
this checkout, with Utopia's card service in `interop/utopia` and MongoDB:

```bash
OWT_DELEGATE_DIR=../utopia-delegate MONGODB_URI=mongodb://127.0.0.1:27110 cargo test -p owt-holder --test delegation_interop
```

Our canonical N-Quads are also checked against jsonld.js (what Credo signs with) over
`crates/owt-vc/tests/jsonld_fixtures.json`, including the documents both must refuse.

## Verifying presentations

`owt-verifier` asks a holder for credentials and checks what comes back:

| | Asks with | For |
| --- | --- | --- |
| DIDComm, Present Proof 2.0 | DCQL, or DIF Presentation Exchange | SD-JWT VCs, or JSON-LD credentials (`ldp_vp`) |
| OpenID4VP 1.0, by link or QR code | DCQL, in a signed request object | SD-JWT VCs and mdocs, by `direct_post.jwt` (encrypted, the default) or `direct_post` |

```rust
let verifier = Verifier::new(&agent, VerifierConfig {
    trusted_issuers: vec![TrustedIssuer::did("did:web:issuer.example").only_for([VCT])],
    openid: Some(OpenIdConfig::with_dns_name("https://shop.example/openid", &chain, key)?),
    ..Default::default()
})?;
let app = axum::Router::new().nest("/openid", verifier.openid_router());

let asked = verifier.request_by_openid(dcql_query, OpenIdOptions::default()).await?; // asked.link, for the wallet
let session = verifier.finished(&asked.session.id).await?;
let good = session.credentials().is_some_and(|all| all.iter().all(|c| c.is_acceptable()));
```

- Each request is a session with its own nonce. It expires (10 minutes unless configured) and takes one answer, good or
  bad. Over DIDComm only the connection that was asked can answer
- A credential in the result is genuine, was presented by its holder in this session, and is one that was asked for.
  Whether it was revoked (`status`) and whether its issuer is trusted (`trust`) are reported apart, and the service
  decides. `is_acceptable` is the strict answer: a status that couldn't be checked is not acceptable
- To wallets the verifier is a DID, a DNS name or a certificate. Wallets fetch and answer at `openid_router`
- With OpenID4VP across devices, whoever answers need not be who was shown the link. On one device, give a
  `redirect_uri` and use `Verifier::returned`
- `OpenIdOptions::transaction_data` asks the holder to agree to something, such as a payment, with an SD-JWT VC, or an
  mdoc whose issuer allows it. An answer that doesn't agree to all of it is refused; `agreed_to` has it with the credential that did. Wallets refuse types they
  don't know, so agree on one with them
- Sessions hold what holders disclosed: call `delete_expired` regularly
- JSON-LD contexts are never fetched: configure those that the bundled ones don't cover. Trust registries (TRQP) are not
  asked. Constraints that wouldn't be checked (`trusted_authorities`, `limit_disclosure: required`, unknown filter
  keywords) are refused when asking

An mdoc agrees to a transaction by an element that its device signs, `transaction_data_hash`, in a namespace named as the
type. OpenID4VP leaves this to each type; this is how walt.id has it. `owt-issuer` allows it with
`Format::Mdoc { transaction_types, .. }`, only in documents issued from then on.

`tests/presentations.rs` has the wrong answers: replayed, expired, for another verifier, altered, revoked, by another
key or connection, and several at once. `tests/credo_interop.rs` has Credo and our own wallet present each format over
both transports.

## Issuing credentials

`owt-issuer` issues credentials and revokes them:

| | How | Formats |
| --- | --- | --- |
| DIDComm, Issue Credential 2.0 | On a connection, offered by us or proposed by the holder | SD-JWT VC, JSON-LD (`ldp_vc`) |
| OpenID4VCI 1.0, by link or QR code | With a pre-authorized code (and a transaction code), or after signing in | SD-JWT VC, JSON-LD, mdoc |
| Directly (`Issuer::issue`) | To a holder's key, or to nobody's | These, and `vc+jwt` |

```rust
let keys = LocalKeys::new().with("signing", key);
let format = Format::SdJwt { vct: VCT.into(), disclosable: Disclosable::All };
let badge = CredentialKind::new("badge", format, Signer::did("did:web:issuer.example#key-1", "signing")).status(StatusPolicy::Revocable);
let mut config = IssuerConfig::new(keys, vec![badge]);
config.lists = Some(ListConfig::new("https://issuer.example/lists"));
config.openid = Some(OpenIdConfig::new("https://issuer.example")?);
let issuer = Issuer::new(&agent, config).await?;
let app = axum::Router::new().nest("/lists", issuer.lists_router()).merge(issuer.openid_router()?);

let order = Order::new("badge", json!({ "given_name": "Ann" }));
let offer = issuer.offer_by_openid(vec![order], OpenIdOptions { tx_code: true }).await?; // offer.link and offer.tx_code
let session = issuer.once(&offer.session.id, |s| s.state == SessionState::Accepted).await?;
issuer.set_status(&session.issuances[0], State::Revoked).await?;
```

- A key is a name that a `KeyManager` signs with, so it can be in a KMS. Only `LocalKeys`, in memory, exists so far. A
  did:web's document must have the key when we sign with it
- Status lists are Token Status Lists for SD-JWT VCs and mdocs, and Bitstring Status Lists for W3C credentials. Entries
  are given out in random order. `set_status` returns once the list is published. Revoked is final; suspended is not
- Call `refresh_lists` regularly, or lists expire and verifiers refuse what they cover. Call `delete_expired` too
- Give each transaction code to its holder by another way than the link. Limiting the rate of requests is the service's
- A DPoP proof is good once: used ones are stored for the five minutes they could be used again. So is the code of a sign-in:
  if it comes a second time, with all that goes with it, its token is cancelled, and what wasn't issued yet won't be
- Neither credentials nor, once issued, their claims are kept, unless `OpenIdConfig::repeat` is set
- Times of issue in SD-JWT VCs and mdocs are those of the last full hour, so that they don't tell which credentials were
  issued together. A credential valid for less than a day ends to the second when it was meant to
- Over OpenID4VCI also:
  - Batches, if `batch_size` is above 1: copies of a credential for a key each, revoked apart. They still have the same
    claims
  - Deferred issuance: offer an `Order::later("badge")`, and `provide` its claims, or `withdraw`, when you know them. The
    session is `Deferred` while the wallet waits, for up to 30 days unless configured
  - Refresh tokens, for wallets that wait for a deferred credential, and only bound to their key (DPoP). They don't renew
    credentials that were issued: we don't keep the claims
  - Client authentication by attestation: with `attesters`, only wallets that one of these wallet providers vouches for
    (`attest_jwt_client_auth`, by its key or its certificate) get tokens, each bound to that installation of the wallet
  - Asking again: with `repeat`, a wallet whose answer got lost gets the same credentials for the same keys, while its token
    is good. They are kept in the session for that, until `delete_expired`
  - Encrypted requests and responses (`ECDH-ES` with P-256), if the wallet wants them or with `require_encryption`. Our key
    for requests is in the agent's storage, and is not rotated
- Not built: key attestations, client authentication by `private_key_jwt` or mutual TLS, signed metadata, renewing
  credentials

`tests/issuance.rs` has our own wallet take each kind, our verifier refuse it once revoked, and wallets that do it wrong:
wrong or used codes, stolen tokens, stale nonces, proofs by another key, encryption that isn't. `tests/credo_interop.rs` has Credo take each kind
over both transports and verify it, also in batches, deferred with a refreshed token, and encrypted. Credo then refuses revoked SD-JWT VCs and mdocs. It has no support for the status of
JSON-LD credentials: with status checks on, as in its DIDComm exchanges, it refuses any that has a status. Offer Credo
holders JSON-LD credentials over DIDComm without one. Of `vc+jwt`, it doesn't check the status either.

## Trust registries: TRQP

The wallet asks trust registries about issuers with the ToIP Trust Registry Query Protocol 2.0 over HTTPS
(`crates/owt-vc/src/trqp.rs` for the queries and answers, `crates/owt-holder/src/trqp.rs` for the client):

- You trust governance frameworks by their `authority_id` (Settings → Trust registries, or `owt framework`). For a
  did:web authority the wallet finds the registry in its DID document (a `TrustRegistryQueryProtocol` service, as
  consent-a-tron's registry publishes it, plus any `GovernanceFramework`); otherwise you give the registry's URL
- When a credential arrives, and on "Check issuers now" / `owt issuers` (and at every start), the wallet asks
  `POST /authorization`: may the issuer `issue` this type (the most specific `type`, or the `vct`) as of when it was
  issued (`context.time`)? A credential that names its `governanceFramework` is judged by that framework's
  registry alone, and only if you trust it; otherwise each trusted framework is asked and one yes is enough. So
  revoking an issuer doesn't undo what it issued while authorized. Consent credentials in sign-off requests get the
  same check
- The verdict (authorized, not authorized, untrusted framework, registry unavailable) shows with the credential and
  the consent. It is advice: it doesn't stop a credential from being kept or presented
- `owt trqp authorization|recognition …` asks a registry directly. Answers must echo the query; problem details
  (RFC 7807) are shown as the registry gives them. mdocs are left to their X.509 issuer trust

The tests run against `interop/trqp`, a registry built from the same packages as consent-a-tron's
(`@cognitiveproof/cawg-trqp` and its admin plugin, in memory):

```bash
(cd interop/trqp && npm install)             # once
cargo test -p owt-holder --test trqp_interop
```

## Run

```bash
cargo test                                   # unit tests, saved wallets (incl. RFC 7518 vectors) + Credo interop
(cd interop/credo && npm install)            # once, for the interop tests (Node 22+)
(cd interop/trqp && npm install)             # once, for the trust registry tests
OWT_REQUIRE_INTEROP=1 cargo test             # fail instead of skip when Credo or the registry isn't installed
CREDO_LOG=Debug cargo test --test credo_interop -- --nocapture   # with Credo's logs
```

The CLI wallet:

```bash
cargo run --bin owt -- --data wallet.owt.json --port 7070
> invite Alice's wallet
> accept https://…?_oob=…
> connections
> send 8f8c hello
```

`--endpoint` sets the URL peers reach you at when that differs from the bind address.

Through a mediator, with no listener (what a phone or a desktop behind NAT would do):

```bash
cargo run --bin owt -- --data wallet.owt.json --no-listen --mediator 'https://mediator…?_oob=…'
> live                       # or `pickup` now and then
> accept https://…?_oob=…
```

Credentials: offers and proof requests wait for you.

```bash
> offers                     # credential offers
> accept-offer c8cd
> propose 8f8c identity.json # or ask for a JSON-LD credential about a new did:key of ours
> credentials
> show af59                  # the credential as issued
> proofs                     # proof requests
> preview 8470               # what answering would share
> present 8470               # or: present 8470 identity=af59, decline-proof 8470
```

OpenID4VC links go through `accept` too, and then wait in the same lists:

```bash
> accept openid-credential-offer://?credential_offer_uri=…
> accept-offer 1f3a 493536   # with the transaction code, if the issuer sent one
> accept-offer 2b07          # an offer that needs a sign-in: opens the issuer's page in the browser
> collect 1f3a               # ask again for what the issuer gives later (the wallet also does while it runs)
> trust verifier-ca.pem      # trust verifiers certified by this CA (trusted, untrust <sha256> to list and undo)
> trust issuer-ca.pem issuers  # trust issuers certified by this CA (or: verifiers, both)
> status                     # check whether credentials were revoked or suspended (or: status <cred>)
> accept openid4vp://?client_id=…&request_uri=…
> preview 77c0
> present 77c0               # or decline-proof 77c0
```

The mediation is saved in the wallet file, so `--mediator` is needed once; live delivery restarts on its own.

### The wallet file

The wallet file is encrypted (XChaCha20-Poly1305) with a random wallet key: all of it, since connections, messages
and credentials are personal data as much as the keys are. The key is in the OS keychain (macOS/iOS Keychain,
Windows Credential Manager, the Secret Service on Linux) under `org.openwallet.owt`, or wrapped with a passphrase
(Argon2id, 64 MiB), or both:

```bash
cargo run --bin owt -- --data wallet.owt.json              # keychain (a new wallet's key goes there)
cargo run --bin owt -- --data wallet.owt.json --passphrase # asks; a new wallet made this way has no keychain entry
OWT_PASSPHRASE=… cargo run --bin owt -- --data wallet.owt.json --passphrase-env OWT_PASSPHRASE
> security                   # how the file opens
> passphrase                 # add or change a passphrase: a way in without the keychain
> keychain remove            # passphrase only from now on (`keychain` puts it back)
```

A keychain-only wallet opens on this machine (and this user account) only: copy the file elsewhere and it needs the
passphrase. A plaintext wallet from an earlier version is encrypted the first time it opens; backups of the old file
still hold its keys. Apps can keep the wallet key elsewhere (a mobile keystore, Stronghold) with their own
`vault::KeyStore`.

### Keys in the device's chip

An app can keep the keys of credentials in the device's secure hardware (Android's Keystore, Apple's Secure Enclave): it
gives `AgentConfig::chip` a `chip::KeyChip`, which makes keys, signs with them and deletes them. Credentials that come by
OpenID4VCI are then bound to keys in it whenever the issuer takes ES256, which is all that these chips do. The wallet file
has only a key's name and its public half, and the wallet waits while the person approves a signature. A credential whose
key is not on this device any more, as after restoring a backup on another phone, is marked (`key_lost`) and not offered to
verifiers: it has to be issued again.

The Android app does this ([`apps/wallet/keystore`](apps/wallet/keystore/src/lib.rs)); there is nothing for iPhones yet. For tests there is `StandInChip`,
which protects nothing: with `OWT_STAND_IN_CHIP=1`, the wallets of `owt-issuer`'s tests use it. We don't tell issuers where keys are (key
attestations). Keys for DIDComm, for credentials that come over it and for CAWG certificates are Ed25519, and stay in the
wallet file.

### Android

The app needs Android 11 or later, and a screen lock before it takes credentials by OpenID4VCI. It takes Android's SDK and NDK,
JDK 17 and `rustup target add aarch64-linux-android`; with `ANDROID_HOME`, `NDK_HOME` and `JAVA_HOME` set:

```bash
cd apps/wallet/src-tauri
cargo tauri android build --debug --apk --target aarch64
```

- Credential keys are in the Keystore, and sign only after a fingerprint, a face or the screen lock. One approval is good for
  10 seconds, so that an issuer can give several copies. If the screen lock is taken off, Android drops the keys, and the
  credentials have to be issued again.
- The wallet file's key is encrypted with a Keystore key. The system's own backups are off for the app.
- To try it without a real issuer: `cargo run -p owt-issuer --example phone`.

What it lacks: backups (the app can't write to the places that Android's file dialog gives), key attestations, a notice when
messages arrive while it is closed, and a signing key for releases. An offer whose approval the person cancels is used up, as the
issuer's code has been redeemed by then: they need a new one.

### Backups

A backup is the whole wallet (keys, connections, credentials, mediator) in the same encrypted format, opened by a
**recovery key**: 160 random bits shown once as `XXXX-XXXX-…` (eight groups of four, Crockford base32) to write down.
It is generated rather than chosen because a backup file can be attacked offline. The backup key itself is kept
inside the encrypted wallet. So with a backup folder (a synced drive, say) the wallet writes an up-to-date backup
there on every change, without asking for the recovery key. If the folder is unavailable, the save still succeeds,
and the backup status reports the error.

```bash
> backup setup ~/Backups     # shows the recovery key once; keeps ~/Backups/open-wallet-….owtbackup up to date
> backup export copy.owtbackup
> backup                     # where, and whether the last write worked
cargo run --bin owt -- --data new.owt --passphrase --restore copy.owtbackup   # asks for the recovery key
```

Restoring writes a new wallet file with a new wallet key, opened by the keychain or a passphrase. The recovery key
opens backups, never the restored wallet. In the app: Settings → Backup, and "Restore from a backup" on the first
screen.

The restored wallet has the same DIDs, so peers and the mediator reach it as before. Messages that waited at the
mediator while it was gone are delivered (`cloudflare_mediator_restore_from_backup` checks this with Credo,
including a credential presented with the restored holder key). Run one copy at a time: two copies share the
mediator, and each gets only some of the messages. A new recovery key (`backup setup` again) applies to new backups;
older backup files still open with the old one.

### The desktop app

```bash
cargo install tauri-cli --version "^2"      # once
cd apps/wallet/src-tauri && cargo tauri dev  # or: cargo run -p owt-wallet
```

The wallet file lives in the app data folder (`~/Library/Application Support/org.openwallet.owt/wallet.owt` on
macOS); `OWT_WALLET=path` uses another one. It opens from the keychain on its own, or asks for the passphrase.
Without a mediator (Settings) the app is reachable only if it listens itself, for local testing:
`OWT_BIND=127.0.0.1:7070`. `OWT_LOG=debug` for logs. `cargo tauri build` makes the
[installer](#giving-the-app-to-a-tester-macos).

For a mediator, the app works with
[didcomm-mediator-durable-object](https://github.com/Cognitive-Proof/didcomm-mediator-durable-object), a Cloudflare
Worker: paste an invitation from `npm run invite` there into Settings → Mediator. The agent requests a new single-use ticket
over authenticated DIDComm for a WebSocket at the same endpoint. Live delivery uses WSS except on loopback.
Existing connections can switch modes in Settings → Mediator with Enable live delivery or Use periodic pickup.
Messages stay queued until acknowledged. The wallet asks for missed messages on reconnect and uses HTTPS
pickup every 20 s (`OWT_PICKUP_SECONDS`) when live delivery is unavailable. The live integration test expects
an upgraded mediator and disables polling for the duration of the test.
`OWT_TEST_MEDIATOR_INVITATION=<invitation> cargo test -p owt-wallet --test mediator` checks the app against it.

The app opens `openid-credential-offer://`, `haip-vci://`, `openid4vp://` and `haip-vp://` links clicked
anywhere (and its own `org.openwallet.owt:` scheme). On macOS this needs the bundled app (`cargo tauri build`):
the schemes are in its Info.plist. Windows and Linux register them when the app runs. A link that comes while the
wallet is locked waits until it is open. Requests → Scan QR code reads a QR code from the camera or from an image
(chosen, or pasted into the link box). Links and invitations can also be pasted, under Requests → Paste a link or
Connections → Accept invitation. An offer that needs a sign-in opens the issuer's page in the default
browser, and the wallet fetches the credential when the browser comes back.

`cargo test -p owt-wallet` drives the app's commands (Tauri's mock runtime, the same IPC the UI uses) against a
Credo peer: unlock, connect, chat, accept a JSON-LD credential, answer a Presentation Exchange request, and checks
the file on disk is encrypted; and QR codes, links, the sign-in flow and trusted X.509 verifiers. It skips when
the Credo peer isn't installed. No test in CI runs the window's own JavaScript (`apps/wallet/ui`): after changing it, try
it in the app.

#### Giving the app to a tester (macOS)

```bash
cd apps/wallet/src-tauri
APPLE_SIGNING_IDENTITY="-" cargo tauri build --bundles app,dmg
```

The installer is `target/release/bundle/dmg/Open Wallet_<version>_<arch>.dmg`, for the kind of Mac it was built on.
`APPLE_SIGNING_IDENTITY="-"` signs the whole app ad hoc. Without it the app's signature isn't valid (`codesign --verify
--deep --strict` fails), and macOS may call a downloaded copy damaged.

An ad hoc signature isn't notarized: that takes a Developer ID certificate. So the tester has to:

1. Open the app once, then allow it with System Settings → Privacy & Security → Open Anyway
2. Create a wallet, and paste a mediator invitation into Settings → Mediator. Each invitation is for one wallet, and
   expires (after 72 hours, by default)
3. To get a signing certificate, add the CA's root under Settings → Trusted certificates, trusted for signing certificates. For one
   that shows more than an email address, give the CA's address under Certificates → "See what the CA offers"

## Not yet

- **Acting as a mediator** ourselves (we are a mediation client only). More than one mediator at a time.
- **Reusable invitations** don't move to a new mediator: their DID is in the invitation, so it stays registered at
  the mediator it names (kept as a retired mediator, still picked up from).
- **More credential formats**: the wallet takes no credentials with a Data Integrity cryptosuite other than
  `ecdsa-sd-2023` (`owt-vc` itself also signs and verifies `eddsa-rdfc-2022` and `ecdsa-rdfc-2019`); BBS+ selective disclosure, `vc+sd-jwt`, JWT VCs, mdoc proximity exchange. SD-JWT VC issuers naming themselves by did:web. DCQL `trusted_authorities` (a query that sets it matches nothing yet). Status lists: a
  CWT list signed with a DID (Credo signs CWT lists only with X.509), separate trusted certificates for status
  lists, and status lists for X.509 issuers of JSON-LD credentials.
- **JSON-LD**: index, id and type maps and reverse properties are refused rather than processed (credential contexts
  don't use them). Contexts outside Credo's bundled set are fetched once over https and kept in the wallet; a
  credential naming one we can't fetch is refused. Credo 0.8 alpha signs Ed25519Signature2020 only with DIDs
  whose documents state Ed25519VerificationKey2020 keys, not with a did:key; the fix
  ([credo-ts#3456](https://github.com/digital-credential-frameworks/credo-ts/pull/3456)) passes our interop test,
  which skips until the pinned Credo has it.
- **Presentation Exchange**: JSONPath beyond `$.a`, `$['a']`, `[n]`, `[*]`, `..a` (no filter expressions); JSON
  Schema filters beyond the common keywords; `limit_disclosure: required` (LDP credentials can't disclose
  selectively) and frames. One presentation per request, so credentials bound to different keys can't be shared
  together.
- **CAWG enrollment**: the `agent` profile (a service's did:web key), the `presentation` proofing method (a card goes to the CA over
  its own invitation instead), renewing a certificate from an offer, P-256 keys,
  delivery through our mediator when the socket drops, and exporting the certificate and key.
- **TRQP**: the DIDComm and TSP bindings (not specified yet), registries named by a credential but not trusted,
  bearer-token authentication, and acting on a verdict beyond showing it.
- **CAWG Sign-off**: `withdraw` of a cosigned consent (did-com-o-tron doesn't take it yet), choosing among several
  fitting certificates in the app (the CLI can), notices while the wallet is away other than by reconnecting (no
  mediator delivery), and building manifests ourselves: the wallet signs what a requester assembles.
- **Credential roles**: the wallet is a holder only; services verify with `owt-verifier` and issue with `owt-issuer`. Proposals for SD-JWT VC.
- **OpenID4VC**: a wallet provider to vouch for the app (the crates can use one), and key attestations; JSON-LD and JWT credentials over
  OpenID4VCI; renewing credentials, or topping up copies that were all shown. Verifiers identified by verifier attestations or OpenID Federation;
  certificate revocation (CRLs, OCSP) for X.509 verifiers and issuers, and trust lists (the wallet trusts only the CAs the user
  adds); Presentation Exchange over OpenID4VP; the EU's payment type
  (`urn:eudi:sca:payment:1`), for which the wallet must also sign by which two means it identified the user; the Digital Credentials API; mdoc device MACs. The sign-in redirect uses a
  loopback address; issuers that only allow claimed `https` redirects need a universal link, which needs a hosted
  domain. The camera scanner needs a camera the system webview lets the app use.
- **Keys at rest**: keys are decrypted into memory for the life of the agent (secrets are zeroized when dropped, but
  the process holds them); only the Android app has hardware-backed keys, and only for
  credentials (see above). DIDComm doesn't use their curves. The keychain doesn't ask for the user's presence (Touch ID) before releasing the wallet key.
- **Curves**: X25519/Ed25519 for DIDComm; P-256 (ES256) for OpenID4VC keys when the other side doesn't take
  Ed25519, and for X.509 verifier certificates. JSON-LD presentations need an Ed25519 holder key.
- **DID methods**: did:peer:2/4 and did:key; did:web only for peers, the issuers of W3C JSON-LD credentials
  (`ecdsa-sd-2023` ones included) and trust registries' authorities. Their documents are never fetched from private addresses, nor through a proxy. No did:webvh.
- Rotating our own DID on our own reusable invitation automatically, as Credo does (`rotate <conn>` does it by hand).
- An iOS build of the app, and what the Android one lacks (see [Android](#android)).

## Markdown in messages

Messages that come in are shown with their Markdown. [marked](https://github.com/markedjs/marked) (MIT, `apps/wallet/ui/marked.js`)
reads it, and `apps/wallet/ui/markdown.js` makes the elements, so nothing in a message is taken as HTML. No images are fetched, and
links show their address and can't be clicked. To test: `node --test apps/wallet/tests/markdown.test.mjs`.

## License

Apache License 2.0: see [LICENSE](LICENSE).
