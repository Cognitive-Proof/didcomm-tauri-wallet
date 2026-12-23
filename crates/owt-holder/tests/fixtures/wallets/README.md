# Saved wallets

Wallets as released versions wrote them, by month. `tests/saved_wallets.rs` checks that each still opens, that saving it
again loses nothing, and that its backup restores to the same wallet. They stand for wallets people have: **add a new
folder when the stored data changes, and leave the old ones as they are.**

Each has three files: `<name>.wallet.json` (opened by the passphrase in `tests/common/saved.rs`), `<name>.owtbackup`, and
the backup's `<name>.recovery-key`. The keys in them were made for the tests and are used nowhere else.

| Name | Made by | Holds |
|---|---|---|
| `credo-didcomm` | `credo_interop` | SD-JWT VC and JSON-LD credentials over DIDComm, issuer checks, a trust framework |
| `credo-openid-mdoc` | `credo_interop` | mdocs over OpenID4VC, a revoked one, offers, requests, a trusted issuer |
| `inviter` | `credo_interop` | A connection from an invitation of ours, messages |
| `mediated` | `credo_interop` | A mediator, messages |
| `utopia` | `utopia_interop` | An `ecdsa-sd-2023` credential and a presentation of it |
| `cawg` | `signoff_interop` | A signing certificate, a sign-off, a revoked delegation with a notice |

To save a new set, start the services that `utopia_interop.rs` and `signoff_interop.rs` describe, then:

```bash
mkdir -p "$PWD/crates/owt-holder/tests/fixtures/wallets/<year-month>"
OWT_SAVE_WALLETS="$PWD/crates/owt-holder/tests/fixtures/wallets/<year-month>" OWT_REQUIRE_INTEROP=1 cargo test -p owt-holder
```
