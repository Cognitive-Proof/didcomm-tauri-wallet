//! Selective-disclosure credentials signed by utopia-didcomm-kit (Digital Bazaar's JavaScript), taken and presented here.
//! Offline: the fixtures are made by `interop/utopia/src/fixtures.mjs`.

use owt_didcomm::did::key::{did_key, did_key_url};
use owt_didcomm::did::{DidDoc, DidResolver, LocalResolver};
use owt_didcomm::Ed25519KeyPair;
use owt_vc::jsonld::StaticLoader;
use owt_vc::sdvc::{self, VerifiedSdCredential};
use owt_vc::{ldp, w3c};
use serde_json::{json, Value};

/// 2026-12-23T00:00:00Z
const NOW: u64 = 1_797_984_000;

struct Fixtures {
    all: Value,
    loader: StaticLoader,
    issuer: DidDoc,
}

impl Fixtures {
    fn new() -> Self {
        let all: Value = serde_json::from_str(include_str!("sdvc_fixtures.json")).unwrap();
        let mut loader = StaticLoader::bundled();
        for (url, context) in all["contexts"].as_object().unwrap() {
            loader.insert(url.clone(), context.clone());
        }
        let issuer = DidDoc::from_json(all["didDocument"]["id"].as_str().unwrap(), &all["didDocument"]).unwrap();
        Self { all, loader, issuer }
    }

    fn verify(&self, credential: &Value) -> owt_vc::Result<VerifiedSdCredential> {
        sdvc::verify_base(credential, &self.issuer, &self.loader, NOW)
    }
}

impl DidResolver for Fixtures {
    fn resolve(&self, did: &str) -> owt_didcomm::Result<DidDoc> {
        if did == self.issuer.id { Ok(self.issuer.clone()) } else { LocalResolver.resolve(did) }
    }
}

fn pointers(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| format!("/credentialSubject/{n}")).collect()
}

#[test]
fn takes_the_kits_credentials_and_shows_only_what_is_chosen() {
    let f = Fixtures::new();
    let card = f.verify(&f.all["card"]).unwrap();
    assert_eq!(card.type_id, "https://citizens.utopia-world.dev/credentials/CitizenCard/v1");
    assert_eq!((card.name(), card.holder.as_str()), ("CitizenCardCredential", f.all["holder"].as_str().unwrap()));

    let asked = pointers(&["citizen_number", "nickname"]);
    let planned = sdvc::disclosure(&card, &asked);
    assert_eq!(planned.chosen.len(), 1);
    assert_eq!(planned.missing, pointers(&["nickname"]));
    let derived = sdvc::derive(&card, &asked, &f.loader).unwrap();
    assert_eq!(derived["credentialSubject"], json!({ "id": f.all["holder"], "citizen_number": "UT-12345678" }));
    assert!(!derived.to_string().contains("tarling"));
    // Numbers and coerced types (xsd:double, xsd:date, xsd:boolean) too
    let lab = f.verify(&f.all["lab"]).unwrap();
    let derived = sdvc::derive(&lab, &pointers(&["low", "high", "unit", "test_data"]), &f.loader).unwrap();
    assert_eq!(derived["credentialSubject"], json!({ "id": f.all["holder"], "low": 11.8, "high": 46.5, "unit": "°C", "test_data": true }));
}

#[test]
fn refuses_a_changed_credential() {
    let f = Fixtures::new();
    let changes: [(&str, Value); 6] = [
        ("/credentialSubject/citizen_number", json!("UT-00000000")),
        ("/credentialSubject/id", json!("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK")),
        ("/validUntil", json!("2099-01-01T00:00:00Z")),
        ("/credentialStatus/statusListIndex", json!("8")),
        ("/issuer", json!("did:web:evil.example")),
        ("/proof/cryptosuite", json!("ecdsa-rdfc-2019")),
    ];
    for (pointer, value) in changes {
        let mut changed = f.all["card"].clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        assert!(f.verify(&changed).is_err(), "{pointer}");
    }
    let mut added = f.all["card"].clone();
    added["credentialSubject"]["issuing_authority"] = json!("Somebody else");
    assert!(f.verify(&added).is_err());
    assert!(sdvc::verify_base(&f.all["card"], &f.issuer, &f.loader, NOW + 10 * 365 * 86400).unwrap_err().to_string().contains("expired"));
}

#[test]
fn refuses_an_issuer_that_shows_more_than_the_profile() {
    let f = Fixtures::new();
    let error = f.verify(&f.all["greedy"]).unwrap_err().to_string();
    assert!(error.contains("something other than what was chosen"), "{error}");
}

#[test]
fn a_credential_must_be_the_one_offered_to_this_holder() {
    let f = Fixtures::new();
    let (card, offered, holder) = (&f.all["card"], &f.all["offered"], f.all["holder"].as_str().unwrap());
    sdvc::check_offer(offered, NOW).unwrap();
    sdvc::check_issued(card, offered, holder).unwrap();
    assert!(sdvc::check_issued(card, offered, "did:key:z6MkOther").unwrap_err().to_string().contains("another holder"));
    for (key, value) in [("given_name", json!("Eve")), ("nickname", json!("A"))] {
        let mut other = offered.clone();
        other["credentialSubject"][key] = value;
        assert!(sdvc::check_issued(card, &other, holder).unwrap_err().to_string().contains("not the one offered"));
    }
    assert!(sdvc::check_offer(card, NOW).is_err(), "already bound and signed");
}

#[test]
fn only_plain_json_ld_is_taken() {
    let f = Fixtures::new();
    let refused = |change: &dyn Fn(&mut Value)| {
        let mut c = f.all["offered"].clone();
        change(&mut c);
        assert!(sdvc::check_offer(&c, NOW).is_err(), "{c}");
    };
    refused(&|c| c["https://www.w3.org/2018/credentials#validUntil"] = json!("2099-01-01T00:00:00Z"));
    refused(&|c| c["credentialSubject"]["@context"] = json!({ "a": "https://a.example/" }));
    refused(&|c| c["credentialSubject"]["given_name"] = Value::Null);
    refused(&|c| c["credentialSubject"]["given_name"] = json!([]));
    refused(&|c| c["@context"].as_array_mut().unwrap().push(json!("https://a.example/contexts/B/v1.jsonld")));
    refused(&|c| c["@context"][1] = json!("http://a.example/contexts/B/v1.jsonld"));
    refused(&|c| c["credentialSubject"]["many"] = json!((0..20).map(|_| json!({ "a": "b" })).collect::<Vec<_>>()));
}

#[test]
fn a_query_points_only_into_the_subject() {
    let query = |reveal: Value| sdvc::parse_query(&json!([{ "type": "t", "reveal": reveal, "reason": "r" }]));
    assert!(query(json!(["/credentialSubject/a", "/credentialSubject/b/0"])).is_ok());
    for bad in [json!(["/proof"]), json!(["/credentialSubject"]), json!(["/credentialSubject/"]), json!(["credentialSubject/a"]), json!("x"), json!(["/credentialSubject/a~2"])] {
        assert!(query(bad.clone()).is_err(), "{bad}");
    }
    assert!(sdvc::parse_query(&json!([])).is_err());
    // To agree to terms is a request of its own, for one whole credential that is named
    let terms = json!({ "type": "t", "id": "urn:uuid:1", "accept": true, "reveal": [], "reason": "r" });
    assert!(sdvc::parse_query(&json!([terms])).unwrap()[0].accept);
    for (field, value) in [("id", Value::Null), ("id", json!("")), ("accept", json!("yes")), ("reveal", json!(["/credentialSubject/a"]))] {
        let mut bad = terms.clone();
        bad[field] = value;
        assert!(sdvc::parse_query(&json!([bad])).is_err(), "{field}");
    }
    assert!(sdvc::parse_query(&json!([terms, { "type": "u", "reveal": [], "reason": "r" }])).is_err());
    assert!(sdvc::parse_query(&json!([{ "type": "t", "reveal": [], "reason": " " }])).is_err());
}

#[test]
fn presentations_are_signed_for_one_challenge_and_domain() {
    let f = Fixtures::new();
    let key = Ed25519KeyPair::generate();
    let vp = sdvc::sign_presentation(vec![], &did_key_url(&key.public()), &key, "c-1", "id.example", NOW, &f.loader).unwrap();
    assert_eq!(vp["holder"], json!(did_key(&key.public())));
    let verify = |vp: &Value, challenge, domain| ldp::verify(vp, ldp::AUTHENTICATION, Some(challenge), Some(domain), &f, &f.loader);
    verify(&vp, "c-1", "id.example").unwrap();
    assert!(verify(&vp, "c-2", "id.example").is_err());
    assert!(verify(&vp, "c-1", "evil.example").is_err());
    let mut replayed = vp;
    replayed["proof"]["challenge"] = json!("c-2");
    assert!(verify(&replayed, "c-2", "id.example").is_err());
}

#[test]
fn reads_a_status_list_signed_ecdsa_rdfc_2019() {
    let f = Fixtures::new();
    w3c::verify_credential(&f.all["list"], &f, &f.loader, NOW).unwrap();
    let mut changed = f.all["list"].clone();
    changed["credentialSubject"]["statusPurpose"] = json!("suspension");
    assert!(w3c::verify_credential(&changed, &f, &f.loader, NOW).is_err());
}
