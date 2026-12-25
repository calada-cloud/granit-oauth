#![allow(clippy::unwrap_used)]

use std::{
    sync::LazyLock,
    time::{SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{
    encoding::{AsDer, Pkcs8V1Der},
    rsa::{KeyPair, KeySize},
};
use base64::{Engine, prelude::BASE64_STANDARD};
use granit_oauth_access::{Refusal, Settings, SettingsError, TokenError};
use jsonwebtoken::{Algorithm, EncodingKey, Header, jwk::Jwk};
use serde_json::{Value, json};

const ISSUER: &str = "https://id.example.org/realms/calada";
const AUDIENCE: &str = "granit";
const LEA: &str = "01a2ab61-5748-787a-9830-0658b4b66348";
static KEY: LazyLock<EncodingKey> = LazyLock::new(generate);

fn generate() -> EncodingKey {
    let pair = KeyPair::generate(KeySize::Rsa2048).unwrap();
    let der: Pkcs8V1Der<'_> = pair.as_der().unwrap();
    let body = BASE64_STANDARD.encode(der.as_ref());
    let pem = format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n");
    EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap()
}

fn header(kid: Option<&str>) -> Header {
    Header {
        kid: kid.map(str::to_owned),
        ..Header::new(Algorithm::RS256)
    }
}

fn keys() -> String {
    let mut jwk = Jwk::from_encoding_key(&KEY, Algorithm::RS256).unwrap();
    jwk.common.key_id = Some("current".into());
    json!({ "keys": [jwk] }).to_string()
}

fn settings(access: Value) -> Settings {
    Settings::parse(ISSUER, AUDIENCE, &keys(), &access.to_string()).unwrap()
}

fn lea_reads() -> Settings {
    settings(json!([{ "role": "read", "claim": "sub", "value": LEA }]))
}

fn claims(changes: Value) -> Value {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut claims = json!({
        "iss": ISSUER, "sub": LEA, "aud": ["account", AUDIENCE], "typ": "Bearer",
        "azp": "calada-psql", "iat": now, "exp": now + 300,
    });
    for (name, value) in changes.as_object().unwrap() {
        match value {
            Value::Null => claims.as_object_mut().unwrap().remove(name),
            value => claims
                .as_object_mut()
                .unwrap()
                .insert(name.clone(), value.clone()),
        };
    }
    claims
}

fn token(changes: Value) -> String {
    jsonwebtoken::encode(&header(Some("current")), &claims(changes), &KEY).unwrap()
}

fn is_refused_as_invalid(settings: &Settings, token: &str) -> bool {
    matches!(settings.authorize(token, "read"), Err(Refusal::Token(_)))
}

#[test]
fn a_listed_person_opens_the_role_they_have() {
    let identity = lea_reads().authorize(&token(json!({})), "read").unwrap();
    assert_eq!(identity.subject(), LEA);
}

#[test]
fn nobody_opens_a_role_that_is_not_theirs() {
    for role in ["write", "app", "postgres", "READ", "read ", ""] {
        assert!(
            matches!(
                lea_reads().authorize(&token(json!({})), role),
                Err(Refusal::NotListed { .. })
            ),
            "{role}"
        );
    }
}

#[test]
fn nobody_connects_when_the_list_is_empty() {
    assert!(matches!(
        settings(json!([])).authorize(&token(json!({})), "read"),
        Err(Refusal::NotListed { .. })
    ));
}

#[test]
fn a_member_of_a_listed_group_connects() {
    let settings = settings(json!([{ "role": "write", "claim": "groups", "value": "/web" }]));
    let member = token(json!({ "groups": ["/data", "/web"] }));
    assert!(settings.authorize(&member, "write").is_ok());
    for groups in [json!([]), json!(["/web/leaf"]), json!(["web"]), Value::Null] {
        let other = token(json!({ "groups": groups }));
        assert!(settings.authorize(&other, "write").is_err(), "{groups}");
    }
}

#[test]
fn a_claim_never_stands_for_another() {
    let settings = settings(json!([{ "role": "read", "claim": "groups", "value": LEA }]));
    assert!(settings.authorize(&token(json!({})), "read").is_err());
}

#[test]
fn a_token_meant_for_something_else_is_refused() {
    for changes in [
        json!({ "iss": "https://id.example.org/realms/master" }),
        json!({ "iss": null }),
        json!({ "aud": ["account", "calada-api"] }),
        json!({ "aud": null }),
        json!({ "sub": null }),
        json!({ "sub": "" }),
        json!({ "exp": null }),
        json!({ "exp": 1_700_000_000 }),
        json!({ "nbf": 4_000_000_000_u64 }),
        json!({ "typ": "ID" }),
        json!({ "typ": "Refresh" }),
        json!({ "typ": "Temporary" }),
        json!({ "typ": null }),
    ] {
        assert!(
            is_refused_as_invalid(&lea_reads(), &token(changes.clone())),
            "{changes}"
        );
    }
}

#[test]
fn a_token_that_is_not_signed_by_the_issuer_is_refused() {
    let settings = lea_reads();
    let claims = claims(json!({}));
    let forged = jsonwebtoken::encode(&header(Some("current")), &claims, &generate()).unwrap();
    assert!(is_refused_as_invalid(&settings, &forged));

    let unknown = jsonwebtoken::encode(&header(Some("retired")), &claims, &KEY).unwrap();
    assert!(matches!(
        settings.authorize(&unknown, "read"),
        Err(Refusal::Token(TokenError::UnknownKey))
    ));

    let unnamed = jsonwebtoken::encode(&header(None), &claims, &KEY).unwrap();
    assert!(matches!(
        settings.authorize(&unnamed, "read"),
        Err(Refusal::Token(TokenError::NoKey))
    ));

    let valid = token(json!({}));
    let (signed, _) = valid.rsplit_once('.').unwrap();
    for broken in [
        signed.to_owned(),
        format!("{signed}."),
        "x".into(),
        "".into(),
    ] {
        assert!(is_refused_as_invalid(&settings, &broken));
    }
}

#[test]
fn another_algorithm_is_refused_even_with_the_key_of_the_issuer() {
    let header = Header {
        kid: Some("current".into()),
        ..Header::new(Algorithm::HS256)
    };
    let public_key = EncodingKey::from_secret(keys().as_bytes()).unwrap();
    let forged = jsonwebtoken::encode(&header, &claims(json!({})), &public_key).unwrap();
    assert!(is_refused_as_invalid(&lea_reads(), &forged));
}

#[test]
fn a_refusal_never_repeats_the_token() {
    let expired = token(json!({ "exp": 1_700_000_000 }));
    let not_listed = token(json!({ "sub": "somebody" }));
    for token in [expired, not_listed, "a.b.c".into()] {
        let refusal = lea_reads().authorize(&token, "read").err().unwrap();
        for part in token.split('.').filter(|part| part.len() > 1) {
            assert!(!refusal.to_string().contains(part));
        }
    }
}

#[test]
fn incomplete_settings_let_nobody_in() {
    let good = "[]";
    for (issuer, audience, keys, access) in [
        ("", AUDIENCE, keys(), good),
        (ISSUER, " ", keys(), good),
        (ISSUER, AUDIENCE, String::new(), good),
        (ISSUER, AUDIENCE, keys(), ""),
    ] {
        assert!(matches!(
            Settings::parse(issuer, audience, &keys, access),
            Err(SettingsError::Empty(_))
        ));
    }
    for access in [
        "{}",
        r#"[{ "role": "read", "claim": "azp", "value": "boutique-api" }]"#,
        r#"[{ "role": "read", "claim": "sub" }]"#,
        r#"[{ "role": "read", "claim": "sub", "value": "lea", "until": "tomorrow" }]"#,
    ] {
        assert!(matches!(
            Settings::parse(ISSUER, AUDIENCE, &keys(), access),
            Err(SettingsError::Unreadable { name: "access", .. })
        ));
    }
}
