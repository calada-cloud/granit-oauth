use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use thiserror::Error;

use crate::settings::{Claim, Settings};

const LEEWAY_SECS: u64 = 30;
const ACCESS_TOKEN: &str = "Bearer";

#[derive(Debug, Error)]
pub enum TokenError {
    #[error("it has no key identifier")]
    NoKey,
    #[error("it is signed with an unknown key")]
    UnknownKey,
    #[error("it is not an access token")]
    NotAnAccessToken,
    #[error("it has no subject")]
    NoSubject,
    #[error(transparent)]
    Rejected(#[from] jsonwebtoken::errors::Error),
}

#[derive(Debug, Deserialize)]
struct Claims {
    typ: String,
    #[serde(flatten)]
    identity: Identity,
}

#[derive(Debug, Deserialize)]
pub struct Identity {
    #[serde(rename = "sub")]
    subject: String,
    #[serde(default)]
    groups: Vec<String>,
}

impl Identity {
    pub fn subject(&self) -> &str {
        &self.subject
    }

    pub(crate) fn has(&self, claim: Claim, value: &str) -> bool {
        match claim {
            Claim::Subject => self.subject == value,
            Claim::Group => self.groups.iter().any(|group| group == value),
        }
    }
}

pub(crate) fn verify(settings: &Settings, token: &str) -> Result<Identity, TokenError> {
    let kid = jsonwebtoken::decode_header(token)?
        .kid
        .ok_or(TokenError::NoKey)?;
    let key = settings.keys.find(&kid).ok_or(TokenError::UnknownKey)?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[&settings.issuer]);
    validation.set_audience(&[&settings.audience]);
    validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);
    validation.validate_nbf = true;
    validation.leeway = LEEWAY_SECS;
    let claims =
        jsonwebtoken::decode::<Claims>(token, &DecodingKey::from_jwk(key)?, &validation)?.claims;
    if claims.typ != ACCESS_TOKEN {
        return Err(TokenError::NotAnAccessToken);
    }
    if claims.identity.subject.trim().is_empty() {
        return Err(TokenError::NoSubject);
    }
    Ok(claims.identity)
}
