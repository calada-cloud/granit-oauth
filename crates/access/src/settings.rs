use jsonwebtoken::jwk::JwkSet;
use serde::{Deserialize, de::DeserializeOwned};
use thiserror::Error;

use crate::token::Identity;

#[derive(Debug, Error)]
pub enum SettingsError {
    #[error("{0} is empty")]
    Empty(&'static str),
    #[error("{name} cannot be read: {source}")]
    Unreadable {
        name: &'static str,
        source: serde_json::Error,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub(crate) enum Claim {
    #[serde(rename = "sub")]
    Subject,
    #[serde(rename = "groups")]
    Group,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    role: String,
    claim: Claim,
    value: String,
}

pub struct AccessList(Vec<Grant>);

impl AccessList {
    pub fn parse(text: &str) -> Result<Self, SettingsError> {
        read("access", text).map(Self)
    }

    pub fn allows(&self, identity: &Identity, role: &str) -> bool {
        self.0
            .iter()
            .any(|grant| grant.role == role && identity.has(grant.claim, &grant.value))
    }
}

pub struct Settings {
    pub(crate) issuer: String,
    pub(crate) audience: String,
    pub(crate) keys: JwkSet,
    pub(crate) access: AccessList,
}

impl Settings {
    pub fn parse(
        issuer: &str,
        audience: &str,
        keys: &str,
        access: &str,
    ) -> Result<Self, SettingsError> {
        Ok(Self {
            issuer: filled("issuer", issuer)?.to_owned(),
            audience: filled("audience", audience)?.to_owned(),
            keys: read("keys", keys)?,
            access: AccessList::parse(access)?,
        })
    }
}

fn filled<'a>(name: &'static str, value: &'a str) -> Result<&'a str, SettingsError> {
    match value.trim() {
        "" => Err(SettingsError::Empty(name)),
        value => Ok(value),
    }
}

fn read<T: DeserializeOwned>(name: &'static str, text: &str) -> Result<T, SettingsError> {
    serde_json::from_str(filled(name, text)?)
        .map_err(|source| SettingsError::Unreadable { name, source })
}
