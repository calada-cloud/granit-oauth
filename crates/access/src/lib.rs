mod settings;
mod token;

use thiserror::Error;

pub use settings::{AccessList, Settings, SettingsError};
pub use token::{Identity, TokenError};

#[derive(Debug, Error)]
pub enum Refusal {
    #[error("the token is not valid: {0}")]
    Token(#[from] TokenError),
    #[error("{} has no access as \"{role}\"", .identity.subject())]
    NotListed { identity: Identity, role: String },
}

impl Settings {
    pub fn authorize(&self, token: &str, role: &str) -> Result<Identity, Refusal> {
        let identity = token::verify(self, token)?;
        if self.access.allows(&identity, role) {
            Ok(identity)
        } else {
            Err(Refusal::NotListed {
                identity,
                role: role.to_owned(),
            })
        }
    }
}
