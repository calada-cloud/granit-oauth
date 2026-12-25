use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    ptr,
};

use granit_oauth_access::Refusal;
use pgrx::{PgLogLevel, PgSqlErrorCode, ereport, pg_guard, pg_sys};

use crate::{MAX_SESSION, session, settings};

const PG_OAUTH_VALIDATOR_MAGIC: u32 = 0x2025_0220;

#[repr(C)]
pub struct ValidatorModuleState {
    sversion: c_int,
    private_data: *mut c_void,
}

#[repr(C)]
pub struct ValidatorModuleResult {
    authorized: bool,
    authn_id: *mut c_char,
}

type StateCallback = unsafe extern "C-unwind" fn(*mut ValidatorModuleState);
type ValidateCallback = unsafe extern "C-unwind" fn(
    *const ValidatorModuleState,
    *const c_char,
    *const c_char,
    *mut ValidatorModuleResult,
) -> bool;

#[repr(C)]
pub struct OAuthValidatorCallbacks {
    magic: u32,
    startup: Option<StateCallback>,
    shutdown: Option<StateCallback>,
    validate: Option<ValidateCallback>,
}

static CALLBACKS: OAuthValidatorCallbacks = OAuthValidatorCallbacks {
    magic: PG_OAUTH_VALIDATOR_MAGIC,
    startup: None,
    shutdown: None,
    validate: Some(validate),
};

#[unsafe(no_mangle)]
pub extern "C-unwind" fn _PG_oauth_validator_module_init() -> *const OAuthValidatorCallbacks {
    &CALLBACKS
}

#[pg_guard]
unsafe extern "C-unwind" fn validate(
    _state: *const ValidatorModuleState,
    token: *const c_char,
    role: *const c_char,
    result: *mut ValidatorModuleResult,
) -> bool {
    let (token, role) = unsafe { (CStr::from_ptr(token), CStr::from_ptr(role)) };
    let decision = decide(token, role);
    unsafe {
        (*result).authorized = decision.authorized;
        (*result).authn_id = match decision.subject {
            Some(subject) => pg_sys::pstrdup(subject.as_ptr()),
            None => ptr::null_mut(),
        };
    }
    true
}

struct Decision {
    authorized: bool,
    subject: Option<CString>,
}

fn decide(token: &CStr, role: &CStr) -> Decision {
    let refused = |reason: &str, subject: Option<&str>| {
        ereport!(
            PgLogLevel::LOG_SERVER_ONLY,
            PgSqlErrorCode::ERRCODE_INVALID_AUTHORIZATION_SPECIFICATION,
            format!("granit_oauth refused a connection: {reason}")
        );
        Decision {
            authorized: false,
            subject: subject.and_then(|subject| CString::new(subject).ok()),
        }
    };
    let (Ok(token), Ok(role)) = (token.to_str(), role.to_str()) else {
        return refused("the token or the role is not UTF-8", None);
    };
    let settings = match settings() {
        Ok(settings) => settings,
        Err(error) => return refused(&error.to_string(), None),
    };
    match settings.authorize(token, role) {
        Ok(identity) => {
            let Ok(subject) = CString::new(identity.subject()) else {
                return refused("the subject of the token contains a zero byte", None);
            };
            match session::opened(identity, role, MAX_SESSION.get()) {
                Ok(()) => Decision {
                    authorized: true,
                    subject: Some(subject),
                },
                Err(error) => refused(&format!("its duration cannot be limited: {error}"), None),
            }
        }
        Err(refusal) => {
            let subject = match &refusal {
                Refusal::NotListed { identity, .. } => Some(identity.subject()),
                Refusal::Token(_) => None,
            };
            refused(&refusal.to_string(), subject)
        }
    }
}
