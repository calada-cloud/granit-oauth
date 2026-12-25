mod session;
mod validator;

use std::ffi::CString;

use granit_oauth_access::{Settings, SettingsError};
use pgrx::{GucContext, GucFlags, GucRegistry, GucSetting, pg_guard, pg_module_magic};

pg_module_magic!();

static ISSUER: GucSetting<Option<CString>> = GucSetting::<Option<CString>>::new(None);
static AUDIENCE: GucSetting<Option<CString>> = GucSetting::<Option<CString>>::new(None);
static KEYS: GucSetting<Option<CString>> = GucSetting::<Option<CString>>::new(None);
static ACCESS: GucSetting<Option<CString>> = GucSetting::<Option<CString>>::new(None);
static MAX_SESSION: GucSetting<i32> = GucSetting::<i32>::new(3600);
static REVISION: GucSetting<i32> = GucSetting::<i32>::new(0);

#[pg_guard]
pub extern "C-unwind" fn _PG_init() {
    for (name, description, setting) in [
        (
            c"granit_oauth.issuer",
            c"The issuer of the tokens that are accepted.",
            &ISSUER,
        ),
        (
            c"granit_oauth.audience",
            c"The audience a token must have.",
            &AUDIENCE,
        ),
        (
            c"granit_oauth.keys",
            c"The public keys of the issuer, as a JWK set.",
            &KEYS,
        ),
    ] {
        GucRegistry::define_string_guc(
            name,
            description,
            c"",
            setting,
            GucContext::Sighup,
            GucFlags::SUPERUSER_ONLY,
        );
    }
    GucRegistry::define_int_guc(
        c"granit_oauth.max_session",
        c"How long a session can last.",
        c"",
        &MAX_SESSION,
        1,
        86400,
        GucContext::Sighup,
        GucFlags::UNIT_S,
    );
    GucRegistry::define_int_guc(
        c"granit_oauth.revision",
        c"The number whoever writes these settings gives them.",
        c"The module does not use it.",
        &REVISION,
        0,
        i32::MAX,
        GucContext::Sighup,
        GucFlags::default(),
    );
    unsafe {
        GucRegistry::define_string_guc_with_hooks(
            c"granit_oauth.access",
            c"Who can connect and with which role, as JSON.",
            c"",
            &ACCESS,
            GucContext::Sighup,
            GucFlags::SUPERUSER_ONLY,
            None,
            Some(session::access_changed),
            None,
        );
    }
}

fn settings() -> Result<Settings, SettingsError> {
    let text = |setting: &GucSetting<Option<CString>>| {
        setting
            .get()
            .and_then(|value| value.into_string().ok())
            .unwrap_or_default()
    };
    Settings::parse(
        &text(&ISSUER),
        &text(&AUDIENCE),
        &text(&KEYS),
        &text(&ACCESS),
    )
}
