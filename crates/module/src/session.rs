use std::{
    ffi::{CStr, c_char, c_void},
    io, mem, ptr,
    sync::OnceLock,
};

use granit_oauth_access::{AccessList, Identity};
use pgrx::pg_guard;

struct Session {
    identity: Identity,
    role: String,
}

static SESSION: OnceLock<Session> = OnceLock::new();

pub fn opened(identity: Identity, role: &str, max_seconds: i32) -> io::Result<()> {
    close_after(max_seconds)?;
    let _ = SESSION.set(Session {
        identity,
        role: role.to_owned(),
    });
    Ok(())
}

fn close_after(seconds: i32) -> io::Result<()> {
    let mut timer = ptr::null_mut();
    unsafe {
        let mut event: libc::sigevent = mem::zeroed();
        event.sigev_notify = libc::SIGEV_SIGNAL;
        event.sigev_signo = libc::SIGTERM;
        let mut deadline: libc::itimerspec = mem::zeroed();
        deadline.it_value.tv_sec = seconds.into();
        if libc::timer_create(libc::CLOCK_MONOTONIC, &mut event, &mut timer) != 0
            || libc::timer_settime(timer, 0, &deadline, ptr::null_mut()) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[pg_guard]
pub unsafe extern "C-unwind" fn access_changed(access: *const c_char, _extra: *mut c_void) {
    let Some(session) = SESSION.get() else {
        return;
    };
    let access = if access.is_null() {
        c""
    } else {
        unsafe { CStr::from_ptr(access) }
    };
    let still_allowed = access
        .to_str()
        .ok()
        .and_then(|access| AccessList::parse(access).ok())
        .is_some_and(|access| access.allows(&session.identity, &session.role));
    if !still_allowed {
        unsafe { libc::raise(libc::SIGTERM) };
    }
}
