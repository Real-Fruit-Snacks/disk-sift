//! Optional admin mode.
//!
//! disk-sift never needs admin rights. When the user opts in, the app restarts
//! itself through the standard Windows elevation prompt. Elevated, the scanner
//! enables the backup privilege so protected folders can be listed, and
//! Prefetch becomes readable for better "last used" dates.

use std::os::windows::ffi::OsStrExt;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LUID};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LookupPrivilegeValueW, TokenElevation,
    LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION,
    TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOASYNC, SHELLEXECUTEINFOW};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn token(access: u32) -> Option<HANDLE> {
    let mut h: HANDLE = std::ptr::null_mut();
    // SAFETY: the handle of the current process needs no closing, and `h` is live.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut h) };
    (ok != 0).then_some(h)
}

/// True when the current process runs with an elevated (admin) token.
pub fn is_elevated() -> bool {
    let Some(h) = token(TOKEN_QUERY) else {
        return false;
    };
    let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut len = 0u32;
    // SAFETY: `h` is an open token and `e` has the size passed.
    let ok = unsafe {
        GetTokenInformation(
            h,
            TokenElevation,
            &mut e as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
    };
    // SAFETY: `h` was opened above and is closed once.
    unsafe { CloseHandle(h) };
    ok != 0 && e.TokenIsElevated != 0
}

/// Enables SeBackupPrivilege so directories can be listed regardless of their
/// ACLs. Only succeeds in an elevated process. Returns true when enabled.
pub fn enable_backup_privilege() -> bool {
    let Some(h) = token(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY) else {
        return false;
    };
    let name = wide("SeBackupPrivilege");
    let mut luid = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    // SAFETY: `name` is NUL-terminated and `luid` is live.
    let mut ok = unsafe { LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut luid) } != 0;
    if ok {
        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        // SAFETY: `h` is an open token, `tp` holds the one privilege it counts, and the old state
        // is not asked for.
        ok = unsafe {
            AdjustTokenPrivileges(h, 0, &tp, 0, std::ptr::null_mut(), std::ptr::null_mut())
        } != 0
            && std::io::Error::last_os_error().raw_os_error() != Some(1300); // ERROR_NOT_ALL_ASSIGNED
    }
    // SAFETY: `h` was opened above and is closed once.
    unsafe { CloseHandle(h) };
    ok
}

/// Starts a second copy of this program elevated. Returns Ok when the user
/// accepted the prompt; the caller should then exit.
pub fn relaunch_elevated(args: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let file: Vec<u16> = exe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let params = wide(args);
    let verb = wide("runas");
    // SAFETY: a plain C struct of numbers and pointers, for which all zeroes is a valid value.
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params.as_ptr();
    info.nShow = SW_SHOWNORMAL;
    // SAFETY: `info` has its size set, and the strings it points to are NUL-terminated and outlive
    // the call.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(1223) {
            return Err("the elevation prompt was declined".into());
        }
        return Err(format!("could not restart as administrator: {err}"));
    }
    Ok(())
}
