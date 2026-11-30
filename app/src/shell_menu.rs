//! Optional per-user Windows Explorer context menu ("Scan with disk-sift").
//!
//! Writes only under `HKCU\Software\Classes` so enabling or disabling the menu
//! never requires administrator privileges.

use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};
use winreg::RegKey;

const MENU_PATHS: &[(&str, &str)] = &[
    (r"Software\Classes\Directory\shell\disk-sift", "%1"),
    (
        r"Software\Classes\Directory\Background\shell\disk-sift",
        "%V",
    ),
    (r"Software\Classes\Drive\shell\disk-sift", "%1"),
];

pub fn is_installed() -> bool {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    hkcu.open_subkey_with_flags(
        r"Software\Classes\Directory\shell\disk-sift\command",
        KEY_READ,
    )
    .is_ok()
}

pub fn set_installed(enable: bool) -> Result<bool, String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if !enable {
        for (sub, _) in MENU_PATHS {
            let _ = hkcu.delete_subkey_all(sub);
        }
        return Ok(false);
    }

    let exe = std::env::current_exe().map_err(|e| format!("could not locate disk-sift: {e}"))?;
    let exe_str = exe.to_string_lossy().into_owned();
    let icon_val = format!("\"{exe_str}\",0");

    for (sub, arg_token) in MENU_PATHS {
        let (key, _) = hkcu
            .create_subkey(sub)
            .map_err(|e| format!("could not write Explorer menu entry: {e}"))?;
        key.set_value("", &"Scan with disk-sift")
            .map_err(|e| e.to_string())?;
        key.set_value("Icon", &icon_val)
            .map_err(|e| e.to_string())?;
        let (cmd_key, _) = key.create_subkey("command").map_err(|e| e.to_string())?;
        let cmd = format!("\"{exe_str}\" --scan \"{arg_token}\"");
        cmd_key.set_value("", &cmd).map_err(|e| e.to_string())?;
    }
    Ok(true)
}
