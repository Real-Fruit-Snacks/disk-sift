//! The only code that changes anything on disk.
//!
//! Every entry point validates targets canonically against a list of protected
//! locations before touching the filesystem, whatever the UI asked for.

use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{FileTypeExt, MetadataExt};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::time::Duration;

use serde::Serialize;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetCompressedFileSizeW, GetFinalPathNameByHandleW, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    INVALID_FILE_SIZE, OPEN_EXISTING, VOLUME_NAME_DOS,
};
use windows_sys::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_APARTMENTTHREADED,
    COINIT_DISABLE_OLE1DDE,
};
use windows_sys::Win32::System::Threading::{WaitForSingleObject, INFINITE};
use windows_sys::Win32::UI::Shell::{
    SHEmptyRecycleBinW, SHQueryRecycleBinW, ShellExecuteExW, FOF_NOCONFIRMATION, FOF_NOERRORUI,
    FOF_SILENT, FOF_WANTNUKEWARNING, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND, SHQUERYRBINFO,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

#[link(name = "shell32")]
extern "system" {
    fn ILCreateFromPathW(psz_path: *const u16) -> *mut std::ffi::c_void;
    fn ILFree(pidl: *mut std::ffi::c_void);
    fn SHOpenFolderAndSelectItems(
        pidl_folder: *const std::ffi::c_void,
        cidl: u32,
        apidl: *const *const std::ffi::c_void,
        dw_flags: u32,
    ) -> i32;
    fn SHCreateItemFromParsingName(
        psz_path: *const u16,
        pbc: *mut std::ffi::c_void,
        riid: *const GUID,
        ppv: *mut *mut std::ffi::c_void,
    ) -> i32;
}

use crate::drives::{
    drive_kind_for_path, remote_connection_for_drive, volume_kind_for_path, DriveKind,
};
use crate::ntdir::{ATTR_DIRECTORY, ATTR_OFFLINE, ATTR_RECALL_ON_DATA_ACCESS, ATTR_RECALL_ON_OPEN};

const VOLUME_NAME_NT: u32 = 2;
const FILE_NAME_OPENED: u32 = 8;
const ATTR_SPARSE_FILE: u32 = 0x200;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const FOFX_RECYCLEONDELETE: u32 = 0x0008_0000;
const FOFX_ADDUNDORECORD: u32 = 0x2000_0000;

const CLSID_FILE_OPERATION: GUID = GUID::from_u128(0x3ad05575_8857_4850_9277_11b85bdb8e09);
const IID_IFILE_OPERATION: GUID = GUID::from_u128(0x947aab5f_0a5c_4c13_b4d6_4bf7836fc9f8);
const IID_ISHELL_ITEM: GUID = GUID::from_u128(0x43826d1e_e718_42ee_bc55_a1e261c37bfe);

#[derive(Debug, Clone, Serialize, Default)]
pub struct Outcome {
    pub ok: bool,
    pub freed: u64,
    pub skipped: u64,
    pub message: String,
}

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn wide_os_extended(s: &std::ffi::OsStr) -> Vec<u16> {
    let raw: Vec<u16> = s.encode_wide().collect();
    let has_prefix = raw.len() >= 4
        && raw[0] == b'\\' as u16
        && raw[1] == b'\\' as u16
        && (raw[2] == b'?' as u16 || raw[2] == b'.' as u16)
        && raw[3] == b'\\' as u16;
    if has_prefix {
        let mut out = raw;
        out.push(0);
        return out;
    }
    if raw.len() >= 2 && raw[0] == b'\\' as u16 && raw[1] == b'\\' as u16 {
        let mut out = Vec::with_capacity(raw.len() + 7);
        out.extend([
            b'\\' as u16,
            b'\\' as u16,
            b'?' as u16,
            b'\\' as u16,
            b'U' as u16,
            b'N' as u16,
            b'C' as u16,
            b'\\' as u16,
        ]);
        out.extend_from_slice(&raw[2..]);
        out.push(0);
        return out;
    }
    let mut out = Vec::with_capacity(raw.len() + 5);
    out.extend([b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16]);
    out.extend(raw);
    out.push(0);
    out
}

/// Converts a normalized drive-letter (`C:\foo`) or UNC (`\\server\share\foo`)
/// path into its Win32 extended-length path (`\\?\C:\foo` or `\\?\UNC\server\share\foo`).
pub fn extended_path(norm: &str) -> String {
    if norm.starts_with(r"\\?\") || norm.starts_with(r"\\.\") {
        return norm.to_string();
    }
    if let Some(unc) = norm.strip_prefix(r"\\") {
        let mut out = format!(r"\\?\UNC\{unc}");
        let trimmed = unc.trim_end_matches('\\');
        if trimmed.matches('\\').count() == 1 && !out.ends_with('\\') {
            out.push('\\');
        }
        return out;
    }
    format!(r"\\?\{norm}")
}

fn is_link_or_junction(meta: &std::fs::Metadata) -> bool {
    let ft = meta.file_type();
    ft.is_symlink_dir() || ft.is_symlink_file()
}

fn lower_path(s: &str) -> String {
    let trimmed = s.trim_end_matches('\\');
    if trimmed.is_ascii() {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_lowercase()
    }
}

fn eq_ci(a: &str, b: &str) -> bool {
    lower_path(a) == lower_path(b)
}

fn under_ci(path: &str, root: &str) -> bool {
    let p = lower_path(path);
    let r = lower_path(root);
    !r.is_empty() && p.len() > r.len() + 1 && p.starts_with(&r) && p.as_bytes()[r.len()] == b'\\'
}

/// Normalizes a local drive-letter Windows path lexically: rejects NUL,
/// UNC/device paths, drive-relative paths (`C:foo`), `..`, and strips trailing
/// Win32 dots/spaces.
pub fn normalize_local_path(path: &str) -> Result<String, String> {
    normalize_lexical(path)
}

/// Normalizes a drive-letter (`C:\...`, `U:\...`) OR plain network UNC
/// (`\\server\share\...`, `\\?\UNC\server\share\...`) path lexically while
/// rejecting device/NT paths, `..`, wildcards, ADS `:`, and trailing dots/spaces.
pub fn normalize_target_path(path: &str) -> Result<String, String> {
    normalize_target_lexical(path)
}

pub(crate) fn resolve_final_dos_path(path: &str, open_reparse_point: bool) -> Option<String> {
    final_dos_path(path, open_reparse_point)
}

pub(crate) fn measure_path_allocated(path: &Path) -> u64 {
    tree_size(path)
}

fn validate_path_segment(raw_seg: &str) -> Result<String, String> {
    if raw_seg == ".." {
        return Err("contains parent traversal (..)".into());
    }
    if raw_seg.contains([':', '*', '?', '"', '<', '>', '|']) {
        return Err("contains invalid path characters".into());
    }
    let cleaned = raw_seg.trim_end_matches(['.', ' ']);
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return Err("contains invalid path segment".into());
    }
    Ok(cleaned.to_string())
}

pub(crate) fn is_windows_admin_share(share: &str) -> bool {
    if share.eq_ignore_ascii_case("admin$")
        || share.eq_ignore_ascii_case("ipc$")
        || share.eq_ignore_ascii_case("print$")
    {
        return true;
    }
    let b = share.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b'$'
}

fn normalize_unc_rest(rest: &str) -> Result<String, String> {
    if rest.is_empty() || rest.starts_with('\\') {
        return Err("invalid network UNC path".into());
    }
    let mut raw_parts = rest.split('\\');
    let server = raw_parts.next().unwrap_or("");
    let share = raw_parts.next().unwrap_or("");
    if server.is_empty() || share.is_empty() {
        return Err("network UNC path must include \\\\server\\share".into());
    }
    let server = validate_path_segment(server)?;
    if server == "." || server == "?" {
        return Err("not a plain network UNC path".into());
    }
    let share = validate_path_segment(share)?;
    if is_windows_admin_share(&share) {
        return Err("a Windows administrative share".into());
    }
    let mut parts: Vec<String> = Vec::new();
    for raw_seg in raw_parts {
        if raw_seg.is_empty() || raw_seg == "." {
            continue;
        }
        parts.push(validate_path_segment(raw_seg)?);
    }
    if parts.is_empty() {
        Ok(format!(r"\\{server}\{share}"))
    } else {
        Ok(format!(r"\\{server}\{share}\{}", parts.join("\\")))
    }
}

fn normalize_target_lexical(path: &str) -> Result<String, String> {
    if path.is_empty() || path.contains('\0') {
        return Err("invalid empty or NUL path".into());
    }
    let s = path.replace('/', "\\");
    if s.starts_with(r"\\.\") {
        return Err("a Windows device path".into());
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        if let Some(unc_rest) = rest
            .get(..4)
            .filter(|h| h.eq_ignore_ascii_case(r"UNC\"))
            .map(|_| &rest[4..])
        {
            return normalize_unc_rest(unc_rest);
        }
        let b = rest.as_bytes();
        if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
            return normalize_drive_lexical(rest);
        }
        return Err("a Windows NT or device path".into());
    }
    if let Some(unc_rest) = s.strip_prefix(r"\\") {
        return normalize_unc_rest(unc_rest);
    }
    normalize_drive_lexical(&s)
}

fn normalize_drive_lexical(s: &str) -> Result<String, String> {
    let bytes = s.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err("not a plain drive or UNC path".into());
    }
    let drive = (bytes[0] as char).to_ascii_uppercase();
    let mut parts: Vec<String> = Vec::new();
    for raw_seg in s[3..].split('\\') {
        if raw_seg.is_empty() || raw_seg == "." {
            continue;
        }
        parts.push(validate_path_segment(raw_seg)?);
    }
    if parts.is_empty() {
        Ok(format!("{drive}:\\"))
    } else {
        Ok(format!("{drive}:\\{}", parts.join("\\")))
    }
}

fn normalize_lexical(path: &str) -> Result<String, String> {
    let norm = normalize_target_lexical(path)?;
    if norm.starts_with(r"\\") {
        return Err("a network UNC path".into());
    }
    Ok(norm)
}

/// Resolves a final handle path via `GetFinalPathNameByHandleW` using `flags`
/// (`VOLUME_NAME_DOS` or `VOLUME_NAME_NT`).
fn final_handle_path(path: &str, open_reparse_point: bool, vol_flags: u32) -> Option<String> {
    let w = crate::ntdir::wide_path(path);
    let mut flags = FILE_FLAG_BACKUP_SEMANTICS;
    if open_reparse_point {
        flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    }
    // SAFETY: `w` is NUL-terminated, and null is allowed for the rest.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            flags,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return None;
    }
    let mut buf = vec![0u16; 512];
    let out = loop {
        let n =
            // SAFETY: `h` is open and `buf` holds `buf.len()` units.
            unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, vol_flags) }
                as usize;
        if n == 0 {
            break None;
        }
        if n < buf.len() {
            break Some(String::from_utf16_lossy(&buf[..n]));
        }
        buf.resize(n + 1, 0);
    };
    // SAFETY: `h` was opened above and is closed once.
    unsafe { CloseHandle(h) };
    out
}

/// Resolves the final DOS path via Win32 `GetFinalPathNameByHandleW`.
/// Returns `None` if the path does not exist or cannot be opened.
fn final_dos_path(path: &str, open_reparse_point: bool) -> Option<String> {
    final_handle_path(path, open_reparse_point, VOLUME_NAME_DOS)
}

/// Resolves the final NT device path via `GetFinalPathNameByHandleW`.
/// Tries `VOLUME_NAME_NT` (`FILE_NAME_NORMALIZED`) first to expand 8.3 short
/// names, and falls back to `VOLUME_NAME_NT | FILE_NAME_OPENED` for SMB/VDI
/// redirectors that reject `FileNormalizedNameInformation`.
/// Returns `(nt_path, normalized)`.
fn final_nt_path_with_mode(path: &str, open_reparse_point: bool) -> Option<(String, bool)> {
    if let Some(nt) = final_handle_path(path, open_reparse_point, VOLUME_NAME_NT) {
        return Some((nt, true));
    }
    final_handle_path(path, open_reparse_point, VOLUME_NAME_NT | FILE_NAME_OPENED)
        .map(|nt| (nt, false))
}

fn is_local_nt_device(nt: &str) -> bool {
    let lower = nt.to_ascii_lowercase();
    lower.starts_with(r"\device\harddisk")
        || lower.starts_with(r"\device\cdrom")
        || lower.starts_with(r"\device\floppy")
        || lower.starts_with(r"\device\ramdisk")
        || lower.starts_with(r"\device\vhd")
        || lower.starts_with(r"\device\mountpointmanager")
        || lower.starts_with(r"\device\imdisk")
}

/// Extracts `\\server\share\...` from NT network redirector paths such as
/// `\Device\Mup\server\share\foo`, `\Device\Mup\;LanmanRedirector\;U:0001\server\share\foo`,
/// or `\Device\LanmanRedirector\;U:0001\server\share\foo`.
fn nt_network_path_to_unc(nt: &str) -> Option<String> {
    let rest = if nt.len() >= 12 && nt[..12].eq_ignore_ascii_case(r"\Device\Mup\") {
        &nt[12..]
    } else if nt.len() >= 25 && nt[..25].eq_ignore_ascii_case(r"\Device\LanmanRedirector\") {
        &nt[25..]
    } else {
        return None;
    };
    let mut parts = rest.split('\\').peekable();
    while let Some(&seg) = parts.peek() {
        if seg.is_empty() || seg.starts_with(';') {
            parts.next();
        } else {
            break;
        }
    }
    let tail: Vec<&str> = parts.filter(|s| !s.is_empty()).collect();
    if tail.len() < 2 {
        return None;
    }
    Some(format!(r"\\{}", tail.join("\\")))
}

/// True when `norm` is a UNC path or resides on a mapped network drive (`DRIVE_REMOTE`).
pub fn is_network_path(norm: &str) -> bool {
    norm.starts_with(r"\\") || drive_kind_for_path(norm) == Some(DriveKind::Network)
}

fn is_fixed_local_nt_device(nt: &str) -> bool {
    let lower = nt.to_ascii_lowercase();
    lower.starts_with(r"\device\harddisk") || lower.starts_with(r"\device\vhd")
}

/// True when Windows provides a Recycle Bin for `path` (local `DRIVE_FIXED`
/// volumes whose canonical target is not redirected to a network or removable volume).
///
/// Network paths (`\\server\share` and mapped `DRIVE_REMOTE` drives) short-circuit
/// immediately without opening remote SMB handles so UI status polling, plan
/// display, and suggestion rules never stall on offline shares or trigger outbound
/// SMB connections. Cross-volume symlinks from a network share back onto a local
/// fixed disk are separately rejected by [`delete_permanent`] and [`protected_reason`].
pub fn supports_recycle_bin(path: &str) -> bool {
    let Ok(lex) = normalize_target_path(path) else {
        return false;
    };
    if lex.starts_with(r"\\") || drive_kind_for_path(&lex) == Some(DriveKind::Network) {
        return false;
    }
    // Resolve intermediate ancestor symlinks/junctions while stopping at a leaf
    // link (removing a leaf link only deletes the link itself on its parent volume).
    if let Some(raw_final) = final_dos_path(&lex, true) {
        let Ok(canon) = normalize_target_path(&raw_final) else {
            return false;
        };
        if canon.starts_with(r"\\") {
            return false;
        }
        return volume_kind_for_path(&canon) == Some(DriveKind::Fixed);
    }
    // When VOLUME_NAME_DOS fails on an existing local path (e.g. local junction
    // pointing to a VDI redirector), inspect the kernel NT device.
    if std::fs::symlink_metadata(extended_path(&lex)).is_ok() {
        if let Some((nt, _)) = final_nt_path_with_mode(&lex, true) {
            return is_fixed_local_nt_device(&nt);
        }
    }
    volume_kind_for_path(&lex) == Some(DriveKind::Fixed)
}

/// Checks whether an existing network path's handle resolves back onto a local
/// fixed volume (for example a cross-volume symlink `U:\link\sub` -> `C:\Work\sub`).
fn resolves_to_fixed_local_volume(lex: &str) -> bool {
    if let Some(raw_final) = final_dos_path(lex, true) {
        if let Ok(canon) = normalize_target_path(&raw_final) {
            if !canon.starts_with(r"\\") && volume_kind_for_path(&canon) == Some(DriveKind::Fixed) {
                return true;
            }
        }
    } else if let Some((nt, _)) = final_nt_path_with_mode(lex, true) {
        if is_fixed_local_nt_device(&nt) {
            return true;
        }
    }
    false
}

fn env_or(key: &str, fallback: &str) -> String {
    match std::env::var(key) {
        Ok(v) if !v.trim().is_empty() => v.trim().trim_end_matches('\\').to_string(),
        _ => fallback.to_string(),
    }
}

fn check_protected_normalized(p: &str) -> Option<String> {
    let p = p.trim_end_matches('\\');
    if let Some(unc_rest) = p.strip_prefix(r"\\") {
        let mut segs = unc_rest.split('\\');
        let _server = segs.next();
        let share = segs.next().unwrap_or("");
        if share.is_empty() {
            return Some("a network share root".into());
        }
        if is_windows_admin_share(share) {
            return Some("a Windows administrative share".into());
        }
        let Some(first_sub) = segs.next() else {
            return Some("a network share root".into());
        };
        if first_sub.eq_ignore_ascii_case("$recycle.bin")
            || first_sub.eq_ignore_ascii_case("system volume information")
        {
            return Some("a protected volume metadata folder".into());
        }
        return check_protected_profile_roots(p);
    }

    if p.len() <= 3 {
        return Some("a drive root".into());
    }
    let drive = &p[..2];
    let sd = env_or("SystemDrive", "C:");
    let windir = env_or("windir", &format!(r"{sd}\Windows"));
    let allowed_in_windows = ["Temp", r"SoftwareDistribution\Download", "Minidump"];

    if eq_ci(p, &windir) || under_ci(p, &windir) {
        let ok = allowed_in_windows.iter().any(|a| {
            let root = format!("{windir}\\{a}");
            eq_ci(p, &root) || under_ci(p, &root)
        });
        if !ok {
            return Some("part of Windows".into());
        }
    }
    let drive_windows = format!(r"{drive}\Windows");
    if !eq_ci(&drive_windows, &windir) && (eq_ci(p, &drive_windows) || under_ci(p, &drive_windows))
    {
        return Some("part of Windows".into());
    }

    for root in [
        format!(r"{drive}\Program Files"),
        format!(r"{drive}\Program Files (x86)"),
        format!(r"{drive}\ProgramData\Microsoft"),
        format!(r"{drive}\System Volume Information"),
        format!(r"{drive}\Recovery"),
        format!(r"{drive}\$Recycle.Bin"),
        format!(r"{drive}\Boot"),
        format!(r"{drive}\EFI"),
        format!(r"{drive}\Windows.old"),
    ] {
        if eq_ci(p, &root) || under_ci(p, &root) {
            return Some(format!("inside {root}; use the app's uninstaller instead"));
        }
    }

    for sys_file in [
        format!(r"{drive}\bootmgr"),
        format!(r"{drive}\BOOTNXT"),
        format!(r"{drive}\pagefile.sys"),
        format!(r"{drive}\hiberfil.sys"),
        format!(r"{drive}\swapfile.sys"),
    ] {
        if eq_ci(p, &sys_file) {
            return Some("a protected Windows system file".into());
        }
    }

    // Protect \Users, every user profile root (\Users\<name>), and every
    // profile's top-level standard folders (even under split-account UAC).
    let users_root = format!(r"{drive}\Users");
    if eq_ci(p, &users_root) {
        return Some("a top-level user or system folder".into());
    }
    if under_ci(p, &users_root) {
        let rel = &p[users_root.len() + 1..];
        let mut segs = rel.split('\\');
        let _user = segs.next();
        match segs.next() {
            None => return Some("a user profile folder".into()),
            Some(sub) => {
                let next = segs.next();
                if next.is_none()
                    && matches!(
                        sub.to_ascii_lowercase().as_str(),
                        "appdata"
                            | "documents"
                            | "desktop"
                            | "downloads"
                            | "pictures"
                            | "music"
                            | "videos"
                            | "onedrive"
                    )
                {
                    return Some("a top-level user folder".into());
                }
                if sub.eq_ignore_ascii_case("appdata") {
                    if let Some(app_sub) = next {
                        let vendor = segs.next();
                        if vendor.is_none()
                            && matches!(
                                app_sub.to_ascii_lowercase().as_str(),
                                "local" | "roaming" | "locallow"
                            )
                        {
                            return Some("a top-level AppData folder".into());
                        }
                        if (app_sub.eq_ignore_ascii_case("roaming")
                            || app_sub.eq_ignore_ascii_case("local"))
                            && segs.next().is_none()
                        {
                            if let Some(vendor) = vendor {
                                if matches!(
                                    vendor.to_ascii_lowercase().as_str(),
                                    "microsoft" | "windows" | "packages" | "programs"
                                ) {
                                    return Some("a shared Windows AppData folder".into());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if eq_ci(p, &format!(r"{drive}\ProgramData")) {
        return Some("a top-level user or system folder".into());
    }
    check_protected_profile_roots(p)
}

fn check_protected_profile_roots_with(p: &str, roots: &[String]) -> Option<String> {
    if roots.iter().any(|r| !r.is_empty() && eq_ci(p, r)) {
        return Some("a top-level user or system folder".into());
    }
    None
}

fn check_protected_profile_roots(p: &str) -> Option<String> {
    let profile = env_or("USERPROFILE", "");
    let base_roots = [
        profile.clone(),
        env_or("LOCALAPPDATA", ""),
        env_or("APPDATA", ""),
        if !profile.is_empty() {
            format!(r"{profile}\AppData")
        } else {
            String::new()
        },
        if !profile.is_empty() {
            format!(r"{profile}\Documents")
        } else {
            String::new()
        },
        if !profile.is_empty() {
            format!(r"{profile}\Desktop")
        } else {
            String::new()
        },
        if !profile.is_empty() {
            format!(r"{profile}\Downloads")
        } else {
            String::new()
        },
        if !profile.is_empty() {
            format!(r"{profile}\Pictures")
        } else {
            String::new()
        },
        if !profile.is_empty() {
            format!(r"{profile}\Music")
        } else {
            String::new()
        },
        if !profile.is_empty() {
            format!(r"{profile}\Videos")
        } else {
            String::new()
        },
        if !profile.is_empty() {
            format!(r"{profile}\OneDrive")
        } else {
            String::new()
        },
    ];
    let mut keep_roots: Vec<String> = Vec::with_capacity(base_roots.len() * 2);
    for r in base_roots {
        if r.is_empty() {
            continue;
        }
        if let Some(unc) = mapped_network_unc(&r) {
            keep_roots.push(unc);
        }
        keep_roots.push(r);
    }
    check_protected_profile_roots_with(p, &keep_roots)
}

/// Checks every ancestor of `lex` strictly between the drive/share root and
/// the leaf to ensure none is a symlink or junction when DOS canonicalization
/// is unavailable on a VDI / SMB redirector.
fn has_unverified_ancestor_link(lex: &str) -> Result<bool, ()> {
    let mut ancestors: Vec<String> = Vec::new();
    let mut cur = lex.trim_end_matches('\\');
    let root_end = if let Some(unc) = cur.strip_prefix(r"\\") {
        let mut slash_iter = unc.match_indices('\\');
        match (slash_iter.next(), slash_iter.next()) {
            (Some(_), Some((idx, _))) => 2 + idx,
            _ => return Ok(false),
        }
    } else if cur.len() >= 3 && cur.as_bytes()[1] == b':' && cur.as_bytes()[2] == b'\\' {
        2
    } else {
        return Err(());
    };
    while let Some(pos) = cur.rfind('\\') {
        if pos <= root_end {
            break;
        }
        cur = &cur[..pos];
        ancestors.push(cur.to_string());
    }
    for anc in ancestors {
        let meta = std::fs::symlink_metadata(extended_path(&anc)).map_err(|_| ())?;
        if is_link_or_junction(&meta) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Resolves a mapped network drive path (`U:\sub\file`) to its remote UNC
/// equivalent (`\\server\share\sub\file`) via `WNetGetConnectionW`, failing
/// closed if the mapped remote target itself is invalid or an admin share.
pub(crate) fn mapped_network_unc_checked(lex: &str) -> Result<Option<String>, String> {
    let b = lex.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return Ok(None);
    }
    let letter = (b[0] as char).to_ascii_uppercase();
    let Some(remote) = remote_connection_for_drive(letter) else {
        return Ok(None);
    };
    let rel = lex[3..].trim_start_matches('\\');
    let combined = if rel.is_empty() {
        remote
    } else {
        format!("{remote}\\{rel}")
    };
    normalize_target_lexical(&combined).map(Some)
}

/// Best-effort variant for policy-rule expansion (`U:\Finance` -> `\\server\share\Finance`).
pub(crate) fn mapped_network_unc(lex: &str) -> Option<String> {
    mapped_network_unc_checked(lex).ok().flatten()
}

pub(crate) struct NetworkCanonical {
    pub extra_uncs: Vec<String>,
    pub nt_unc: Option<String>,
    pub normalized: bool,
}

fn contains_short_name_tilde(p: &str) -> bool {
    p.split('\\').any(|seg| seg.contains('~'))
}

fn verify_network_canonical_with_nt(
    lex: &str,
    nt_res: Option<(String, bool)>,
    mapped_res: Result<Option<String>, String>,
    ancestor_link: Result<bool, ()>,
) -> Result<NetworkCanonical, String> {
    let Some((nt, normalized)) = nt_res else {
        return Err("a path whose canonical target could not be verified".into());
    };
    if is_local_nt_device(&nt) {
        return Err("a path whose canonical target could not be verified".into());
    }
    let mut extra_uncs = Vec::new();
    let nt_unc = if let Some(unc) = nt_network_path_to_unc(&nt) {
        let norm = normalize_target_lexical(&unc)?;
        if !normalized && (contains_short_name_tilde(&norm) || contains_short_name_tilde(lex)) {
            return Err("a path with an unexpanded 8.3 short name whose canonical target could not be verified".into());
        }
        extra_uncs.push(norm.clone());
        Some(norm)
    } else {
        if contains_short_name_tilde(lex) || (!normalized && contains_short_name_tilde(&nt)) {
            return Err(
                "a path with an unexpanded 8.3 short name whose canonical target could not be verified"
                    .into(),
            );
        }
        None
    };
    match ancestor_link {
        Ok(false) => {}
        Ok(true) => return Err("a path through an unverified link or junction".into()),
        Err(()) => return Err("a path whose canonical target could not be verified".into()),
    }
    if let Some(unc) = mapped_res? {
        extra_uncs.push(unc);
    }
    Ok(NetworkCanonical {
        extra_uncs,
        nt_unc,
        normalized,
    })
}

/// Shared VDI / SMB / DFS redirector fallback when `GetFinalPathNameByHandleW`
/// with `VOLUME_NAME_DOS` fails on an existing network path.
///
/// Fails closed unless the kernel confirms the handle via `VOLUME_NAME_NT`
/// (with `FILE_NAME_OPENED` fallback) and confirms it is NOT a local disk
/// device, rejects unexpanded 8.3 short-name aliases when `FILE_NAME_NORMALIZED`
/// was unavailable, verifies no ancestor is an unverified link/junction, and
/// returns any normalized UNC paths (from `VOLUME_NAME_NT` or `WNetGetConnectionW`)
/// that callers must also evaluate against OS guards and user policy.
pub(crate) fn verify_network_canonical_fallback(lex: &str) -> Result<NetworkCanonical, String> {
    verify_network_canonical_with_nt(
        lex,
        final_nt_path_with_mode(lex, true),
        mapped_network_unc_checked(lex),
        has_unverified_ancestor_link(lex),
    )
}

fn verify_network_target_with_nt(nt_res: Option<(String, bool)>) -> Result<Option<String>, String> {
    let Some((nt, normalized)) = nt_res else {
        return Ok(None);
    };
    if is_local_nt_device(&nt) {
        return Err("a link whose local target could not be verified".into());
    }
    if let Some(unc) = nt_network_path_to_unc(&nt) {
        let norm = normalize_target_lexical(&unc)?;
        if !normalized && contains_short_name_tilde(&norm) {
            return Err("a link target with an unexpanded 8.3 short name whose canonical target could not be verified".into());
        }
        return Ok(Some(norm));
    }
    if !normalized && contains_short_name_tilde(&nt) {
        return Err("a link target with an unexpanded 8.3 short name whose canonical target could not be verified".into());
    }
    Ok(None)
}

/// Fallback leaf-symlink target verification on VDI/SMB paths where
/// `VOLUME_NAME_DOS` returns `None` for `open_reparse_point = false`.
pub(crate) fn verify_network_target_fallback(lex: &str) -> Result<Option<String>, String> {
    verify_network_target_with_nt(final_nt_path_with_mode(lex, false))
}

/// Returns why `path` must not be removed, or `None` when it may be.
///
/// Validates the normalized lexical path, the reparse-point handle path (which
/// expands 8.3 names and ancestor junctions), and the resolved final target
/// path (which catches leaf junctions, symlinks, and `subst` drives).
///
/// On mapped network drives (`DRIVE_REMOTE`, e.g. VDI home shares) and UNC
/// paths where SMB/DFS/VDI redirectors do not support `VOLUME_NAME_DOS`,
/// verifies safety via `VOLUME_NAME_NT`, ancestor non-symlink checks, and
/// `WNetGetConnectionW` instead of failing falsely.
pub fn protected_reason(path: &str) -> Option<String> {
    let lex = match normalize_target_lexical(path) {
        Ok(v) => v,
        Err(why) => return Some(why),
    };
    if let Some(why) = check_protected_normalized(&lex) {
        return Some(why);
    }
    let network = is_network_path(&lex);
    if network {
        match mapped_network_unc_checked(&lex) {
            Ok(Some(unc)) => {
                if let Some(why) = check_protected_normalized(&unc) {
                    return Some(why);
                }
            }
            Ok(None) => {}
            Err(why) => return Some(why),
        }
    }
    let ext = extended_path(&lex);
    let exists = std::fs::symlink_metadata(&ext).is_ok();
    match final_dos_path(&lex, true) {
        Some(raw_final) => {
            let norm = match normalize_target_lexical(&raw_final) {
                Ok(v) => v,
                Err(why) => return Some(why),
            };
            if let Some(why) = check_protected_normalized(&norm) {
                return Some(why);
            }
        }
        None if exists => {
            if !network {
                return Some("a path whose canonical target could not be verified".into());
            }
            match verify_network_canonical_fallback(&lex) {
                Ok(verified) => {
                    for unc in verified.extra_uncs {
                        if let Some(why) = check_protected_normalized(&unc) {
                            return Some(why);
                        }
                    }
                }
                Err(why) => return Some(why),
            }
        }
        None => {}
    }
    match final_dos_path(&lex, false) {
        Some(target_final) => {
            let norm = match normalize_target_lexical(&target_final) {
                Ok(v) => v,
                Err(why) => return Some(why),
            };
            if let Some(why) = check_protected_normalized(&norm) {
                return Some(why);
            }
        }
        None if exists && network => match verify_network_target_fallback(&lex) {
            Ok(Some(unc)) => {
                if let Some(why) = check_protected_normalized(&unc) {
                    return Some(why);
                }
            }
            Ok(None) => {}
            Err(why) => return Some(why),
        },
        None => {}
    }
    None
}

fn allocated_file_size(
    path: &Path,
    fallback: u64,
    attrs: u32,
    fallback_zero_to_logical: bool,
) -> u64 {
    let w = wide_os_extended(path.as_os_str());
    let mut high = 0u32;
    // SAFETY: `w` is NUL-terminated and `high` is live.
    let low = unsafe { GetCompressedFileSizeW(w.as_ptr(), &mut high) };
    if low == INVALID_FILE_SIZE && std::io::Error::last_os_error().raw_os_error() != Some(0) {
        return fallback;
    }
    let alloc = ((high as u64) << 32) | (low as u64);
    if alloc == 0 && fallback > 0 && fallback_zero_to_logical && (attrs & ATTR_SPARSE_FILE) == 0 {
        fallback
    } else {
        alloc
    }
}

fn tree_size_inner(path: &Path, fallback_zero_to_logical: bool) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if is_link_or_junction(&meta) {
        return 0;
    }
    let attrs = meta.file_attributes();
    if attrs & (ATTR_OFFLINE | ATTR_RECALL_ON_DATA_ACCESS | ATTR_RECALL_ON_OPEN) != 0 {
        return 0;
    }
    if meta.is_file() {
        return allocated_file_size(path, meta.len(), attrs, fallback_zero_to_logical);
    }
    let mut total = 0u64;
    if let Ok(rd) = std::fs::read_dir(path) {
        for e in rd.flatten() {
            total = total.saturating_add(tree_size_inner(&e.path(), fallback_zero_to_logical));
        }
    }
    total
}

fn tree_size(path: &Path) -> u64 {
    let fallback_zero = path
        .to_str()
        .is_some_and(|s| drive_kind_for_path(s) != Some(DriveKind::Fixed));
    tree_size_inner(path, fallback_zero)
}

struct ComObj(*mut std::ffi::c_void);
impl Drop for ComObj {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: a non-null pointer here is a COM object this value owns one reference to.
            // Slot 2 of every COM vtable is Release, with this signature.
            unsafe {
                let vtbl = *(self.0 as *const *const *const std::ffi::c_void);
                let release: unsafe extern "system" fn(*mut std::ffi::c_void) -> u32 =
                    std::mem::transmute(*vtbl.add(2));
                release(self.0);
            }
        }
    }
}

/// Moves a file or folder to the Recycle Bin using COM `IFileOperation` so
/// paths longer than 260 characters work without 8.3 names and without
/// cross-process foreground window parenting.
fn recycle_via_file_operation(lex: &str) -> Result<(), i32> {
    // SAFETY: the COM calls get NUL-terminated paths and live out pointers. Slots 5, 18, 21 and 22
    // of the IFileOperation vtable are SetOperationFlags, DeleteItem, PerformOperations and
    // GetAnyOperationsAborted, with the signatures given. Both objects are released before
    // CoUninitialize.
    unsafe {
        let hr_init = CoInitializeEx(
            std::ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        );
        let should_uninit = hr_init == 0 || hr_init == 1;
        let res = (|| -> Result<(), i32> {
            let mut op_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
            let hr = CoCreateInstance(
                &CLSID_FILE_OPERATION,
                std::ptr::null_mut(),
                CLSCTX_ALL,
                &IID_IFILE_OPERATION,
                &mut op_ptr,
            );
            if hr < 0 || op_ptr.is_null() {
                return Err(hr);
            }
            let op = ComObj(op_ptr);
            let vtbl = *(op.0 as *const *const *const std::ffi::c_void);

            let set_flags: unsafe extern "system" fn(*mut std::ffi::c_void, u32) -> i32 =
                std::mem::transmute(*vtbl.add(5));
            let flags = FOFX_ADDUNDORECORD
                | FOFX_RECYCLEONDELETE
                | FOF_SILENT
                | FOF_NOCONFIRMATION
                | FOF_NOERRORUI
                | FOF_WANTNUKEWARNING;
            let hr = set_flags(op.0, flags);
            if hr < 0 {
                return Err(hr);
            }

            let mut item_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
            let primary = if lex.encode_utf16().count() >= 256 {
                crate::ntdir::wide_path(lex)
            } else {
                wide(lex)
            };
            let mut hr = SHCreateItemFromParsingName(
                primary.as_ptr(),
                std::ptr::null_mut(),
                &IID_ISHELL_ITEM,
                &mut item_ptr,
            );
            if hr < 0 && lex.encode_utf16().count() >= 256 {
                let fallback = wide(lex);
                hr = SHCreateItemFromParsingName(
                    fallback.as_ptr(),
                    std::ptr::null_mut(),
                    &IID_ISHELL_ITEM,
                    &mut item_ptr,
                );
            }
            if hr < 0 || item_ptr.is_null() {
                return Err(hr);
            }
            let item = ComObj(item_ptr);

            let delete_item: unsafe extern "system" fn(
                *mut std::ffi::c_void,
                *mut std::ffi::c_void,
                *mut std::ffi::c_void,
            ) -> i32 = std::mem::transmute(*vtbl.add(18));
            let hr = delete_item(op.0, item.0, std::ptr::null_mut());
            if hr < 0 {
                return Err(hr);
            }

            let perform: unsafe extern "system" fn(*mut std::ffi::c_void) -> i32 =
                std::mem::transmute(*vtbl.add(21));
            let hr = perform(op.0);
            if hr < 0 {
                return Err(hr);
            }

            let get_aborted: unsafe extern "system" fn(*mut std::ffi::c_void, *mut i32) -> i32 =
                std::mem::transmute(*vtbl.add(22));
            let mut aborted: i32 = 0;
            let hr = get_aborted(op.0, &mut aborted);
            if hr < 0 {
                return Err(hr);
            }
            if aborted != 0 {
                return Err(0x80004004u32 as i32); // E_ABORT
            }
            Ok(())
        })();
        if should_uninit {
            CoUninitialize();
        }
        res
    }
}

/// Moves a file or folder to the Recycle Bin. Only valid on local fixed drives
/// (`supports_recycle_bin == true`); network and removable drives must use
/// [`delete_permanent`] after explicit user confirmation.
pub fn recycle(path: &str) -> Outcome {
    if let Some(why) = protected_reason(path) {
        return Outcome {
            message: format!("refused: {path} is {why}"),
            ..Default::default()
        };
    }
    let lex = match normalize_target_lexical(path) {
        Ok(v) => v,
        Err(why) => {
            return Outcome {
                message: format!("refused: {path} is {why}"),
                ..Default::default()
            }
        }
    };
    if !supports_recycle_bin(&lex) {
        return Outcome {
            message: format!(
                "refused: {lex} is on a network or removable drive with no Windows Recycle Bin; use permanent delete instead"
            ),
            ..Default::default()
        };
    }
    let ext = extended_path(&lex);
    if std::fs::symlink_metadata(&ext).is_err() {
        return Outcome {
            message: format!("{lex} no longer exists"),
            ..Default::default()
        };
    }
    let size = tree_size(Path::new(&ext));
    if let Err(hr) = recycle_via_file_operation(&lex) {
        return Outcome {
            message: format!("Windows did not recycle {lex} (code {hr:#x}). It may be in use or need admin rights."),
            ..Default::default()
        };
    }
    Outcome {
        ok: true,
        freed: size,
        skipped: 0,
        message: format!("moved {lex} to the Recycle Bin"),
    }
}

fn remove_file_readonly_fallback(p: &Path, meta: &std::fs::Metadata) -> bool {
    if std::fs::remove_file(p).is_ok() {
        return true;
    }
    // Never mutate attributes on links; for normal read-only files (common in
    // `.git/objects` on SMB shares), clear read-only once and retry.
    if !is_link_or_junction(meta) && meta.permissions().readonly() {
        let mut perms = meta.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        if std::fs::set_permissions(p, perms).is_ok() {
            return std::fs::remove_file(p).is_ok();
        }
    }
    false
}

fn remove_dir_readonly_fallback(p: &Path, meta: &std::fs::Metadata) -> bool {
    if std::fs::remove_dir(p).is_ok() {
        return true;
    }
    // Windows Explorer sets FILE_ATTRIBUTE_READONLY on customized folders
    // (desktop.ini) and Go sets it on module cache directories, causing
    // RemoveDirectoryW to fail unless cleared first. Never mutate links.
    if !is_link_or_junction(meta) && meta.permissions().readonly() {
        let mut perms = meta.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        if std::fs::set_permissions(p, perms).is_ok() {
            return std::fs::remove_dir(p).is_ok();
        }
    }
    false
}

/// Permanently deletes a file or folder without following symlinks or
/// junctions. Strictly limited to network shares and removable drives that do
/// not have a Windows Recycle Bin; local fixed drives are refused.
pub fn delete_permanent(path: &str) -> Outcome {
    if let Some(why) = protected_reason(path) {
        return Outcome {
            message: format!("refused: {path} is {why}"),
            ..Default::default()
        };
    }
    let lex = match normalize_target_lexical(path) {
        Ok(v) => v,
        Err(why) => {
            return Outcome {
                message: format!("refused: {path} is {why}"),
                ..Default::default()
            }
        }
    };
    if supports_recycle_bin(&lex) || (is_network_path(&lex) && resolves_to_fixed_local_volume(&lex))
    {
        return Outcome {
            message: format!(
                "refused: {lex} is on a local fixed drive with a Recycle Bin; use recycle instead"
            ),
            ..Default::default()
        };
    }
    delete_permanent_at_lex(&lex)
}

fn delete_permanent_at_lex(lex: &str) -> Outcome {
    let ext = extended_path(lex);
    let p = Path::new(&ext);
    let Ok(meta) = std::fs::symlink_metadata(p) else {
        return Outcome {
            message: format!("{lex} no longer exists"),
            ..Default::default()
        };
    };
    let is_dir = meta.file_attributes() & ATTR_DIRECTORY != 0;
    if is_link_or_junction(&meta) {
        let removed = if is_dir {
            std::fs::remove_dir(p).is_ok()
        } else {
            std::fs::remove_file(p).is_ok()
        };
        return if removed {
            Outcome {
                ok: true,
                freed: 0,
                skipped: 0,
                message: format!("permanently removed link {lex}"),
            }
        } else {
            Outcome {
                message: format!("could not remove link {lex}"),
                ..Default::default()
            }
        };
    }

    let before = tree_size(p);
    if !is_dir {
        if remove_file_readonly_fallback(p, &meta) {
            return Outcome {
                ok: true,
                freed: before,
                skipped: 0,
                message: format!("permanently deleted {lex}"),
            };
        }
        return Outcome {
            message: format!("could not permanently delete {lex}; it may be in use or read-only"),
            ..Default::default()
        };
    }

    let mut skipped = 0u64;
    let gone = remove_dir_best_effort(p, &mut skipped);
    let after = if gone { 0 } else { tree_size(p) };
    let freed = before.saturating_sub(after);
    if gone {
        Outcome {
            ok: true,
            freed,
            skipped,
            message: format!("permanently deleted {lex}"),
        }
    } else if freed > 0 {
        Outcome {
            ok: true,
            freed,
            skipped: skipped.max(1),
            message: format!(
                "permanently deleted most of {lex}; {} item(s) in use were skipped",
                skipped.max(1)
            ),
        }
    } else {
        Outcome {
            ok: false,
            freed: 0,
            skipped: skipped.max(1),
            message: format!(
                "could not permanently delete {lex}; items may be in use or access was denied"
            ),
        }
    }
}

/// Deletes everything inside `path` and keeps the folder. Items that are in
/// use or locked are skipped and counted. Never follows junctions or symlinks.
pub fn clear_contents(path: &str) -> Outcome {
    if let Some(why) = protected_reason(path) {
        return Outcome {
            message: format!("refused: {path} is {why}"),
            ..Default::default()
        };
    }
    let lex = match normalize_target_lexical(path) {
        Ok(v) => v,
        Err(why) => {
            return Outcome {
                message: format!("refused: {path} is {why}"),
                ..Default::default()
            }
        }
    };
    let ext = extended_path(&lex);
    let Ok(root_meta) = std::fs::symlink_metadata(&ext) else {
        return Outcome {
            message: format!("could not open {lex}"),
            ..Default::default()
        };
    };
    if is_link_or_junction(&root_meta) {
        return Outcome {
            message: format!("refused: {lex} is a link or junction"),
            ..Default::default()
        };
    }
    let Ok(rd) = std::fs::read_dir(&ext) else {
        return Outcome {
            message: format!("could not open {lex}"),
            ..Default::default()
        };
    };
    let mut freed = 0u64;
    let mut skipped = 0u64;
    for e in rd.flatten() {
        let p = e.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            skipped += 1;
            continue;
        };
        let attrs = meta.file_attributes();
        let is_dir = attrs & ATTR_DIRECTORY != 0;
        if is_link_or_junction(&meta) {
            let ok = if is_dir {
                std::fs::remove_dir(&p).is_ok()
            } else {
                std::fs::remove_file(&p).is_ok()
            };
            if !ok {
                skipped += 1;
            }
            continue;
        }
        let size = tree_size(&p);
        let before_skipped = skipped;
        let res = if is_dir {
            remove_dir_best_effort(&p, &mut skipped)
        } else {
            remove_file_readonly_fallback(&p, &meta)
        };
        if res {
            freed = freed.saturating_add(size);
        } else if !is_dir {
            skipped += 1;
        } else {
            if skipped == before_skipped {
                skipped += 1;
            }
            freed = freed.saturating_add(size.saturating_sub(tree_size(&p)));
        }
    }
    Outcome {
        ok: true,
        freed,
        skipped,
        message: if skipped > 0 {
            format!("cleared {lex}; {skipped} items in use were skipped")
        } else {
            format!("cleared {lex}")
        },
    }
}

/// Removes a folder tree without following junctions or symlinks, skipping
/// locked items. Returns true when the folder itself is gone.
fn remove_dir_best_effort(p: &Path, skipped: &mut u64) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(p) else {
        return true;
    };
    let attrs = meta.file_attributes();
    if is_link_or_junction(&meta) {
        return if attrs & ATTR_DIRECTORY != 0 {
            std::fs::remove_dir(p).is_ok()
        } else {
            std::fs::remove_file(p).is_ok()
        };
    }
    match std::fs::read_dir(p) {
        Ok(rd) => {
            for e in rd.flatten() {
                let c = e.path();
                let Ok(cm) = std::fs::symlink_metadata(&c) else {
                    *skipped += 1;
                    continue;
                };
                let cattrs = cm.file_attributes();
                let c_dir = cattrs & ATTR_DIRECTORY != 0;
                if is_link_or_junction(&cm) {
                    let ok = if c_dir {
                        std::fs::remove_dir(&c).is_ok()
                    } else {
                        std::fs::remove_file(&c).is_ok()
                    };
                    if !ok {
                        *skipped += 1;
                    }
                } else if c_dir {
                    let before = *skipped;
                    if !remove_dir_best_effort(&c, skipped) && *skipped == before {
                        *skipped += 1;
                    }
                } else if !remove_file_readonly_fallback(&c, &cm) {
                    *skipped += 1;
                }
            }
        }
        Err(_) => {
            *skipped += 1;
        }
    }
    remove_dir_readonly_fallback(p, &meta)
}

/// Bytes and item count in the Recycle Bin across all drives.
pub fn recycle_bin_size() -> (u64, u64) {
    // SAFETY: a plain C struct of numbers and pointers, for which all zeroes is a valid value.
    let mut info: SHQUERYRBINFO = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHQUERYRBINFO>() as u32;
    // SAFETY: null asks for all drives, and `info` is live with its size set.
    let rc = unsafe { SHQueryRecycleBinW(std::ptr::null(), &mut info) };
    if rc != 0 {
        return (0, 0);
    }
    (info.i64Size.max(0) as u64, info.i64NumItems.max(0) as u64)
}

pub fn empty_recycle_bin() -> Outcome {
    let (bytes, _) = recycle_bin_size();
    // SAFETY: null stands for no window and for all drives.
    let rc = unsafe {
        SHEmptyRecycleBinW(
            std::ptr::null_mut(),
            std::ptr::null(),
            SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND,
        )
    };
    // S_OK, or E_UNEXPECTED when the bin was already empty.
    if rc == 0 || rc as u32 == 0x8000_FFFF {
        Outcome {
            ok: true,
            freed: bytes,
            skipped: 0,
            message: "emptied the Recycle Bin".into(),
        }
    } else {
        Outcome {
            message: format!(
                "Windows could not empty the Recycle Bin (code {:#x})",
                rc as u32
            ),
            ..Default::default()
        }
    }
}

/// Splits an uninstall command line into program and arguments.
pub fn split_command(cmd: &str) -> (String, String) {
    let cmd = cmd.trim();
    if let Some(rest) = cmd.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return (rest[..end].to_string(), rest[end + 1..].trim().to_string());
        }
    }
    // Unquoted: match an executable extension only at a token boundary so
    // directory names containing ".exe" do not truncate the path.
    let lower = cmd.to_ascii_lowercase();
    for ext in [".exe", ".msi", ".cmd", ".bat"] {
        let mut from = 0;
        while let Some(rel) = lower[from..].find(ext) {
            let end = from + rel + ext.len();
            let boundary = end == cmd.len()
                || cmd.as_bytes()[end].is_ascii_whitespace()
                || cmd.as_bytes()[end] == b'"';
            if boundary {
                return (cmd[..end].to_string(), cmd[end..].trim().to_string());
            }
            from = end;
        }
    }
    match cmd.split_once(char::is_whitespace) {
        Some((a, b)) => (a.to_string(), b.trim().to_string()),
        None => (cmd.to_string(), String::new()),
    }
}

/// MsiExec entries often say `/I{GUID}` (repair/modify); uninstall wants `/X{GUID}`.
fn msi_fix(program: &str, args: &str) -> String {
    let prog = program.to_ascii_lowercase();
    if prog.ends_with("msiexec.exe") || prog == "msiexec" {
        let mut out = Vec::new();
        for tok in args.split_whitespace() {
            if let Some(rest) = tok
                .strip_prefix("/I")
                .or_else(|| tok.strip_prefix("/i"))
                .or_else(|| tok.strip_prefix("-I"))
                .or_else(|| tok.strip_prefix("-i"))
            {
                if rest.is_empty() || rest.starts_with('{') || rest.starts_with('"') {
                    out.push(format!("/X{rest}"));
                    continue;
                }
            }
            out.push(tok.to_string());
        }
        return out.join(" ");
    }
    args.to_string()
}

fn validate_uninstaller_program(program: &str) -> Result<(), String> {
    if program.is_empty() || program.contains('\0') {
        return Err("empty or invalid uninstaller path".into());
    }
    let lower = program.to_ascii_lowercase();
    if lower.contains("://") || lower.starts_with(r"\\") {
        return Err(format!("refused remote or URL uninstaller: {program}"));
    }
    for bad in [
        ".hta", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".url", ".lnk",
    ] {
        if lower.ends_with(bad) {
            return Err(format!("refused script or shortcut uninstaller: {program}"));
        }
    }
    Ok(())
}

/// Handle to a running uninstaller process started via `ShellExecuteExW`.
pub struct UninstallerProcess {
    handle: HANDLE,
    pub program: String,
}

// SAFETY: a process handle can be used and closed from any thread.
unsafe impl Send for UninstallerProcess {}

impl UninstallerProcess {
    /// Blocks until the uninstaller process exits, or until `timeout` elapses.
    pub fn wait_timeout(self, timeout: Duration) {
        if !self.handle.is_null() {
            let ms = timeout.as_millis().min((INFINITE - 1) as u128) as u32;
            // SAFETY: the handle is open until `self` is dropped.
            unsafe { WaitForSingleObject(self.handle, ms) };
        }
    }

    pub fn wait(self) {
        self.wait_timeout(Duration::from_secs(30 * 60));
    }
}

impl Drop for UninstallerProcess {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self` owns the handle and closes it once.
            unsafe { CloseHandle(self.handle) };
        }
    }
}

/// Starts the app's uninstaller through the shell (so Windows can show its own
/// UAC prompt) and returns a waitable process handle.
pub fn launch_uninstaller(command: &str) -> Result<UninstallerProcess, String> {
    if command.contains('\0') {
        return Err("invalid uninstaller command".into());
    }
    let (program, args) = split_command(command);
    validate_uninstaller_program(&program)?;
    let args = msi_fix(&program, &args);
    let wprog = wide(&program);
    let wargs = wide(&args);
    let verb = wide("open");
    // SAFETY: a plain C struct of numbers and pointers, for which all zeroes is a valid value.
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS;
    info.lpVerb = verb.as_ptr();
    info.lpFile = wprog.as_ptr();
    info.lpParameters = if args.is_empty() {
        std::ptr::null()
    } else {
        wargs.as_ptr()
    };
    info.nShow = SW_SHOWNORMAL;
    // SAFETY: `info` has its size set, and the strings it points to are NUL-terminated and outlive
    // the call.
    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("could not start {program}: {err}"));
    }
    Ok(UninstallerProcess {
        handle: info.hProcess,
        program,
    })
}

/// Starts the app's uninstaller without waiting for it to finish.
pub fn run_uninstaller(command: &str) -> Outcome {
    match launch_uninstaller(command) {
        Ok(proc) => Outcome {
            ok: true,
            freed: 0,
            skipped: 0,
            message: format!("started the uninstaller: {}", proc.program),
        },
        Err(message) => Outcome {
            message,
            ..Default::default()
        },
    }
}

/// Removes a Microsoft Store (MSIX) package for the current user.
pub fn uninstall_store_package(package_full_name: &str) -> Outcome {
    let ok_chars = !package_full_name.is_empty()
        && package_full_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'~'));
    if !ok_chars {
        return Outcome {
            message: format!("refused invalid Store package name: {package_full_name}"),
            ..Default::default()
        };
    }
    let sysroot = env_or("SystemRoot", &env_or("windir", r"C:\Windows"));
    let ps = format!(r"{sysroot}\System32\WindowsPowerShell\v1.0\powershell.exe");
    let script = format!("Remove-AppxPackage -Package '{package_full_name}' -ErrorAction Stop");
    let res = std::process::Command::new(&ps)
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    match res {
        Ok(o) if o.status.success() => Outcome {
            ok: true,
            freed: 0,
            skipped: 0,
            message: format!("removed Store app {package_full_name}"),
        },
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
            Outcome {
                message: format!(
                    "could not remove Store app {package_full_name}: {}",
                    if err.is_empty() {
                        "PowerShell returned an error"
                    } else {
                        &err
                    }
                ),
                ..Default::default()
            }
        }
        Err(e) => Outcome {
            message: format!("could not run PowerShell to remove Store app: {e}"),
            ..Default::default()
        },
    }
}

/// Opens Explorer with the item selected via Win32 shell API (no command-line interpolation).
pub fn reveal(path: &str) -> Outcome {
    let lex = match normalize_target_lexical(path) {
        Ok(v) => v,
        Err(why) => {
            return Outcome {
                message: format!("cannot reveal {path}: {why}"),
                ..Default::default()
            }
        }
    };
    if std::fs::symlink_metadata(extended_path(&lex)).is_err() {
        return Outcome {
            message: format!("{lex} no longer exists"),
            ..Default::default()
        };
    }
    let w = wide(&lex);
    // SAFETY: `w` is NUL-terminated, and `pidl` is checked, used and freed once.
    unsafe {
        let hr_init = CoInitializeEx(
            std::ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        );
        let pidl = ILCreateFromPathW(w.as_ptr());
        let ok = if !pidl.is_null() {
            let hr = SHOpenFolderAndSelectItems(pidl, 0, std::ptr::null(), 0);
            ILFree(pidl);
            hr == 0
        } else {
            false
        };
        if hr_init == 0 || hr_init == 1 {
            CoUninitialize();
        }
        if ok {
            Outcome {
                ok: true,
                message: format!("opened {lex} in Explorer"),
                ..Default::default()
            }
        } else {
            Outcome {
                message: format!("could not open {lex} in Explorer"),
                ..Default::default()
            }
        }
    }
}

fn refused(message: String) -> Outcome {
    Outcome {
        message,
        ..Default::default()
    }
}

fn is_cloud_only(attributes: u32) -> bool {
    attributes & (ATTR_OFFLINE | ATTR_RECALL_ON_DATA_ACCESS | ATTR_RECALL_ON_OPEN) != 0
}

/// Applies non-destructive Windows NTFS LZX transparent compression (`compact.exe /exe:lzx`)
/// to a local non-protected file or folder on a fixed NTFS volume.
pub fn compress_lzx(path: &str) -> Outcome {
    if let Some(why) = protected_reason(path) {
        return refused(format!("refused to compress {path}: {why}"));
    }
    let lex = match normalize_lexical(path) {
        Ok(v) => v,
        Err(why) => return refused(format!("refused to compress {path}: {why}")),
    };
    let drive_prefix = format!("{}\\", &lex[..2]);
    let is_ntfs_fixed = crate::drives::fixed_drives().iter().any(|d| {
        d.root.eq_ignore_ascii_case(&drive_prefix) && d.filesystem.eq_ignore_ascii_case("NTFS")
    });
    if !is_ntfs_fixed {
        return refused(format!(
            "refused to compress {lex}: target is not on a fixed NTFS volume"
        ));
    }
    let ext = format!(r"\\?\{lex}");
    let p = Path::new(&ext);
    let Ok(meta) = std::fs::symlink_metadata(p) else {
        return refused(format!("{lex} no longer exists"));
    };
    if is_link_or_junction(&meta) {
        return refused(format!(
            "refused to compress {lex}: target is a link or junction"
        ));
    }
    if is_cloud_only(meta.file_attributes()) {
        return refused(format!(
            "refused to compress {lex}: target is an online-only cloud file"
        ));
    }

    let before = tree_size(p);
    if meta.is_dir() {
        return compress_folder(&lex, p, before);
    }
    let Some(parent) = Path::new(&lex).parent() else {
        return refused(format!("could not determine parent folder of {lex}"));
    };
    let Some(name) = Path::new(&lex).file_name() else {
        return refused(format!("could not determine file name of {lex}"));
    };
    if name.to_string_lossy().starts_with('/') {
        return refused(format!("refused invalid file name for compression: {lex}"));
    }
    let res = compact(parent, &["/c", "/q", "/exe:lzx"])
        .arg(name)
        .output();
    finalize_compact_outcome(&lex, p, before, res)
}

/// Windows' own compact.exe, run in `dir`.
fn compact(dir: &Path, options: &[&str]) -> std::process::Command {
    let sysroot = env_or("SystemRoot", &env_or("windir", r"C:\Windows"));
    let mut command = std::process::Command::new(format!(r"{sysroot}\System32\compact.exe"));
    command
        .current_dir(dir)
        .args(options)
        .stdin(std::process::Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    command
}

/// Compresses the folder `lex`, whose extended path is `p` and which holds `before` bytes.
fn compress_folder(lex: &str, p: &Path, before: u64) -> Outcome {
    // Refuse /s recursion if any nested symlink/junction or cloud placeholder exists
    // so compact.exe can never cross a reparse point or hydrate OneDrive files.
    let Some((safe_dirs, has_reparse_or_cloud)) = folders_to_compress(p) else {
        return refused(format!(
            "refused to compress {lex}: directory exceeded safe reparse-check limit"
        ));
    };
    if !has_reparse_or_cloud {
        // Try fast recursive `/s` without `/i` first. If every file succeeds,
        // return immediately; if any file is locked or inaccessible, fall
        // through to the per-directory/per-file loop so unlocked siblings are
        // still compressed and locked files are accurately counted as skipped.
        let res = compact(Path::new(lex), &["/c", "/s", "/q", "/exe:lzx"]).output();
        if res.as_ref().is_ok_and(|o| o.status.success()) {
            return finalize_compact_outcome(lex, p, before, res);
        }
    }
    let mut skipped = 0u64;
    let mut succeeded = 0u64;
    for dir in &safe_dirs {
        let (ok, failed) = compress_files_in(dir);
        succeeded += ok;
        skipped += failed;
    }
    if skipped > 0 && succeeded == 0 {
        return Outcome {
            ok: false,
            freed: 0,
            skipped,
            message: format!("could not compress any files in {lex} ({skipped} skipped)"),
        };
    }
    let saved = before.saturating_sub(tree_size(p));
    let skip_note = if skipped > 0 {
        format!(" (skipped {skipped} locked or inaccessible files)")
    } else if has_reparse_or_cloud {
        " (skipped links/cloud placeholders)".into()
    } else {
        String::new()
    };
    Outcome {
        ok: true,
        freed: saved,
        skipped,
        message: if saved > 0 {
            format!("compressed {lex} with NTFS LZX{skip_note}")
        } else {
            format!("compressed {lex} with NTFS LZX (already compact or incompressible){skip_note}")
        },
    }
}

/// `root` and the folders below it, without following links, and whether there is a link, an
/// online-only file or something unreadable among them. `None` when there is too much to look at.
fn folders_to_compress(root: &Path) -> Option<(Vec<std::path::PathBuf>, bool)> {
    const MAX_SCAN: usize = 100_000;
    let mut safe_dirs = Vec::new();
    let mut has_reparse_or_cloud = false;
    let mut stack = vec![root.to_path_buf()];
    let mut scanned = 0usize;
    while let Some(dir) = stack.pop() {
        safe_dirs.push(dir.clone());
        let Ok(rd) = std::fs::read_dir(&dir) else {
            has_reparse_or_cloud = true;
            continue;
        };
        for entry in rd {
            let Ok(entry) = entry else {
                has_reparse_or_cloud = true;
                continue;
            };
            scanned += 1;
            if scanned > MAX_SCAN {
                return None;
            }
            let ep = entry.path();
            let Ok(em) = std::fs::symlink_metadata(&ep) else {
                has_reparse_or_cloud = true;
                continue;
            };
            if is_link_or_junction(&em) || is_cloud_only(em.file_attributes()) {
                has_reparse_or_cloud = true;
                continue;
            }
            if em.is_dir() {
                stack.push(ep);
            }
        }
    }
    Some((safe_dirs, has_reparse_or_cloud))
}

/// Compresses the files directly in `dir`. Gives how many were done and how many skipped.
fn compress_files_in(dir: &Path) -> (u64, u64) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return (0, 1);
    };
    let plain_dir = dir
        .to_str()
        .and_then(|s| s.strip_prefix(r"\\?\"))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| dir.to_path_buf());
    let mut skipped = 0u64;
    let mut names: Vec<std::ffi::OsString> = Vec::new();
    for entry in rd.flatten() {
        let Ok(em) = std::fs::symlink_metadata(entry.path()) else {
            skipped += 1;
            continue;
        };
        if em.is_dir() || is_link_or_junction(&em) || is_cloud_only(em.file_attributes()) {
            continue;
        }
        let name = entry.file_name();
        if name.to_string_lossy().starts_with('/') {
            skipped += 1;
            continue;
        }
        names.push(name);
    }
    let run = |files: &[std::ffi::OsString]| {
        // Omit `/i` so `compact.exe` returns a non-zero exit code on locked or
        // inaccessible files, allowing accurate per-file fallback and failure reporting.
        compact(&plain_dir, &["/c", "/q", "/exe:lzx"])
            .args(files)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    };
    let mut succeeded = 0u64;
    for batch in names.chunks(32) {
        let done = if run(batch) {
            batch.len()
        } else {
            batch.chunks(1).filter(|file| run(file)).count()
        };
        succeeded += done as u64;
        skipped += (batch.len() - done) as u64;
    }
    (succeeded, skipped)
}

fn finalize_compact_outcome(
    lex: &str,
    p: &Path,
    before: u64,
    res: std::io::Result<std::process::Output>,
) -> Outcome {
    match res {
        Ok(o) if o.status.success() => {
            let after = tree_size(p);
            let saved = before.saturating_sub(after);
            Outcome {
                ok: true,
                freed: saved,
                skipped: 0,
                message: if saved > 0 {
                    format!("compressed {lex} with NTFS LZX")
                } else {
                    format!("compressed {lex} with NTFS LZX (already compact or incompressible)")
                },
            }
        }
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
            let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let detail = if !err.is_empty() {
                err
            } else if !out.is_empty() {
                out
            } else {
                format!("compact.exe exited with {}", o.status)
            };
            Outcome {
                message: format!("could not compress {lex}: {detail}"),
                ..Default::default()
            }
        }
        Err(e) => Outcome {
            message: format!("could not run compact.exe: {e}"),
            ..Default::default()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_commands() {
        assert_eq!(
            split_command(r#""C:\Program Files\App\unins000.exe" /SILENT"#),
            (
                r"C:\Program Files\App\unins000.exe".into(),
                "/SILENT".into()
            )
        );
        assert_eq!(
            split_command(r"C:\Program Files\App\uninstall.exe --x"),
            (r"C:\Program Files\App\uninstall.exe".into(), "--x".into())
        );
        assert_eq!(
            split_command(r"C:\Tools\app.exe.dir\uninstall.exe /S"),
            (r"C:\Tools\app.exe.dir\uninstall.exe".into(), "/S".into())
        );
        assert_eq!(
            split_command("MsiExec.exe /qn /I{1234}"),
            ("MsiExec.exe".into(), "/qn /I{1234}".into())
        );
        assert_eq!(msi_fix("MsiExec.exe", "/I{1234}"), "/X{1234}");
        assert_eq!(msi_fix("MsiExec.exe", "/qn /I{1234}"), "/qn /X{1234}");
    }

    #[test]
    fn protects_system_locations_and_bypasses() {
        let windir = std::env::var("windir").unwrap();
        let profile = std::env::var("USERPROFILE").unwrap();
        assert!(protected_reason("C:\\").is_some());
        assert!(protected_reason(r"C:\.\").is_some());
        assert!(protected_reason("C://").is_some());
        assert!(protected_reason("C:System32").is_some());
        assert!(protected_reason("C:/Windows/System32").is_some());
        assert!(protected_reason(r"C:\\Windows\System32").is_some());
        assert!(protected_reason(r"C:\Windows ").is_some());
        assert!(protected_reason(r"C:\Program Files.").is_some());
        assert!(protected_reason(r"C:\PROGRA~1").is_some());
        assert!(protected_reason(r"C:\Boot").is_some());
        assert!(protected_reason(r"C:\EFI").is_some());
        assert!(protected_reason(r"C:\Windows.old").is_some());
        assert!(protected_reason(r"C:\pagefile.sys").is_some());
        assert!(protected_reason(r"C:\Users\Alice").is_some());
        assert!(protected_reason(r"C:\Users\Alice\Documents").is_some());
        assert!(protected_reason(r"C:\Users\Alice\AppData\Roaming\Microsoft").is_some());
        assert!(protected_reason(&format!("{windir}\\System32")).is_some());
        assert!(protected_reason(&format!("{windir}\\Temp")).is_none());
        assert!(protected_reason(r"C:\Program Files\Foo").is_some());
        assert!(protected_reason(&profile).is_some());
        assert!(protected_reason(&format!("{profile}\\Downloads")).is_some());
        assert!(protected_reason(&format!("{profile}\\Downloads\\big.iso")).is_none());
        assert!(protected_reason(r"C:\Users\x\..\..\Windows").is_some());
        assert!(protected_reason("C:\\Temp\\foo\0bar").is_some());
        assert!(protected_reason(r"\\?\abcä").is_some());
        assert!(protected_reason(r"C:\pagefile.sys::$DATA").is_some());
        assert!(protected_reason(r"C:\Temp\bad:stream").is_some());
    }

    #[test]
    fn rejects_unsafe_uninstallers_and_allows_tilde_store_names() {
        assert!(validate_uninstaller_program("https://evil.example/a.exe").is_err());
        assert!(validate_uninstaller_program(r"\\server\share\uninst.exe").is_err());
        assert!(validate_uninstaller_program(r"C:\Temp\bad.hta").is_err());
        assert!(validate_uninstaller_program(r"C:\Program Files\App\uninst.exe").is_ok());
        assert!(!reveal(r#"C:\Temp\a",\\evil\share\x.exe,""#).ok);
        let ok_tilde = "Vendor.App_1.0.0.0_neutral_~_8wekyb3d8bbwe"
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'~'));
        assert!(ok_tilde);
    }

    #[test]
    fn clears_contents_but_keeps_folder() {
        let base = std::env::temp_dir().join(format!("sift-clear-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("sub")).unwrap();
        std::fs::write(base.join("a.tmp"), vec![1u8; 1000]).unwrap();
        std::fs::write(base.join("sub\\b.tmp"), vec![1u8; 2000]).unwrap();
        let out = clear_contents(base.to_str().unwrap());
        assert!(out.ok, "{}", out.message);
        assert!(out.freed >= 3000);
        assert!(base.exists());
        assert_eq!(std::fs::read_dir(&base).unwrap().count(), 0);
        std::fs::remove_dir(&base).unwrap();
    }

    #[test]
    fn compresses_directory_with_spaces_using_lzx_and_refuses_protected() {
        assert!(!compress_lzx(r"C:\Windows\System32").ok);
        let base = std::env::temp_dir().join(format!("sift lzx test {}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let data = "disk-sift compressible test payload line\n".repeat(8192);
        std::fs::write(base.join("sample.txt"), data.as_bytes()).unwrap();
        let out = compress_lzx(base.to_str().unwrap());
        let _ = std::fs::remove_dir_all(&base);
        assert!(out.ok, "{}", out.message);
        assert!(
            out.freed > 0,
            "expected NTFS LZX to save allocated bytes on highly compressible text"
        );
        // Unicode path case comparison must fold non-ASCII letters consistently with NTFS.
        assert!(eq_ci("C:\\Users\\Caf\u{00E9}", "C:\\Users\\CAF\u{00C9}"));
        assert!(under_ci(
            "C:\\Users\\Caf\u{00E9}\\doc.txt",
            "C:\\Users\\CAF\u{00C9}"
        ));
    }

    #[test]
    fn compress_lzx_reports_failure_when_all_files_are_exclusively_locked() {
        use std::os::windows::fs::OpenOptionsExt;

        let base = std::env::temp_dir().join(format!("sift-lzx-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let locked = base.join("locked.txt");
        let data = "compressible payload line for locked lzx test\n".repeat(1024);
        std::fs::write(&locked, data.as_bytes()).unwrap();

        let _guard = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&locked)
            .unwrap();

        let dir_out = compress_lzx(base.to_str().unwrap());
        assert!(!dir_out.ok, "expected failure when only file is locked");
        assert_eq!(dir_out.skipped, 1);

        let file_out = compress_lzx(locked.to_str().unwrap());
        assert!(!file_out.ok, "expected single-file failure on locked file");

        drop(_guard);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn normalizes_unc_protects_share_roots_and_parses_nt_network_paths() {
        assert_eq!(
            normalize_target_path(r"\\fileserver\home\docs\").unwrap(),
            r"\\fileserver\home\docs"
        );
        assert_eq!(
            normalize_target_path(r"\\?\UNC\fileserver\home\docs").unwrap(),
            r"\\fileserver\home\docs"
        );
        assert_eq!(
            extended_path(r"\\fileserver\home\docs"),
            r"\\?\UNC\fileserver\home\docs"
        );
        assert_eq!(
            extended_path(r"\\fileserver\home"),
            r"\\?\UNC\fileserver\home\"
        );
        assert!(normalize_target_path(r"\\fileserver").is_err());
        assert!(normalize_target_path(r"\\.\PhysicalDrive0").is_err());
        assert!(normalize_target_path(r"\\?\GLOBALROOT\Device").is_err());
        assert!(normalize_target_path(r"\\fileserver\IPC$\pipe").is_err());
        assert!(normalize_target_path(r"\\127.0.0.1\C$\Windows\System32").is_err());
        assert!(normalize_target_path(r"\\fileserver\D$\Program Files").is_err());
        assert!(normalize_target_path(r"\\127.0.0.1\ADMIN$\System32").is_err());
        assert!(normalize_target_path(r"\\fileserver\home\..\other").is_err());
        // Multi-character hidden user shares (e.g. `users$`, `home$`) remain allowed.
        assert_eq!(
            normalize_target_path(r"\\fileserver\users$\alice\cache").unwrap(),
            r"\\fileserver\users$\alice\cache"
        );

        assert!(protected_reason(r"\\fileserver\home").is_some());
        assert!(protected_reason(r"\\fileserver\ADMIN$\System32").is_some());
        assert!(protected_reason(r"\\127.0.0.1\C$\Windows\System32").is_some());
        assert!(protected_reason(r"\\localhost\C$\Users\Alice\Documents").is_some());
        assert!(protected_reason(r"\\fileserver\home\$Recycle.Bin").is_some());
        assert!(protected_reason(r"\\fileserver\home\old-build\target").is_none());
        assert!(protected_reason(r"\\fileserver\users$\alice\cache").is_none());

        assert!(!supports_recycle_bin(r"\\fileserver\home\old.iso"));
        assert!(supports_recycle_bin(r"C:\Temp\old.iso"));

        assert_eq!(
            nt_network_path_to_unc(r"\Device\Mup\fileserver\home\docs"),
            Some(r"\\fileserver\home\docs".into())
        );
        assert_eq!(
            nt_network_path_to_unc(
                r"\Device\Mup\;LanmanRedirector\;U:0000000000012345\fileserver\home\docs"
            ),
            Some(r"\\fileserver\home\docs".into())
        );
        assert_eq!(
            nt_network_path_to_unc(r"\Device\LanmanRedirector\;Z:00000001\nas\share\a"),
            Some(r"\\nas\share\a".into())
        );
        assert!(is_local_nt_device(r"\Device\HarddiskVolume3\Windows"));
        assert!(is_local_nt_device(r"\Device\MountPointManager"));
        assert!(!is_local_nt_device(r"\Device\Mup\fileserver\home"));
    }

    #[test]
    fn verify_network_canonical_fails_closed_on_missing_nt_local_device_admin_share_and_links() {
        // Missing NT path must fail closed (never silently succeed).
        assert!(
            verify_network_canonical_with_nt(r"U:\work\tmp", None, Ok(None), Ok(false)).is_err()
        );
        // Local NT disk device behind a fake network path must fail closed.
        assert!(verify_network_canonical_with_nt(
            r"U:\work\tmp",
            Some((r"\Device\HarddiskVolume3\Windows\System32".into(), true)),
            Ok(None),
            Ok(false)
        )
        .is_err());
        // NT path pointing to an admin drive share must fail closed.
        assert!(verify_network_canonical_with_nt(
            r"U:\Windows",
            Some((r"\Device\Mup\localhost\C$\Windows".into(), true)),
            Ok(None),
            Ok(false)
        )
        .is_err());
        // Ancestor symlink/junction must fail closed.
        assert!(verify_network_canonical_with_nt(
            r"U:\link\sub",
            Some((r"\Device\Mup\vdi-fs01\home\link\sub".into(), true)),
            Ok(None),
            Ok(true)
        )
        .is_err());
        // Unexpanded 8.3 short names on FILE_NAME_OPENED fallback must fail closed
        // for both direct canonical fallback and leaf-symlink target fallback.
        assert!(verify_network_canonical_with_nt(
            r"U:\CONFID~1\secret.txt",
            Some((
                r"\Device\Mup\vdi-fs01\home\CONFID~1\secret.txt".into(),
                false
            )),
            Ok(None),
            Ok(false)
        )
        .is_err());
        assert!(verify_network_canonical_with_nt(
            r"U:\CONFID~1\secret.txt",
            Some((r"\Device\hgfs\home\CONFID~1\secret.txt".into(), false)),
            Ok(None),
            Ok(false)
        )
        .is_err());
        assert!(verify_network_target_with_nt(Some((
            r"\Device\Mup\vdi-fs01\home\APPDAT~1\Roaming".into(),
            false
        )))
        .is_err());
        // Clean non-tilde path on FILE_NAME_OPENED fallback remains allowed.
        assert!(verify_network_canonical_with_nt(
            r"U:\work\cache",
            Some((r"\Device\Mup\vdi-fs01\home\work\cache".into(), false)),
            Ok(None),
            Ok(false)
        )
        .is_ok());
        // Valid VDI redirector path returns both NT-expanded UNC and WNet UNC.
        let ok = verify_network_canonical_with_nt(
            r"U:\work\target",
            Some((
                r"\Device\Mup\;LanmanRedirector\;U:0001\vdi-fs01\home\work\target".into(),
                true,
            )),
            Ok(Some(r"\\vdi-fs01\home\work\target".into())),
            Ok(false),
        )
        .unwrap();
        assert!(ok.normalized);
        assert_eq!(ok.nt_unc.as_deref(), Some(r"\\vdi-fs01\home\work\target"));
        assert_eq!(ok.extra_uncs.len(), 2);

        // Redirected VDI profile roots protect both drive-letter and UNC aliases.
        let roots = vec![
            r"U:\AppData\Roaming".into(),
            r"\\vdi-fs01\home\AppData\Roaming".into(),
        ];
        assert!(
            check_protected_profile_roots_with(r"\\vdi-fs01\home\AppData\Roaming", &roots)
                .is_some()
        );
    }

    #[test]
    fn delete_permanent_refuses_fixed_drives_handles_readonly_dirs_links_and_partial_locks() {
        use std::os::windows::fs::OpenOptionsExt;

        assert!(!delete_permanent(r"C:\Windows\System32").ok);
        assert!(!delete_permanent(r"\\fileserver\share").ok);
        assert!(!delete_permanent(r"\\127.0.0.1\C$\Temp\file.tmp").ok);
        assert!(!recycle(r"\\fileserver\share\file.tmp").ok);

        let base = std::env::temp_dir().join(format!("sift-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ro_sub = base.join("custom_ro_dir");
        std::fs::create_dir_all(&ro_sub).unwrap();
        let ro_file = ro_sub.join("readonly.bin");
        std::fs::write(&ro_file, vec![7u8; 4096]).unwrap();
        let mut fperms = std::fs::metadata(&ro_file).unwrap().permissions();
        fperms.set_readonly(true);
        std::fs::set_permissions(&ro_file, fperms).unwrap();
        let mut dperms = std::fs::metadata(&ro_sub).unwrap().permissions();
        dperms.set_readonly(true);
        std::fs::set_permissions(&ro_sub, dperms).unwrap();

        // Public delete_permanent MUST refuse local fixed drives (Recycle Bin required).
        let refused = delete_permanent(base.to_str().unwrap());
        assert!(!refused.ok, "expected local fixed drive refusal");
        assert!(refused.message.contains("Recycle Bin"));
        assert!(base.exists());

        // Internal removal removes both readonly files AND readonly directories cleanly.
        let lex = normalize_target_lexical(base.to_str().unwrap()).unwrap();
        let out = delete_permanent_at_lex(&lex);
        assert!(out.ok, "{}", out.message);
        assert_eq!(out.skipped, 0);
        assert!(out.freed >= 4096);
        assert!(!base.exists());

        // Leaf directory junction removal removes ONLY the junction, leaving target files intact.
        let jbase = std::env::temp_dir().join(format!("sift-perm-junc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&jbase);
        let target = jbase.join("target");
        let link = jbase.join("link");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("keep.txt"), b"must survive").unwrap();
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                link.to_str().unwrap(),
                target.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(status.success());
        let link_lex = normalize_target_lexical(link.to_str().unwrap()).unwrap();
        let link_out = delete_permanent_at_lex(&link_lex);
        assert!(link_out.ok, "{}", link_out.message);
        assert!(!link.exists());
        assert!(target.join("keep.txt").exists());
        let _ = std::fs::remove_dir_all(&jbase);

        // Partial delete with a locked file reports ok=true, freed>0, skipped>=1, folder intact.
        let pbase = std::env::temp_dir().join(format!("sift-perm-part-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&pbase);
        std::fs::create_dir_all(&pbase).unwrap();
        std::fs::write(pbase.join("removable.bin"), vec![1u8; 8192]).unwrap();
        let locked = pbase.join("locked.bin");
        std::fs::write(&locked, vec![2u8; 8192]).unwrap();
        let _guard = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&locked)
            .unwrap();
        let plex = normalize_target_lexical(pbase.to_str().unwrap()).unwrap();
        let pout = delete_permanent_at_lex(&plex);
        assert!(pout.ok, "{}", pout.message);
        assert!(pout.freed >= 8192);
        assert!(pout.skipped >= 1);
        assert!(pbase.exists());
        drop(_guard);
        let _ = std::fs::remove_dir_all(&pbase);
    }

    fn fixture(name: &str) -> std::path::PathBuf {
        let base = std::env::temp_dir().join(format!("sift-act-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    fn junction(link: &Path, target: &Path) {
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .args([link, target])
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
    }

    fn read_only(path: &Path) {
        let mut permissions = std::fs::metadata(path).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(path, permissions).unwrap();
    }

    /// Opens a file so that nothing else can open or delete it.
    fn lock(path: &Path) -> std::fs::File {
        use std::os::windows::fs::OpenOptionsExt;
        let mut options = std::fs::OpenOptions::new();
        options.read(true).share_mode(0).open(path).unwrap()
    }

    #[test]
    fn clearing_and_deleting_leave_what_links_lead_to() {
        let base = fixture("links");
        let outside = base.join("outside");
        std::fs::create_dir_all(outside.join("sub")).unwrap();
        std::fs::write(outside.join("keep.txt"), b"keep").unwrap();
        std::fs::write(outside.join("sub").join("keep.txt"), b"keep").unwrap();
        let intact =
            || outside.join("keep.txt").is_file() && outside.join("sub").join("keep.txt").is_file();
        let fill = |dir: &Path| {
            let deep = dir.join("a").join("b");
            std::fs::create_dir_all(&deep).unwrap();
            junction(&dir.join("link"), &outside);
            junction(&deep.join("link"), &outside);
            for file in [dir.join("file.bin"), deep.join("file.bin")] {
                std::fs::write(&file, vec![1u8; 4096]).unwrap();
                read_only(&file);
            }
            read_only(&deep);
        };

        let cache = base.join("cache");
        fill(&cache);
        let out = clear_contents(cache.to_str().unwrap());
        assert!(out.ok && out.skipped == 0, "{out:?}");
        assert!(out.freed >= 8192, "{out:?}");
        assert_eq!(std::fs::read_dir(&cache).unwrap().count(), 0);
        assert!(intact());

        let folder = base.join("folder");
        fill(&folder);
        let out = delete_permanent_at_lex(folder.to_str().unwrap());
        assert!(out.ok && out.skipped == 0, "{out:?}");
        assert!(!folder.exists());
        assert!(intact());

        // A link in place of the folder is refused, or its target would be emptied.
        let link = base.join("cache-link");
        junction(&link, &outside);
        let out = clear_contents(link.to_str().unwrap());
        assert!(!out.ok && out.message.contains("link or junction"));
        assert!(intact());

        std::fs::remove_dir(&link).unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn clearing_skips_files_in_use_and_refuses_what_is_not_a_folder() {
        let base = fixture("in-use");
        let sub = base.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let locked = [base.join("locked.bin"), sub.join("locked.bin")];
        for file in &locked {
            std::fs::write(file, vec![1u8; 4096]).unwrap();
        }
        std::fs::write(sub.join("free.bin"), vec![1u8; 8192]).unwrap();
        let guards = locked.each_ref().map(|file| lock(file));

        let out = clear_contents(base.to_str().unwrap());
        assert!(out.ok, "{out:?}");
        assert_eq!((out.freed, out.skipped), (8192, 2), "{out:?}");
        assert!(out.message.contains("2 items in use were skipped"));
        assert!(!sub.join("free.bin").exists());
        // With only a locked file left, nothing is gone and the outcome says so.
        for path in [&sub, &locked[0]] {
            let out = delete_permanent_at_lex(path.to_str().unwrap());
            assert!(!out.ok && out.freed == 0, "{out:?}");
        }
        drop(guards);
        assert!(locked.iter().all(|file| file.is_file()));

        for path in [&locked[0], &base.join("missing")] {
            let out = clear_contents(path.to_str().unwrap());
            assert!(!out.ok && out.message.contains("could not open"), "{out:?}");
        }
        assert!(locked[0].is_file());
        assert!(!clear_contents(r"relative\folder").ok);
        let out = delete_permanent_at_lex(base.join("missing").to_str().unwrap());
        assert!(!out.ok && out.message.contains("no longer exists"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn compressing_a_folder_leaves_out_links_and_files_in_use() {
        let base = fixture("lzx-mixed");
        let text = "disk-sift compressible test payload line\n".repeat(8192);
        let outside = base.join("outside");
        let folder = base.join("folder");
        std::fs::create_dir_all(folder.join("sub")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let files = [
            outside.join("a.txt"),
            folder.join("a.txt"),
            folder.join("sub").join("b.txt"),
            folder.join("sub").join("locked.txt"),
        ];
        for file in &files {
            std::fs::write(file, &text).unwrap();
        }
        let sizes = || files.each_ref().map(|file| tree_size(file));
        let full = sizes();
        junction(&folder.join("link"), &outside);
        let guard = lock(&files[3]);
        let out = compress_lzx(folder.to_str().unwrap());
        drop(guard);
        let now = sizes();
        assert!(out.ok && out.skipped == 1, "{out:?}");
        assert!(out.message.contains("skipped 1 locked"), "{out:?}");
        assert_eq!((now[0], now[3]), (full[0], full[3]));
        assert!(now[1] < full[1] && now[2] < full[2], "{now:?} {full:?}");
        assert_eq!(out.freed, full[1] + full[2] - now[1] - now[2]);

        // With only the link in the way everything else is done.
        let out = compress_lzx(folder.to_str().unwrap());
        assert!(out.ok && out.skipped == 0, "{out:?}");
        assert!(out.message.contains("skipped links"), "{out:?}");
        assert_eq!(sizes()[0], full[0]);
        assert!(sizes()[3] < full[3]);
        for path in [folder.join("link"), base.join("missing")] {
            assert!(!compress_lzx(path.to_str().unwrap()).ok);
        }
        assert_eq!(sizes()[0], full[0]);
        // One file, with a name that looks like an option of compact.exe.
        let file = outside.join("-u.txt");
        std::fs::write(&file, &text).unwrap();
        let out = compress_lzx(file.to_str().unwrap());
        assert!(out.ok && out.freed > 0, "{out:?}");

        std::fs::remove_dir(folder.join("link")).unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn protects_system_and_profile_folders_on_every_drive() {
        for path in [
            r"Q:\",
            r"Q:\windows\System32",
            r"Q:\PROGRAM FILES (x86)\App",
            r"Q:\ProgramData",
            r"Q:\ProgramData\Microsoft\x",
            r"Q:\System Volume Information",
            r"Q:\Recovery\WindowsRE",
            r"Q:\$Recycle.Bin\S-1-5-21",
            r"Q:\bootmgr",
            r"Q:\swapfile.sys",
            r"Q:\Users",
            r"Q:\Users\Al",
            r"Q:\users\al\ONEDRIVE",
            r"Q:\Users\Al\AppData",
            r"Q:\Users\Al\AppData\LocalLow",
            r"Q:\Users\Al\AppData\Roaming\Windows",
            r"Q:\Users\Al\AppData\Local\Packages",
        ] {
            assert!(check_protected_normalized(path).is_some(), "{path}");
        }
        for path in [
            r"Q:\Windows Kits",
            r"Q:\Program Files Backup",
            r"Q:\ProgramData\Vendor",
            r"Q:\bootmgr.bak",
            r"Q:\Users\Al\Desktop2",
            r"Q:\Users\Al\Documents\old.zip",
            r"Q:\Users\Al\AppData\Local\Vendor",
            r"Q:\Users\Al\AppData\Local\Packages\Vendor.App",
        ] {
            assert_eq!(check_protected_normalized(path), None, "{path}");
        }
    }

    #[test]
    fn a_link_above_a_network_target_is_found() {
        let base = fixture("ancestors");
        let base = std::path::PathBuf::from(final_dos_path(base.to_str().unwrap(), true).unwrap());
        let base = normalize_target_lexical(base.to_str().unwrap()).unwrap();
        let base = Path::new(&base);
        let real = base.join("real");
        std::fs::create_dir_all(real.join("sub")).unwrap();
        junction(&base.join("link"), &real);
        let above = |path: &Path| has_unverified_ancestor_link(path.to_str().unwrap());
        assert_eq!(above(&real.join("sub").join("file")), Ok(false));
        assert_eq!(above(&base.join("link").join("sub").join("file")), Ok(true));
        // The link itself is only a leaf here. Callers look at that one on their own.
        assert_eq!(above(&base.join("link")), Ok(false));
        assert_eq!(above(&base.join("missing").join("file")), Err(()));
        assert_eq!(above(Path::new("file")), Err(()));

        // What a link on a share leads to has to be on a share too.
        let leads_to = |nt: &str, normalized| {
            verify_network_target_with_nt(Some((format!(r"\Device\{nt}"), normalized)))
        };
        assert_eq!(verify_network_target_with_nt(None), Ok(None));
        assert_eq!(
            leads_to(r"Mup\nas\home\work", true),
            Ok(Some(r"\\nas\home\work".into()))
        );
        assert_eq!(leads_to(r"hgfs\home\work", false), Ok(None));
        for (nt, normalized) in [
            (r"HarddiskVolume3\Windows", true),
            (r"Mup\nas\C$\Windows", true),
            (r"Mup\nas\home\WORK~1", false),
            (r"hgfs\home\WORK~1", false),
        ] {
            assert!(leads_to(nt, normalized).is_err(), "{nt}");
        }

        std::fs::remove_dir(base.join("link")).unwrap();
        let _ = std::fs::remove_dir_all(base);
    }
}
