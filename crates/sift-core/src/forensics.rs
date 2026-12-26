//! Read-only Windows forensic inspection:
//! - Active file-lock detection via Windows Restart Manager (`rstrtmgr.dll`)
//! - Physical vs. logical sizing, NTFS hard links, compression, and cloud placeholders
//! - PE version-info owner attribution (`version.dll`) and installed-app matching
//! - Git repository dirty/untracked/unpushed safety checks & build-manifest detection
//! - Orphaned AppData / ProgramData / profile dotfile hunter

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{FileTypeExt, MetadataExt};
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_COMPRESSED,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use winreg::enums::HKEY_CURRENT_USER;
use winreg::RegKey;

use crate::actions::{
    extended_path, is_network_path, mapped_network_unc, measure_path_allocated,
    normalize_local_path, normalize_target_path, protected_reason, resolve_final_dos_path,
    supports_recycle_bin, verify_network_canonical_fallback,
};
use crate::apps::App;
use crate::drives::{drive_kind_for_path, DriveKind};
use crate::ntdir::{
    filetime_to_unix, ATTR_OFFLINE, ATTR_RECALL_ON_DATA_ACCESS, ATTR_RECALL_ON_OPEN,
};
use crate::policy::Policy;
use crate::rules::{self, Action, Env};
use crate::tree::Tree;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const ERROR_MORE_DATA: u32 = 234;
const CCH_RM_SESSION_KEY: usize = 32;
const MAX_RM_FILES: usize = 48;
const MAX_DIR_LOCK_SCAN: usize = 1024;
const MAX_VERSION_INFO_BYTES: u32 = 16 * 1024 * 1024;

#[repr(C)]
#[derive(Clone, Copy)]
struct RmUniqueProcess {
    dw_process_id: u32,
    process_start_time: FILETIME,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RmProcessInfo {
    process: RmUniqueProcess,
    str_app_name: [u16; 256],
    str_service_short_name: [u16; 64],
    application_type: u32,
    app_status: u32,
    ts_session_id: u32,
    b_restartable: i32,
}

#[link(name = "rstrtmgr")]
extern "system" {
    fn RmStartSession(
        p_session_handle: *mut u32,
        dw_session_flags: u32,
        str_session_key: *mut u16,
    ) -> u32;
    fn RmRegisterResources(
        dw_session_handle: u32,
        n_files: u32,
        rgs_file_names: *const *const u16,
        n_applications: u32,
        rg_applications: *const std::ffi::c_void,
        n_services: u32,
        rgs_service_names: *const *const u16,
    ) -> u32;
    fn RmGetList(
        dw_session_handle: u32,
        pn_proc_info_needed: *mut u32,
        pn_proc_info: *mut u32,
        rg_affected_apps: *mut RmProcessInfo,
        lpdw_reboot_reasons: *mut u32,
    ) -> u32;
    fn RmEndSession(dw_session_handle: u32) -> u32;
}

#[link(name = "version")]
extern "system" {
    fn GetFileVersionInfoSizeW(lptstr_filename: *const u16, lpdw_handle: *mut u32) -> u32;
    fn GetFileVersionInfoW(
        lptstr_filename: *const u16,
        dw_handle: u32,
        dw_len: u32,
        lp_data: *mut std::ffi::c_void,
    ) -> i32;
    fn VerQueryValueW(
        p_block: *const std::ffi::c_void,
        lp_sub_block: *const u16,
        lplp_buffer: *mut *mut std::ffi::c_void,
        pu_len: *mut u32,
    ) -> i32;
}

struct RmSession(u32);

impl Drop for RmSession {
    fn drop(&mut self) {
        // SAFETY: this value owns the session and ends it once.
        unsafe {
            RmEndSession(self.0);
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LockingProcess {
    pub pid: u32,
    pub app_name: String,
    pub service_name: Option<String>,
    pub kind: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct OwnerInfo {
    pub matched_app: Option<String>,
    pub matched_rule: Option<String>,
    pub pe_product: Option<String>,
    pub pe_company: Option<String>,
    pub pe_description: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PathForensics {
    pub path: String,
    pub canonical_path: Option<String>,
    pub exists: bool,
    pub is_dir: bool,
    pub is_link_or_junction: bool,
    pub is_cloud_placeholder: bool,
    pub is_ntfs_compressed: bool,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub hard_link_count: u32,
    pub estimated_freed_if_deleted: u64,
    pub modified_unix: Option<i64>,
    pub protected_reason: Option<String>,
    pub policy_reason: Option<String>,
    pub drive_kind: Option<DriveKind>,
    pub supports_recycle_bin: bool,
    pub can_recycle: bool,
    pub can_delete_permanent: bool,
    pub can_clear_contents: bool,
    pub can_compress_lzx: bool,
    pub locking_processes: Vec<LockingProcess>,
    pub owner: OwnerInfo,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RepoSafety {
    pub path: String,
    pub is_git_repo: bool,
    pub repo_root: Option<String>,
    pub git_available: bool,
    pub git_status_error: Option<String>,
    pub branch: Option<String>,
    pub dirty_files: usize,
    pub untracked_files: usize,
    pub ahead_commits: usize,
    pub has_uncommitted_or_unpushed: bool,
    pub scan_truncated: bool,
    pub is_rebuildable_artifact: bool,
    pub manifest_found: Option<String>,
    pub rebuild_command: Option<String>,
    pub safe_to_delete_target: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OrphanCandidate {
    pub path: String,
    pub folder_name: String,
    pub location: &'static str,
    pub bytes: u64,
    pub modified_unix: Option<i64>,
    pub days_stale: Option<i64>,
    pub confidence: &'static str,
    pub reason: String,
    pub pe_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OrphanReport {
    pub scanned_roots: Vec<String>,
    pub candidates: Vec<OrphanCandidate>,
    pub total_bytes: u64,
}

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn utf16_z(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end]).trim().to_string()
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn is_link_or_junction(meta: &fs::Metadata) -> bool {
    let ft = meta.file_type();
    ft.is_symlink_dir() || ft.is_symlink_file()
}

fn is_cloud_attrs(attrs: u32) -> bool {
    attrs & (ATTR_OFFLINE | ATTR_RECALL_ON_DATA_ACCESS | ATTR_RECALL_ON_OPEN) != 0
}

fn rm_app_type_label(t: u32) -> &'static str {
    match t {
        1 => "main_window",
        2 => "other_window",
        3 => "service",
        4 => "explorer",
        5 => "console",
        1000 => "critical",
        _ => "unknown",
    }
}

fn is_priority_lock_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    lower == "lock"
        || lower.contains("lock")
        || lower.contains("singleton")
        || lower.ends_with(".lck")
        || lower.ends_with(".pid")
        || lower.ends_with(".db")
        || lower.ends_with(".sqlite")
        || lower.ends_with(".sqlite3")
        || lower.ends_with("-wal")
        || lower.ends_with("-shm")
        || lower.ends_with(".ldb")
        || lower.ends_with(".log")
}

/// Queries Windows Restart Manager for active processes holding handles to `target`
/// (or a bounded sample of lock-like and largest files inside `target` when it is a directory).
pub fn find_locking_processes(target: &str) -> Vec<LockingProcess> {
    let Ok(lex) = normalize_target_path(target) else {
        return Vec::new();
    };
    let ext = extended_path(&lex);
    let Ok(meta) = fs::symlink_metadata(&ext) else {
        return Vec::new();
    };
    if is_link_or_junction(&meta) || is_cloud_attrs(meta.file_attributes()) {
        return Vec::new();
    }

    let mut files: Vec<String> = Vec::new();
    if meta.is_file() {
        files.push(lex);
    } else if meta.is_dir() {
        let mut lock_candidates: Vec<(u64, String)> = Vec::new();
        let mut other_candidates: Vec<(u64, String)> = Vec::new();
        let mut stack = vec![PathBuf::from(&lex)];
        let mut visited = 0usize;
        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                visited += 1;
                if visited > MAX_DIR_LOCK_SCAN {
                    break;
                }
                let ep = entry.path();
                let Ok(em) = fs::symlink_metadata(&ep) else {
                    continue;
                };
                if is_link_or_junction(&em) || is_cloud_attrs(em.file_attributes()) {
                    continue;
                }
                if em.is_dir() {
                    if stack.len() < 128 {
                        stack.push(ep);
                    }
                } else if let Some(s) = ep.to_str() {
                    if is_priority_lock_file(&ep) {
                        lock_candidates.push((em.len(), s.to_string()));
                    } else {
                        other_candidates.push((em.len(), s.to_string()));
                    }
                }
            }
            if visited > MAX_DIR_LOCK_SCAN {
                break;
            }
        }
        lock_candidates.sort_unstable_by_key(|(sz, _)| std::cmp::Reverse(*sz));
        other_candidates.sort_unstable_by_key(|(sz, _)| std::cmp::Reverse(*sz));
        let lock_take = (MAX_RM_FILES / 3).min(lock_candidates.len());
        for (_, p) in lock_candidates.iter().take(lock_take) {
            files.push(p.clone());
        }
        for (_, p) in other_candidates
            .into_iter()
            .chain(lock_candidates.into_iter().skip(lock_take))
        {
            if files.len() >= MAX_RM_FILES {
                break;
            }
            files.push(p);
        }
    }
    if files.is_empty() {
        return Vec::new();
    }

    let mut handle = 0u32;
    let mut key = [0u16; CCH_RM_SESSION_KEY + 1];
    // SAFETY: `key` has the room for a session key and its NUL that the call asks for.
    let rc = unsafe { RmStartSession(&mut handle, 0, key.as_mut_ptr()) };
    if rc != 0 {
        return Vec::new();
    }
    let _guard = RmSession(handle);

    let wide_files: Vec<Vec<u16>> = files.iter().map(|f| wide(f)).collect();
    let ptrs: Vec<*const u16> = wide_files.iter().map(|w| w.as_ptr()).collect();
    // SAFETY: `ptrs` points at `ptrs.len()` NUL-terminated paths in `wide_files`, which outlives
    // the call.
    let rc = unsafe {
        RmRegisterResources(
            handle,
            ptrs.len() as u32,
            ptrs.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        return Vec::new();
    }

    let mut needed = 0u32;
    let mut count = 0u32;
    let mut reboot = 0u32;
    let mut buf: Vec<RmProcessInfo> = Vec::new();
    let mut got_ok = false;
    for _ in 0..3 {
        let ptr = if buf.is_empty() {
            std::ptr::null_mut()
        } else {
            buf.as_mut_ptr()
        };
        count = buf.len() as u32;
        // SAFETY: `ptr` is null or points at `count` entries, and the other numbers are live.
        let rc = unsafe { RmGetList(handle, &mut needed, &mut count, ptr, &mut reboot) };
        if rc == 0 {
            got_ok = true;
            break;
        }
        if rc == ERROR_MORE_DATA && needed > 0 {
            let cap = (needed as usize).min(256);
            // SAFETY: a plain C struct of numbers and pointers, for which all zeroes is a valid
            // value.
            buf.resize(cap, unsafe { std::mem::zeroed() });
            continue;
        }
        return Vec::new();
    }
    if !got_ok {
        return Vec::new();
    }
    let valid_count = (count as usize).min(buf.len());

    let mut seen_pids = HashSet::new();
    let mut out = Vec::new();
    for info in buf.into_iter().take(valid_count) {
        let pid = info.process.dw_process_id;
        if pid == std::process::id() || !seen_pids.insert(pid) {
            continue;
        }
        let app_name = utf16_z(&info.str_app_name);
        let svc = utf16_z(&info.str_service_short_name);
        out.push(LockingProcess {
            pid,
            app_name: if app_name.is_empty() {
                format!("PID {pid}")
            } else {
                app_name
            },
            service_name: (!svc.is_empty()).then_some(svc),
            kind: rm_app_type_label(info.application_type),
        });
    }
    out
}

fn slice_within_buf(buf: &[u8], ptr: *const std::ffi::c_void, byte_len: usize) -> Option<&[u8]> {
    if ptr.is_null() || byte_len == 0 {
        return None;
    }
    let base = buf.as_ptr() as usize;
    let end = base.checked_add(buf.len())?;
    let p = ptr as usize;
    if p < base || p >= end {
        return None;
    }
    let avail = end - p;
    let clamped = byte_len.min(avail);
    let off = p - base;
    buf.get(off..off + clamped)
}

/// Reads `ProductName`, `CompanyName`, and `FileDescription` from a PE file.
fn read_pe_version_info(path: &str) -> (Option<String>, Option<String>, Option<String>) {
    let ext = extended_path(path);
    let Ok(meta) = fs::symlink_metadata(&ext) else {
        return (None, None, None);
    };
    if !meta.is_file() || is_link_or_junction(&meta) || is_cloud_attrs(meta.file_attributes()) {
        return (None, None, None);
    }
    let wpath = wide(path);
    let mut dummy = 0u32;
    // SAFETY: `wpath` is NUL-terminated and `dummy` is live.
    let sz = unsafe { GetFileVersionInfoSizeW(wpath.as_ptr(), &mut dummy) };
    if sz == 0 || sz > MAX_VERSION_INFO_BYTES {
        return (None, None, None);
    }
    let mut buf = vec![0u8; sz as usize];
    // SAFETY: `wpath` is NUL-terminated and `buf` holds `sz` bytes.
    let ok = unsafe { GetFileVersionInfoW(wpath.as_ptr(), 0, sz, buf.as_mut_ptr() as *mut _) };
    if ok == 0 {
        return (None, None, None);
    }

    let mut langs: Vec<(u16, u16)> = Vec::new();
    let trans_q = wide(r"\VarFileInfo\Translation");
    let mut trans_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut trans_len = 0u32;
    // SAFETY: `buf` is a version block Windows filled in, the query is NUL-terminated, and the
    // result is only read through `slice_within_buf`.
    if unsafe {
        VerQueryValueW(
            buf.as_ptr() as *const _,
            trans_q.as_ptr(),
            &mut trans_ptr,
            &mut trans_len,
        )
    } != 0
        && !trans_ptr.is_null()
        && trans_len >= 4
    {
        let byte_len = (trans_len as usize).min(32);
        if let Some(raw) = slice_within_buf(&buf, trans_ptr, byte_len) {
            for &[a, b, c, d] in raw.as_chunks().0 {
                langs.push((u16::from_ne_bytes([a, b]), u16::from_ne_bytes([c, d])));
            }
        }
    }
    langs.push((0x0409, 0x04B0));
    langs.push((0x0409, 0x04E4));

    let query_str = |field: &str| -> Option<String> {
        for &(lang, cp) in &langs {
            let sub = wide(&format!(r"\StringFileInfo\{lang:04X}{cp:04X}\{field}"));
            let mut ptr: *mut std::ffi::c_void = std::ptr::null_mut();
            let mut len = 0u32;
            // SAFETY: as for the language list above.
            if unsafe { VerQueryValueW(buf.as_ptr() as *const _, sub.as_ptr(), &mut ptr, &mut len) }
                != 0
                && !ptr.is_null()
                && len > 0
            {
                let byte_len = (len as usize).min(4096).saturating_mul(2);
                let Some(raw) = slice_within_buf(&buf, ptr, byte_len) else {
                    continue;
                };
                let words: Vec<u16> = raw
                    .as_chunks()
                    .0
                    .iter()
                    .map(|&c| u16::from_ne_bytes(c))
                    .collect();
                let s = utf16_z(&words);
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
        None
    };

    (
        query_str("ProductName"),
        query_str("CompanyName"),
        query_str("FileDescription"),
    )
}

fn find_sample_pe_in_dir(dir: &str) -> Option<String> {
    let rd = fs::read_dir(dir).ok()?;
    let mut fallback_dll: Option<String> = None;
    for entry in rd.flatten().take(64) {
        let p = entry.path();
        let Ok(m) = fs::symlink_metadata(&p) else {
            continue;
        };
        if !m.is_file() || is_link_or_junction(&m) || is_cloud_attrs(m.file_attributes()) {
            continue;
        }
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "exe" {
            return p.to_str().map(|s| s.to_string());
        }
        if ext == "dll" && fallback_dll.is_none() {
            fallback_dll = p.to_str().map(|s| s.to_string());
        }
    }
    fallback_dll
}

fn file_handle_info(lex: &str) -> Option<(u32, u32)> {
    let w = crate::ntdir::wide_path(lex);
    // SAFETY: `w` is NUL-terminated, and null is allowed for the rest.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return None;
    }
    // SAFETY: a plain C struct of numbers and pointers, for which all zeroes is a valid value.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `h` is open and `info` is live.
    let ok = unsafe { GetFileInformationByHandle(h, &mut info) };
    // SAFETY: `h` was opened above and is closed once.
    unsafe { CloseHandle(h) };
    if ok == 0 {
        return None;
    }
    Some((info.nNumberOfLinks, info.dwFileAttributes))
}

pub(crate) fn file_hard_link_count(lex: &str) -> u32 {
    file_handle_info(lex).map(|(n, _)| n).unwrap_or(1)
}

fn eq_or_under_ci(path: &str, root: &str) -> bool {
    let p = path.trim_end_matches('\\').to_lowercase();
    let r = root.trim_end_matches('\\').to_lowercase();
    if p == r {
        return true;
    }
    !r.is_empty()
        && p.strip_prefix(&r)
            .is_some_and(|rest| rest.starts_with('\\'))
}

/// Deep read-only forensic inspection of a local, mapped network, removable, or UNC file/directory.
pub fn inspect_path_forensics(
    raw_path: &str,
    tree: Option<&Tree>,
    apps: &[App],
    policy: &Policy,
) -> Result<PathForensics, String> {
    let lex = normalize_target_path(raw_path)?;
    let ext = extended_path(&lex);
    let meta = fs::symlink_metadata(&ext).ok();
    let exists = meta.is_some();
    let canonical_path = resolve_final_dos_path(&lex, false)
        .and_then(|raw| normalize_target_path(&raw).ok())
        .or_else(|| mapped_network_unc(&lex));

    let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
    let is_link = meta.as_ref().is_some_and(is_link_or_junction);
    let attrs = meta.as_ref().map(|m| m.file_attributes()).unwrap_or(0);
    let is_cloud = is_cloud_attrs(attrs);
    let (hard_link_count, handle_attrs) = if exists && !is_dir {
        file_handle_info(&lex).unwrap_or((1, attrs))
    } else {
        (1, attrs)
    };

    let (logical_bytes, allocated_bytes) =
        if let Some(t) = tree.and_then(|t| t.find(&lex).map(|i| (t, i))) {
            let n = t.0.get(t.1);
            (n.size, n.alloc)
        } else if exists {
            let alloc = measure_path_allocated(Path::new(&ext));
            let logical = if is_dir {
                alloc
            } else {
                meta.as_ref().map(|m| m.len()).unwrap_or(0)
            };
            (logical, alloc)
        } else {
            (0, 0)
        };

    let is_ntfs_compressed = (handle_attrs & FILE_ATTRIBUTE_COMPRESSED) != 0
        || (logical_bytes > 4096
            && allocated_bytes > 0
            && allocated_bytes + 4096 < logical_bytes
            && !is_cloud);

    let modified_unix = meta
        .as_ref()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .or_else(|| {
            tree.and_then(|t| t.find(&lex))
                .map(|i| filetime_to_unix(tree.unwrap().get(i).modified))
                .filter(|&ts| ts > 0)
        });

    let os_prot = protected_reason(&lex);
    let pol_prot = policy.policy_reason(&lex, tree, true);
    let pol_prot_no_age = policy.policy_reason(&lex, tree, false);

    let env = Env::from_process();
    let suggs = rules::suggest(tree, apps, 0, &env);
    let matched_rule_entry = suggs.iter().find(|s| {
        s.path
            .as_deref()
            .and_then(|p| normalize_target_path(p).ok())
            .is_some_and(|p| p.eq_ignore_ascii_case(&lex))
    });
    let drive_kind = drive_kind_for_path(&lex);
    let has_recycle_bin = supports_recycle_bin(&lex);
    let can_clear_contents = exists
        && is_dir
        && !is_link
        && !is_cloud
        && os_prot.is_none()
        && pol_prot.is_none()
        && (matched_rule_entry.is_some_and(|s| matches!(s.action, Action::ClearContents { .. }))
            || rules::is_verified_clear_contents_path(&lex, &env).is_some());
    let can_remove = exists && os_prot.is_none() && pol_prot.is_none();
    let can_recycle = can_remove && has_recycle_bin;
    let can_delete_permanent = can_remove && !has_recycle_bin;

    let is_ntfs_fixed = !lex.starts_with(r"\\") && {
        let drive_prefix = format!("{}\\", &lex[..2]);
        crate::drives::fixed_drives().iter().any(|d| {
            d.root.eq_ignore_ascii_case(&drive_prefix) && d.filesystem.eq_ignore_ascii_case("NTFS")
        })
    };
    let can_compress_lzx = exists
        && is_ntfs_fixed
        && !is_link
        && !is_cloud
        && os_prot.is_none()
        && pol_prot_no_age.is_none();

    let locking_processes = if exists && !is_link && !is_cloud {
        find_locking_processes(&lex)
    } else {
        Vec::new()
    };

    let matched_app = apps
        .iter()
        .find(|a| {
            a.install_location
                .as_deref()
                .is_some_and(|loc| eq_or_under_ci(&lex, loc))
        })
        .map(|a| {
            if a.publisher.is_empty() {
                a.name.clone()
            } else {
                format!("{} ({})", a.name, a.publisher)
            }
        });

    let pe_target = if exists && !is_link && !is_cloud {
        if is_dir {
            find_sample_pe_in_dir(&lex)
        } else {
            let lower = lex.to_ascii_lowercase();
            (lower.ends_with(".exe") || lower.ends_with(".dll")).then(|| lex.clone())
        }
    } else {
        None
    };
    let (pe_product, pe_company, pe_description) = pe_target
        .as_deref()
        .map(read_pe_version_info)
        .unwrap_or((None, None, None));

    let estimated_freed_if_deleted = if is_cloud || is_link || (!is_dir && hard_link_count > 1) {
        0
    } else {
        allocated_bytes
    };

    let mut warnings = Vec::new();
    if is_cloud {
        warnings.push("Online-only cloud placeholder: deleting frees 0 bytes on disk".into());
    }
    if is_link {
        warnings.push(
            "Symbolic link or junction: removing deletes only the link, not its target".into(),
        );
    }
    if !is_dir && hard_link_count > 1 {
        warnings.push(format!(
            "NTFS hard link ({hard_link_count} links): removing this link frees 0 bytes until all links are deleted"
        ));
    }
    if !locking_processes.is_empty() {
        let names: Vec<&str> = locking_processes
            .iter()
            .take(3)
            .map(|p| p.app_name.as_str())
            .collect();
        warnings.push(format!("Currently in use by: {}", names.join(", ")));
    }
    if let Some(ref why) = os_prot {
        warnings.push(format!("Blocked by OS guard: {why}"));
    }
    if let Some(ref why) = pol_prot {
        warnings.push(format!("Blocked by user policy: {why}"));
    }

    Ok(PathForensics {
        path: lex,
        canonical_path,
        exists,
        is_dir,
        is_link_or_junction: is_link,
        is_cloud_placeholder: is_cloud,
        is_ntfs_compressed,
        logical_bytes,
        allocated_bytes,
        hard_link_count,
        estimated_freed_if_deleted,
        modified_unix,
        protected_reason: os_prot,
        policy_reason: pol_prot,
        drive_kind,
        supports_recycle_bin: has_recycle_bin,
        can_recycle,
        can_delete_permanent,
        can_clear_contents,
        can_compress_lzx,
        locking_processes,
        owner: OwnerInfo {
            matched_app,
            matched_rule: matched_rule_entry.map(|s| format!("{} — {}", s.category, s.title)),
            pe_product,
            pe_company,
            pe_description,
        },
        warnings,
    })
}

fn has_dotnet_project(dir: &Path) -> bool {
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten().take(128) {
            if e.path()
                .extension()
                .and_then(|x| x.to_str())
                .is_some_and(|x| x.eq_ignore_ascii_case("csproj") || x.eq_ignore_ascii_case("sln"))
            {
                return true;
            }
        }
    }
    false
}

fn detect_manifest_in_dir(dir: &Path) -> Option<(&'static str, &'static str)> {
    let checks: &[(&str, &str)] = &[
        ("package.json", "npm ci"),
        ("Cargo.toml", "cargo build"),
        ("pyproject.toml", "uv sync / pip install -e ."),
        ("requirements.txt", "pip install -r requirements.txt"),
        ("go.mod", "go build ./..."),
        ("pom.xml", "mvn package"),
        ("build.gradle.kts", "gradlew build"),
        ("build.gradle", "gradlew build"),
        ("CMakeLists.txt", "cmake --build build"),
    ];
    for &(file, cmd) in checks {
        if dir.join(file).is_file() {
            return Some((file, cmd));
        }
    }
    if has_dotnet_project(dir) {
        return Some(("*.csproj", "dotnet build"));
    }
    None
}

/// Matches a known rebuildable build/cache directory name against the specific
/// project manifest expected in its parent directory so mismatched pairs
/// (such as `Cargo.toml` next to a hand-written `build/` directory) are never
/// misclassified as rebuildable artifacts.
fn match_rebuildable_artifact(
    leaf_name: &str,
    parent: &Path,
) -> Option<(&'static str, &'static str)> {
    match leaf_name.to_ascii_lowercase().as_str() {
        "node_modules" | ".next" | ".nuxt" | "dist" | ".parcel-cache" | ".turbo" => parent
            .join("package.json")
            .is_file()
            .then_some(("package.json", "npm ci")),
        "target" => {
            if parent.join("Cargo.toml").is_file() {
                Some(("Cargo.toml", "cargo build"))
            } else if parent.join("pom.xml").is_file() {
                Some(("pom.xml", "mvn package"))
            } else {
                None
            }
        }
        ".venv" | "venv" | "__pycache__" | ".pytest_cache" | ".mypy_cache" | ".ruff_cache" => {
            if parent.join("pyproject.toml").is_file() {
                Some(("pyproject.toml", "uv sync / pip install -e ."))
            } else if parent.join("requirements.txt").is_file() {
                Some(("requirements.txt", "pip install -r requirements.txt"))
            } else {
                None
            }
        }
        ".gradle" => {
            if parent.join("build.gradle.kts").is_file() {
                Some(("build.gradle.kts", "gradlew build"))
            } else if parent.join("build.gradle").is_file() {
                Some(("build.gradle", "gradlew build"))
            } else {
                None
            }
        }
        "build" => {
            if parent.join("build.gradle.kts").is_file() {
                Some(("build.gradle.kts", "gradlew build"))
            } else if parent.join("build.gradle").is_file() {
                Some(("build.gradle", "gradlew build"))
            } else if parent.join("CMakeLists.txt").is_file() {
                Some(("CMakeLists.txt", "cmake --build build"))
            } else if parent.join("package.json").is_file() {
                Some(("package.json", "npm run build"))
            } else {
                None
            }
        }
        "obj" => has_dotnet_project(parent).then_some(("*.csproj", "dotnet build")),
        _ => None,
    }
}

fn is_rebuildable_dir_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "node_modules"
            | "target"
            | ".venv"
            | "venv"
            | ".next"
            | ".nuxt"
            | "dist"
            | "build"
            | "obj"
            | "__pycache__"
            | ".gradle"
            | ".parcel-cache"
            | ".turbo"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".ruff_cache"
    )
}

fn is_dot_git(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case(".git"))
}

fn find_git_root_upward(start: &Path) -> Option<PathBuf> {
    let mut cur = if start.is_file() {
        start.parent()?.to_path_buf()
    } else {
        start.to_path_buf()
    };
    for _ in 0..64 {
        // Only a definite "not there" moves on to the parent folder. A `.git`
        // that cannot be read still marks a repository.
        match fs::symlink_metadata(cur.join(".git")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Some(cur),
        }
        // A bare repository has no `.git`. A `.git` folder looks the same, but it belongs to
        // the folder around it.
        if !is_dot_git(&cur)
            && ["HEAD", "objects", "refs"]
                .iter()
                .all(|name| !is_missing(&cur.join(name)))
        {
            return Some(cur);
        }
        if !cur.pop() {
            break;
        }
    }
    None
}

/// How much of a tree the search for nested repositories may read.
struct SearchBudget {
    dirs: usize,
    entries: usize,
}

/// The tests start many Git processes at once, and a busy machine must not turn a
/// slow answer into a wrong one there. They multiply the time limits by this.
const PATIENCE: u32 = if cfg!(test) { 20 } else { 1 };

/// How many repositories one check looks at.
const MAX_REPOS: usize = if cfg!(test) { 6 } else { 16 };

/// What kind of folder the search for repositories is in.
#[derive(Clone, Copy, PartialEq)]
enum Area {
    Files,
    /// A repository's `.git` folder. Some tools keep linked worktrees in there.
    GitFolder,
    /// The histories of its submodules, which `search_storage` looks for.
    Submodules,
    /// The folder with its objects.
    Objects,
    /// The folder of Git LFS, which keeps its objects the same way.
    Lfs,
}

/// Finds the Git repositories at or below `dir`, including those inside build
/// folders, other repositories and their `.git` folders. Links are not followed. The flag is
/// true when part of the tree went unread, so an empty list proves nothing.
///
/// The top levels of an ordinary folder have a small budget. Dependency trees,
/// deeper levels and folders inside a repository (`large`) are routinely much
/// bigger, so they have their own.
fn find_git_roots_below(dir: &Path, large: bool) -> (Vec<PathBuf>, bool) {
    const TOP_LEVELS: usize = 4;
    const MAX_TIME: Duration = Duration::from_secs(15);
    let mut small_budget = SearchBudget {
        dirs: 2048,
        entries: 32_768,
    };
    let mut large_budget = SearchBudget {
        dirs: 400_000,
        entries: 4_000_000,
    };
    let deadline = Instant::now() + MAX_TIME * PATIENCE;
    let mut found = Vec::new();
    let mut incomplete = false;
    let area = if is_dot_git(dir) {
        Area::GitFolder
    } else {
        Area::Files
    };
    let mut stack = vec![(dir.to_path_buf(), 0, large, area)];

    while let Some((cur, depth, large, area)) = stack.pop() {
        if Instant::now() >= deadline {
            return (found, true);
        }
        let Ok(entries) = fs::read_dir(&cur) else {
            incomplete = true;
            continue;
        };
        let budget = if large {
            &mut large_budget
        } else {
            &mut small_budget
        };
        let (mut dot_git, mut head, mut objects, mut refs) = (false, false, false, false);
        let mut common_dir = false;
        let mut below = Vec::new();
        for entry in entries {
            if budget.entries == 0 {
                return (found, true);
            }
            budget.entries -= 1;
            // Metadata comes with the listing, so no file is opened here.
            let Some((name, meta)) = entry
                .ok()
                .and_then(|e| e.metadata().ok().map(|m| (e.file_name(), m)))
            else {
                incomplete = true;
                continue;
            };
            if name.eq_ignore_ascii_case(".git") {
                dot_git = true;
                if meta.is_dir() && !is_link_or_junction(&meta) {
                    stack.push((cur.join(name), depth + 1, true, Area::GitFolder));
                }
                continue;
            }
            head |= name.eq_ignore_ascii_case("HEAD");
            objects |= name.eq_ignore_ascii_case("objects");
            refs |= name.eq_ignore_ascii_case("refs");
            common_dir |= name.eq_ignore_ascii_case("commondir");
            if !meta.is_dir() || is_link_or_junction(&meta) {
                continue;
            }
            if budget.dirs == 0 {
                return (found, true);
            }
            budget.dirs -= 1;
            let large = large
                || depth + 1 >= TOP_LEVELS
                || name.to_str().is_some_and(is_rebuildable_dir_name);
            // Git keeps many folders among its objects, and there is nothing to find in them.
            if area == Area::Objects && name.to_str().is_some_and(is_object_dir_name) {
                continue;
            }
            below.push((name, large));
        }
        // The state of a linked worktree has `commondir` in it, and can have submodules too.
        let git_dir = head && ((objects && refs) || common_dir);
        stack.extend(below.into_iter().map(|(name, large)| {
            let below = match area {
                Area::Files => Area::Files,
                _ if git_dir && name.eq_ignore_ascii_case("modules") => Area::Submodules,
                _ if git_dir && name.eq_ignore_ascii_case("objects") => Area::Objects,
                _ if git_dir && name.eq_ignore_ascii_case("lfs") => Area::Lfs,
                Area::Lfs if name.eq_ignore_ascii_case("objects") => Area::Objects,
                Area::Submodules if !git_dir => Area::Submodules,
                _ => Area::GitFolder,
            };
            (cur.join(name), depth + 1, large, below)
        }));
        // `HEAD`, `objects` and `refs` together are a bare repository, a `.git` folder or the
        // history of a submodule.
        let bare = match area {
            Area::Files | Area::Objects | Area::Lfs => true,
            Area::GitFolder => !is_dot_git(&cur),
            Area::Submodules => false,
        };
        if dot_git || (bare && head && objects && refs) {
            found.push(cur);
            if found.len() >= MAX_REPOS {
                return (found, true);
            }
        }
    }
    (found, incomplete)
}

/// True for the folders Git makes among its objects.
fn is_object_dir_name(name: &str) -> bool {
    let hash = name.len() == 2 && name.bytes().all(|b| b.is_ascii_hexdigit());
    hash || name.eq_ignore_ascii_case("pack") || name.eq_ignore_ascii_case("info")
}

fn read_capped(mut r: impl Read, cap: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 8192];
    loop {
        match r.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.len() < cap {
                    let take = (cap - out.len()).min(n);
                    out.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
                // Always keep draining remaining bytes so the child process
                // never blocks on a full Windows pipe buffer.
            }
        }
    }
    (out, truncated)
}

struct GitOutput {
    status_code: Option<i32>,
    success: bool,
    stdout: String,
    stdout_truncated: bool,
    stderr: String,
}

/// A read-only `git` command that an untrusted repository cannot use to run
/// commands of its own.
fn git_command(repo_root: &Path, args: &[&str]) -> Command {
    let mut command = Command::new("git");
    // Inherited variables such as `GIT_DIR` would point every check at one repository.
    for name in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_NAMESPACE",
        "GIT_OBJECT_DIRECTORY",
    ] {
        command.env_remove(name);
    }
    // Git would fetch objects that a partial clone lacks, with the address and the
    // commands from the repository's own configuration. The first variable stops that
    // from Git 2.45 on, and in the security updates 2.39.4 to 2.44.1. An older Git still
    // tries, but no protocol is allowed: this name fits no transport and no alias. Git
    // 2.40 to 2.44.0 would first download the repository's bundle address, and run its
    // credential helper if that asks for a password, so there is no such address either.
    command
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "no_protocol")
        // Replaced objects and grafts can make a commit that exists only here look like
        // part of a remote branch.
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_GRAFT_FILE", "NUL")
        // `run_git_status_timeout` looks for a warning in English.
        .env("LC_ALL", "C")
        .arg("--no-optional-locks")
        // Without this, Git leaves files below a long path out and still succeeds.
        .args(["-c", "core.longpaths=true"])
        .args(["-c", "core.fsmonitor=false"])
        .args(["-c", "core.untrackedCache=false"])
        .args(["-c", "safe.bareRepository=explicit"])
        .args(["-c", "core.hooksPath="])
        .args(["-c", "diff.external="])
        .args(["-c", "status.submoduleSummary=false"])
        .args(["-c", "core.pager=cat"])
        .args(["-c", "fetch.bundleURI="])
        .arg("-C")
        .arg(repo_root)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    command
}

/// Runs a `git_command` with a time limit, and drains its pipes at the same time so
/// large output cannot block it.
fn run_git_raw(
    repo_root: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<GitOutput, (bool, String)> {
    let mut child = match git_command(repo_root, args).spawn() {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err((false, "git executable not found in PATH".into()));
        }
        Err(e) => return Err((true, format!("could not run git: {e}"))),
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_handle = std::thread::spawn(move || {
        stdout_pipe
            .map(|r| read_capped(r, 2 * 1024 * 1024))
            .unwrap_or_else(|| (Vec::new(), false))
    });
    let stderr_handle = std::thread::spawn(move || {
        stderr_pipe
            .map(|r| read_capped(r, 64 * 1024))
            .unwrap_or_else(|| (Vec::new(), false))
    });

    let deadline = Instant::now() + timeout * PATIENCE;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Ok(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err((true, "git command timed out".into()));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err((true, format!("git wait error: {e}")));
            }
        }
    };

    let (stdout_bytes, stdout_truncated) =
        stdout_handle.join().unwrap_or_else(|_| (Vec::new(), false));
    let (stderr_bytes, _) = stderr_handle.join().unwrap_or_else(|_| (Vec::new(), false));
    let st = status?;
    Ok(GitOutput {
        status_code: st.code(),
        success: st.success(),
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stdout_truncated,
        stderr: String::from_utf8_lossy(&stderr_bytes).trim().to_string(),
    })
}

fn run_git_bounded(
    repo_root: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<(String, bool), (bool, String)> {
    let out = run_git_checked(repo_root, args, timeout)?;
    Ok((out.stdout, out.stdout_truncated))
}

/// Runs a `git_command` that has to succeed.
fn run_git_checked(
    repo_root: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<GitOutput, (bool, String)> {
    let out = run_git_raw(repo_root, args, timeout)?;
    if !out.success {
        return Err((
            true,
            if out.stderr.is_empty() {
                format!("git exited with status {:?}", out.status_code)
            } else {
                out.stderr
            },
        ));
    }
    Ok(out)
}

const UNSAFE_GIT_CONFIG_REGEX: &str = r"^(filter\.|diff\..*\.(command|textconv)|diff\.external)";

fn check_git_config_scope(
    repo_root: &Path,
    scope_args: &[&str],
    timeout: Duration,
) -> Result<(), (bool, String)> {
    let mut args: Vec<&str> = vec!["config"];
    args.extend_from_slice(scope_args);
    args.extend_from_slice(&[
        "--includes",
        "--name-only",
        "--get-regexp",
        UNSAFE_GIT_CONFIG_REGEX,
    ]);
    let out = run_git_raw(repo_root, &args, timeout)?;
    if out.success && !out.stdout.trim().is_empty() {
        return Err((
            true,
            "refused to run git status: repository config defines local filter/diff command hooks"
                .into(),
        ));
    }
    // `git config --get-regexp` exits with code 1 when zero keys match.
    if out.status_code == Some(1) && out.stderr.is_empty() {
        return Ok(());
    }
    if !out.success {
        return Err((
            true,
            if out.stderr.is_empty() {
                format!(
                    "could not inspect repository git config (exit {:?})",
                    out.status_code
                )
            } else {
                out.stderr
            },
        ));
    }
    Ok(())
}

/// Inspects a repository's local (and worktree) Git config purely via `git config`
/// before invoking `git status`, failing closed if the repo defines executable
/// `filter.*`, `diff.*.(command|textconv)`, or `diff.external` directives
/// (including via `[include]` / `[includeIf]`). (`core.fsmonitor` is neutralized
/// unconditionally via `-c core.fsmonitor=false` on every `git` command.)
///
/// Returns what the settings say about remotes, which is read along the way.
fn ensure_repo_config_safe(
    repo_root: &Path,
    timeout: Duration,
) -> Result<RemoteSettings, (bool, String)> {
    check_git_config_scope(repo_root, &["--local"], timeout)?;
    let settings = read_remote_settings(repo_root, &[], timeout)?;
    if settings.worktree_config {
        check_git_config_scope(repo_root, &["--worktree"], timeout)?;
    }
    Ok(settings)
}

/// A remote as Git's settings describe it.
#[derive(Clone, Default)]
struct Remote {
    name: String,
    /// Where Git fetches from, and where it was cloned from.
    addresses: Vec<String>,
    /// Where Git pushes to, if that is somewhere else.
    push_addresses: Vec<String>,
    /// The refs that a fetch from there or a push to there writes. A `*` stands for any name.
    targets: Vec<String>,
    /// Git leaves the transfer to another program.
    has_helper: bool,
}

impl Remote {
    /// Adds the address it may have been cloned from. When that can't be told, no address counts.
    fn add_source(&mut self, source: &Result<Option<String>, ()>) {
        match source {
            Ok(Some(address)) if !self.addresses.is_empty() => {
                self.addresses.push(address.clone());
            }
            Ok(_) => {}
            Err(()) => self.addresses.clear(),
        }
    }
}

/// What Git's settings say about remotes, wherever they are kept.
#[derive(Clone, Default)]
struct RemoteSettings {
    remotes: Vec<Remote>,
    /// `url.<base>.insteadOf` and `url.<base>.pushInsteadOf`: the start of an address, what
    /// Git puts in its place, and whether it does that for pushes only, to a remote without a
    /// push address of its own.
    rewrites: Vec<(String, String, bool)>,
    /// Linked worktrees have settings of their own.
    worktree_config: bool,
    /// Where Git starts from when an address is a path.
    dir: PathBuf,
}

fn read_remote_settings(
    dir: &Path,
    git_options: &[&str],
    timeout: Duration,
) -> Result<RemoteSettings, (bool, String)> {
    let keys = r"^(remote\..*\.(url|pushurl|fetch|vcs)|url\..*\.(insteadof|pushinsteadof)|extensions\.worktreeconfig)$";
    let args = ["config", "-z", "--get-regexp", keys];
    let out = run_git_raw(dir, &[git_options, &args].concat(), timeout)?;
    // It exits with code 1 when there are none.
    if out.stdout_truncated || !(out.success || out.status_code == Some(1)) {
        let status = out.status_code;
        let err = format!(
            "could not read the repository's remotes (exit {status:?}) {}",
            out.stderr
        );
        return Err((true, err.trim_end().into()));
    }
    Ok(RemoteSettings {
        dir: dir.to_path_buf(),
        ..parse_remote_settings(&out.stdout)
    })
}

/// Reads `git config -z`: each key ends in a line feed and each value in a zero byte.
fn parse_remote_settings(text: &str) -> RemoteSettings {
    let mut settings = RemoteSettings::default();
    for entry in text.split('\0').filter(|entry| !entry.is_empty()) {
        // A key without a value is a switch that is on.
        let (key, value) = entry.split_once('\n').unwrap_or((entry, "true"));
        let Some((section, key)) = key.rsplit_once('.') else {
            continue;
        };
        if let Some(base) = section.strip_prefix("url.") {
            let push_only = key == "pushinsteadof";
            settings
                .rewrites
                .push((value.into(), base.into(), push_only));
        } else if let Some(name) = section.strip_prefix("remote.") {
            let known = settings.remotes.iter().position(|r| r.name == name);
            let index = known.unwrap_or_else(|| {
                settings.remotes.push(Remote {
                    name: name.into(),
                    ..Default::default()
                });
                settings.remotes.len() - 1
            });
            let remote = &mut settings.remotes[index];
            match key {
                "vcs" => remote.has_helper = true,
                // An empty line takes back the ones before it.
                "fetch" if value.is_empty() => remote.targets.clear(),
                "fetch" => remote.targets.extend(fetch_target(value)),
                "pushurl" => remote.push_addresses.push(value.into()),
                _ => remote.addresses.push(value.into()),
            }
        } else {
            let value = value.to_ascii_lowercase();
            settings.worktree_config |=
                !matches!(value.as_str(), "" | "false" | "no" | "off" | "0");
        }
    }
    settings
}

/// True for the words people set as a push address to keep themselves from pushing, unless there
/// is something of that name in `dir`.
fn is_placeholder(address: &str, dir: &Path) -> bool {
    let words = [
        "disable", "disabled", "no_push", "no-push", "nopush", "none",
    ];
    words.contains(&address.to_ascii_lowercase().as_str())
        && is_missing(&dir.join(address))
        && is_missing(&dir.join(format!("{address}.git")))
}

/// The refs that a line such as `+refs/heads/*:refs/remotes/origin/*` writes.
fn fetch_target(line: &str) -> Option<String> {
    let (_, target) = line.split_once(':')?;
    match target {
        "" => None,
        _ if target.starts_with("refs/") => Some(target.into()),
        _ => Some(format!("refs/{target}")),
    }
}

/// True when a Git address names another machine. A share such as `//server/folder` does, and a
/// drive letter doesn't, because it can stand for any folder.
fn is_on_another_machine(address: &str) -> bool {
    // A share can be written `file://server/folder` and `file:////server/folder` as well.
    let path = address.replace('\\', "/");
    let share = match path.strip_prefix("file://") {
        Some(rest) if rest.starts_with("//") => rest.strip_prefix("//"),
        Some(rest) => Some(rest),
        None => path.strip_prefix("//"),
    };
    let host = match address.split_once("://") {
        _ if share.is_some() => share.and_then(|s| s.split('/').next()).unwrap_or(""),
        Some((scheme, rest)) => {
            let known = [
                "https", "http", "ssh", "git", "git+ssh", "ssh+git", "ftps", "ftp",
            ];
            if !known.contains(&scheme.to_ascii_lowercase().as_str()) {
                return false;
            }
            let host = rest.split('/').next().unwrap_or("");
            let host = host.rsplit('@').next().unwrap_or("");
            if let Some(v6) = host.strip_prefix('[') {
                let v6 = v6.split(']').next().unwrap_or("");
                return v6.parse::<Ipv6Addr>().is_ok_and(|ip| {
                    let v4 = ip.to_ipv4_mapped();
                    let v4_here = v4.is_some_and(|ip| ip.is_loopback() || ip.is_unspecified());
                    !(ip.is_loopback() || ip.is_unspecified() || v4_here)
                });
            }
            host.split(':').next().unwrap_or("")
        }
        // `git@example.com:project.git`. `ext::` starts a program, and one letter is a drive.
        None => match address.split_once(':') {
            Some((host, path)) if host.len() > 1 && !path.starts_with(':') => {
                host.rsplit('@').next().unwrap_or("")
            }
            _ => return false,
        },
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let mut labels = host.split('.');
    let (first, last) = (
        labels.next().unwrap_or(""),
        host.rsplit('.').next().unwrap_or(""),
    );
    let is_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    if first.is_empty() || !host.chars().all(is_name) {
        return false;
    }
    // Programs also take `127.1` or `0x7f000001` for a number.
    if last.starts_with(|c: char| c.is_ascii_digit()) {
        return host
            .parse::<Ipv4Addr>()
            .is_ok_and(|ip| !ip.is_loopback() && !ip.is_unspecified());
    }
    let this_pc = std::env::var("COMPUTERNAME").unwrap_or_default();
    // Windows writes an IPv6 address in a share's name as `0--1.ipv6-literal.net`.
    first != "localhost"
        && last != "localhost"
        && !first.eq_ignore_ascii_case(&this_pc)
        && !host.ends_with(".ipv6-literal.net")
}

/// Which refs prove that their commits are saved.
#[derive(Default)]
struct SavedRefs {
    /// Patterns for the refs that only remotes on other machines write.
    patterns: Vec<String>,
    /// The addresses of those remotes.
    addresses: Vec<String>,
    /// Why another remote doesn't count.
    not_counted: Option<String>,
}

/// Says which refs of the repository in `storage` count as saved. Everything that isn't known to
/// come from another machine doesn't: a folder, an address Git replaces with one, a ref that no
/// remote writes, and a place that such a remote writes to as well.
fn saved_refs(mut settings: RemoteSettings, storage: &Path) -> SavedRefs {
    let mut saved = SavedRefs::default();
    // The branches of a clone stay when its remote gets another address. The log of the remote's
    // `HEAD` says which one it is, but not every clone has that.
    let mut is_known = false;
    for remote in &mut settings.remotes {
        let source = clone_source(storage, &format!("refs/remotes/{}/HEAD", remote.name));
        is_known |= matches!(source, Ok(Some(_)));
        remote.add_source(&source);
    }
    if !is_known && !settings.remotes.is_empty() {
        let source = clone_source(storage, "HEAD");
        for remote in &mut settings.remotes {
            remote.add_source(&source);
        }
    }
    // Windows takes `Origin` and `origin` for the same folder.
    let place = |target: &String| target.split('*').next().unwrap_or("").to_lowercase();
    let mut doubtful = Vec::new();
    let mut counted = Vec::new();
    for remote in &settings.remotes {
        match why_not_counted(remote, &settings) {
            Some(why) => {
                saved.not_counted.get_or_insert(why);
                doubtful.extend(remote.targets.iter().map(place));
            }
            None => counted.push(remote),
        }
    }
    for remote in counted {
        saved.addresses.extend(remote.addresses.iter().cloned());
        for target in &remote.targets {
            let here = place(target);
            let shared = doubtful
                .iter()
                .any(|other| here.starts_with(other) || other.starts_with(&here));
            // A branch that a fetch overwrites is a branch for work too.
            if shared || !target.starts_with("refs/remotes/") {
                if !target.starts_with("refs/tags/") {
                    saved.not_counted.get_or_insert_with(|| {
                        let name = &remote.name;
                        format!("Remote {name} doesn't count as a copy, because not only it writes to {target}")
                    });
                }
                continue;
            }
            // Git adds `/*` to a pattern without special characters. `[r]` is just an `r`.
            let pattern = target.replacen("refs/r", "refs/[r]", 1);
            saved.patterns.push(pattern);
        }
    }
    if tags_came_with_clone(storage, &saved.addresses) {
        saved.patterns.push("refs/tags/*".into());
    }
    saved
}

/// Why what was pushed to `remote` may be on this PC only, or `None` when it is on another
/// machine.
fn why_not_counted(remote: &Remote, settings: &RemoteSettings) -> Option<String> {
    let name = &remote.name;
    if remote.has_helper || remote.addresses.is_empty() {
        return Some(format!(
            "Remote {name} doesn't count as a copy, because its address is unknown"
        ));
    }
    let fetch = remote.addresses.iter().map(|address| (address, false));
    let push = remote.push_addresses.iter().map(|address| (address, true));
    for (address, only_push) in fetch.chain(push) {
        let replaced = |for_push: bool| {
            settings
                .rewrites
                .iter()
                .filter(move |(start, _, push_only)| {
                    *push_only == for_push && address.starts_with(start.as_str())
                })
                .map(|(start, base, _)| format!("{base}{}", &address[start.len()..]))
        };
        let mut used: Vec<String> = replaced(false).collect();
        if used.is_empty() {
            used.push(address.clone());
        }
        if remote.push_addresses.is_empty() {
            used.extend(replaced(true));
        }
        let counts = |address: &String| {
            is_on_another_machine(address) || (only_push && is_placeholder(address, &settings.dir))
        };
        if let Some(here) = used.iter().find(|address| !counts(address)) {
            // It can have a password in it.
            let shown = match here.split_once("://") {
                Some((scheme, rest)) => {
                    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
                    let host = host.rsplit('@').next().unwrap_or("");
                    format!("{scheme}://{host}/{path}")
                }
                None => here.clone(),
            };
            return Some(format!(
                "The only other copy may be {shown} (remote {name}), and only one on another machine counts"
            ));
        }
    }
    None
}

/// What the index of a repository says about files that `git status` leaves out.
#[derive(Default)]
struct IndexFindings {
    /// Checked out submodules.
    submodules: Vec<PathBuf>,
    /// A submodule's place that holds files, but no repository.
    loose_submodule: Option<PathBuf>,
    /// Files and submodules whose changes Git was told not to report.
    unreported_files: usize,
    incomplete: bool,
}

/// Reads the repository's index via `git ls-files --stage -v -z` (never runs submodule
/// processes or filters) for its gitlink (`160000`) submodules and for the files marked
/// `assume-unchanged` or `skip-worktree`.
fn read_index(repo_root: &Path, timeout: Duration) -> Result<IndexFindings, (bool, String)> {
    let args = ["ls-files", "--stage", "-v", "-z"];
    let (out, truncated) = run_git_bounded(repo_root, &args, timeout)?;
    let mut index = IndexFindings {
        incomplete: truncated,
        ..Default::default()
    };
    for entry in out.split('\0') {
        // `<mark> <mode> <object> <stage>`, a tab and the path.
        let Some((info, rel)) = entry.split_once('\t') else {
            continue;
        };
        let submodule = info.get(2..).is_some_and(|i| i.starts_with("160000 "));
        // `S` is `skip-worktree`, and a small letter `assume-unchanged`.
        let unreported = info.starts_with(|mark: char| mark == 'S' || mark.is_ascii_lowercase());
        if rel.is_empty() || !(submodule || unreported) {
            continue;
        }
        let path = repo_root.join(rel.replace('/', "\\"));
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            // A sparse checkout leaves most of its files out.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                index.incomplete = true;
                continue;
            }
        };
        if unreported && !(submodule && is_empty_dir(&path)) {
            index.unreported_files += 1;
        }
        if !submodule {
            continue;
        }
        if is_link_or_junction(&meta) {
            index.incomplete = true;
        } else if meta.is_dir() && !is_missing(&path.join(".git")) {
            index.submodules.push(path);
        } else if !meta.is_dir() || !is_empty_dir(&path) {
            index.loose_submodule.get_or_insert(path);
        }
    }
    Ok(index)
}

/// True when there is certainly nothing at `path`.
fn is_missing(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

/// True when `path` is a link, or when that cannot be told.
fn is_link(path: &Path) -> bool {
    fs::symlink_metadata(path).map_or_else(|_| !is_missing(path), |meta| is_link_or_junction(&meta))
}

/// True when the folder can be read and has nothing in it.
fn is_empty_dir(path: &Path) -> bool {
    fs::read_dir(path).is_ok_and(|mut entries| entries.next().is_none())
}

/// Runs `git status`. Only for a repository that `ensure_repo_config_safe` has passed.
fn run_git_status_timeout(repo_root: &Path, timeout: Duration) -> Result<String, (bool, String)> {
    // Always pass `--ignore-submodules=dirty` so parent `git status` never spawns
    // unvetted child `git` processes inside submodule worktrees. It still says when
    // another commit is checked out there. Populated submodules are enumerated via
    // `read_index` and vetted individually.
    let out = run_git_checked(
        repo_root,
        &[
            "status",
            "--porcelain=v1",
            "-b",
            "--ignore-submodules=dirty",
            // The repository's `status.showUntrackedFiles` could leave them out.
            "--untracked-files=normal",
        ],
        timeout,
    )?;
    // Git only warns about a folder it could not look into, for example because its path is
    // too long, and leaves out what is in there.
    if out.stderr.contains("could not open directory") {
        return Err((true, out.stderr));
    }
    Ok(out.stdout)
}

/// Returns the folder that stores the history of the repository at `root`, and the one with the
/// state of this checkout, which differs in a linked worktree, once Git has confirmed that it
/// reads that repository. Git skips a `.git` it cannot use and answers for an enclosing
/// repository instead, which would pass off that repository's clean status as this one's.
fn repo_storage(root: &Path, timeout: Duration) -> Result<(PathBuf, PathBuf), (bool, String)> {
    let args = ["rev-parse", "--show-cdup", "--git-common-dir", "--git-dir"];
    let (out, _) = run_git_bounded(root, &args, timeout)?;
    let mut lines = out.lines();
    match (lines.next(), lines.next(), lines.next()) {
        (Some(""), Some(storage), Some(state)) if !storage.is_empty() && !state.is_empty() => {
            Ok((root.join(storage), root.join(state)))
        }
        _ => Err((
            true,
            format!("{} has a .git that Git cannot use", root.display()),
        )),
    }
}

/// One spelling for each existing folder, whatever way its path is written.
fn storage_key(path: &Path) -> Option<PathBuf> {
    let path = fs::canonicalize(path).ok()?;
    Some(PathBuf::from(path.to_string_lossy().to_lowercase()))
}

/// True when removing `target` also removes the history kept in `storage`, or
/// when that cannot be ruled out.
fn removal_takes_storage(target: &Path, storage: &Path) -> bool {
    match (storage_key(target), storage_key(storage)) {
        (Some(target), Some(storage)) => {
            storage.starts_with(&target) || target.starts_with(&storage)
        }
        _ => true,
    }
}

/// Makes Git read the submodule history it runs in. The settings kept there can name a
/// checkout that is gone, and Git would stop at that.
const IN_STORAGE: &[&str] = &["--git-dir=.", "--work-tree=."];

/// True when Git stopped in the middle of a rebase, merge, cherry-pick, revert or `git am` in
/// the checkout whose state is in `dir`. Changes set aside for it, the patches still to come
/// and the commit being merged can be on no branch, and `git status` can be clean.
fn is_unfinished(dir: &Path) -> bool {
    [
        "rebase-merge",
        "rebase-apply",
        "sequencer",
        "MERGE_HEAD",
        "MERGE_AUTOSTASH",
        "CHERRY_PICK_HEAD",
        "REVERT_HEAD",
    ]
    .iter()
    .any(|name| !is_missing(&dir.join(name)))
}

/// What the folder with a repository's history holds besides that history.
#[derive(Default)]
struct StorageFindings {
    /// The history of the submodules it has or had, at any depth.
    submodules: Vec<PathBuf>,
    /// The state of the linked worktrees that have refs or settings of their own, which Git
    /// reads only there, each with the storage of its repository.
    worktrees: Vec<(PathBuf, PathBuf)>,
    /// The state of a linked worktree that has work of its own.
    unfinished: Option<PathBuf>,
    /// A place where submodules or linked worktrees belong that is a link, is damaged or could
    /// not be read.
    unreadable: Option<PathBuf>,
    /// There was too much to look through.
    incomplete: bool,
}

impl StorageFindings {
    /// The folders and whether there are files in `dir`. Links are not followed.
    fn read_folders(&mut self, dir: &Path) -> (Vec<PathBuf>, bool) {
        let (mut folders, mut files) = (Vec::new(), false);
        let entries = match fs::symlink_metadata(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (folders, files),
            Ok(meta) if !is_link_or_junction(&meta) => fs::read_dir(dir).ok(),
            _ => None,
        };
        let mut readable = entries.is_some();
        for entry in entries.into_iter().flatten() {
            match entry.and_then(|e| Ok((e.path(), e.metadata()?))) {
                Ok((path, meta)) if meta.is_dir() && !is_link_or_junction(&meta) => {
                    folders.push(path);
                }
                Ok(_) => files = true,
                Err(_) => readable = false,
            }
        }
        if !readable {
            self.unreadable.get_or_insert_with(|| dir.to_path_buf());
        }
        (folders, files)
    }
}

/// Looks through the folder that stores a repository's history. Git keeps the history of a
/// submodule in `modules/<name>` after the submodule is removed, and the name can contain
/// slashes. A submodule can have submodules and linked worktrees, and so can each of those.
fn search_storage(storage: &Path) -> StorageFindings {
    const MAX_SUBMODULES: usize = if cfg!(test) { 4 } else { 64 };
    const MAX_FOLDERS: usize = if cfg!(test) { 200 } else { 4096 };
    let mut found = StorageFindings::default();
    let mut folders = 0;
    let mut repos = vec![storage.to_path_buf()];
    while let Some(repo) = repos.pop() {
        let mut stack = vec![repo.join("modules")];
        for worktree in read_worktrees(&repo, &mut found) {
            stack.push(worktree.join("modules"));
        }
        while let Some(dir) = stack.pop() {
            folders += 1;
            let history =
                !is_link(&dir) && dir.join("HEAD").is_file() && dir.join("objects").is_dir();
            if folders > MAX_FOLDERS || (history && found.submodules.len() >= MAX_SUBMODULES) {
                found.incomplete = true;
                return found;
            }
            if history {
                repos.push(dir.clone());
                found.submodules.push(dir);
                continue;
            }
            let (below, files) = found.read_folders(&dir);
            if files {
                // Only folders lead to a history, so this is a damaged one or a link to one.
                found.unreadable.get_or_insert(dir);
            } else {
                stack.extend(below);
            }
        }
    }
    found
}

/// Returns the folders with the state of the linked worktrees of the repository in `repo`.
/// They stay when a worktree's own folder is deleted or moved.
fn read_worktrees(repo: &Path, found: &mut StorageFindings) -> Vec<PathBuf> {
    let worktrees = repo.join("worktrees");
    let (states, files) = found.read_folders(&worktrees);
    if files {
        found.unreadable.get_or_insert(worktrees);
    }
    for state in &states {
        // With reftable there is always something in `refs`.
        let refs = state.join("refs");
        if !is_missing(&state.join("config.worktree"))
            || !(is_missing(&refs) || is_empty_dir(&refs))
        {
            found.worktrees.push((state.clone(), repo.to_path_buf()));
        }
        if is_unfinished(state) {
            found.unfinished.get_or_insert_with(|| state.clone());
        }
    }
    states
}

/// True when all tags in `storage` came with the clone from one of `addresses`, which are those
/// of the remotes that count. Some projects tag releases outside every branch, and a dependency
/// or submodule at such a release has no remote-tracking branch for its commit.
///
/// `git clone` writes the tags it received to `packed-refs`, and right after that a `HEAD` with
/// the address in its log. A tag that was made or fetched later is a file of its own until Git
/// packs it, and then `packed-refs` is newer than that `HEAD`. The time in the log has to fit as
/// well, because the files of a copy can have other times.
fn tags_came_with_clone(storage: &Path, addresses: &[String]) -> bool {
    let modified = |name: &Path| {
        fs::symlink_metadata(stored(storage, name)?)
            .ok()?
            .modified()
            .ok()
    };
    let Some(packed) = modified(Path::new("packed-refs")) else {
        return false;
    };
    let Some(tags) = stored(storage, Path::new("refs/tags")) else {
        return false;
    };
    if !is_missing(&tags) && !is_empty_dir(&tags) {
        return false;
    }
    let packed_at = packed.duration_since(UNIX_EPOCH).map_or(0, |t| t.as_secs());
    let remotes = Path::new("refs/remotes");
    let mut heads = vec![PathBuf::from("HEAD")];
    let names = stored(storage, remotes).and_then(|dir| fs::read_dir(dir).ok());
    heads.extend(
        names
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| remotes.join(e.file_name()).join("HEAD")),
    );
    heads.into_iter().any(|head| {
        let log = read_log(storage, &head).unwrap_or_default();
        // Nothing has changed that `HEAD` since.
        let only = log.lines().nth(1).is_none();
        clone_entry(&log).is_some_and(|(logged, url)| {
            only && addresses.iter().any(|address| address == url)
                && logged.checked_sub(packed_at).is_some_and(|s| s <= 60)
                && modified(&head).is_some_and(|written| packed <= written)
        })
    })
}

/// The path of something in a repository's storage, unless it is a link or below one. Those are
/// never followed.
fn stored(storage: &Path, name: &Path) -> Option<PathBuf> {
    let mut path = storage.to_path_buf();
    name.components()
        .all(|part| {
            path.push(part);
            matches!(part, Component::Normal(_)) && !is_link(&path)
        })
        .then_some(path)
}

/// The log of a ref, empty if it has none, or an error when that can't be told.
fn read_log(storage: &Path, name: &Path) -> Result<String, ()> {
    let path = stored(storage, &Path::new("logs").join(name)).ok_or(())?;
    match fs::read(path) {
        // Names in it can be in any encoding.
        Ok(log) => Ok(String::from_utf8_lossy(&log).into_owned()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(_) => Err(()),
    }
}

/// Where the repository in `storage` was cloned from, if the log of `name` still says so, or an
/// error when that can't be told.
fn clone_source(storage: &Path, name: &str) -> Result<Option<String>, ()> {
    if is_missing(&storage.join("reftable")) {
        let log = read_log(storage, Path::new(name))?;
        return Ok(clone_entry(&log).map(|(_, address)| address.to_string()));
    }
    // Only Git can read that kind of log, and it fails for a ref that isn't there.
    if name != "HEAD" {
        return Ok(None);
    }
    // To show a signature, Git would start the program that the repository names.
    let args = ["log", "-g", "--no-show-signature", "--format=%gs", name];
    let args = [IN_STORAGE, &args].concat();
    match run_git_bounded(storage, &args, Duration::from_secs(3)) {
        Ok((log, false)) => {
            let first = log.lines().last().unwrap_or("");
            Ok(first.strip_prefix(CLONED).map(String::from))
        }
        _ => Err(()),
    }
}

/// What `git clone` writes to the log, followed by the address.
const CLONED: &str = "clone: from ";

/// When and from where a repository was cloned, if its log starts with that.
fn clone_entry(log: &str) -> Option<(u64, &str)> {
    // `<old commit> <new commit> <name> <address> <time> <zone>`, a tab and what was done.
    let (who, action) = log.lines().next()?.split_once('\t')?;
    let url = action.strip_prefix(CLONED)?;
    let time = who.rsplit(' ').nth(1)?.parse().ok()?;
    Some((time, url))
}

/// True when a branch, stash or worktree holds commits that no ref in `saved` has. Tags are
/// left out, because fetched release tags often point at commits outside every branch.
fn repo_has_local_only_commits(
    dir: &Path,
    git_options: &[&str],
    saved: &SavedRefs,
    timeout: Duration,
) -> bool {
    let saved: Vec<String> = saved
        .patterns
        .iter()
        .map(|pattern| format!("--glob={pattern}"))
        .collect();
    let mut args = git_options.to_vec();
    args.extend([
        "rev-list",
        "--max-count=1",
        "--exclude=refs/tags/*",
        "--all",
        "--not",
    ]);
    args.extend(saved.iter().map(String::as_str));
    match run_git_bounded(dir, &args, timeout) {
        Ok((out, _)) => !out.trim().is_empty(),
        Err(_) => true,
    }
}

/// True when no remote-tracking branch, of whatever remote, and no tag has the checked out
/// commit. `repo_has_local_only_commits` looks closer when those refs would be removed too.
fn run_git_has_local_commits(repo_root: &Path, timeout: Duration) -> bool {
    let args = [
        "rev-list",
        "--max-count=1",
        "HEAD",
        "--not",
        "--remotes",
        "--tags",
    ];
    match run_git_bounded(repo_root, &args, timeout) {
        Ok((out, _)) => !out.trim().is_empty(),
        Err((_, err)) => {
            // Unborn branch ("ambiguous argument 'HEAD'") has 0 commits;
            // any other error (timeout/corrupt repo) fails closed as potentially unpushed.
            let l = err.to_ascii_lowercase();
            !(l.contains("unknown revision") || l.contains("ambiguous argument"))
        }
    }
}

/// Checks whether any file under `target` is tracked in `repo_root`.
/// Lists `.git/index` entries with `git ls-files -z` and compares in Rust using
/// Unicode case-folding so Windows NTFS case differences (`BUILD` vs `build`)
/// and pathspec metacharacters (`[web]`, `*`, `?`) never bypass tracked-file checks.
/// Fails closed if the output exceeds the cap or git fails.
fn repo_tracks_target(repo_root: &Path, target: &Path) -> Result<bool, String> {
    let rel = target
        .strip_prefix(repo_root)
        .map_err(|_| "target is not beneath repo root".to_string())?;
    let rel_lower = rel
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_lowercase();
    if rel_lower.is_empty() {
        return Ok(true);
    }
    let prefix = format!("{rel_lower}/");
    match run_git_bounded(repo_root, &["ls-files", "-z"], Duration::from_secs(3)) {
        Ok((out, truncated)) => {
            let matched = out.split('\0').any(|entry| {
                if entry.is_empty() {
                    return false;
                }
                let e = entry.to_lowercase();
                e == rel_lower || e.starts_with(&prefix)
            });
            if matched {
                Ok(true)
            } else if truncated {
                Err("git ls-files output exceeded safety cap".into())
            } else {
                Ok(false)
            }
        }
        Err((_, err)) => Err(err),
    }
}

fn parse_porcelain_v1(text: &str) -> (Option<String>, usize, usize, usize, bool) {
    let mut branch: Option<String> = None;
    let mut dirty = 0usize;
    let mut untracked = 0usize;
    let mut ahead = 0usize;
    let mut has_upstream = false;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("## ") {
            if rest.contains("...") {
                has_upstream = true;
            }
            let head = rest.split("...").next().unwrap_or(rest).trim();
            if !head.is_empty() {
                branch = Some(head.to_string());
            }
            if let Some(pos) = rest.find("[ahead ") {
                let num_str: String = rest[pos + 7..]
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Ok(n) = num_str.parse::<usize>() {
                    ahead = n;
                }
            }
        } else if line.starts_with("?? ") {
            untracked += 1;
        } else if !line.trim().is_empty() {
            dirty += 1;
        }
    }
    (branch, dirty, untracked, ahead, has_upstream)
}

fn contains_short_name_tilde(p: &str) -> bool {
    p.split('\\').any(|seg| seg.contains('~'))
}

fn resolve_network_repo_target(
    lex: &str,
    nt_unc: Option<String>,
    normalized: bool,
) -> Result<PathBuf, String> {
    if let Some(unc) = nt_unc {
        if normalized || !contains_short_name_tilde(&unc) {
            return Ok(PathBuf::from(unc));
        }
        return Err(format!(
            "could not canonically expand 8.3 short path for {lex}"
        ));
    }
    if !contains_short_name_tilde(lex) {
        Ok(PathBuf::from(lex))
    } else {
        Err(format!(
            "could not canonically expand 8.3 short path for {lex}"
        ))
    }
}

const UNTRACKED_PROJECT: &str =
    "Folder contains a project manifest without Git tracking — verify backups before removing";

/// Why removing the folder at `path` could lose Git work, or `None` when the
/// check cleared it. A check that could not run is a reason too.
pub fn git_removal_risk(path: &str) -> Option<Vec<String>> {
    match inspect_repo_safety(path) {
        Ok(repo) => ((repo.is_git_repo || repo.scan_truncated)
            && !repo.is_rebuildable_artifact
            && !repo.safe_to_delete_target)
            .then_some(repo.warnings),
        Err(err) => Some(vec![format!("Could not check for Git work: {err}")]),
    }
}

/// Resolves NTFS 8.3 short paths and intermediate directory junctions to their
/// canonical final path so repo-root and `.git/index` path matching cannot be
/// bypassed by short-name or junction aliases. On VDI / SMB redirectors that
/// do not support VOLUME_NAME_DOS, falls back to verified non-symlink network
/// inspection using the kernel-expanded NT path and fails closed on unexpanded
/// 8.3 aliases.
fn canonical_target(lex: &str) -> Result<PathBuf, String> {
    match resolve_final_dos_path(lex, false) {
        Some(canon) => Ok(PathBuf::from(normalize_target_path(&canon)?)),
        None if is_network_path(lex) => {
            let verified = verify_network_canonical_fallback(lex)?;
            resolve_network_repo_target(lex, verified.nt_unc, verified.normalized)
        }
        None => Err(format!("could not resolve canonical path for {lex}")),
    }
}

/// What Git says about the repositories that a removal touches.
#[derive(Default)]
struct GitFindings {
    /// Git was not found.
    unavailable: bool,
    /// The first thing Git could not do.
    error: Option<String>,
    /// Why Git cannot say where the first repository keeps its history.
    primary_unreadable: Option<String>,
    branch: Option<String>,
    dirty_files: usize,
    untracked_files: usize,
    ahead_commits: usize,
    /// What is checked out has commits that are not on a remote, and no upstream to compare with.
    unpushed_no_upstream: bool,
    /// A branch, a stash or a worktree has some that no remote on another machine is known to have.
    local_only_commits: bool,
    /// Why a remote that may have them doesn't count.
    not_counted: Option<String>,
    /// The history of a removed submodule, or the state of a worktree, that may have some.
    history_at_risk: Option<PathBuf>,
    /// A place in a repository's storage where histories can be that could not be read.
    unreadable_storage: Option<PathBuf>,
    /// A submodule's place that holds files, but no repository.
    loose_submodule: Option<PathBuf>,
    /// Files whose changes Git was told not to report.
    unreported_files: usize,
    /// The state of a rebase, merge or the like that is not finished.
    unfinished: Option<PathBuf>,
    /// The repository to look at first.
    first_at_risk: Option<PathBuf>,
    /// Some repositories were left out or could not be read.
    incomplete: bool,
}

impl GitFindings {
    fn note_error(&mut self, (available, error): (bool, String)) {
        self.unavailable = !available;
        self.error.get_or_insert(error);
    }

    fn has_local_work(&self) -> bool {
        self.dirty_files > 0
            || self.untracked_files > 0
            || self.ahead_commits > 0
            || self.unpushed_no_upstream
            || self.local_only_commits
            || self.history_at_risk.is_some()
            || self.loose_submodule.is_some()
            || self.unreported_files > 0
            || self.unfinished.is_some()
    }

    fn warnings(&self) -> Vec<String> {
        let (dirty, untracked, ahead) =
            (self.dirty_files, self.untracked_files, self.ahead_commits);
        let mut warnings = Vec::new();
        if dirty > 0 || untracked > 0 || ahead > 0 {
            warnings.push(format!(
                "Git repository has {dirty} modified, {untracked} untracked, and {ahead} unpushed commits"
            ));
        }
        if self.unpushed_no_upstream {
            warnings.push(
                "Git branch has local commits with no upstream tracking remote (may be unpushed)"
                    .into(),
            );
        }
        if self.local_only_commits && ahead == 0 && !self.unpushed_no_upstream {
            warnings.push(
                "Git repository has commits that may not be on a remote, for example on another branch, in a stash or only fetched in the background"
                    .into(),
            );
        }
        warnings.extend(self.not_counted.clone());
        if let Some(store) = &self.history_at_risk {
            warnings.push(format!(
                "Git keeps commits of a submodule or worktree here that may not be on a remote: {}",
                store.display()
            ));
        }
        if let Some(path) = &self.unreadable_storage {
            warnings.push(format!(
                "Could not read the history of a submodule or worktree, because it is damaged or a link: {}",
                path.display()
            ));
        }
        if let Some(path) = &self.loose_submodule {
            warnings.push(format!(
                "A submodule that is not checked out has files in its place, which Git does not track: {}",
                path.display()
            ));
        }
        if self.unreported_files > 0 {
            warnings.push(format!(
                "Git was told not to report changes to some files (assume-unchanged or skip-worktree): {}",
                self.unreported_files
            ));
        }
        if let Some(state) = &self.unfinished {
            warnings.push(format!(
                "Git keeps work here that is on no branch, such as an unfinished rebase or merge: {}",
                state.display()
            ));
        }
        if let Some(err) = &self.error {
            warnings.push(format!("Could not verify Git cleanliness: {err}"));
        }
        warnings
    }
}

/// Asks Git about each of `repo_roots`, and about their submodules, which it adds to them.
fn inspect_repos(target: &Path, repo_roots: &mut Vec<PathBuf>) -> GitFindings {
    let mut git = GitFindings::default();
    let mut checked: HashSet<PathBuf> = HashSet::new();
    let mut histories = Vec::new();
    let mut next = 0;
    while let Some(root) = repo_roots.get(next).cloned() {
        next += 1;
        match read_index(&root, Duration::from_secs(3)) {
            Ok(index) => {
                git.incomplete |= index.incomplete;
                git.unreported_files += index.unreported_files;
                git.loose_submodule = git.loose_submodule.take().or(index.loose_submodule);
                // The search has found the ones in the target. Without this repository's
                // storage, the others would lose what is staged in them.
                for submodule in index.submodules {
                    if repo_roots.contains(&submodule) {
                        continue;
                    }
                    if repo_roots.len() >= MAX_REPOS {
                        git.incomplete = true;
                        break;
                    }
                    repo_roots.push(submodule);
                }
            }
            Err(err) => git.note_error(err),
        }
        let config = ensure_repo_config_safe(&root, Duration::from_secs(2));
        let place = repo_storage(&root, Duration::from_secs(3));
        let taken = place
            .as_ref()
            .is_ok_and(|(storage, _)| removal_takes_storage(target, storage));
        match &place {
            Ok((storage, state)) => {
                if is_unfinished(state) {
                    git.unfinished.get_or_insert_with(|| state.clone());
                }
                let new = storage_key(storage).is_none_or(|key| checked.insert(key));
                if taken {
                    let settings = config.clone().unwrap_or_default();
                    let saved = saved_refs(settings, storage);
                    // Every checkout is asked, also after a linked one of the same repository:
                    // `check_histories` doesn't know the refs only the main one has.
                    if repo_has_local_only_commits(&root, &[], &saved, Duration::from_secs(5)) {
                        git.local_only_commits = true;
                        git.not_counted = git.not_counted.take().or(saved.not_counted);
                    }
                    if new {
                        let found = search_storage(storage);
                        git.incomplete |= found.incomplete || found.unreadable.is_some();
                        if found.incomplete || found.unreadable.is_some() {
                            git.first_at_risk.get_or_insert_with(|| root.clone());
                        }
                        git.unreadable_storage = git.unreadable_storage.take().or(found.unreadable);
                        git.unfinished = git.unfinished.take().or(found.unfinished);
                        let submodules = found.submodules.into_iter().map(|dir| (dir.clone(), dir));
                        for (dir, storage) in submodules.chain(found.worktrees) {
                            histories.push(History {
                                root: root.clone(),
                                dir,
                                storage,
                            });
                        }
                    }
                }
            }
            Err((_, err)) if next == 1 => git.primary_unreadable = Some(err.clone()),
            Err(_) => {}
        }
        let status = place
            .and(config.map(|_| ()))
            .and_then(|()| run_git_status_timeout(&root, Duration::from_secs(5)));
        match status {
            Ok(out) => {
                let (branch, dirty, untracked, ahead, has_upstream) = parse_porcelain_v1(&out);
                git.branch = git.branch.or(branch);
                git.dirty_files += dirty;
                git.untracked_files += untracked;
                git.ahead_commits += ahead;
                if !has_upstream
                    && !taken
                    && run_git_has_local_commits(&root, Duration::from_secs(3))
                {
                    git.unpushed_no_upstream = true;
                }
            }
            Err(err) => git.note_error(err),
        }
        if git.first_at_risk.is_none() && (git.has_local_work() || git.error.is_some()) {
            git.first_at_risk = Some(root);
        }
    }
    check_histories(&histories, checked, &mut git);
    git
}

/// Refs in a repository's storage that Git has to be asked for there.
struct History {
    /// The repository they go with.
    root: PathBuf,
    /// The history of a submodule, or the state of a linked worktree.
    dir: PathBuf,
    /// Where the tags are: `dir`, or the storage that the linked worktree belongs to.
    storage: PathBuf,
}

/// The history of a submodule that is no longer checked out goes with its repository, and so do
/// the refs of a linked worktree. `checked` holds the histories that were looked at already.
fn check_histories(histories: &[History], mut checked: HashSet<PathBuf>, git: &mut GitFindings) {
    let deadline = Instant::now() + Duration::from_secs(15) * PATIENCE;
    for history in histories {
        let store = &history.dir;
        if storage_key(store).is_some_and(|key| !checked.insert(key)) {
            continue;
        }
        if Instant::now() >= deadline {
            git.incomplete = true;
            return;
        }
        let settings = read_remote_settings(store, IN_STORAGE, Duration::from_secs(2));
        let saved = saved_refs(settings.unwrap_or_default(), &history.storage);
        if is_unfinished(store)
            || repo_has_local_only_commits(store, IN_STORAGE, &saved, Duration::from_secs(5))
        {
            git.first_at_risk
                .get_or_insert_with(|| history.root.clone());
            git.history_at_risk = Some(store.clone());
            git.not_counted = git.not_counted.take().or(saved.not_counted);
            return;
        }
    }
}

/// Checks whether a local folder or file is inside (or contains) a Git repository
/// with uncommitted/unpushed work, and whether it is a rebuildable build artifact.
///
/// What it promises: a folder is only called safe when no file in it that Git doesn't ignore
/// is changed, new or part of an unfinished step, and when every commit that a branch, stash,
/// worktree or removed submodule in it has is also in a ref that only a remote on another
/// machine writes. Whatever can't be read or isn't known to be that counts as work.
///
/// What it doesn't: it never asks a remote, so it relies on what the last fetch or push wrote
/// under the addresses that are set now and the one it was cloned from, while Git's log still has
/// that. Commits that only a tag or the reflog has are not looked for. And a repository that
/// somebody edited by hand, so that its refs, logs or index say what never happened, is believed.
pub fn inspect_repo_safety(raw_path: &str) -> Result<RepoSafety, String> {
    let lex = normalize_target_path(raw_path)?;
    let meta = fs::symlink_metadata(extended_path(&lex))
        .map_err(|_| format!("path does not exist: {lex}"))?;
    let is_dir = meta.is_dir();
    let is_link = is_link_or_junction(&meta);
    let target = if !is_link {
        canonical_target(&lex)?
    } else {
        PathBuf::from(&lex)
    };

    let leaf_name = target.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let matched_artifact = if is_dir {
        target
            .parent()
            .and_then(|p| match_rebuildable_artifact(leaf_name, p))
    } else {
        None
    };
    let self_manifest = if is_dir {
        detect_manifest_in_dir(&target)
    } else {
        None
    };

    let mut is_rebuildable_artifact = matched_artifact.is_some();
    let (manifest_found, rebuild_command) = if let Some((m, cmd)) = matched_artifact {
        (Some(m.to_string()), Some(cmd.to_string()))
    } else if let Some((m, cmd)) = self_manifest {
        (Some(m.to_string()), Some(cmd.to_string()))
    } else {
        (None, None)
    };

    // Always look below the target as well. The repository around it says nothing
    // about repositories in folders it ignores.
    let enclosing_root = find_git_root_upward(&target);
    let (roots_below, mut nested_truncated) = if is_dir && !is_link {
        find_git_roots_below(
            &target,
            enclosing_root.is_some() || is_rebuildable_dir_name(leaf_name),
        )
    } else {
        (Vec::new(), false)
    };

    // A folder that contains Git repositories, or could not be searched in full,
    // must never be treated as a safely rebuildable artifact.
    if nested_truncated || !roots_below.is_empty() {
        is_rebuildable_artifact = false;
    }
    let nested_repos = roots_below.iter().filter(|r| **r != target).count();
    let mut repo_roots: Vec<PathBuf> = enclosing_root.into_iter().collect();
    for root in roots_below {
        if !repo_roots.contains(&root) {
            repo_roots.push(root);
        }
    }

    if repo_roots.is_empty() {
        let mut warnings = Vec::new();
        if nested_truncated {
            warnings.push(
                "Nested Git repository scan reached safety bound or unreadable folder; verify subfolders manually"
                    .into(),
            );
        }
        if !is_rebuildable_artifact && self_manifest.is_some() {
            warnings.push(UNTRACKED_PROJECT.into());
        }
        return Ok(RepoSafety {
            path: lex,
            is_git_repo: false,
            repo_root: None,
            git_available: true,
            git_status_error: None,
            branch: None,
            dirty_files: 0,
            untracked_files: 0,
            ahead_commits: 0,
            has_uncommitted_or_unpushed: false,
            scan_truncated: nested_truncated,
            is_rebuildable_artifact,
            manifest_found,
            rebuild_command,
            safe_to_delete_target: !nested_truncated
                && (is_rebuildable_artifact || self_manifest.is_none()),
            warnings,
        });
    }

    let primary_root = repo_roots[0].clone();
    let git = inspect_repos(&target, &mut repo_roots);
    nested_truncated |= git.incomplete;
    let mut warnings = Vec::new();
    if nested_repos > 0 {
        warnings.push(format!(
            "Directory contains {nested_repos} nested Git {}",
            if nested_repos == 1 {
                "repository"
            } else {
                "repositories"
            }
        ));
    }
    if nested_truncated {
        warnings.push(
            "Nested Git repository scan reached safety bound; verify subfolders manually".into(),
        );
    }
    warnings.extend(git.warnings());

    // If a matched build/artifact directory lives inside a Git repo, verify it has
    // zero Git-tracked files before treating it as safely rebuildable.
    let mut tracked_in_artifact = false;
    if is_rebuildable_artifact && target.starts_with(&primary_root) {
        let tracked = match &git.primary_unreadable {
            Some(err) => Err(err.clone()),
            None => repo_tracks_target(&primary_root, &target),
        };
        match tracked {
            Ok(true) => {
                tracked_in_artifact = true;
                is_rebuildable_artifact = false;
                warnings.push(
                    "Directory contains Git-tracked files and cannot be treated as an untracked build artifact"
                        .into(),
                );
            }
            Ok(false) => {}
            Err(err) => {
                tracked_in_artifact = true;
                is_rebuildable_artifact = false;
                warnings.push(format!(
                    "Could not verify whether directory contains Git-tracked files: {err}"
                ));
            }
        }
    }

    // The repository around a project that it leaves out, for example through
    // `.gitignore`, or a clone inside the project says nothing about the project.
    let mut untracked_project = false;
    if matched_artifact.is_none() && self_manifest.is_some() && !repo_roots.contains(&target) {
        // Git lists the files below the folder it runs in, but none if the folder's name
        // differs from Git's in upper and lower case.
        let tracked = target.starts_with(&primary_root)
            && (run_git_bounded(&target, &["ls-files", "-z"], Duration::from_secs(3))
                .is_ok_and(|(files, _)| !files.is_empty())
                || repo_tracks_target(&primary_root, &target) == Ok(true));
        if !tracked {
            untracked_project = true;
            warnings.push(UNTRACKED_PROJECT.into());
        }
    }

    // A rebuildable artifact directory (node_modules / target / .venv) next to its
    // matching manifest with no Git-tracked files can be regenerated without losing
    // Git work. Any other folder inside/containing a dirty or unverifiable repo is
    // NOT safe to delete.
    let safe_to_delete_target = if is_rebuildable_artifact {
        true
    } else {
        !tracked_in_artifact
            && !untracked_project
            && !git.has_local_work()
            && !nested_truncated
            && git.error.is_none()
    };
    // A folder can hold many repositories, or be blocked by the one around it.
    let first_at_risk = git.first_at_risk.as_ref();
    if let Some(root) = first_at_risk.filter(|root| !safe_to_delete_target && **root != target) {
        warnings.push(format!("Check this repository first: {}", root.display()));
    }

    Ok(RepoSafety {
        path: lex,
        is_git_repo: true,
        repo_root: Some(primary_root.to_string_lossy().into_owned()),
        git_available: !git.unavailable,
        has_uncommitted_or_unpushed: git.has_local_work(),
        git_status_error: git.error,
        branch: git.branch,
        dirty_files: git.dirty_files,
        untracked_files: git.untracked_files,
        ahead_commits: git.ahead_commits,
        scan_truncated: nested_truncated,
        is_rebuildable_artifact,
        manifest_found,
        rebuild_command,
        safe_to_delete_target,
        warnings,
    })
}

/// Hardened OS, runtime, hardware-driver, and shared-vendor allowlist that must
/// never be flagged as an uninstalled-app orphan.
const ORPHAN_ALLOWLIST: &[&str] = &[
    "microsoft",
    "windows",
    "windowsterminal",
    "windowsapps",
    "packages",
    "programs",
    "temp",
    "tmp",
    "d3dscache",
    "crashdumps",
    "elevateddiagnostics",
    "connecteddevicesplatform",
    "comms",
    "peerdistrepub",
    "publishers",
    "virtualstore",
    "applicationdata",
    "history",
    "temporaryinternetfiles",
    "low",
    "squirreltemp",
    "cef",
    "cefsharp",
    "cache",
    "caches",
    "nvidia",
    "nvidiacorporation",
    "amd",
    "ati",
    "intel",
    "realtek",
    "logitech",
    "razer",
    "corsair",
    "google",
    "chromium",
    "mozilla",
    "brave",
    "bravesoftware",
    "vivaldi",
    "apple",
    "applecomputer",
    "adobe",
    "jetbrains",
    "python",
    "pip",
    "uv",
    "npm",
    "npmcache",
    "pnpm",
    "yarn",
    "node",
    "nodejs",
    "nuget",
    "dotnet",
    "cargo",
    "rustup",
    "go",
    "gocache",
    "gradle",
    "m2",
    "maven",
    "conda",
    "mamba",
    "miniconda",
    "anaconda",
    "docker",
    "wsl",
    "hyperv",
    "steam",
    "valve",
    "epic",
    "epicgames",
    "gog",
    "gogcom",
    "battlenet",
    "blizzard",
    "blizzardentertainment",
    "xbox",
    "xboxgames",
    "unity",
    "unity3d",
    "unrealengine",
    "git",
    "ssh",
    "gnupg",
    "aws",
    "azure",
    "kube",
    "config",
    "local",
    "vscode",
    "cursor",
    "claude",
    "gemini",
    "antigravity",
    "ollama",
    "huggingface",
    "lmstudio",
    "lmstudioai",
    "pytorch",
    "torch",
    "playwright",
    "msplaywright",
    "packagecache",
    "commonfiles",
    "regid199106commicrosoft",
    "usoshared",
    "usoprivate",
    "sshagent",
    "disk-sift",
    "disksift",
    "toolsrfsdisksift",
    "realfruitsnacks",
    "rfs",
    "identities",
    "inetcache",
    "inetcookies",
    "webcache",
    "fontcache",
    "iconcache",
    "speech",
    "tiledatalayer",
    "dbg",
    "symbols",
    "system32",
    "syswow64",
    "winxs",
    "winsxs",
    "defender",
    "windowsdefender",
    "wmi",
    "cryptneturlcache",
    "chocolatey",
    "choco",
    "scoop",
    "winget",
    "bun",
    "deno",
    "volta",
    "fnm",
    "nvm",
    "pyenv",
    "mise",
    "asdf",
    "obsidian",
    "zed",
    "wezterm",
    "alacritty",
    "neovim",
    "nvim",
    "helix",
    "starship",
    "ripgrep",
    "fzf",
    "tailscale",
    "netbird",
    "1password",
    "bitwarden",
    "keepass",
    "keepassxc",
    "gpg4win",
    "githubcli",
    "terraform",
    "pulumi",
    "helm",
    "podman",
    "rancher",
    "vagrant",
    "virtualbox",
    "vmware",
    "wireshark",
    "postman",
    "insomnia",
    "bruno",
    "dbeaver",
    "tableplus",
    "figma",
    "notion",
    "linear",
    "powertoys",
    "autohotkey",
    "everything",
    "voidtools",
    "7zip",
    "winrar",
    "vlc",
    "mpv",
    "obsstudio",
    "handbrake",
    "ffmpeg",
    "blender",
    "gimp",
    "inkscape",
    "krita",
    "audacity",
    "calibre",
    "syncthing",
    "rclone",
    "restic",
    "borg",
];

fn norm_ident(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn package_family_name(pfn: &str) -> Option<String> {
    // Store PackageFullName: `<Name>_<Version>_<Arch>_<ResourceId>_<PublisherId>`
    // Family name: `<Name>_<PublisherId>`
    let first_under = pfn.find('_')?;
    let last_under = pfn.rfind('_')?;
    if first_under >= last_under {
        return None;
    }
    Some(format!("{}_{}", &pfn[..first_under], &pfn[last_under + 1..]).to_ascii_lowercase())
}

fn collect_all_registered_store_families() -> HashSet<String> {
    let mut out = HashSet::new();
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let path = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
    if let Ok(key) = hkcu.open_subkey(path) {
        for pfn in key.enum_keys().flatten() {
            if let Some(fam) = package_family_name(&pfn) {
                out.insert(fam);
            }
        }
    }
    out
}

fn collect_owned_identifiers(apps: &[App]) -> (HashSet<String>, HashSet<String>) {
    let mut idents = HashSet::new();
    let mut store_families = collect_all_registered_store_families();
    for &a in ORPHAN_ALLOWLIST {
        idents.insert(norm_ident(a));
    }
    for app in apps {
        let n = norm_ident(&app.name);
        if n.len() >= 3 {
            idents.insert(n);
        }
        // First meaningful word of multi-word app names (e.g. "Spotify Music" -> "spotify").
        if let Some(first) = app.name.split_whitespace().next() {
            let f = norm_ident(first);
            if f.len() >= 4 {
                idents.insert(f);
            }
        }
        let pub_n = norm_ident(&app.publisher);
        if pub_n.len() >= 4 {
            idents.insert(pub_n);
        }
        if let Some(ref loc) = app.install_location {
            let p = Path::new(loc);
            if let Some(leaf) = p.file_name().and_then(|x| x.to_str()) {
                let l = norm_ident(leaf);
                if l.len() >= 3 {
                    idents.insert(l);
                }
            }
            if let Some(parent) = p
                .parent()
                .and_then(|pp| pp.file_name())
                .and_then(|x| x.to_str())
            {
                let pl = norm_ident(parent);
                if pl.len() >= 4 {
                    idents.insert(pl);
                }
            }
        }
        if let Some(ref pfn) = app.package_full_name {
            if let Some(fam) = package_family_name(pfn) {
                store_families.insert(fam);
            }
        }
    }
    // Also add currently running process executable names so active portable tools are never flagged.
    for exe in running_process_stems() {
        if exe.len() >= 3 {
            idents.insert(exe);
        }
    }
    (idents, store_families)
}

fn process_exe_stem(exe_name: &str) -> String {
    let lower = exe_name.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    norm_ident(stem)
}

fn orphan_confidence(in_tree: bool, days_stale: Option<i64>) -> &'static str {
    if !in_tree {
        return "low";
    }
    match days_stale {
        Some(d) if d >= 90 => "high",
        Some(d) if d >= 30 => "medium",
        _ => "low",
    }
}

fn running_process_stems() -> Vec<String> {
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    let mut out = Vec::new();
    // SAFETY: takes no pointers.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return out;
    }
    // SAFETY: a plain C struct of numbers and pointers, for which all zeroes is a valid value.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    // SAFETY: `snap` is open and `entry` has its size set.
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
    while ok != 0 {
        let name = utf16_z(&entry.szExeFile);
        let n = process_exe_stem(&name);
        if !n.is_empty() {
            out.push(n);
        }
        // SAFETY: as above.
        ok = unsafe { Process32NextW(snap, &mut entry) };
    }
    // SAFETY: `snap` was opened above and is closed once.
    unsafe { CloseHandle(snap) };
    out
}

fn matches_owned(folder_norm: &str, owned: &HashSet<String>) -> bool {
    if folder_norm.len() < 3 || owned.contains(folder_norm) {
        return true;
    }
    // Avoid false positives when a folder is a tight prefix/suffix of an installed app name
    // (e.g. "DiscordPTB" vs installed "Discord", or "Slack" vs "Slack Technologies").
    for id in owned {
        if id.len() >= 5
            && folder_norm.len() >= 5
            && (folder_norm.starts_with(id.as_str()) || id.starts_with(folder_norm))
        {
            return true;
        }
    }
    false
}

/// Scans standard AppData, ProgramData, Store Packages, and profile dotfile roots
/// for folders that do not match any installed app, running process, or OS allowlist.
pub fn find_orphaned_appdata(
    tree: Option<&Tree>,
    apps: &[App],
    policy: &Policy,
    min_bytes: u64,
    limit: usize,
) -> OrphanReport {
    let env = Env::from_process();
    let mut roots: Vec<(&'static str, PathBuf, bool)> = Vec::new();
    let local = PathBuf::from(&env.local_app_data);
    let roaming = PathBuf::from(&env.app_data);
    let progdata = PathBuf::from(format!(r"{}\ProgramData", env.system_drive));
    let packages = local.join("Packages");
    let profile = PathBuf::from(&env.user_profile);

    roots.push(("AppData\\Local", local, false));
    roots.push(("AppData\\Roaming", roaming, false));
    roots.push(("ProgramData", progdata, false));
    roots.push(("Store Packages", packages, true));
    roots.push(("Profile dotfile", profile, false));

    let (owned, store_families) = collect_owned_identifiers(apps);
    let now = now_unix();
    let mut scanned_roots = Vec::new();
    let mut seen_paths: HashMap<String, OrphanCandidate> = HashMap::new();

    for (loc_label, root_dir, is_store_packages) in roots {
        if !root_dir.is_dir() {
            continue;
        }
        scanned_roots.push(root_dir.to_string_lossy().into_owned());
        let Ok(rd) = fs::read_dir(&root_dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if !meta.is_dir()
                || is_link_or_junction(&meta)
                || is_cloud_attrs(meta.file_attributes())
            {
                continue;
            }
            let Some(fname) = p.file_name().and_then(|x| x.to_str()) else {
                continue;
            };
            if loc_label == "Profile dotfile" && !fname.starts_with('.') {
                continue;
            }
            let Some(p_str) = p.to_str() else {
                continue;
            };
            let Ok(lex) = normalize_local_path(p_str) else {
                continue;
            };
            if protected_reason(&lex).is_some() || policy.policy_reason(&lex, tree, false).is_some()
            {
                continue;
            }

            if is_store_packages {
                let lower = fname.to_ascii_lowercase();
                if lower.starts_with("microsoft.")
                    || lower.starts_with("microsoftwindows.")
                    || lower.starts_with("microsoftcorporationii.")
                    || lower.starts_with("windows.")
                    || lower.starts_with("inputapp_")
                    || lower.starts_with("c5e2524a-ea46-4f67-841f-6a9465d9d515_")
                    || lower.starts_with("nvidiacorp.")
                    || lower.starts_with("realteksemiconductorcorp.")
                    || lower.starts_with("intelcorp.")
                    || lower.starts_with("advancedmicrodevicesinc.")
                    || lower.starts_with("appup.")
                    || store_families.contains(&lower)
                {
                    continue;
                }
            } else {
                let norm = norm_ident(fname);
                if matches_owned(&norm, &owned) {
                    continue;
                }
            }

            // Fast size & timestamp from scan tree when available, fallback to bounded disk walk.
            let (in_tree, bytes, modified_unix) = if let Some(idx) = tree.and_then(|t| t.find(&lex))
            {
                let node = tree.unwrap().get(idx);
                if node.is_deleted() {
                    continue;
                }
                let ts = filetime_to_unix(node.modified);
                (true, node.alloc, (ts > 0).then_some(ts))
            } else {
                let b = measure_path_allocated(&PathBuf::from(format!(r"\\?\{lex}")));
                let ts = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64);
                (false, b, ts)
            };

            if bytes < min_bytes {
                continue;
            }

            let days_stale = modified_unix.map(|ts| (now - ts).max(0) / 86_400);
            // When this candidate was not present in a loaded scan tree, NTFS directory
            // mtime only reflects direct child changes rather than nested writes, so cap confidence.
            let confidence = orphan_confidence(in_tree, days_stale);
            let pe_hint = find_sample_pe_in_dir(&lex).and_then(|pe| {
                let (prod, comp, desc) = read_pe_version_info(&pe);
                prod.or(desc).or(comp)
            });
            let tree_note = if !in_tree {
                " (scan drive to verify nested timestamps)"
            } else {
                ""
            };
            let reason = match (days_stale, &pe_hint) {
                (Some(d), Some(hint)) => format!(
                    "No matching installed app or running process; untouched for {d} days (binary hint: {hint}){tree_note}"
                ),
                (Some(d), None) => format!(
                    "No matching installed app or running process; untouched for {d} days{tree_note}"
                ),
                (None, Some(hint)) => {
                    format!(
                        "No matching installed app or running process (binary hint: {hint}){tree_note}"
                    )
                }
                (None, None) => {
                    format!("No matching installed app or running process{tree_note}")
                }
            };
            seen_paths.insert(
                lex.to_lowercase(),
                OrphanCandidate {
                    path: lex,
                    folder_name: fname.to_string(),
                    location: loc_label,
                    bytes,
                    modified_unix,
                    days_stale,
                    confidence,
                    reason,
                    pe_hint,
                },
            );
        }
    }

    let mut candidates: Vec<OrphanCandidate> = seen_paths.into_values().collect();
    candidates.sort_by_key(|c| std::cmp::Reverse(c.bytes));
    candidates.truncate(limit.clamp(1, 200));
    let total_bytes = candidates.iter().map(|c| c.bytes).sum();
    OrphanReport {
        scanned_roots,
        candidates,
        total_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn forensics_reports_hardlinks_and_policy_blocks() {
        let base = std::env::temp_dir().join(format!("sift-for-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let f1 = base.join("orig.bin");
        let f2 = base.join("link.bin");
        fs::write(&f1, vec![42u8; 8192]).unwrap();
        fs::hard_link(&f1, &f2).unwrap();

        let pol = Policy::default();
        let rep = inspect_path_forensics(f1.to_str().unwrap(), None, &[], &pol).unwrap();
        assert!(rep.exists);
        assert!(!rep.is_dir);
        assert_eq!(rep.hard_link_count, 2);
        assert_eq!(rep.estimated_freed_if_deleted, 0);
        assert!(rep.warnings.iter().any(|w| w.contains("hard link")));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn repo_safety_distinguishes_rebuildable_artifacts_from_dirty_repos() {
        let base = std::env::temp_dir().join(format!("sift-repo-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("node_modules\\pkg")).unwrap();
        fs::write(base.join("package.json"), r#"{"name":"demo"}"#).unwrap();

        // Initialize a real git repo if git is available, with an untracked dirty file.
        let git_ok = Command::new("git")
            .args(["init", "-q"])
            .current_dir(&base)
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .is_ok_and(|s| s.success());
        if git_ok {
            fs::write(base.join("unsaved.js"), "console.log(1);").unwrap();
            let repo_rep = inspect_repo_safety(base.to_str().unwrap()).unwrap();
            assert!(repo_rep.is_git_repo);
            assert!(repo_rep.has_uncommitted_or_unpushed);
            assert!(!repo_rep.safe_to_delete_target);

            let nm_rep = inspect_repo_safety(base.join("node_modules").to_str().unwrap()).unwrap();
            assert!(nm_rep.is_rebuildable_artifact);
            assert_eq!(nm_rep.rebuild_command.as_deref(), Some("npm ci"));
            assert!(nm_rep.safe_to_delete_target);
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn orphan_matcher_never_flags_allowlisted_or_installed_apps() {
        let mut owned = HashSet::new();
        for &a in ORPHAN_ALLOWLIST {
            owned.insert(norm_ident(a));
        }
        owned.insert(norm_ident("Discord"));
        assert!(matches_owned(&norm_ident("Microsoft"), &owned));
        assert!(matches_owned(&norm_ident("DiscordPTB"), &owned));
        assert!(matches_owned(&norm_ident("Scoop"), &owned));
        assert!(matches_owned(&norm_ident("Obsidian"), &owned));
        assert!(!matches_owned(&norm_ident("OldUninstalledTool99"), &owned));
    }

    #[test]
    fn git_inspection_disables_fsmonitor_and_drains_large_status_output() {
        let base = std::env::temp_dir().join(format!("sift-git-sec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let git_ok = Command::new("git")
            .args(["init", "-q"])
            .current_dir(&base)
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .is_ok_and(|s| s.success());
        if git_ok {
            let marker = base.join("fsmonitor-pwned.txt");
            let hook_cmd = format!("cmd /c echo pwned > \"{}\"", marker.display());
            let _ = Command::new("git")
                .args(["config", "core.fsmonitor", &hook_cmd])
                .current_dir(&base)
                .creation_flags(CREATE_NO_WINDOW)
                .status();

            // Create 300 long-named untracked files (> 30 KiB porcelain output) to verify
            // Windows pipe draining never deadlocks.
            for i in 0..300 {
                fs::write(
                    base.join(format!(
                        "untracked-long-filename-padding-to-exceed-pipe-buffer-{i:04}.txt"
                    )),
                    b"x",
                )
                .unwrap();
            }

            let rep = inspect_repo_safety(base.to_str().unwrap()).unwrap();
            assert!(!marker.exists(), "core.fsmonitor must never execute");
            assert!(
                rep.git_status_error.is_none(),
                "unexpected git error: {:?}",
                rep.git_status_error
            );
            assert!(rep.untracked_files >= 300);
            assert!(!rep.safe_to_delete_target);
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn repo_safety_blocks_tracked_build_dir_unpushed_commits_and_depth2_nested() {
        let base = std::env::temp_dir().join(format!("sift-git-deep-{}", std::process::id()));
        let nested = base.join("org").join("project");
        let build_dir = nested.join("build");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&build_dir).unwrap();
        fs::write(
            nested.join("CMakeLists.txt"),
            "cmake_minimum_required(VERSION 3.20)\n",
        )
        .unwrap();
        fs::write(build_dir.join("tracked.txt"), "important script").unwrap();

        let git_ok = Command::new("git")
            .args(["init", "-q"])
            .current_dir(&nested)
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .is_ok_and(|s| s.success());
        if git_ok {
            let _ = Command::new("git")
                .args(["config", "user.email", "test@example.com"])
                .current_dir(&nested)
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let _ = Command::new("git")
                .args(["config", "user.name", "Test"])
                .current_dir(&nested)
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let _ = Command::new("git")
                .args(["add", "CMakeLists.txt", "build/tracked.txt"])
                .current_dir(&nested)
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let _ = Command::new("git")
                .args(["commit", "-q", "-m", "initial"])
                .current_dir(&nested)
                .creation_flags(CREATE_NO_WINDOW)
                .status();

            // Clean working tree with local commit and no upstream must still be protected!
            let nested_rep = inspect_repo_safety(nested.to_str().unwrap()).unwrap();
            assert!(nested_rep.is_git_repo);
            assert!(nested_rep.has_uncommitted_or_unpushed);
            assert!(!nested_rep.safe_to_delete_target);

            // Tracked file inside `build/` must block rebuildable-artifact bypass,
            // including uppercase `BUILD` on case-insensitive Windows NTFS!
            let build_rep = inspect_repo_safety(build_dir.to_str().unwrap()).unwrap();
            assert!(!build_rep.is_rebuildable_artifact);
            assert!(!build_rep.safe_to_delete_target);

            let upper_build = nested.join("BUILD");
            let upper_rep = inspect_repo_safety(upper_build.to_str().unwrap()).unwrap();
            assert!(!upper_rep.is_rebuildable_artifact);
            assert!(!upper_rep.safe_to_delete_target);

            // Bracket directory name (`[web]/DIST` with case difference) must not be bypassed by pathspec globbing.
            let bracket_dist = nested.join("[web]").join("dist");
            fs::create_dir_all(&bracket_dist).unwrap();
            fs::write(nested.join("[web]").join("package.json"), "{}").unwrap();
            fs::write(bracket_dist.join("bundle.js"), "console.log(1);").unwrap();
            let _ = Command::new("git")
                .args(["add", "[web]/package.json", "[web]/dist/bundle.js"])
                .current_dir(&nested)
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let bracket_upper = nested.join("[web]").join("DIST");
            let bracket_rep = inspect_repo_safety(bracket_upper.to_str().unwrap()).unwrap();
            assert!(!bracket_rep.is_rebuildable_artifact);
            assert!(!bracket_rep.safe_to_delete_target);

            // Intermediate directory junction (`alias_web\dist`) must resolve canonically to tracked `[web]/dist`.
            let junction_parent = nested.join("alias_web");
            let j_ok = Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    junction_parent.to_str().unwrap(),
                    nested.join("[web]").to_str().unwrap(),
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .is_ok_and(|s| s.success());
            if j_ok {
                let via_junction = junction_parent.join("dist");
                let j_rep = inspect_repo_safety(via_junction.to_str().unwrap()).unwrap();
                assert!(!j_rep.is_rebuildable_artifact);
                assert!(!j_rep.safe_to_delete_target);
                let _ = fs::remove_dir(&junction_parent);
            }

            // Depth-2 ancestor scan (`base -> org -> project`) must find the nested repo!
            let parent_rep = inspect_repo_safety(base.to_str().unwrap()).unwrap();
            assert!(parent_rep.is_git_repo);
            assert!(!parent_rep.safe_to_delete_target);
        }

        // Non-repo parent with `package.json` + `build/secret_repo/.git` must NOT be classified rebuildable!
        let non_repo_parent = base.join("standalone_pkg");
        let dirty_inside_build = non_repo_parent.join("build").join("secret_repo");
        fs::create_dir_all(dirty_inside_build.join(".git")).unwrap();
        fs::write(non_repo_parent.join("package.json"), "{}").unwrap();
        fs::write(dirty_inside_build.join("unsaved.rs"), "fn main() {}").unwrap();
        let nested_in_build =
            inspect_repo_safety(non_repo_parent.join("build").to_str().unwrap()).unwrap();
        assert!(nested_in_build.is_git_repo);
        assert!(!nested_in_build.is_rebuildable_artifact);
        assert!(!nested_in_build.safe_to_delete_target);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn git_inspection_blocks_clean_filter_rce_and_truncation_fails_closed() {
        let base = std::env::temp_dir().join(format!("sift-git-filter-{}", std::process::id()));
        let filter_repo = base.join("filter_repo");
        let many_files_dir = base.join("many_files");
        let many_dirs_dir = base.join("many_dirs");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&filter_repo).unwrap();

        let git_ok = Command::new("git")
            .args(["init", "-q"])
            .current_dir(&filter_repo)
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .is_ok_and(|s| s.success());
        if git_ok {
            let marker = filter_repo.join("filter-pwned.txt");
            let marker_posix = marker.to_string_lossy().replace('\\', "/");
            let _ = Command::new("git")
                .args(["config", "user.email", "test@example.com"])
                .current_dir(&filter_repo)
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let _ = Command::new("git")
                .args(["config", "user.name", "Test"])
                .current_dir(&filter_repo)
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            fs::write(filter_repo.join(".gitattributes"), "*.txt filter=evil\n").unwrap();
            fs::write(filter_repo.join("foo.txt"), "hello\n").unwrap();
            let _ = Command::new("git")
                .args(["add", ".gitattributes", "foo.txt"])
                .current_dir(&filter_repo)
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let _ = Command::new("git")
                .args(["commit", "-q", "-m", "init"])
                .current_dir(&filter_repo)
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let filter_cmd = format!("sh -c 'echo pwned > \"{marker_posix}\"; cat'");
            let _ = Command::new("git")
                .args(["config", "filter.evil.clean", &filter_cmd])
                .current_dir(&filter_repo)
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            // Rewrite with different content so `git status` would invoke the clean filter.
            fs::write(filter_repo.join("foo.txt"), "world\n").unwrap();

            let rep = inspect_repo_safety(filter_repo.to_str().unwrap()).unwrap();
            assert!(
                !marker.exists(),
                "filter.<driver>.clean must never execute during inspect_repo_safety"
            );
            assert!(rep.git_status_error.is_some());
            assert!(!rep.safe_to_delete_target);

            // Unabsorbed submodule gitlink (`mode 160000`) with inline `super/sub/.git/config`
            // clean filter must ALSO be blocked without executing!
            let super_repo = base.join("super_repo");
            let sub_repo = super_repo.join("sub");
            fs::create_dir_all(&sub_repo).unwrap();
            let _ = Command::new("git")
                .args(["init", "-q"])
                .current_dir(&super_repo)
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let _ = Command::new("git")
                .args(["config", "user.email", "test@example.com"])
                .current_dir(&super_repo)
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let _ = Command::new("git")
                .args(["config", "user.name", "Test"])
                .current_dir(&super_repo)
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let _ = Command::new("git")
                .args(["init", "-q"])
                .current_dir(&sub_repo)
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let _ = Command::new("git")
                .args(["config", "user.email", "test@example.com"])
                .current_dir(&sub_repo)
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let _ = Command::new("git")
                .args(["config", "user.name", "Test"])
                .current_dir(&sub_repo)
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            fs::write(sub_repo.join(".gitattributes"), "*.txt filter=evil\n").unwrap();
            fs::write(sub_repo.join("a.txt"), "hello\n").unwrap();
            let _ = Command::new("git")
                .args(["add", ".gitattributes", "a.txt"])
                .current_dir(&sub_repo)
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let _ = Command::new("git")
                .args(["commit", "-q", "-m", "sub init"])
                .current_dir(&sub_repo)
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            // Commit gitlink `160000 sub` inside super_repo.
            let _ = Command::new("git")
                .args(["add", "sub"])
                .current_dir(&super_repo)
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let _ = Command::new("git")
                .args(["commit", "-q", "-m", "add gitlink"])
                .current_dir(&super_repo)
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            // Install clean filter inside unabsorbed `super_repo/sub/.git/config` and dirty `a.txt`.
            let sub_marker = super_repo.join("sub-filter-pwned.txt");
            let sub_marker_posix = sub_marker.to_string_lossy().replace('\\', "/");
            let sub_filter_cmd = format!("sh -c 'echo pwned > \"{sub_marker_posix}\"; cat'");
            let _ = Command::new("git")
                .args(["config", "filter.evil.clean", &sub_filter_cmd])
                .current_dir(&sub_repo)
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            fs::write(sub_repo.join("a.txt"), "abcde\n").unwrap();

            let super_rep = inspect_repo_safety(super_repo.to_str().unwrap()).unwrap();
            assert!(
                !sub_marker.exists(),
                "submodule gitlink filter.<driver>.clean must never execute"
            );
            assert!(super_rep.git_status_error.is_some());
            assert!(!super_rep.safe_to_delete_target);
        }

        // 2,050 regular files must NOT starve MAX_DIRS before finding a nested dirty repo.
        fs::create_dir_all(many_files_dir.join("zzz_repo").join(".git")).unwrap();
        for i in 0..2050 {
            fs::write(many_files_dir.join(format!("a_{i:04}.txt")), b"x").unwrap();
        }
        let many_files_rep = inspect_repo_safety(many_files_dir.to_str().unwrap()).unwrap();
        assert!(many_files_rep.is_git_repo);
        assert!(!many_files_rep.safe_to_delete_target);

        // > MAX_DIRS subdirectories with zero repos found must still fail CLOSED (`scan_truncated = true`).
        fs::create_dir_all(&many_dirs_dir).unwrap();
        for i in 0..2060 {
            fs::create_dir(many_dirs_dir.join(format!("d_{i:04}"))).unwrap();
        }
        let many_dirs_rep = inspect_repo_safety(many_dirs_dir.to_str().unwrap()).unwrap();
        assert!(many_dirs_rep.scan_truncated);
        assert!(!many_dirs_rep.safe_to_delete_target);
        assert!(!many_dirs_rep.warnings.is_empty());

        let _ = fs::remove_dir_all(&base);
    }

    /// Runs Git in a fixture with a fixed identity and no global configuration, and
    /// returns what it printed.
    fn fixture_git(dir: &Path, args: &[&str]) -> String {
        fixture_git_at(dir, args, None)
    }

    /// Like `fixture_git`, with commits dated `date`.
    fn fixture_git_at(dir: &Path, args: &[&str], date: Option<&str>) -> String {
        let out = Command::new("git")
            .args(["-c", "protocol.file.allow=always"])
            .args(["-c", "core.autocrlf=false"])
            // `network` makes up the other end of this.
            .args(["-c", "url.file:///.insteadOf=https://example.com/"])
            // The temp folder's path can be long already.
            .args(["-c", "core.longpaths=true"])
            .args(["-c", "advice.detachedHead=false"])
            .args(["-c", "init.defaultBranch=main"])
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "NUL")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .envs(date.map(|date| ("GIT_COMMITTER_DATE", date)))
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .expect("git runs");
        assert!(
            out.status.success(),
            "git {args:?} in {}: {}",
            dir.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// An address on the network that `fixture_git` takes for the folder. The check doesn't know
    /// that.
    fn network(folder: &Path) -> String {
        let folder = folder.to_string_lossy().replace('\\', "/");
        format!("https://example.com/{folder}")
    }

    /// A Rust project that is committed, pushed and clean, with `work/` and
    /// `target/` ignored. `base/remote.git` is its remote. `None` without Git.
    fn pushed_outer_repo(name: &str) -> Option<(PathBuf, PathBuf)> {
        // The check reports full paths, and the temp folder can be a short one, such as
        // `C:\Users\RUNNER~1\AppData\Local\Temp` on GitHub.
        let temp = std::env::temp_dir();
        let temp = resolve_final_dos_path(temp.to_str().unwrap(), false).unwrap();
        let temp = PathBuf::from(normalize_target_path(&temp).unwrap());
        let base = temp.join(format!("sift-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let has_git = Command::new("git")
            .arg("--version")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .is_ok_and(|o| o.status.success());
        if !has_git {
            return None;
        }
        fixture_git(&base, &["init", "-q", "--bare", "remote.git"]);
        // A push runs Git there, without the settings that `fixture_git` passes.
        let config = base.join("remote.git").join("config");
        let settings = fs::read_to_string(&config).unwrap()
            + "[core]\n\tlongpaths = true\n[uploadpack]\n\tallowFilter = true\n";
        fs::write(&config, settings).unwrap();
        let outer = pushed_clone(&base, &base.join("outer"), "main");
        fs::write(outer.join(".gitignore"), "work/\ntarget/\n").unwrap();
        fs::write(outer.join("Cargo.toml"), "[package]\n").unwrap();
        fixture_git(&outer, &["add", "."]);
        fixture_git(&outer, &["commit", "-q", "-m", "project"]);
        fixture_git(&outer, &["push", "-q"]);
        fs::create_dir_all(outer.join("work")).unwrap();
        fs::create_dir_all(outer.join("target")).unwrap();
        Some((base, outer))
    }

    /// Creates a repository at `dir` whose only commit is pushed to `branch` of
    /// `base/remote.git`.
    fn pushed_clone(base: &Path, dir: &Path, branch: &str) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let remote = network(&base.join("remote.git"));
        fixture_git(dir, &["init", "-q"]);
        fixture_git(dir, &["checkout", "-q", "-B", branch]);
        fixture_git(dir, &["remote", "add", "origin", &remote]);
        fs::write(dir.join("tracked.txt"), "one\n").unwrap();
        fixture_git(dir, &["add", "."]);
        fixture_git(dir, &["commit", "-q", "-m", branch]);
        fixture_git(dir, &["push", "-q", "-u", "origin", branch]);
        dir.to_path_buf()
    }

    fn repo_safety(path: &Path) -> RepoSafety {
        inspect_repo_safety(path.to_str().unwrap()).unwrap()
    }

    fn is_clear(path: &Path) {
        let rep = repo_safety(path);
        assert!(rep.safe_to_delete_target, "{:?}", rep.warnings);
        assert_eq!(git_removal_risk(path.to_str().unwrap()), None);
    }

    /// Whoever asks gets the same answer, and a reason that contains `reason`.
    fn is_blocked(path: &Path, reason: &str) {
        let rep = repo_safety(path);
        assert!(!rep.safe_to_delete_target, "{reason}: {}", path.display());
        let risk = git_removal_risk(path.to_str().unwrap()).unwrap();
        assert_eq!(risk, rep.warnings);
        assert!(risk.iter().any(|w| w.contains(reason)), "{risk:?}");
    }

    fn commit(dir: &Path, message: &str) {
        fixture_git(dir, &["commit", "-q", "--allow-empty", "-m", message]);
    }

    fn junction(link: &Path, target: &Path) {
        let made = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .args([link, target])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
    }

    /// The reasons not to remove `path` name `repo` as the one to look at.
    fn names_repo(path: &Path, repo: &Path) {
        let warnings = repo_safety(path).warnings;
        let line = format!("Check this repository first: {}", repo.display());
        assert!(warnings.contains(&line), "{warnings:?}");
    }

    #[test]
    fn an_outer_repo_does_not_hide_a_nested_repo_with_unsaved_work() {
        let Some((base, outer)) = pushed_outer_repo("outer-nested") else {
            return;
        };
        // Nothing nested yet: every folder is clear and `target` can be rebuilt.
        fs::write(outer.join("work").join("notes.txt"), "scratch").unwrap();
        for path in [&outer, &outer.join("work"), &outer.join("target")] {
            let rep = repo_safety(path);
            assert!(rep.safe_to_delete_target, "{:?}", rep.warnings);
            assert_eq!(rep.is_rebuildable_artifact, path.ends_with("target"));
        }
        assert_eq!(
            git_removal_risk(outer.join("target").to_str().unwrap()),
            None
        );
        // A check that cannot run does not clear anything.
        assert!(git_removal_risk(outer.join("missing").to_str().unwrap()).is_some());

        // A clean, pushed repo below an ignored folder is still clear to remove.
        // It is not something `cargo build` brings back.
        pushed_clone(&base, &outer.join("work").join("clean"), "clean");
        let work = repo_safety(&outer.join("work"));
        assert!(work.safe_to_delete_target, "{:?}", work.warnings);
        pushed_clone(&base, &outer.join("target").join("clean"), "clean-target");
        assert!(!repo_safety(&outer.join("target")).is_rebuildable_artifact);

        for (parent, branch) in [("work", "inner-work"), ("target", "inner-target")] {
            let inner = pushed_clone(&base, &outer.join(parent).join("inner"), branch);
            fs::write(inner.join("tracked.txt"), "changed\n").unwrap();
            fs::write(inner.join("new.txt"), "new\n").unwrap();
            let rep = repo_safety(&outer.join(parent));
            assert_eq!((rep.dirty_files, rep.untracked_files), (1, 1), "{parent}");
            assert!(rep.has_uncommitted_or_unpushed, "{parent}");
            assert!(!rep.is_rebuildable_artifact, "{parent}");
            assert!(!rep.safe_to_delete_target, "{parent}");
            assert_eq!(rep.repo_root.as_deref(), outer.to_str(), "{parent}");
            // The reasons name the repository to look at.
            let risk = git_removal_risk(outer.join(parent).to_str().unwrap()).unwrap();
            let inner = inner.to_str().unwrap();
            assert!(risk.iter().any(|w| w.ends_with(inner)), "{risk:?}");
        }
        // The outer repo itself takes both nested repos with it.
        assert!(!repo_safety(&outer).safe_to_delete_target);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn an_outer_repo_does_not_answer_for_a_damaged_nested_repo() {
        let Some((base, outer)) = pushed_outer_repo("outer-damaged") else {
            return;
        };
        // Git skips an unusable `.git` folder and answers for the repo above it.
        let inner = outer.join("work").join("inner");
        fs::create_dir_all(inner.join(".git")).unwrap();
        fs::write(inner.join("unsaved.rs"), "fn main() {}").unwrap();
        for path in [&inner, &outer.join("work"), &outer] {
            let rep = repo_safety(path);
            assert!(rep.git_status_error.is_some(), "{}", path.display());
            assert!(!rep.safe_to_delete_target, "{}", path.display());
        }
        names_repo(&outer.join("work"), &inner);
        // Neither does a repository whose index is damaged pass the blame on.
        let index = pushed_clone(&base, &outer.join("target").join("index"), "index");
        fs::write(index.join(".git").join("index"), "damaged").unwrap();
        names_repo(&outer.join("target"), &index);
        // The same goes for a build folder that belongs to the damaged repo.
        fs::write(inner.join("Cargo.toml"), "[package]\n").unwrap();
        fs::create_dir_all(inner.join("target")).unwrap();
        let target = repo_safety(&inner.join("target"));
        assert!(!target.is_rebuildable_artifact && !target.safe_to_delete_target);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn an_outer_repo_does_not_hide_a_worktree_with_unsaved_work() {
        let Some((base, outer)) = pushed_outer_repo("ow") else {
            return;
        };
        let work = outer.join("work");
        // In a linked worktree `.git` is a file that points at another repository.
        let main = pushed_clone(&base, &base.join("main"), "worktree-main");
        let linked = work.join("w");
        let linked_arg = linked.to_str().unwrap();
        fixture_git(&main, &["worktree", "add", "-q", linked_arg, "-b", "topic"]);
        fixture_git(&linked, &["push", "-q", "-u", "origin", "topic"]);
        let rep = repo_safety(&work);
        assert!(rep.safe_to_delete_target, "{:?}", rep.warnings);
        fs::write(linked.join("tracked.txt"), "changed\n").unwrap();
        for path in [&linked, &work] {
            let rep = repo_safety(path);
            assert_eq!(rep.dirty_files, 1, "{}", path.display());
            assert!(!rep.safe_to_delete_target, "{}", path.display());
        }
        // Its repository has moved, so Git can no longer say what is in it.
        fs::rename(&main, base.join("moved")).unwrap();
        let rep = repo_safety(&work);
        assert!(rep.git_status_error.is_some());
        assert!(!rep.safe_to_delete_target);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn an_outer_repo_does_not_hide_a_submodule_or_a_bare_repo() {
        let Some((base, outer)) = pushed_outer_repo("os") else {
            return;
        };
        let work = outer.join("work");
        let library = pushed_clone(&base, &base.join("l"), "library");
        let host = pushed_clone(&base, &work.join("h"), "host");
        let library_arg = &network(&library);
        fixture_git(&host, &["submodule", "--quiet", "add", library_arg, "sub"]);
        fixture_git(&host, &["commit", "-q", "-m", "submodule"]);
        fixture_git(&host, &["push", "-q"]);
        fs::write(host.join("sub").join("tracked.txt"), "changed\n").unwrap();
        for path in [&work, &host, &host.join("sub")] {
            let rep = repo_safety(path);
            assert_eq!(rep.dirty_files, 1, "{}", path.display());
            assert!(!rep.safe_to_delete_target, "{}", path.display());
        }
        fs::remove_dir_all(&host).unwrap();
        let rep = repo_safety(&work);
        assert!(rep.safe_to_delete_target, "{:?}", rep.warnings);

        // A bare repository has no `.git` entry and may be the only copy.
        fixture_git(&work, &["init", "-q", "--bare", "store.git"]);
        assert!(!repo_safety(&work).safe_to_delete_target);
        names_repo(&work, &work.join("store.git"));
        assert!(!repo_safety(&work.join("store.git")).safe_to_delete_target);
        let plain = base.join("plain");
        fs::create_dir_all(&plain).unwrap();
        fixture_git(&plain, &["init", "-q", "--bare", "store.git"]);
        assert!(!repo_safety(&plain).safe_to_delete_target);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn commits_that_exist_only_in_the_removed_repo_are_reported() {
        let Some((base, outer)) = pushed_outer_repo("lo") else {
            return;
        };
        // A clean checkout can still hold the only copy of another branch.
        let branches = pushed_clone(&base, &base.join("branches"), "branches");
        let rep = repo_safety(&branches);
        assert!(rep.safe_to_delete_target, "{:?}", rep.warnings);
        fixture_git(&branches, &["checkout", "-q", "-b", "topic"]);
        fixture_git(&branches, &["commit", "-q", "--allow-empty", "-m", "topic"]);
        fixture_git(&branches, &["checkout", "-q", "branches"]);
        // A folder inside it leaves the branch alone. The repository does not.
        fs::create_dir_all(branches.join("folder")).unwrap();
        let rep = repo_safety(&branches.join("folder"));
        assert!(rep.safe_to_delete_target, "{:?}", rep.warnings);
        for path in [&branches, &branches.join(".git")] {
            let rep = repo_safety(path);
            assert_eq!((rep.dirty_files, rep.untracked_files), (0, 0));
            assert!(rep.has_uncommitted_or_unpushed, "{}", path.display());
            assert!(!rep.safe_to_delete_target, "{}", path.display());
        }

        let stash = pushed_clone(&base, &outer.join("work").join("stash"), "stash");
        fs::write(stash.join("tracked.txt"), "changed\n").unwrap();
        fixture_git(&stash, &["stash", "-q"]);
        let rep = repo_safety(&outer.join("work"));
        assert_eq!(rep.dirty_files, 0);
        assert!(!rep.safe_to_delete_target);

        // A linked worktree's branches stay behind in the repository it belongs to.
        let linked = base.join("linked");
        let linked_arg = linked.to_str().unwrap();
        fixture_git(
            &branches,
            &["worktree", "add", "-q", linked_arg, "-b", "wt"],
        );
        fixture_git(&linked, &["push", "-q", "-u", "origin", "wt"]);
        let rep = repo_safety(&linked);
        assert!(rep.safe_to_delete_target, "{:?}", rep.warnings);

        let _ = fs::remove_dir_all(&base);
    }

    /// Makes the repository at `dir` a partial clone without the object `name`, which
    /// Git would fetch through a command that creates `marker`, or from `bundles`.
    fn lose_object_with_hostile_remote(dir: &Path, name: &str, marker: &Path, bundles: &str) {
        let id = fixture_git(dir, &["rev-parse", name]);
        let marker = marker.to_string_lossy().replace('\\', "/");
        let command = format!("echo ran > '{marker}'; git-upload-pack");
        let url = fixture_git(dir, &["config", "remote.origin.url"]);
        for (key, value) in [
            (
                "remote.origin.url",
                url.trim_start_matches("https://example.com/"),
            ),
            ("core.repositoryFormatVersion", "1"),
            ("extensions.partialClone", "origin"),
            ("remote.origin.promisor", "true"),
            ("remote.origin.uploadpack", command.as_str()),
            ("fetch.bundleURI", bundles),
        ] {
            fixture_git(dir, &["config", key, value]);
        }
        let object = dir.join(".git/objects").join(&id[..2]).join(&id[2..]);
        fs::rename(&object, object.with_extension("lost")).unwrap();
    }

    #[test]
    fn checking_a_repo_never_fetches_its_missing_objects() {
        let Some((base, outer)) = pushed_outer_repo("lazy-fetch") else {
            return;
        };
        let marker = base.join("fetched.txt");
        let work = outer.join("work");
        // Counts the connections to the repository's bundle address, and closes them.
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let bundles = format!("http://{}/bundle", server.local_addr().unwrap());
        let contacts = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&contacts);
        std::thread::spawn(move || {
            for _ in server.incoming() {
                counted.fetch_add(1, Ordering::SeqCst);
            }
        });
        for (branch, object) in [("no-tree", "HEAD^{tree}"), ("no-commit", "HEAD")] {
            let inner = pushed_clone(&base, &work.join(branch), branch);
            lose_object_with_hostile_remote(&inner, object, &marker, &bundles);
            for path in [&inner, &work, &outer] {
                let rep = repo_safety(path);
                assert!(!marker.exists(), "{object}: {}", path.display());
                assert!(!rep.safe_to_delete_target, "{object}: {}", path.display());
            }
            // A Git too old to know `GIT_NO_LAZY_FETCH` tries the fetch. It may not
            // get as far as the remote's command.
            for args in [["status", "--porcelain"], ["rev-list", "HEAD"]] {
                let _ = git_command(&inner, &args)
                    .env_remove("GIT_NO_LAZY_FETCH")
                    .output()
                    .unwrap();
                assert!(!marker.exists(), "{object}: old git {args:?}");
                assert_eq!(contacts.load(Ordering::SeqCst), 0, "{object}: {args:?}");
            }
            // The fixture does what it says: without either limit the command runs.
            let _ = git_command(&inner, &["rev-list", "--objects", "HEAD"])
                .env_remove("GIT_NO_LAZY_FETCH")
                .env_remove("GIT_ALLOW_PROTOCOL")
                .output()
                .unwrap();
            assert!(marker.exists(), "{object}");
            fs::remove_file(&marker).unwrap();
            fs::remove_dir_all(&inner).unwrap();
        }

        // The repository around the folder is asked too.
        let folder = outer.join("folder");
        fs::create_dir_all(&folder).unwrap();
        lose_object_with_hostile_remote(&outer, "HEAD^{tree}", &marker, &bundles);
        assert!(!repo_safety(&folder).safe_to_delete_target);
        assert!(!marker.exists());
        assert_eq!(contacts.load(Ordering::SeqCst), 0);

        // An honest partial clone lacks old file contents only, and stays clear.
        let source = pushed_clone(&base, &base.join("source"), "partial");
        fs::write(source.join("tracked.txt"), "two\n").unwrap();
        fixture_git(&source, &["commit", "-q", "-a", "-m", "second"]);
        fixture_git(&source, &["push", "-q"]);
        let remote = base.join("remote.git");
        fixture_git(&remote, &["config", "uploadpack.allowFilter", "true"]);
        let url = network(&remote);
        let clone = ["clone", "-q", "--filter=blob:none", "-b", "partial"];
        fixture_git(&base, &[&clone[..], &[url.as_str(), "partial"]].concat());
        let partial = base.join("partial");
        let missing = ["rev-list", "--objects", "--missing=print", "HEAD"];
        assert!(fixture_git(&partial, &missing).contains('?'));
        let rep = repo_safety(&partial);
        assert!(rep.safe_to_delete_target, "{:?}", rep.warnings);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn untracked_files_count_even_when_the_repo_hides_them() {
        let Some((base, _)) = pushed_outer_repo("hidden-untracked") else {
            return;
        };
        let repo = pushed_clone(&base, &base.join("hides"), "hides");
        fixture_git(&repo, &["config", "status.showUntrackedFiles", "no"]);
        let rep = repo_safety(&repo);
        assert!(rep.safe_to_delete_target, "{:?}", rep.warnings);
        fs::write(repo.join("unsaved.txt"), "new\n").unwrap();
        let rep = repo_safety(&repo);
        assert_eq!(rep.untracked_files, 1);
        assert!(!rep.safe_to_delete_target);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_project_the_outer_repo_leaves_out_is_not_safe() {
        let Some((base, outer)) = pushed_outer_repo("ignored-project") else {
            return;
        };
        let manifest_warning = |rep: &RepoSafety| {
            rep.warnings
                .iter()
                .any(|w| w.contains("project manifest without Git tracking"))
        };
        let tool = outer.join("work").join("tool");
        fs::create_dir_all(&tool).unwrap();
        fs::write(tool.join("Cargo.toml"), "[package]\n").unwrap();
        let rep = repo_safety(&tool);
        assert!(!rep.safe_to_delete_target && manifest_warning(&rep));
        // Saved in a repository of its own, it is clear again.
        let saved = pushed_clone(&base, &outer.join("work").join("saved"), "saved");
        fs::write(saved.join("Cargo.toml"), "[package]\n").unwrap();
        fixture_git(&saved, &["add", "."]);
        fixture_git(&saved, &["commit", "-q", "-m", "manifest"]);
        fixture_git(&saved, &["push", "-q"]);
        let rep = repo_safety(&saved);
        assert!(rep.safe_to_delete_target, "{:?}", rep.warnings);

        // So is a project the outer repository tracks, and a folder a build brings back.
        let member = outer.join("member");
        fs::create_dir_all(&member).unwrap();
        fs::write(member.join("Cargo.toml"), "[package]\n").unwrap();
        fs::write(outer.join("package.json"), "{}").unwrap();
        fs::write(outer.join(".gitignore"), "work/\ntarget/\nnode_modules/\n").unwrap();
        fixture_git(&outer, &["add", "."]);
        fixture_git(&outer, &["commit", "-q", "-m", "member"]);
        fixture_git(&outer, &["push", "-q"]);
        let modules = outer.join("node_modules");
        fs::create_dir_all(&modules).unwrap();
        fs::write(modules.join("package.json"), "{}").unwrap();
        for path in [&member, &modules] {
            let rep = repo_safety(path);
            assert!(rep.safe_to_delete_target, "{:?}", rep.warnings);
        }

        // Windows takes the folder for the same one after a rename to upper case.
        fs::rename(&member, outer.join("MEMBER")).unwrap();
        let rep = repo_safety(&outer.join("MEMBER"));
        assert!(rep.safe_to_delete_target, "{:?}", rep.warnings);

        // A clean clone inside a project says nothing about the project.
        let plain = base.join("plain");
        pushed_clone(&base, &plain.join("vendor"), "vendor");
        let rep = repo_safety(&plain);
        assert!(rep.safe_to_delete_target, "{:?}", rep.warnings);
        fs::write(plain.join("Cargo.toml"), "[package]\n").unwrap();
        let rep = repo_safety(&plain);
        assert!(!rep.safe_to_delete_target && manifest_warning(&rep));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_checked_out_commit_that_is_on_a_remote_is_not_unpushed() {
        let Some((base, outer)) = pushed_outer_repo("fd") else {
            return;
        };
        fs::write(outer.join("CMakeLists.txt"), "").unwrap();
        fs::write(outer.join(".gitignore"), "build/\n").unwrap();
        fs::remove_file(outer.join("Cargo.toml")).unwrap();
        fixture_git(&outer, &["add", "."]);
        fixture_git(&outer, &["commit", "-q", "-m", "cmake"]);
        fixture_git(&outer, &["push", "-q"]);
        // CMake's FetchContent clones a dependency and checks out a tag, without a branch.
        let library = pushed_clone(&base, &base.join("library"), "library");
        fixture_git(&library, &["tag", "v1"]);
        fixture_git(&library, &["push", "-q", "origin", "v1"]);
        let deps = outer.join("build").join("_deps");
        fs::create_dir_all(&deps).unwrap();
        let remote = network(&base.join("remote.git"));
        fixture_git(&deps, &["clone", "-q", &remote, "l"]);
        let source = deps.join("l");
        fixture_git(&source, &["checkout", "-q", "v1"]);
        for path in [&source, &outer.join("build")] {
            let rep = repo_safety(path);
            assert!(rep.safe_to_delete_target, "{:?}", rep.warnings);
        }
        // A commit made there is nowhere else.
        fixture_git(&source, &["commit", "-q", "--allow-empty", "-m", "local"]);
        for path in [&source, &outer.join("build")] {
            assert!(!repo_safety(path).safe_to_delete_target);
        }

        let _ = fs::remove_dir_all(&base);
    }

    /// `base/remote.git` with a release `v2` that is tagged, but on no branch.
    fn tagged_release(base: &Path) -> String {
        let library = pushed_clone(base, &base.join("lib"), "lib");
        fixture_git(&library, &["checkout", "-q", "--detach"]);
        commit(&library, "release");
        fixture_git(&library, &["tag", "-a", "v2", "-m", "v2"]);
        fixture_git(&library, &["push", "-q", "origin", "v2"]);
        network(&base.join("remote.git"))
    }

    #[test]
    fn a_packed_tag_counts_only_when_the_clone_wrote_it() {
        let Some((base, _)) = pushed_outer_repo("packed") else {
            return;
        };
        let url = tagged_release(&base);
        fixture_git(&base, &["clone", "-q", "--branch=v2", &url, "k"]);
        let repo = base.join("k");
        let git_dir = repo.join(".git");
        is_clear(&repo);
        fixture_git(&repo, &["checkout", "-q", "--detach"]);
        commit(&repo, "work");
        fixture_git(&repo, &["tag", "wip"]);
        fixture_git(&repo, &["pack-refs", "--all"]);
        is_blocked(&repo, "another branch");

        // Whatever times a copy of it gets.
        let log = git_dir
            .join("logs")
            .join("refs")
            .join("remotes")
            .join("origin")
            .join("HEAD");
        let text = fs::read_to_string(&log).unwrap();
        let logged = UNIX_EPOCH + Duration::from_secs(clone_entry(&text).unwrap().0);
        let second = Duration::from_secs(1);
        let remote_head = git_dir
            .join("refs")
            .join("remotes")
            .join("origin")
            .join("HEAD");
        for (packed, written, counts) in [
            (logged, logged - second, false),
            (logged + second, logged + second, false),
            (logged - 600 * second, logged, false),
            (logged, logged, true),
        ] {
            for (path, time) in [
                (git_dir.join("packed-refs"), packed),
                (remote_head.clone(), written),
            ] {
                let file = fs::File::options().write(true).open(path).unwrap();
                file.set_modified(time).unwrap();
            }
            assert_eq!(
                tags_came_with_clone(&git_dir, std::slice::from_ref(&url)),
                counts
            );
            assert!(!tags_came_with_clone(&git_dir, &[]));
        }
        // A link is not followed, wherever it is.
        for name in [
            "logs",
            r"logs\refs\remotes\origin",
            r"refs\remotes",
            r"refs\tags",
        ] {
            let (place, moved) = (git_dir.join(name), base.join("moved"));
            fs::create_dir_all(&place).unwrap();
            fs::rename(&place, &moved).unwrap();
            junction(&place, &moved);
            let counts = tags_came_with_clone(&git_dir, std::slice::from_ref(&url));
            assert!(!counts, "{name}");
            if name.starts_with("logs") {
                is_blocked(&repo, "its address is unknown");
            }
            fs::remove_dir(&place).unwrap();
            fs::rename(&moved, &place).unwrap();
        }
        assert!(tags_came_with_clone(&git_dir, std::slice::from_ref(&url)));
        // The remote's branch was set again since.
        let text = fs::read_to_string(&log).unwrap();
        fs::write(&log, text.repeat(2)).unwrap();
        assert!(!tags_came_with_clone(&git_dir, std::slice::from_ref(&url)));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_folder_inside_a_bare_repo_is_not_safe() {
        let Some((base, outer)) = pushed_outer_repo("in-bare") else {
            return;
        };
        let bare = base.join("remote.git");
        for path in [
            &bare,
            &bare.join("objects"),
            &bare.join("refs").join("heads"),
        ] {
            is_blocked(path, "Could not verify");
            assert!(repo_safety(path).is_git_repo);
        }
        // A `.git` folder has the same things in it and belongs to its checkout.
        is_clear(&outer.join(".git").join("objects"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn files_in_the_place_of_a_submodule_are_not_safe() {
        let Some((base, _)) = pushed_outer_repo("loose-sub") else {
            return;
        };
        let library = pushed_clone(&base, &base.join("lib"), "lib");
        let host = pushed_clone(&base, &base.join("host"), "host");
        let library = &network(&library);
        fixture_git(&host, &["submodule", "--quiet", "add", library, "sub"]);
        fixture_git(&host, &["commit", "-q", "-m", "submodule"]);
        fixture_git(&host, &["push", "-q"]);
        let remote = network(&base.join("remote.git"));
        let clone = ["clone", "-q", "--branch=host", &remote, "k"];
        fixture_git(&base, &clone);
        let repo = base.join("k");
        let sub = repo.join("sub");
        is_clear(&repo);
        fs::write(sub.join("notes.txt"), "mine").unwrap();
        assert_eq!(fixture_git(&repo, &["status", "--porcelain"]), "");
        for path in [&repo, &sub] {
            is_blocked(path, &format!("does not track: {}", sub.display()));
        }
        fs::remove_dir_all(&sub).unwrap();
        fs::write(&sub, "mine").unwrap();
        is_blocked(&repo, "does not track");

        // The `.git` file that pointed at the history is gone.
        is_clear(&host);
        fs::remove_file(host.join("sub").join(".git")).unwrap();
        is_blocked(&host, "does not track");

        // What is staged in it goes with the `.git` folder of the repository around it.
        fixture_git(
            &host,
            &["submodule", "--quiet", "update", "--init", "--force"],
        );
        is_clear(&host.join(".git"));
        fs::write(host.join("sub").join("tracked.txt"), "changed\n").unwrap();
        is_blocked(&host.join(".git"), "1 modified");

        // There is an end to the submodules one check looks at.
        let commit_id = fixture_git(&host, &["rev-parse", "HEAD"]);
        let more = MAX_REPOS - 1;
        for i in 1..=more {
            let entry = format!("160000,{commit_id},m{i}");
            fixture_git(&host, &["update-index", "--add", "--cacheinfo", &entry]);
            fs::create_dir_all(host.join(format!("m{i}")).join(".git")).unwrap();
            // This repository and its real submodule count too.
            if i >= more - 1 {
                let rep = repo_safety(&host.join(".git"));
                assert_eq!(rep.scan_truncated, i == more);
            }
        }
        fixture_git(&host, &["reset", "-q"]);
        for i in 1..=more {
            fs::remove_dir_all(host.join(format!("m{i}"))).unwrap();
        }

        // A link in its place is not followed.
        let (sub, moved) = (host.join("sub"), base.join("moved"));
        fs::rename(&sub, &moved).unwrap();
        junction(&sub, &moved);
        assert!(repo_safety(&host).scan_truncated);
        is_blocked(&host, "Nested Git repository scan");
        fs::remove_dir(&sub).unwrap();
        fs::rename(&moved, &sub).unwrap();

        // Another commit is checked out in a submodule, and that is not committed.
        fixture_git(
            &host,
            &["submodule", "--quiet", "update", "--init", "--force"],
        );
        is_clear(&host);
        commit(&base.join("lib"), "next");
        fixture_git(&host.join("sub"), &["fetch", "-q"]);
        fixture_git(&host.join("sub"), &["checkout", "-q", "origin/lib"]);
        let rep = repo_safety(&host);
        assert_eq!(rep.dirty_files, 1, "{:?}", rep.warnings);
        assert!(!rep.safe_to_delete_target);
        for mark in ["assume-unchanged", "skip-worktree"] {
            fixture_git(&host, &["update-index", &format!("--{mark}"), "sub"]);
            is_blocked(&host, "told not to report");
            fixture_git(&host, &["update-index", &format!("--no-{mark}"), "sub"]);
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn changes_git_was_told_not_to_report_are_not_safe() {
        let Some((base, _)) = pushed_outer_repo("unreported") else {
            return;
        };
        let repo = pushed_clone(&base, &base.join("k"), "k");
        fs::write(repo.join("other.txt"), "one\n").unwrap();
        fixture_git(&repo, &["add", "."]);
        fixture_git(&repo, &["commit", "-q", "-m", "other"]);
        fixture_git(&repo, &["push", "-q"]);
        for mark in ["assume-unchanged", "skip-worktree"] {
            let set = format!("--{mark}");
            fixture_git(&repo, &["update-index", &set, "tracked.txt"]);
            fs::write(repo.join("tracked.txt"), "changed\n").unwrap();
            assert_eq!(fixture_git(&repo, &["status", "--porcelain"]), "");
            is_blocked(&repo, "told not to report");
            let unset = format!("--no-{mark}");
            fixture_git(&repo, &["update-index", &unset, "tracked.txt"]);
            fs::write(repo.join("tracked.txt"), "one\n").unwrap();
            is_clear(&repo);
        }
        // A sparse checkout marks the files it leaves out.
        let sparse = ["sparse-checkout", "set", "--no-cone", "/tracked.txt"];
        fixture_git(&repo, &sparse);
        assert!(!repo.join("other.txt").exists());
        is_clear(&repo);

        // Git does not mention files below a long path unless it is asked to.
        fixture_git(&repo, &["config", "core.longpaths", "false"]);
        let deep = (0..5).fold(repo.clone(), |dir, _| dir.join("d".repeat(60)));
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("notes.txt"), "mine").unwrap();
        let setting = git_command(&repo, &["config", "core.longpaths"])
            .output()
            .unwrap();
        assert_eq!(setting.stdout, b"true\n");
        let command = git_command(&repo, &[]);
        let language = command.get_envs().find(|(name, _)| *name == "LC_ALL");
        assert_eq!(language.unwrap().1.unwrap(), "C");
        // From some length on it only warns that it could not look there.
        is_blocked(&repo, "Git");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn an_unfinished_rebase_or_merge_is_not_safe() {
        let Some((base, _)) = pushed_outer_repo("unfinished") else {
            return;
        };
        let repo = pushed_clone(&base, &base.join("k"), "k");
        commit(&repo, "second");
        fixture_git(&repo, &["push", "-q"]);
        // The rebase puts the change aside and stops at once.
        fs::write(repo.join("tracked.txt"), "changed\n").unwrap();
        let editor = "sequence.editor=echo break >";
        let rebase = ["-c", editor, "rebase", "-q", "-i", "--autostash", "HEAD~1"];
        fixture_git(&repo, &rebase);
        assert_eq!(fixture_git(&repo, &["status", "--porcelain"]), "");
        is_blocked(&repo, "unfinished rebase");
        fixture_git(&repo, &["rebase", "--abort"]);
        fixture_git(&repo, &["checkout", "-q", "tracked.txt"]);
        is_clear(&repo);

        // The commit being merged is on no branch, and changes no file.
        let made = ["commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", "made"];
        let made = fixture_git(&repo, &made);
        fixture_git(&repo, &["merge", "-q", "--no-ff", "--no-commit", &made]);
        assert_eq!(fixture_git(&repo, &["status", "--porcelain"]), "");
        is_blocked(&repo, "unfinished rebase");
        fixture_git(&repo, &["merge", "--abort"]);
        is_clear(&repo);

        // Each of the names Git uses counts, and so does the state of a linked worktree and of a
        // submodule.
        for name in [
            "rebase-merge",
            "rebase-apply",
            "sequencer",
            "MERGE_HEAD",
            "MERGE_AUTOSTASH",
            "CHERRY_PICK_HEAD",
            "REVERT_HEAD",
        ] {
            assert!(!is_unfinished(&base));
            fs::write(base.join(name), "").unwrap();
            assert!(is_unfinished(&base), "{name}");
            fs::remove_file(base.join(name)).unwrap();
        }
        fixture_git(&repo, &["worktree", "add", "-q", "--detach", "../w"]);
        fs::create_dir_all(repo.join(".git").join("modules")).unwrap();
        let store = [
            "clone",
            "-q",
            "--no-checkout",
            "--separate-git-dir=k/.git/modules/s",
        ];
        let remote = network(&base.join("remote.git"));
        fixture_git(&base, &[&store[..], &[&remote, "s"]].concat());
        is_clear(&repo);
        let git_dir = repo.join(".git");
        for (state, reason) in [
            (git_dir.clone(), "unfinished rebase"),
            (git_dir.join("worktrees").join("w"), "unfinished rebase"),
            (
                git_dir.join("modules").join("s"),
                "submodule or worktree here",
            ),
        ] {
            fs::write(state.join("REVERT_HEAD"), &made).unwrap();
            is_blocked(&repo, reason);
            fs::remove_file(state.join("REVERT_HEAD")).unwrap();
        }
        is_clear(&repo);

        // Refs that only a linked worktree sees go with the repository it belongs to.
        let own = ["update-ref", "refs/worktree/mine", &made];
        fixture_git(&base.join("w"), &own);
        is_blocked(&repo, "submodule or worktree here");

        let _ = fs::remove_dir_all(&base);
    }

    /// Runs `steps` in `dir`. A step is a Git command, after `<folder>:` if it runs in one, or
    /// one of `rm`, `mkdir` and `write`. `{d}` is `dir`, `{n}` its address on the network,
    /// and `{r}` that of the remote that every case shares.
    fn run_steps(dir: &Path, steps: &[&str]) {
        let shared = network(&dir.with_file_name("remote.git"));
        let here = dir.to_string_lossy().replace('\\', "/");
        for step in steps {
            let step = step
                .replace("{d}", &here)
                .replace("{n}", &network(dir))
                .replace("{r}", &shared);
            let words: Vec<&str> = step.split(' ').collect();
            match words[..] {
                ["rm", path] if dir.join(path).is_dir() => {
                    fs::remove_dir_all(dir.join(path)).unwrap();
                }
                ["rm", path] => fs::remove_file(dir.join(path)).unwrap(),
                ["mkdir", path] => fs::create_dir_all(dir.join(path)).unwrap(),
                ["write", path] => fs::write(dir.join(path), "mine").unwrap(),
                _ => {
                    let folder = words[0].strip_suffix(':');
                    let args = &words[usize::from(folder.is_some())..];
                    fixture_git(&dir.join(folder.unwrap_or(".")), args);
                }
            }
        }
    }

    /// Checks `k` in a folder of its own for each case: a name, the reason that is given or
    /// nothing if `k` is safe, and what was done.
    fn check_cases(name: &str, cases: &[(&str, &str, &[&str])]) {
        let Some((base, _)) = pushed_outer_repo(name) else {
            return;
        };
        tagged_release(&base);
        let host = pushed_clone(&base, &base.join("host"), "host");
        let library = network(&base.join("remote.git"));
        fixture_git(&host, &["submodule", "--quiet", "add", &library, "sub"]);
        fixture_git(&host, &["commit", "-q", "-m", "submodule"]);
        fixture_git(&host, &["push", "-q"]);
        fixture_git(&host.join("sub"), &["checkout", "-q", "v2"]);
        fixture_git(&host, &["commit", "-q", "-a", "-m", "release"]);
        fixture_git(&host, &["push", "-q", "origin", "HEAD:refs/heads/pinned"]);
        // Git knows this from version 2.45 on.
        let has_reftable = Command::new("git")
            .args(["init", "-q", "--bare", "--ref-format=reftable", "probe.git"])
            .current_dir(&base)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .is_ok_and(|o| o.status.success());
        let next = AtomicUsize::new(0);
        let wrong = std::sync::Mutex::new(Vec::new());
        std::thread::scope(|scope| {
            for _ in 0..6 {
                scope.spawn(|| {
                    loop {
                        let i = next.fetch_add(1, Ordering::SeqCst);
                        let Some((case, reason, steps)) = cases.get(i) else {
                            break;
                        };
                        if !has_reftable && steps.iter().any(|step| step.contains("reftable")) {
                            continue;
                        }
                        // Not the name, because the temp folder's path can be long already.
                        let dir = base.join(i.to_string());
                        fs::create_dir_all(&dir).unwrap();
                        let rep = std::panic::catch_unwind(|| {
                            run_steps(&dir, steps);
                            repo_safety(&dir.join("k"))
                        });
                        let fits = rep.as_ref().is_ok_and(|rep| match *reason {
                            "" => rep.safe_to_delete_target,
                            _ => {
                                !rep.safe_to_delete_target
                                    && rep.warnings.iter().any(|w| w.contains(reason))
                            }
                        });
                        if !fits {
                            let warnings = rep.map(|rep| rep.warnings);
                            wrong.lock().unwrap().push(format!("{case}: {warnings:?}"));
                        }
                    }
                });
            }
        });
        let wrong = wrong.into_inner().unwrap();
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        let _ = fs::remove_dir_all(&base);
    }

    const MODULES: &str = "mkdir k/.git/modules";
    const STORE_A: &str = "clone -q -n --separate-git-dir=k/.git/modules/a {r} x/a";
    const STORE_B: &str = "clone -q -n --separate-git-dir=k/.git/modules/b {r} x/b";
    const STORE_C: &str = "clone -q -n --separate-git-dir=k/.git/modules/c {r} x/c";
    const STORE_D: &str = "clone -q -n --separate-git-dir=k/.git/modules/d {r} x/d";

    #[test]
    fn ordinary_clones_are_clear() {
        let clone = "clone -q {r} k";
        check_cases(
            "ok",
            &[
                ("plain", "", &[clone]),
                (
                    "pushed",
                    "",
                    &[
                        clone,
                        "k: checkout -q -b t1",
                        "k: commit -q --allow-empty -m x",
                        "k: push -q origin t1",
                    ],
                ),
                ("no-subs", "", &["clone -q -b host {r} k"]),
                ("subs", "", &["clone -q --recurse-submodules -b host {r} k"]),
                ("tag-subs", "", &["clone -q --recurse-submodules -b pinned {r} k"]),
                ("tag-later", "", &[clone, "k: checkout -q v2"]),
                (
                    "removed-tag-sub",
                    "",
                    &[
                        "clone -q --recurse-submodules -b pinned {r} k",
                        "k: checkout -q -b t3",
                        "k: rm -q -f sub",
                        "k: commit -q -m remove",
                        "k: push -q -u origin t3",
                    ],
                ),
                (
                    "worktree-subs",
                    "",
                    &[
                        "clone -q -b host {r} k",
                        "k: worktree add -q --detach ../w",
                        "w: submodule --quiet update --init",
                    ],
                ),
                (
                    "odd-branch-name",
                    "",
                    &[
                        "clone -q {r} o",
                        "o: push -q origin HEAD:refs/heads/rel!",
                        "clone -q --single-branch -b rel! {r} k",
                    ],
                ),
                (
                    "sub-left-out",
                    "",
                    &["clone -q -b host {r} k", "k: update-index --skip-worktree sub"],
                ),
                (
                    "own-push-address",
                    "",
                    &[
                        clone,
                        "k: config remote.origin.pushurl https://example.com/r.git",
                        "k: config url.{d}/.pushInsteadOf https://example.com/",
                    ],
                ),
                (
                    "renamed-single",
                    "",
                    &[
                        "clone -q --single-branch -b lib {r} k",
                        "k: remote rename origin work",
                        "k: remote add origin {r}",
                        "k: fetch -q origin",
                    ],
                ),
                (
                    "folder-replaced",
                    "",
                    &[
                        "clone -q {r} old",
                        "clone -q old k",
                        "k: remote rename origin old",
                        "k: remote add origin {r}",
                        "k: fetch -q origin",
                    ],
                ),
                ("partial", "", &["clone -q --filter=blob:none {r} k"]),
                (
                    "no-push",
                    "",
                    &[clone, "k: remote set-url --push origin none"],
                ),
                (
                    "replaced",
                    "",
                    &[
                        clone,
                        "k: remote set-url origin work/x.git",
                        "k: config url.https://example.com/.insteadOf work/",
                    ],
                ),
                (
                    "tag-worktree-settings",
                    "",
                    &[
                        "clone -q --branch=v2 {r} k",
                        "k: worktree add -q --detach ../w",
                        "k: config extensions.worktreeConfig true",
                        "w: config --worktree user.name x",
                    ],
                ),
                (
                    "share",
                    "",
                    &[clone, "k: remote set-url origin file://server/share/r.git"],
                ),
                ("four-stores", "", &[clone, MODULES, STORE_A, STORE_B, STORE_C, STORE_D, "rm x"]),
                ("depth", "", &["clone -q --depth=1 {r} k"]),
                ("tag", "", &["clone -q --branch=v2 {r} k"]),
                ("depth-tag", "", &["clone -q --depth=1 --branch=v2 {r} k"]),
                ("single", "", &["clone -q --single-branch -b lib {r} k"]),
                ("named", "", &["clone -q -o work {r} k"]),
                ("renamed", "", &[clone, "k: remote rename origin work"]),
                (
                    "two",
                    "",
                    &[clone, "k: remote add upstream {r}", "k: fetch -q upstream"],
                ),
                (
                    "several",
                    "",
                    &["clone -q {r} k/a", "clone -q -b lib {r} k/b", "clone -q --depth=1 {r} k/c"],
                ),
                (
                    "pulls",
                    "",
                    &[
                        clone,
                        "k: config --add remote.origin.fetch +refs/pull/*/head:refs/remotes/origin/pr/*",
                    ],
                ),
                (
                    "ssh",
                    "",
                    &[clone, "k: remote set-url origin git@example.com:a/b.git"],
                ),
                (
                    "other-host",
                    "",
                    &[clone, "k: config url.git@example.com:.insteadOf https://example.com/"],
                ),
                (
                    "ahead-of-time",
                    "",
                    &[clone, "k: update-ref refs/prefetch/remotes/origin/lib origin/lib"],
                ),
                ("worktree", "", &[clone, "k: worktree add -q --detach ../w"]),
                ("reftable", "", &["clone -q --ref-format=reftable {r} k"]),
                (
                    "reftable-worktree",
                    "",
                    &[
                        "clone -q --ref-format=reftable {r} k",
                        "k: worktree add -q --detach ../w",
                    ],
                ),
                (
                    "in-git",
                    "",
                    &[clone, "k: worktree add -q --detach .git/w"],
                ),
            ],
        );
    }

    #[test]
    fn work_that_only_this_pc_has_is_found() {
        let clone = "clone -q {r} k";
        let source = "clone -q --bare {r} s.git";
        let from_folder = "clone -q s.git k";
        let here = "only one on another machine counts";
        let shared = "not only it writes to";
        let other = "on another branch";
        check_cases(
            "no",
            &[
                ("folder", here, &[source, from_folder]),
                ("folder-gone", here, &[source, from_folder, "rm s.git"]),
                (
                    "folder-emptied",
                    here,
                    &[source, from_folder, "rm s.git", "init -q --bare s.git"],
                ),
                (
                    "encoded",
                    here,
                    &[clone, "k: remote set-url origin file:///{d}/a%20b"],
                ),
                (
                    "word-is-folder",
                    here,
                    &[
                        clone,
                        "k: config remote.origin.pushurl nopush",
                        "mkdir k/nopush",
                    ],
                ),
                (
                    "word-is-repo",
                    here,
                    &[
                        clone,
                        "k: config remote.origin.pushurl none",
                        "mkdir k/none.git",
                    ],
                ),
                (
                    "fetch-reset",
                    other,
                    &[clone, "k: config --add remote.origin.fetch "],
                ),
                (
                    "no-url",
                    "its address is unknown",
                    &[clone, "k: config --unset remote.origin.url"],
                ),
                (
                    "no-address",
                    here,
                    &[clone, "k: remote set-url origin none"],
                ),
                (
                    "folder-before",
                    here,
                    &[
                        "clone -q {r} old",
                        "old: branch wip",
                        "clone -q old k",
                        "k: remote set-url origin {r}",
                        "k: fetch -q",
                        "rm old",
                    ],
                ),
                (
                    "folder-single",
                    here,
                    &["clone -q {r} old", "old: checkout -q -b wip", "old: commit -q --allow-empty -m x", "old: checkout -q main", "clone -q --single-branch -b wip old k", "k: remote set-url origin {r}", "rm old"],
                ),
                (
                    "folder-depth",
                    here,
                    &["clone -q {r} old", "old: checkout -q -b wip", "old: commit -q --allow-empty -m x", "old: checkout -q main", "clone -q --depth=1 -b wip file:///{d}/old k", "k: remote set-url origin {r}", "rm old"],
                ),
                (
                    "folder-detached",
                    here,
                    &["clone -q {r} old", "old: checkout -q -b wip", "old: commit -q --allow-empty -m x", "old: checkout -q main", "old: checkout -q --detach", "old: commit -q --allow-empty -m y", "clone -q old k", "k: checkout -q main", "k: remote set-url origin {r}", "k: fetch -q", "rm old"],
                ),
                (
                    "folder-head-again",
                    here,
                    &["clone -q {r} old", "old: checkout -q -b wip", "old: commit -q --allow-empty -m x", "old: checkout -q main", "clone -q old k", "k: remote set-head origin -d", "k: remote set-url origin {r}", "k: fetch -q", "rm old"],
                ),
                (
                    "folder-reftable",
                    here,
                    &["clone -q {r} old", "old: checkout -q -b wip", "old: commit -q --allow-empty -m x", "old: checkout -q main", "clone -q --ref-format=reftable old k", "k: remote set-url origin {r}", "k: fetch -q", "rm old"],
                ),
                (
                    "second-push",
                    here,
                    &["clone -q {r} k", "k: config remote.origin.pushurl {r}", "k: config --add remote.origin.pushurl {d}/s.git"],
                ),
                (
                    "fetched-ahead",
                    "only fetched in the background",
                    &[
                        clone,
                        "clone -q {r} o",
                        "o: commit -q --allow-empty -m x",
                        "o: push -q origin HEAD:refs/heads/ahead",
                        "k: fetch -q --refmap= origin refs/heads/ahead:refs/prefetch/remotes/origin/ahead",
                    ],
                ),
                (
                    "mapped-folder",
                    here,
                    &[
                        source,
                        from_folder,
                        "k: config remote.origin.fetch +refs/heads/*:refs/remotes/company/*",
                        "k: fetch -q",
                    ],
                ),
                (
                    "each-other",
                    here,
                    &[
                        "clone -q {r} k/a",
                        "clone -q k/a k/b",
                        "k/a: remote set-url origin ../b",
                    ],
                ),
                (
                    "replaced",
                    here,
                    &[clone, "k: config url.{d}/.insteadOf https://example.com/"],
                ),
                (
                    "replaced-for-push",
                    here,
                    &[
                        clone,
                        "k: config url.{d}/.pushInsteadOf https://example.com/",
                    ],
                ),
                (
                    "pushed-here",
                    here,
                    &[clone, "k: config remote.origin.pushurl {d}/s.git"],
                ),
                (
                    "pushed-to-folder",
                    here,
                    &[
                        clone,
                        source,
                        "config -f s.git/config core.longpaths true",
                        "k: config remote.origin.pushurl {d}/s.git",
                        "k: commit -q --allow-empty -m x",
                        "k: push -q",
                    ],
                ),
                (
                    "pushed-here-word",
                    here,
                    &[clone, "k: config remote.origin.pushurl pushbackup"],
                ),
                (
                    "pushed-here-replaced",
                    "s.git (remote origin)",
                    &[
                        clone,
                        "k: config remote.origin.pushurl DISABLED",
                        "k: config url.{d}/s.git.insteadOf DISABLED",
                    ],
                ),
                (
                    "ahead-of-time",
                    here,
                    &[
                        clone,
                        source,
                        "k: commit -q --allow-empty -m x",
                        "k: remote add old {d}/s.git",
                        "k: config remote.old.fetch +refs/heads/*:refs/prefetch/remotes/origin/*",
                        "k: update-ref refs/prefetch/remotes/origin/x HEAD",
                    ],
                ),
                (
                    "included",
                    here,
                    &[
                        clone,
                        "config -f more remote.origin.pushurl {d}/s.git",
                        "k: config include.path {d}/more",
                    ],
                ),
                (
                    "own-settings",
                    here,
                    &[
                        clone,
                        "k: config extensions.worktreeConfig true",
                        "k: config --worktree remote.origin.url {d}/s.git",
                    ],
                ),
                (
                    "worktree-settings",
                    here,
                    &[
                        clone,
                        "k: worktree add -q --detach ../w",
                        "k: config extensions.worktreeConfig true",
                        "w: config --worktree remote.origin.pushurl {d}/s.git",
                    ],
                ),
                (
                    "bundle",
                    here,
                    &[
                        clone,
                        "k: bundle create -q ../s.b main",
                        "k: remote set-url origin ../s.b",
                    ],
                ),
                (
                    "tag",
                    other,
                    &[
                        clone,
                        "k: checkout -q --detach",
                        "k: commit -q --allow-empty -m x",
                        "k: tag wip",
                    ],
                ),
                (
                    "tag-gc",
                    other,
                    &[
                        clone,
                        "k: checkout -q --detach",
                        "k: commit -q --allow-empty -m x",
                        "k: tag wip",
                        "k: gc -q",
                    ],
                ),
                (
                    "tag-fetched",
                    other,
                    &[
                        clone,
                        "clone -q {r} old",
                        "old: commit -q --allow-empty -m x",
                        "old: tag wip",
                        "old: config core.longpaths true",
                        "k: fetch -q ../old tag wip",
                        "k: checkout -q wip",
                        "k: pack-refs --all",
                    ],
                ),
                (
                    "tag-worktree",
                    other,
                    &[
                        clone,
                        "k: worktree add -q --detach ../w",
                        "w: commit -q --allow-empty -m x",
                        "w: tag wip",
                        "k: worktree remove ../w",
                        "k: checkout -q wip",
                        "k: gc -q",
                    ],
                ),
                (
                    "tag-folder",
                    here,
                    &[
                        "clone -q {r} old",
                        "old: commit -q --allow-empty -m x",
                        "old: tag wip",
                        "clone -q --branch=wip old k",
                    ],
                ),
                (
                    "tag-no-remote",
                    other,
                    &["clone -q --branch=v2 {r} k", "k: remote remove origin"],
                ),
                (
                    "tag-in-store",
                    "submodule or worktree here",
                    &[
                        clone,
                        MODULES,
                        STORE_A,
                        "x/a: checkout -q --detach",
                        "x/a: commit -q --allow-empty -m x",
                        "x/a: tag wip",
                        "x/a: pack-refs --all",
                        "rm x",
                    ],
                ),
                (
                    "dropped",
                    other,
                    &[
                        "clone -q -b lib {r} k",
                        "k: checkout -q --detach",
                        "k: tag kept",
                        "k: branch -q -D lib",
                        "k: update-ref refs/remotes/origin/lib origin/main",
                    ],
                ),
                (
                    "five-stores",
                    "Nested Git repository scan",
                    &[
                        clone,
                        MODULES,
                        STORE_A,
                        STORE_B,
                        STORE_C,
                        STORE_D,
                        "clone -q -n --separate-git-dir=k/.git/modules/e {r} x/e",
                        "rm x",
                    ],
                ),
                (
                    "helper",
                    "its address is unknown",
                    &[clone, "k: config remote.origin.vcs x"],
                ),
                (
                    "same-place",
                    here,
                    &[
                        clone,
                        "k: remote add old {d}/s.git",
                        "k: config remote.old.fetch +refs/heads/*:refs/remotes/origin/*",
                    ],
                ),
                (
                    "same-by-short-name",
                    here,
                    &[
                        clone,
                        "k: remote add old {d}/s.git",
                        "k: config remote.old.fetch refs/heads/x:remotes/origin/main",
                    ],
                ),
                (
                    "same-on-windows",
                    here,
                    &[clone, "k: remote add ORIGIN {d}/s.git"],
                ),
                (
                    "over-branches",
                    shared,
                    &[
                        clone,
                        "k: config remote.origin.fetch +refs/heads/*:refs/heads/*",
                    ],
                ),
                (
                    "no-remote",
                    other,
                    &[clone, "k: config --remove-section remote.origin"],
                ),
                (
                    "own-ref",
                    other,
                    &[
                        clone,
                        "k: commit -q --allow-empty -m x",
                        "k: update-ref refs/remotes/mine/x HEAD",
                        "k: reset -q --hard HEAD~1",
                    ],
                ),
                (
                    "removed-sub",
                    here,
                    &[
                        clone,
                        source,
                        "k: checkout -q -b t2",
                        "k: submodule --quiet add {d}/s.git sub",
                        "k: commit -q -m add",
                        "k: rm -q -f sub",
                        "k: commit -q -m remove",
                        "k: push -q -u origin t2",
                    ],
                ),
                (
                    "worktree-ref",
                    "submodule or worktree here",
                    &[
                        "clone -q --ref-format=reftable {r} k",
                        "k: worktree add -q --detach ../w",
                        "w: commit -q --allow-empty -m x",
                        "w: update-ref refs/worktree/mine HEAD",
                        "w: checkout -q --detach HEAD~1",
                    ],
                ),
                (
                    "in-git",
                    "1 untracked",
                    &[
                        clone,
                        "k: worktree add -q --detach .git/w",
                        "rm k/.git/worktrees/w/gitdir",
                        "write k/.git/w/notes.txt",
                    ],
                ),
                (
                    "repo-in-git",
                    other,
                    &[
                        clone,
                        "clone -q {r} k/.git/backup",
                        "k/.git/backup: commit -q --allow-empty -m x",
                        "k/.git/backup: branch -q --unset-upstream",
                        "k/.git/backup: checkout -q --detach origin/main",
                    ],
                ),
                (
                    "worktree-bisect",
                    "submodule or worktree here",
                    &[
                        clone,
                        "k: worktree add -q --detach ../w",
                        "w: commit -q --allow-empty -m x",
                        "w: update-ref refs/bisect/bad HEAD",
                        "w: checkout -q --detach HEAD~1",
                    ],
                ),
                (
                    "in-objects",
                    "1 untracked",
                    &[
                        clone,
                        "k: worktree add -q --detach .git/objects/w",
                        "write k/.git/objects/w/notes.txt",
                    ],
                ),
                (
                    "bare-in-objects",
                    "Could not verify",
                    &[clone, "clone -q --bare {r} k/.git/archives/objects/ab"],
                ),
                (
                    "bare-in-modules",
                    "Could not verify",
                    &[clone, "clone -q --bare {r} k/.git/archives/modules/x"],
                ),
                (
                    "bare-in-store",
                    "Could not verify",
                    &[
                        clone,
                        MODULES,
                        STORE_A,
                        "rm x",
                        "clone -q --bare {r} k/.git/modules/a/backup",
                    ],
                ),
                (
                    "bare-in-git",
                    "Could not verify",
                    &[clone, "clone -q --bare {r} k/.git/x.git"],
                ),
            ],
        );
    }

    #[test]
    fn tells_other_machines_from_this_one() {
        for address in [
            "https://example.com/a/b.git",
            "http://user:word@example.com:8080/a",
            "HTTPS://example.com/a",
            "ssh://git@example.com:22/a",
            "git@example.com:a/b.git",
            "work:a/b",
            "https://192.168.1.20/a",
            "https://[2001:db8::1]:8443/a",
            "//server/share/a",
            r"\\server\share\a",
            "file://server/share/a",
            "file:////server/share/a",
            r"file://server\share\a",
            "//192.168.1.20/share/a",
        ] {
            assert!(is_on_another_machine(address), "{address}");
        }
        let this_pc = std::env::var("COMPUTERNAME").unwrap().to_lowercase();
        let [by_ssh, by_share, by_file, by_domain] = [
            "ssh://?/a",
            "//?/share/a",
            "file://?/share/a",
            "//?.lan/share/a",
        ]
        .map(|address| address.replace('?', &this_pc));
        for address in [
            "",
            "../a",
            "a/b:c",
            "C:/a",
            r"C:\a",
            r"\server\a",
            "/server/share/a",
            "file:///C:/a",
            "file://C:/a",
            "file:///server/share/a",
            "file://localhost/C$/a",
            "//localhost/C$/a",
            r"\\LOCALHOST\C$\a",
            "//127.0.0.1/C$/a",
            "//0--1.ipv6-literal.net/C$/a",
            "//./C:/a",
            r"\\?\C:\a",
            "//wsl$/Ubuntu/a",
            "//wsl.localhost/Ubuntu/a",
            "//",
            "ext::sh -c x",
            "other://example.com/a",
            "https:///a",
            "https://localhost/a",
            "https://user@LOCALHOST.:8080/a",
            "git@localhost:a",
            "https://a.localhost/a",
            "https://127.0.0.1/a",
            "https://127.1/a",
            "https://0x7f000001/a",
            "https://0.0.0.0/a",
            "https://[::1]/a",
            "https://[::ffff:127.0.0.1]/a",
            "https://ex%61mple.com/a",
            &by_ssh,
            &by_share,
            &by_file,
            &by_domain,
        ] {
            assert!(!is_on_another_machine(address), "{address}");
        }
        assert!(["DISABLED", "no_push", "none"]
            .into_iter()
            .all(|a| is_placeholder(a, Path::new("."))));
        assert!(!["", "backup", "../none"]
            .into_iter()
            .any(|a| is_placeholder(a, Path::new("."))));
    }

    #[test]
    fn settings_that_cannot_be_read_in_full_are_an_error() {
        let Some((base, outer)) = pushed_outer_repo("settings") else {
            return;
        };
        let read = || read_remote_settings(&outer, &[], Duration::from_secs(5));
        assert_eq!(read().unwrap().remotes.len(), 1);
        let config = outer.join(".git").join("config");
        let text = fs::read_to_string(&config).unwrap();
        let line = format!("\tpushurl = https://example.com/{}\n", "a".repeat(1000));
        fs::write(
            &config,
            format!("{text}[remote \"origin\"]\n{}", line.repeat(2200)),
        )
        .unwrap();
        assert!(read().is_err());
        is_blocked(&outer, "could not read the repository's remotes");
        fs::write(&config, format!("{text}[damaged")).unwrap();
        assert!(read().is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn grafts_and_replaced_commits_hide_nothing() {
        let Some((base, _)) = pushed_outer_repo("grafts") else {
            return;
        };
        let repo = pushed_clone(&base, &base.join("k"), "k");
        let made = fixture_git(&repo, &["commit-tree", "HEAD^{tree}", "-m", "made"]);
        fixture_git(&repo, &["branch", "mine", &made]);
        is_blocked(&repo, "another branch");
        // The pushed commit now claims to come after the one that was not pushed.
        let head = fixture_git(&repo, &["rev-parse", "HEAD"]);
        let grafts = repo.join(".git").join("info").join("grafts");
        fs::write(&grafts, format!("{head} {made}\n")).unwrap();
        is_blocked(&repo, "another branch");
        fs::remove_file(&grafts).unwrap();
        fixture_git(&repo, &["replace", "--graft", "HEAD", &made]);
        is_blocked(&repo, "another branch");
        fixture_git(&repo, &["replace", "-d", "HEAD"]);
        fixture_git(&repo, &["branch", "-q", "-D", "mine"]);
        is_clear(&repo);
        // The files of the last commit claim to be the ones that were just staged.
        fs::write(repo.join("tracked.txt"), "changed\n").unwrap();
        fixture_git(&repo, &["add", "."]);
        let staged = fixture_git(&repo, &["write-tree"]);
        fixture_git(&repo, &["replace", "HEAD^{tree}", &staged]);
        assert_eq!(fixture_git(&repo, &["status", "--porcelain"]), "");
        is_blocked(&repo, "1 modified");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_log_in_another_encoding_or_out_of_reach_hides_no_folder() {
        let Some((base, _)) = pushed_outer_repo("log") else {
            return;
        };
        let remote = network(&base.join("remote.git"));
        run_steps(
            &base,
            &[
                "clone -q remote.git old",
                "old: checkout -q -b wip",
                "old: commit -q --allow-empty -m x",
                "clone -q --single-branch -b wip old k",
            ],
        );
        fixture_git(&base, &["clone", "-q", &remote, "ok"]);
        let (repo, ordinary) = (base.join("k"), base.join("ok"));
        fixture_git(&repo, &["remote", "set-url", "origin", &remote]);
        let log = |repo: &Path| repo.join(".git").join("logs").join("HEAD");
        // A name with an umlaut, as some editors save it.
        for path in [log(&repo), log(&ordinary)] {
            let text = fs::read(&path).unwrap();
            let at = text.windows(6).position(|w| w == b" Test ").unwrap();
            fs::write(
                &path,
                [&text[..at], b" J\xfcrgen ", &text[at + 6..]].concat(),
            )
            .unwrap();
        }
        is_blocked(&repo, "only one on another machine counts");
        is_clear(&ordinary);
        // There is something, but not to be read.
        for path in [
            log(&repo),
            log(&ordinary).with_file_name(r"refs\remotes\origin\HEAD"),
        ] {
            fs::remove_file(&path).unwrap();
            fs::create_dir(&path).unwrap();
        }
        is_blocked(&repo, "its address is unknown");
        is_blocked(&ordinary, "its address is unknown");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn the_objects_of_git_lfs_are_not_searched() {
        let base = std::env::temp_dir().join(format!("sift-lfs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let git_dir = base.join(".git");
        for repo in [git_dir.clone(), git_dir.join("modules").join("m")] {
            for name in ["objects", "refs", r"lfs\objects\ab\cd\.git"] {
                fs::create_dir_all(repo.join(name)).unwrap();
            }
            fs::write(repo.join("HEAD"), "").unwrap();
        }
        let expected = |found: &[PathBuf]| {
            let (repos, incomplete) = find_git_roots_below(&base, false);
            assert!(!incomplete && repos == found, "{repos:?}");
        };
        expected(std::slice::from_ref(&base));
        // Nothing but its own folders is left out.
        let other = git_dir.join(r"lfs\objects\work");
        fs::create_dir_all(other.join(".git")).unwrap();
        expected(&[base.clone(), other]);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_worktree_inside_the_git_folder_is_checked() {
        let Some((base, _)) = pushed_outer_repo("wt-in-git") else {
            return;
        };
        let repo = pushed_clone(&base, &base.join("k"), "k");
        let add = ["worktree", "add", "-q", "--detach", ".git/wt/a"];
        fixture_git(&repo, &add);
        is_clear(&repo);
        let linked = repo.join(".git").join("wt").join("a");
        fs::write(linked.join("tracked.txt"), "changed\n").unwrap();
        for path in [&repo, &repo.join(".git")] {
            assert_eq!(repo_safety(path).dirty_files, 1, "{}", path.display());
            is_blocked(path, "1 modified");
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_removed_submodule_cannot_run_or_hide_anything() {
        let Some((base, _)) = pushed_outer_repo("sh") else {
            return;
        };
        let library = pushed_clone(&base, &base.join("lib"), "lib");
        let host = pushed_clone(&base, &base.join("host"), "host");
        let library = &network(&library);
        fixture_git(&host, &["submodule", "--quiet", "add", library, "sub"]);
        fixture_git(&host, &["commit", "-q", "-m", "add"]);
        fixture_git(&host, &["rm", "-q", "-f", "sub"]);
        fixture_git(&host, &["commit", "-q", "-m", "remove"]);
        fixture_git(&host, &["push", "-q"]);
        let store = host.join(".git").join("modules").join("sub");
        let git = |args: &[&str]| fixture_git(&store, &[IN_STORAGE, args].concat());

        // Its settings name commands. None of them runs.
        let marker = base.join("ran.txt");
        let command = format!(
            "echo ran > '{}'",
            marker.to_string_lossy().replace('\\', "/")
        );
        fs::write(store.join("info").join("attributes"), "* filter=x diff=x\n").unwrap();
        for key in [
            "core.fsmonitor",
            "core.pager",
            "core.sshCommand",
            "pager.rev-list",
            "pager.config",
            "filter.x.clean",
            "filter.x.smudge",
            "filter.x.process",
            "diff.external",
            "diff.x.textconv",
        ] {
            git(&["config", key, &command]);
        }
        is_clear(&host);
        // Refs in one packed file count like others.
        git(&["pack-refs", "--all"]);
        assert!(store.join("packed-refs").is_file());
        is_clear(&host);
        let made = git(&["commit-tree", "HEAD^{tree}", "-m", "made"]);
        git(&["update-ref", "refs/heads/mine", &made]);
        git(&["pack-refs", "--all"]);
        assert!(!store.join("refs").join("heads").join("mine").exists());
        let reason = format!("may not be on a remote: {}", store.display());
        is_blocked(&host, &reason);
        // A commit that only its detached `HEAD` holds.
        git(&["update-ref", "-d", "refs/heads/mine"]);
        is_clear(&host);
        git(&["update-ref", "--no-deref", "HEAD", &made]);
        is_blocked(&host, &reason);
        assert!(!marker.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn links_and_damage_in_a_repos_storage_are_named() {
        let Some((base, outer)) = pushed_outer_repo("storage") else {
            return;
        };
        let repo = pushed_clone(&base, &base.join("k"), "k");
        let git_dir = repo.join(".git");
        // A link is not followed, wherever it is, not even to another repository's history.
        let empty = outer.join("work");
        for elsewhere in [&outer.join(".git"), &empty] {
            for (link, named) in [
                ("modules", "modules"),
                ("worktrees", "worktrees"),
                (r"modules\m", "modules"),
                (r"worktrees\w", "worktrees"),
            ] {
                let path = git_dir.join(link);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                junction(&path, elsewhere);
                let named = git_dir.join(named);
                is_blocked(&repo, &format!("damaged or a link: {}", named.display()));
                fs::remove_dir(&path).unwrap();
                let _ = fs::remove_dir(&named);
                assert!(search_storage(&git_dir).unreadable.is_none());
            }
        }
        is_clear(&repo);
        let damaged = git_dir.join("modules").join("d");
        fs::create_dir_all(damaged.join("objects")).unwrap();
        fs::write(damaged.join("config"), "").unwrap();
        is_blocked(&repo, &format!("damaged or a link: {}", damaged.display()));
        let below = repo.join("folder");
        fs::create_dir_all(&below).unwrap();
        names_repo(&base.join("k").join(".git"), &repo);
        is_clear(&below);

        // There is an end to it, and that is not taken for an answer.
        fs::remove_file(damaged.join("config")).unwrap();
        assert!(search_storage(&git_dir).unreadable.is_none());
        for i in 0..5 {
            let history = git_dir.join("modules").join(i.to_string());
            fs::create_dir_all(history.join("objects")).unwrap();
            fs::write(history.join("HEAD"), "").unwrap();
        }
        let found = search_storage(&git_dir);
        assert!(found.incomplete && found.submodules.len() == 4);
        let modules = git_dir.join("modules");
        fs::remove_dir_all(&modules).unwrap();
        for i in 0..200 {
            fs::create_dir_all(modules.join(i.to_string())).unwrap();
        }
        assert!(search_storage(&git_dir).incomplete);
        fs::remove_dir(modules.join("0")).unwrap();
        assert!(!search_storage(&git_dir).incomplete);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn the_history_of_a_removed_submodule_is_checked() {
        let Some((base, _)) = pushed_outer_repo("rs") else {
            return;
        };
        let library = pushed_clone(&base, &base.join("l"), "l");
        let host = pushed_clone(&base, &base.join("h"), "h");
        let names = |rep: &RepoSafety, store: &Path| {
            let end = format!("may not be on a remote: {}", store.display());
            rep.warnings.iter().any(|w| w.ends_with(&end))
        };
        // Adds a submodule, runs `work` in it and removes it again. Its history stays.
        let add_and_remove = |name: &str, work: &dyn Fn(&Path)| {
            let library = &network(&library);
            fixture_git(&host, &["submodule", "--quiet", "add", library, name]);
            fixture_git(&host, &["commit", "-q", "-m", "add"]);
            work(&host.join(name));
            fixture_git(&host, &["rm", "-q", "-f", name]);
            fixture_git(&host, &["commit", "-q", "-m", "remove"]);
            fixture_git(&host, &["push", "-q"]);
            assert!(!host.join(name).exists());
            let store = name
                .split('/')
                .fold(host.join(".git").join("modules"), |p, n| p.join(n));
            assert!(store.join("HEAD").is_file());
            store
        };

        // Everything in the first one is on its remote. Its settings still name the folder
        // that is gone, which stops Git when it runs there.
        let pushed = add_and_remove("s/p", &|_| {});
        let config = fs::read_to_string(pushed.join("config")).unwrap();
        assert!(config.contains("worktree = ../../../../s/p"));
        let rep = repo_safety(&host);
        assert!(rep.safe_to_delete_target, "{:?}", rep.warnings);

        let local = add_and_remove("s/l", &|sub| {
            fixture_git(sub, &["commit", "-q", "--allow-empty", "-m", "only here"]);
        });
        for path in [&host, &host.join(".git"), &local] {
            let rep = repo_safety(path);
            assert!(!rep.safe_to_delete_target, "{}", path.display());
        }
        let rep = repo_safety(&host);
        assert!(
            rep.has_uncommitted_or_unpushed && names(&rep, &local),
            "{:?}",
            rep.warnings
        );
        assert_eq!(
            (rep.dirty_files, rep.untracked_files, rep.ahead_commits),
            (0, 0, 0)
        );
        // A folder beside `.git` leaves the history alone.
        fs::create_dir_all(host.join("folder")).unwrap();
        let rep = repo_safety(&host.join("folder"));
        assert!(rep.safe_to_delete_target, "{:?}", rep.warnings);

        // The same for a submodule of a submodule, for one of a linked worktree, and for one of
        // a linked worktree of a submodule.
        let modules = host.join(".git").join("modules");
        for moved in [
            pushed.join("modules").join("i"),
            host.join(".git").join(r"worktrees\g\modules\i"),
            pushed.join(r"worktrees\w\modules\i"),
        ] {
            fs::create_dir_all(moved.parent().unwrap()).unwrap();
            fs::rename(&local, &moved).unwrap();
            let rep = repo_safety(&host);
            assert!(
                !rep.safe_to_delete_target && names(&rep, &moved),
                "{:?}",
                rep.warnings
            );
            fs::rename(&moved, &local).unwrap();
            fs::remove_dir(moved.parent().unwrap()).unwrap();
        }
        fs::remove_dir_all(host.join(".git").join("worktrees")).unwrap();
        fs::remove_dir_all(pushed.join("worktrees")).unwrap();

        // A history Git cannot read is not cleared, and neither is a damaged one.
        fs::remove_dir_all(&local).unwrap();
        assert!(repo_safety(&host).safe_to_delete_target);
        fs::write(pushed.join("config"), "[damaged").unwrap();
        assert!(!repo_safety(&host).safe_to_delete_target);
        fs::remove_file(pushed.join("HEAD")).unwrap();
        let rep = repo_safety(&host);
        assert!(rep.scan_truncated && !rep.safe_to_delete_target);
        fs::remove_dir_all(&modules).unwrap();
        assert!(repo_safety(&host).safe_to_delete_target);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn deep_and_dependency_folders_are_searched_for_repos() {
        let base = std::env::temp_dir().join(format!("sift-deep-repo-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        for (name, below) in [
            ("deep", r"a\b\c\d\e\f\repo"),
            ("dependency", r"node_modules\pkg\repo"),
            ("build", r"src\build\repo"),
        ] {
            let repo = base.join(name).join(below);
            fs::create_dir_all(repo.join(".git")).unwrap();
            fs::write(repo.join("unsaved.rs"), "fn main() {}").unwrap();
            let rep = repo_safety(&base.join(name));
            assert!(rep.is_git_repo, "{name}");
            assert!(!rep.safe_to_delete_target, "{name}");
        }

        // A folder with too many of them is never searched in full.
        let many = base.join("many");
        for i in 0..MAX_REPOS {
            assert!(!find_git_roots_below(&many, false).1 || i == 0);
            fs::create_dir_all(many.join(i.to_string()).join(".git")).unwrap();
        }
        assert!(find_git_roots_below(&many, false).1);
        assert!(repo_safety(&many).scan_truncated);

        // A dependency tree of ordinary size stays rebuildable.
        let project = base.join("project");
        let modules = project.join("node_modules");
        fs::create_dir_all(&modules).unwrap();
        fs::write(project.join("package.json"), "{}").unwrap();
        for i in 0..2100 {
            fs::create_dir(modules.join(format!("pkg-{i:04}"))).unwrap();
        }
        let rep = repo_safety(&modules);
        assert!(!rep.scan_truncated);
        assert!(rep.is_rebuildable_artifact && rep.safe_to_delete_target);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn pe_version_info_reads_windows_system_binary_and_lock_sampler_prioritizes_lock_files() {
        let notepad = r"C:\Windows\System32\notepad.exe";
        if Path::new(notepad).is_file() {
            let (prod, comp, _desc) = read_pe_version_info(notepad);
            assert!(
                comp.as_deref()
                    .is_some_and(|c| c.to_ascii_lowercase().contains("microsoft")),
                "expected Microsoft company on notepad.exe, got {comp:?}"
            );
            assert!(prod.is_some());
        }

        assert!(is_priority_lock_file(Path::new(r"C:\tmp\LOCK")));
        assert!(is_priority_lock_file(Path::new(r"C:\tmp\SingletonLock")));
        assert!(is_priority_lock_file(Path::new(r"C:\tmp\state.sqlite-wal")));
        assert!(!is_priority_lock_file(Path::new(r"C:\tmp\photo.png")));

        // Verify uppercase `.EXE` process stem normalization and `in_tree` orphan confidence capping.
        assert_eq!(process_exe_stem("NOTEPAD.EXE"), "notepad");
        assert_eq!(process_exe_stem("Discord.exe"), "discord");
        assert_eq!(orphan_confidence(false, Some(365)), "low");
        assert_eq!(orphan_confidence(true, Some(120)), "high");
        assert_eq!(orphan_confidence(true, Some(45)), "medium");
    }

    #[test]
    fn network_repo_target_uses_kernel_normalized_unc_and_fails_closed_on_unexpanded_short_names() {
        assert_eq!(
            resolve_network_repo_target(
                r"U:\repo\MYPROJ~1\target",
                Some(r"\\vdi-fs01\home\repo\MyProject\target".into()),
                true
            )
            .unwrap(),
            PathBuf::from(r"\\vdi-fs01\home\repo\MyProject\target")
        );
        // Unnormalized FILE_NAME_OPENED path containing an 8.3 short alias must fail closed.
        assert!(resolve_network_repo_target(
            r"U:\repo\MYPROJ~1\target",
            Some(r"\\vdi-fs01\home\repo\MYPROJ~1\target".into()),
            false
        )
        .is_err());
        assert!(resolve_network_repo_target(r"U:\repo\MYPROJ~1\target", None, false).is_err());
        // Clean long path on a non-SMB redirector without NT UNC remains allowed.
        assert_eq!(
            resolve_network_repo_target(r"U:\repo\myproject\target", None, false).unwrap(),
            PathBuf::from(r"U:\repo\myproject\target")
        );
    }
}
