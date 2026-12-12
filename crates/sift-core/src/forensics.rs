//! Read-only Windows forensic inspection:
//! - Active file-lock detection via Windows Restart Manager (`rstrtmgr.dll`)
//! - Physical vs. logical sizing, NTFS hard links, compression, and cloud placeholders
//! - PE version-info owner attribution (`version.dll`) and installed-app matching
//! - Git repository dirty/untracked/unpushed safety checks & build-manifest detection
//! - Orphaned AppData / ProgramData / profile dotfile hunter

use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{FileTypeExt, MetadataExt};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_COMPRESSED,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};

use crate::actions::{
    measure_path_allocated, normalize_local_path, protected_reason, resolve_final_dos_path,
};
use crate::apps::App;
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
    pub can_recycle: bool,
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

/// Queries Windows Restart Manager for active processes holding handles to `target`
/// (or a bounded sample of files inside `target` when it is a directory).
pub fn find_locking_processes(target: &str) -> Vec<LockingProcess> {
    let Ok(lex) = normalize_local_path(target) else {
        return Vec::new();
    };
    let ext = format!(r"\\?\{lex}");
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
        let mut candidates: Vec<(u64, String)> = Vec::new();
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
                    candidates.push((em.len(), s.to_string()));
                }
            }
            if visited > MAX_DIR_LOCK_SCAN {
                break;
            }
        }
        candidates.sort_unstable_by_key(|(sz, _)| std::cmp::Reverse(*sz));
        for (_, p) in candidates.into_iter().take(MAX_RM_FILES) {
            files.push(p);
        }
    }
    if files.is_empty() {
        return Vec::new();
    }

    let mut handle = 0u32;
    let mut key = [0u16; CCH_RM_SESSION_KEY + 1];
    let rc = unsafe { RmStartSession(&mut handle, 0, key.as_mut_ptr()) };
    if rc != 0 {
        return Vec::new();
    }
    let _guard = RmSession(handle);

    let wide_files: Vec<Vec<u16>> = files.iter().map(|f| wide(f)).collect();
    let ptrs: Vec<*const u16> = wide_files.iter().map(|w| w.as_ptr()).collect();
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
    for _ in 0..3 {
        let ptr = if buf.is_empty() {
            std::ptr::null_mut()
        } else {
            buf.as_mut_ptr()
        };
        count = buf.len() as u32;
        let rc = unsafe { RmGetList(handle, &mut needed, &mut count, ptr, &mut reboot) };
        if rc == 0 {
            break;
        }
        if rc == ERROR_MORE_DATA && needed > 0 {
            let cap = (needed as usize).min(256);
            buf.resize(cap, unsafe { std::mem::zeroed() });
            continue;
        }
        return Vec::new();
    }

    let mut seen_pids = HashSet::new();
    let mut out = Vec::new();
    for info in buf.into_iter().take(count as usize) {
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

/// Reads `ProductName`, `CompanyName`, and `FileDescription` from a local PE file.
fn read_pe_version_info(path: &str) -> (Option<String>, Option<String>, Option<String>) {
    let ext = format!(r"\\?\{path}");
    let Ok(meta) = fs::symlink_metadata(&ext) else {
        return (None, None, None);
    };
    if !meta.is_file() || is_link_or_junction(&meta) || is_cloud_attrs(meta.file_attributes()) {
        return (None, None, None);
    }
    let wpath = wide(path);
    let mut dummy = 0u32;
    let sz = unsafe { GetFileVersionInfoSizeW(wpath.as_ptr(), &mut dummy) };
    if sz == 0 || sz > MAX_VERSION_INFO_BYTES {
        return (None, None, None);
    }
    let mut buf = vec![0u8; sz as usize];
    let ok = unsafe { GetFileVersionInfoW(wpath.as_ptr(), 0, sz, buf.as_mut_ptr() as *mut _) };
    if ok == 0 {
        return (None, None, None);
    }

    let mut langs: Vec<(u16, u16)> = Vec::new();
    let trans_q = wide(r"\VarFileInfo\Translation");
    let mut trans_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut trans_len = 0u32;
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
        let pairs = (trans_len as usize / 4).min(8);
        let words = unsafe { std::slice::from_raw_parts(trans_ptr as *const u16, pairs * 2) };
        for chunk in words.chunks_exact(2) {
            langs.push((chunk[0], chunk[1]));
        }
    }
    langs.push((0x0409, 0x04B0));
    langs.push((0x0409, 0x04E4));

    let query_str = |field: &str| -> Option<String> {
        for &(lang, cp) in &langs {
            let sub = wide(&format!(r"\StringFileInfo\{lang:04X}{cp:04X}\{field}"));
            let mut ptr: *mut std::ffi::c_void = std::ptr::null_mut();
            let mut len = 0u32;
            if unsafe { VerQueryValueW(buf.as_ptr() as *const _, sub.as_ptr(), &mut ptr, &mut len) }
                != 0
                && !ptr.is_null()
                && len > 0
            {
                let slice = unsafe { std::slice::from_raw_parts(ptr as *const u16, len as usize) };
                let s = utf16_z(slice);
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
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(h, &mut info) };
    unsafe { CloseHandle(h) };
    if ok == 0 {
        return None;
    }
    Some((info.nNumberOfLinks, info.dwFileAttributes))
}

fn eq_or_under_ci(path: &str, root: &str) -> bool {
    let p = path.trim_end_matches('\\');
    let r = root.trim_end_matches('\\');
    if p.eq_ignore_ascii_case(r) {
        return true;
    }
    !r.is_empty()
        && p.len() > r.len() + 1
        && p.get(..r.len()).is_some_and(|h| h.eq_ignore_ascii_case(r))
        && p.as_bytes()[r.len()] == b'\\'
}

/// Deep read-only forensic inspection of a single local file or directory.
pub fn inspect_path_forensics(
    raw_path: &str,
    tree: Option<&Tree>,
    apps: &[App],
    policy: &Policy,
) -> Result<PathForensics, String> {
    let lex = normalize_local_path(raw_path)?;
    let ext = format!(r"\\?\{lex}");
    let meta = fs::symlink_metadata(&ext).ok();
    let exists = meta.is_some();
    let canonical_path =
        resolve_final_dos_path(&lex, false).and_then(|raw| normalize_local_path(&raw).ok());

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
            .and_then(|p| normalize_local_path(p).ok())
            .is_some_and(|p| p.eq_ignore_ascii_case(&lex))
    });
    let can_clear_contents = os_prot.is_none()
        && pol_prot.is_none()
        && matched_rule_entry.is_some_and(|s| matches!(s.action, Action::ClearContents { .. }));
    let can_recycle = exists && os_prot.is_none() && pol_prot.is_none();

    let drive_prefix = format!("{}\\", &lex[..2]);
    let is_ntfs_fixed = crate::drives::fixed_drives().iter().any(|d| {
        d.root.eq_ignore_ascii_case(&drive_prefix) && d.filesystem.eq_ignore_ascii_case("NTFS")
    });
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
        can_recycle,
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
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten().take(128) {
            if e.path()
                .extension()
                .and_then(|x| x.to_str())
                .is_some_and(|x| x.eq_ignore_ascii_case("csproj") || x.eq_ignore_ascii_case("sln"))
            {
                return Some(("*.csproj", "dotnet build"));
            }
        }
    }
    None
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

fn find_git_root_upward(start: &Path) -> Option<PathBuf> {
    let mut cur = if start.is_file() {
        start.parent()?.to_path_buf()
    } else {
        start.to_path_buf()
    };
    for _ in 0..64 {
        let dot_git = cur.join(".git");
        if dot_git.exists() {
            return Some(cur);
        }
        if !cur.pop() {
            break;
        }
    }
    None
}

fn find_nested_git_roots(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return found;
    };
    for e in rd.flatten().take(128) {
        let p = e.path();
        let Ok(m) = fs::symlink_metadata(&p) else {
            continue;
        };
        if !m.is_dir() || is_link_or_junction(&m) {
            continue;
        }
        if p.join(".git").exists() {
            found.push(p);
            if found.len() >= 8 {
                break;
            }
        }
    }
    found
}

fn run_git_status_timeout(repo_root: &Path, timeout: Duration) -> Result<String, (bool, String)> {
    let mut child = match Command::new("git")
        .arg("--no-optional-locks")
        .arg("-C")
        .arg(repo_root)
        .args(["status", "--porcelain=v1", "-b"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
    {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err((false, "git executable not found in PATH".into()));
        }
        Err(e) => return Err((true, format!("could not run git: {e}"))),
    };

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                let out = child
                    .wait_with_output()
                    .map_err(|e| (true, format!("git output error: {e}")))?;
                if !out.status.success() {
                    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    return Err((
                        true,
                        if err.is_empty() {
                            format!("git exited with {}", out.status)
                        } else {
                            err
                        },
                    ));
                }
                return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err((true, "git status timed out after 5s".into()));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                return Err((true, format!("git wait error: {e}")));
            }
        }
    }
}

fn parse_porcelain_v1(text: &str) -> (Option<String>, usize, usize, usize) {
    let mut branch: Option<String> = None;
    let mut dirty = 0usize;
    let mut untracked = 0usize;
    let mut ahead = 0usize;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("## ") {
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
    (branch, dirty, untracked, ahead)
}

/// Checks whether a local folder or file is inside (or contains) a Git repository
/// with uncommitted/unpushed work, and whether it is a rebuildable build artifact.
pub fn inspect_repo_safety(raw_path: &str) -> Result<RepoSafety, String> {
    let lex = normalize_local_path(raw_path)?;
    let target = PathBuf::from(&lex);
    let meta = fs::symlink_metadata(format!(r"\\?\{lex}"))
        .map_err(|_| format!("path does not exist: {lex}"))?;
    let is_dir = meta.is_dir();

    let leaf_name = target.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let parent_manifest = target.parent().and_then(detect_manifest_in_dir);
    let self_manifest = if is_dir {
        detect_manifest_in_dir(&target)
    } else {
        None
    };

    let is_rebuildable_artifact =
        is_dir && is_rebuildable_dir_name(leaf_name) && parent_manifest.is_some();
    let (manifest_found, rebuild_command) = if is_rebuildable_artifact {
        let (m, cmd) = parent_manifest.unwrap();
        (Some(m.to_string()), Some(cmd.to_string()))
    } else if let Some((m, cmd)) = self_manifest {
        (Some(m.to_string()), Some(cmd.to_string()))
    } else {
        (None, None)
    };

    let mut repo_roots: Vec<PathBuf> = Vec::new();
    if let Some(up) = find_git_root_upward(&target) {
        repo_roots.push(up);
    } else if is_dir && !is_link_or_junction(&meta) {
        repo_roots.extend(find_nested_git_roots(&target));
    }

    if repo_roots.is_empty() {
        let mut warnings = Vec::new();
        if !is_rebuildable_artifact && self_manifest.is_some() {
            warnings.push(
                "Folder contains a project manifest without Git tracking — verify backups before removing"
                    .into(),
            );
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
            is_rebuildable_artifact,
            manifest_found,
            rebuild_command,
            safe_to_delete_target: is_rebuildable_artifact || self_manifest.is_none(),
            warnings,
        });
    }

    let primary_root = repo_roots[0].clone();
    let mut git_available = true;
    let mut git_status_error: Option<String> = None;
    let mut branch: Option<String> = None;
    let mut dirty_files = 0usize;
    let mut untracked_files = 0usize;
    let mut ahead_commits = 0usize;

    for root in &repo_roots {
        match run_git_status_timeout(root, Duration::from_secs(5)) {
            Ok(out) => {
                let (b, d, u, a) = parse_porcelain_v1(&out);
                if branch.is_none() {
                    branch = b;
                }
                dirty_files += d;
                untracked_files += u;
                ahead_commits += a;
            }
            Err((avail, err)) => {
                git_available = avail;
                if git_status_error.is_none() {
                    git_status_error = Some(err);
                }
            }
        }
    }

    let has_uncommitted_or_unpushed = dirty_files > 0 || untracked_files > 0 || ahead_commits > 0;
    let mut warnings = Vec::new();
    if repo_roots.len() > 1 {
        warnings.push(format!(
            "Directory contains {} nested Git repositories",
            repo_roots.len()
        ));
    }
    if has_uncommitted_or_unpushed {
        warnings.push(format!(
            "Git repository has {dirty_files} modified, {untracked_files} untracked, and {ahead_commits} unpushed commits"
        ));
    }
    if let Some(ref err) = git_status_error {
        warnings.push(format!("Could not verify Git cleanliness: {err}"));
    }

    // A rebuildable artifact directory (node_modules / target / .venv) next to a manifest
    // can be regenerated without losing git work. Any other folder inside/containing a
    // dirty or unverifiable git repo is NOT safe to delete.
    let safe_to_delete_target = if is_rebuildable_artifact {
        true
    } else {
        !has_uncommitted_or_unpushed && git_status_error.is_none()
    };

    Ok(RepoSafety {
        path: lex,
        is_git_repo: true,
        repo_root: Some(primary_root.to_string_lossy().into_owned()),
        git_available,
        git_status_error,
        branch,
        dirty_files,
        untracked_files,
        ahead_commits,
        has_uncommitted_or_unpushed,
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

fn collect_owned_identifiers(apps: &[App]) -> (HashSet<String>, HashSet<String>) {
    let mut idents = HashSet::new();
    let mut store_families = HashSet::new();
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

fn running_process_stems() -> Vec<String> {
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    let mut out = Vec::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return out;
    }
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
    while ok != 0 {
        let name = utf16_z(&entry.szExeFile);
        let stem = name.strip_suffix(".exe").unwrap_or(&name);
        let n = norm_ident(stem);
        if !n.is_empty() {
            out.push(n);
        }
        ok = unsafe { Process32NextW(snap, &mut entry) };
    }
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
                    || lower.starts_with("windows.")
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
            let (bytes, modified_unix) = if let Some(idx) = tree.and_then(|t| t.find(&lex)) {
                let node = tree.unwrap().get(idx);
                if node.is_deleted() {
                    continue;
                }
                let ts = filetime_to_unix(node.modified);
                (node.alloc, (ts > 0).then_some(ts))
            } else {
                let b = measure_path_allocated(&PathBuf::from(format!(r"\\?\{lex}")));
                let ts = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64);
                (b, ts)
            };

            if bytes < min_bytes {
                continue;
            }

            let days_stale = modified_unix.map(|ts| (now - ts).max(0) / 86_400);
            let confidence = match days_stale {
                Some(d) if d >= 90 => "high",
                Some(d) if d >= 30 => "medium",
                _ => "low",
            };
            let pe_hint = find_sample_pe_in_dir(&lex).and_then(|pe| {
                let (prod, comp, desc) = read_pe_version_info(&pe);
                prod.or(desc).or(comp)
            });
            let reason = match (days_stale, &pe_hint) {
                (Some(d), Some(hint)) => format!(
                    "No matching installed app or running process; untouched for {d} days (binary hint: {hint})"
                ),
                (Some(d), None) => format!(
                    "No matching installed app or running process; untouched for {d} days"
                ),
                (None, Some(hint)) => {
                    format!("No matching installed app or running process (binary hint: {hint})")
                }
                (None, None) => "No matching installed app or running process".into(),
            };
            seen_paths.insert(
                lex.to_ascii_lowercase(),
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
        assert!(!matches_owned(&norm_ident("OldUninstalledTool99"), &owned));
    }
}
