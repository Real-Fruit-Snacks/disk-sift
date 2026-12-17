//! Parallel drive scan.
//!
//! Each directory is listed with one `NtQueryDirectoryFile` loop, then its
//! subdirectories are scanned in parallel on a rayon pool (work stealing keeps
//! every core busy on wide and deep trees alike). The nested result is then
//! flattened into a [`Tree`] and sizes are rolled up in one pass.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use rayon::prelude::*;

use serde::Serialize;

use crate::ntdir::{self, DirHandle, RawEntry};
use crate::tree::{Node, Tree, FLAG_CLOUD, FLAG_DENIED, FLAG_DIR, FLAG_LINK, NO_PARENT};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanMethod {
    Walk,
    Mft,
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Worker threads for folder walk. 0 picks the number of logical CPUs.
    pub threads: usize,
    /// Try direct NTFS `$MFT` read when elevated on a fixed drive root.
    pub allow_mft: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            threads: 0,
            allow_mft: true,
        }
    }
}

/// Live counters, readable from any thread while a scan runs.
#[derive(Default)]
pub struct Progress {
    pub files: AtomicU64,
    pub dirs: AtomicU64,
    pub bytes: AtomicU64,
    pub denied: AtomicU64,
    pub cancel: AtomicBool,
    pub current: Mutex<String>,
}

impl Progress {
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub root: String,
    pub tree: Tree,
    pub elapsed_ms: u64,
    pub files: u64,
    pub dirs: u64,
    pub denied: u64,
    pub cancelled: bool,
    pub threads: usize,
    pub method: ScanMethod,
}

struct FileRec {
    name: Box<str>,
    size: u64,
    alloc: u64,
    modified: u64,
    accessed: u64,
    flags: u8,
}

struct DirScan {
    name: Box<str>,
    modified: u64,
    flags: u8,
    files: Vec<FileRec>,
    dirs: Vec<DirScan>,
}

/// Normalizes `C:`, `c:/`, `C:\`, and relative paths (`.`, `.\sub`) into a
/// clean absolute Windows path.
pub fn normalize_root(root: &str) -> String {
    let trimmed = root.trim();
    let mut r = trimmed.replace('/', "\\");
    if r.len() == 2 && r.as_bytes()[0].is_ascii_alphabetic() && r.ends_with(':') {
        r.push('\\');
    }
    let is_abs_drive = r.len() >= 3
        && r.as_bytes()[0].is_ascii_alphabetic()
        && r.as_bytes()[1] == b':'
        && r.as_bytes()[2] == b'\\';
    let is_unc = r.starts_with(r"\\");
    if !is_abs_drive && !is_unc {
        if let Ok(abs) = std::path::absolute(trimmed) {
            r = abs.to_string_lossy().replace('/', "\\");
        }
    }
    // Collapse any `.` / `..` segments lexically so `\\?\` handles never fail.
    if r.len() >= 3
        && r.as_bytes()[0].is_ascii_alphabetic()
        && r.as_bytes()[1] == b':'
        && r.as_bytes()[2] == b'\\'
    {
        let drive = (r.as_bytes()[0] as char).to_ascii_uppercase();
        let mut parts: Vec<&str> = Vec::new();
        for seg in r[3..].split('\\') {
            match seg {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                other => parts.push(other),
            }
        }
        r = if parts.is_empty() {
            format!("{drive}:\\")
        } else {
            format!("{drive}:\\{}", parts.join("\\"))
        };
    }
    if r.len() > 3 {
        while r.ends_with('\\') {
            r.pop();
        }
    }
    if r.len() >= 2 && r.as_bytes()[1] == b':' {
        r[..1].make_ascii_uppercase();
    }
    r
}

/// Validates that `raw` refers to a non-empty local (non-UNC, non-device,
/// non-remote) drive or folder path, returning its normalized root.
pub fn validate_local_scan_root(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("path must not be empty or contain NUL".into());
    }
    let slashed = trimmed.replace('/', "\\");
    if slashed.starts_with(r"\\") {
        return Err("UNC and device paths are not allowed".into());
    }
    let norm = normalize_root(&slashed);
    let b = norm.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return Err("only local drive or folder paths are allowed".into());
    }
    let drive_root: Vec<u16> = format!("{}:\\", (b[0] as char).to_ascii_uppercase())
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let dtype =
        unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(drive_root.as_ptr()) };
    // Reject DRIVE_UNKNOWN (0), DRIVE_NO_ROOT_DIR (1), and DRIVE_REMOTE (4).
    if matches!(dtype, 0 | 1 | 4) {
        return Err("only local (non-network) drives are allowed".into());
    }
    Ok(norm)
}

fn join(parent: &str, name: &str) -> String {
    let mut s = String::with_capacity(parent.len() + name.len() + 1);
    s.push_str(parent);
    if !parent.ends_with('\\') {
        s.push('\\');
    }
    s.push_str(name);
    s
}

fn scan_dir(
    handle: Result<DirHandle, ntdir::ListError>,
    path: &str,
    name: Box<str>,
    modified: u64,
    flags: u8,
    progress: &Progress,
) -> DirScan {
    let mut out = DirScan {
        name,
        modified,
        flags: flags | FLAG_DIR,
        files: Vec::new(),
        dirs: Vec::new(),
    };
    if progress.is_cancelled() {
        return out;
    }
    let mut entries: Vec<RawEntry> = Vec::new();
    let handle = match handle {
        Ok(h) if ntdir::list_until(&h, &mut entries, || progress.is_cancelled()).is_ok() => h,
        _ => {
            out.flags |= FLAG_DENIED;
            progress.denied.fetch_add(1, Ordering::Relaxed);
            return out;
        }
    };

    let mut sub: Vec<(Vec<u16>, Box<str>, u64, u8)> = Vec::new();
    let mut bytes = 0u64;
    for e in entries {
        let is_reparse = e.attrs & ntdir::ATTR_REPARSE_POINT != 0;
        let is_cloud_reparse = is_reparse && ntdir::is_cloud_tag(e.reparse_tag);
        let cloud = is_cloud_reparse
            || (e.attrs
                & (ntdir::ATTR_OFFLINE
                    | ntdir::ATTR_RECALL_ON_DATA_ACCESS
                    | ntdir::ATTR_RECALL_ON_OPEN)
                != 0);
        if e.is_dir() {
            let mut f = 0u8;
            if is_reparse {
                if is_cloud_reparse {
                    f |= FLAG_CLOUD;
                } else {
                    // Junctions, symlinks, mount points: record, never follow.
                    out.dirs.push(DirScan {
                        name: e.name.into_boxed_str(),
                        modified: e.modified,
                        flags: FLAG_DIR | FLAG_LINK,
                        files: Vec::new(),
                        dirs: Vec::new(),
                    });
                    continue;
                }
            }
            sub.push((
                e.wide.unwrap_or_default(),
                e.name.into_boxed_str(),
                e.modified,
                f,
            ));
        } else {
            bytes = bytes.saturating_add(e.alloc);
            let mut f = 0u8;
            if cloud {
                f |= FLAG_CLOUD;
            }
            if is_reparse && !is_cloud_reparse {
                f |= FLAG_LINK;
            }
            out.files.push(FileRec {
                name: e.name.into_boxed_str(),
                size: e.size,
                alloc: e.alloc,
                modified: e.modified,
                accessed: e.accessed,
                flags: f,
            });
        }
    }
    progress
        .files
        .fetch_add(out.files.len() as u64, Ordering::Relaxed);
    progress.dirs.fetch_add(1, Ordering::Relaxed);
    progress.bytes.fetch_add(bytes, Ordering::Relaxed);
    if let Ok(mut cur) = progress.current.try_lock() {
        cur.clear();
        cur.push_str(path);
    }

    let child = |(w, n, m, f): (Vec<u16>, Box<str>, u64, u8)| {
        // Rayon may already have queued a wide directory. Avoid opening
        // thousands of child handles after Stop.
        if progress.is_cancelled() {
            return None;
        }
        let p = join(path, &n);
        Some(scan_dir(
            ntdir::open_child(&handle, &w),
            &p,
            n,
            m,
            f,
            progress,
        ))
    };
    let scanned: Vec<DirScan> = if sub.len() > 1 {
        sub.into_par_iter().filter_map(child).collect()
    } else {
        sub.into_iter().filter_map(child).collect()
    };
    out.dirs.extend(scanned);
    out
}

fn flatten(root: DirScan, root_path: &str, capacity: usize) -> Tree {
    let mut nodes: Vec<Node> = Vec::with_capacity(capacity);
    nodes.push(Node {
        name: root_path.into(),
        parent: NO_PARENT,
        first_child: 0,
        child_count: 0,
        size: 0,
        alloc: 0,
        modified: root.modified,
        accessed: 0,
        files: 0,
        flags: root.flags,
    });
    let mut stack: Vec<(u32, DirScan)> = vec![(0, root)];
    while let Some((idx, ds)) = stack.pop() {
        let Ok(first) = u32::try_from(nodes.len()) else {
            break;
        };
        let total_kids = ds.dirs.len().saturating_add(ds.files.len());
        let max_room = (u32::MAX as usize).saturating_sub(nodes.len());
        let count = total_kids.min(max_room) as u32;
        let mut added = 0u32;
        for mut d in ds.dirs {
            if added >= count {
                break;
            }
            let child_idx = first + added;
            added += 1;
            nodes.push(Node {
                name: std::mem::take(&mut d.name),
                parent: idx,
                first_child: 0,
                child_count: 0,
                size: 0,
                alloc: 0,
                modified: d.modified,
                accessed: 0,
                files: 0,
                flags: d.flags,
            });
            if !d.files.is_empty() || !d.dirs.is_empty() {
                stack.push((child_idx, d));
            }
        }
        for f in ds.files {
            if added >= count {
                break;
            }
            added += 1;
            nodes.push(Node {
                name: f.name,
                parent: idx,
                first_child: 0,
                child_count: 0,
                size: f.size,
                alloc: f.alloc,
                modified: f.modified,
                accessed: f.accessed,
                files: 0,
                flags: f.flags,
            });
        }
        let n = &mut nodes[idx as usize];
        n.first_child = first;
        n.child_count = added;
    }

    // Roll sizes, counts and newest-modified up to the root.
    for i in (1..nodes.len()).rev() {
        let (size, alloc, modified, files, parent) = {
            let n = &nodes[i];
            let files = if n.is_dir() { n.files } else { 1 };
            (n.size, n.alloc, n.modified, files, n.parent)
        };
        let p = &mut nodes[parent as usize];
        p.size = p.size.saturating_add(size);
        p.alloc = p.alloc.saturating_add(alloc);
        p.files = p.files.saturating_add(files);
        if modified > p.modified {
            p.modified = modified;
        }
    }
    Tree { nodes }
}

/// Scans `root` and returns the full tree. Uses direct NTFS `$MFT` reading
/// when elevated on a drive root, falling back to a parallel folder walk.
pub fn scan(root: &str, opts: &ScanOptions, progress: &Progress) -> ScanResult {
    let start = Instant::now();
    let root = normalize_root(root);

    if opts.allow_mft && root.len() == 3 && root.ends_with(":\\") && crate::elevate::is_elevated() {
        if let Ok(res) = crate::mft::scan_ntfs_mft(&root, progress) {
            return res;
        }
        // Reset live counters before falling back to the parallel walk.
        progress.files.store(0, Ordering::Relaxed);
        progress.dirs.store(0, Ordering::Relaxed);
        progress.bytes.store(0, Ordering::Relaxed);
        progress.denied.store(0, Ordering::Relaxed);
    }

    let max_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let threads = if opts.threads == 0 {
        max_threads
    } else {
        opts.threads.min(max_threads.saturating_mul(4).max(16))
    };
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .stack_size(8 * 1024 * 1024)
        .thread_name(|i| format!("sift-scan-{i}"))
        .build()
        .or_else(|_| rayon::ThreadPoolBuilder::new().num_threads(1).build());

    let top = match pool {
        Ok(p) => p.install(|| scan_dir(ntdir::open_path(&root), &root, "".into(), 0, 0, progress)),
        Err(_) => scan_dir(ntdir::open_path(&root), &root, "".into(), 0, 0, progress),
    };
    let files = progress.files.load(Ordering::Relaxed);
    let dirs = progress.dirs.load(Ordering::Relaxed);
    let tree = flatten(top, &root, (files + dirs) as usize + 1);
    ScanResult {
        root,
        tree,
        elapsed_ms: start.elapsed().as_millis() as u64,
        files,
        dirs,
        denied: progress.denied.load(Ordering::Relaxed),
        cancelled: progress.is_cancelled(),
        threads,
        method: ScanMethod::Walk,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_roots() {
        assert_eq!(normalize_root("c:"), "C:\\");
        assert_eq!(normalize_root("C:/"), "C:\\");
        assert_eq!(normalize_root("C:\\Users\\"), "C:\\Users");
        assert_eq!(normalize_root(r"C:\Users\a\..\b\."), r"C:\Users\b");
        assert!(!normalize_root("..").contains(r"\.."));
        assert!(validate_local_scan_root("//192.0.2.10/share").is_err());
        assert!(validate_local_scan_root(r"/\192.0.2.10/share").is_err());
        assert!(validate_local_scan_root(r"//./GLOBALROOT/Device").is_err());
        assert!(validate_local_scan_root("").is_err());
        assert!(validate_local_scan_root(r"C:\").is_ok());
    }

    #[test]
    fn scans_a_temp_tree() {
        let base = std::env::temp_dir().join(format!("sift-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("a\\b")).unwrap();
        std::fs::write(base.join("one.bin"), vec![0u8; 10_000]).unwrap();
        std::fs::write(base.join("a\\two.bin"), vec![0u8; 20_000]).unwrap();
        std::fs::write(base.join("a\\b\\three.bin"), vec![0u8; 30_000]).unwrap();

        let progress = Progress::default();
        let r = scan(base.to_str().unwrap(), &ScanOptions::default(), &progress);
        assert_eq!(r.files, 3);
        assert_eq!(r.tree.root().size, 60_000);
        assert_eq!(r.tree.root().files, 3);
        let b = r
            .tree
            .find(base.join("a\\B").to_str().unwrap())
            .expect("find is case-insensitive");
        assert_eq!(r.tree.get(b).size, 30_000);
        assert_eq!(r.tree.path(b), base.join("a\\b").to_str().unwrap());
        let top = r.tree.top_files(2);
        assert_eq!(&*r.tree.get(top[0]).name, "three.bin");
        let _ = std::fs::remove_dir_all(&base);
    }
}
