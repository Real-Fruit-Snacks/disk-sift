//! Scan snapshot cache and dismissed-suggestion storage.
//!
//! Files live under `%LOCALAPPDATA%\tools.rfs.disk-sift\`:
//! - `scans\<key>.sift` — compact binary dump of a [`ScanResult`]
//! - `scans\latest.txt` — root path of the most recent saved scan
//! - `ignored.json` — suggestion IDs dismissed by the user

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

use crate::scan::{ScanMethod, ScanResult};
use crate::tree::{Node, Tree, NO_PARENT};

const MAGIC: &[u8; 8] = b"SIFT0001";
const VERSION: u32 = 2;
const MIN_NODE_WIRE_BYTES: u64 = 51; // 3*u32 + 4*u64 + u32 + u8 + u16
const MAX_HISTORY_PER_ROOT: usize = 8;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotMeta {
    pub id: String,
    pub root: String,
    pub saved_at: i64,
    pub files: u64,
    pub dirs: u64,
    pub allocated: u64,
    pub method: ScanMethod,
}

pub fn data_dir() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")?;
    Some(PathBuf::from(base).join("tools.rfs.disk-sift"))
}

fn scan_key(root: &str) -> String {
    let norm = crate::scan::normalize_root(root);
    if norm.len() == 3 && norm.as_bytes()[1] == b':' && norm.as_bytes()[2] == b'\\' {
        return format!("drive-{}", norm.as_bytes()[0].to_ascii_lowercase() as char);
    }
    // FNV-1a 64-bit hash for arbitrary subfolder scans.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in norm.to_ascii_lowercase().bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("dir-{h:016x}")
}

fn write_u8(w: &mut impl Write, v: u8) -> std::io::Result<()> {
    w.write_all(&[v])
}
fn write_u16(w: &mut impl Write, v: u16) -> std::io::Result<()> {
    w.write_all(&v.to_le_bytes())
}
fn write_u32(w: &mut impl Write, v: u32) -> std::io::Result<()> {
    w.write_all(&v.to_le_bytes())
}
fn write_u64(w: &mut impl Write, v: u64) -> std::io::Result<()> {
    w.write_all(&v.to_le_bytes())
}
fn write_i64(w: &mut impl Write, v: i64) -> std::io::Result<()> {
    w.write_all(&v.to_le_bytes())
}

fn read_u8(r: &mut impl Read) -> std::io::Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}
fn read_u16(r: &mut impl Read) -> std::io::Result<u16> {
    let mut b = [0u8; 2];
    r.read_exact(&mut b)?;
    Ok(u16::from_le_bytes(b))
}
fn read_u32(r: &mut impl Read) -> std::io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}
fn read_u64(r: &mut impl Read) -> std::io::Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}
fn read_i64(r: &mut impl Read) -> std::io::Result<i64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(i64::from_le_bytes(b))
}

fn invalid_data(msg: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg)
}

/// Nothing becomes visible to readers until commit. A cancelled or failed
/// write only removes the temporary file that this process created.
struct StagedFile {
    tmp: PathBuf,
    destination: PathBuf,
}

/// A temporary name of this process's own next to `path`, in a folder that exists.
fn staging_path(path: &Path) -> std::io::Result<PathBuf> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    Ok(path.with_extension(format!("sift.{}.{seq}.tmp", std::process::id())))
}

impl StagedFile {
    fn create(
        path: &Path,
        write: impl FnOnce(&mut File) -> std::io::Result<()>,
    ) -> std::io::Result<Self> {
        let tmp = staging_path(path)?;
        let mut file = File::create_new(&tmp)?;
        let staged = Self {
            tmp,
            destination: path.to_owned(),
        };
        let result = write(&mut file);
        drop(file);
        result?;
        Ok(staged)
    }

    /// Stages the same finished file for a second path: a hard link, or a copy on a drive
    /// without them. Saves replace files and never change one, so the two stay independent.
    fn also_at(&self, path: &Path) -> std::io::Result<Self> {
        let copy = Self {
            tmp: staging_path(path)?,
            destination: path.to_owned(),
        };
        if fs::hard_link(&self.tmp, &copy.tmp).is_err() {
            fs::copy(&self.tmp, &copy.tmp)?;
        }
        Ok(copy)
    }

    fn commit(mut self) -> std::io::Result<()> {
        fs::rename(&self.tmp, &self.destination)?;
        self.tmp.clear();
        Ok(())
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if !self.tmp.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.tmp);
        }
    }
}

fn stage_scan(
    path: &Path,
    result: &ScanResult,
    saved_at: i64,
    mut progress: impl FnMut(usize) -> std::io::Result<()>,
) -> std::io::Result<StagedFile> {
    StagedFile::create(path, |file| {
        let mut w = BufWriter::with_capacity(256 * 1024, file);
        w.write_all(MAGIC)?;
        write_u32(&mut w, VERSION)?;
        write_i64(&mut w, saved_at)?;
        write_u64(&mut w, result.elapsed_ms)?;
        write_u64(&mut w, result.files)?;
        write_u64(&mut w, result.dirs)?;
        write_u64(&mut w, result.denied)?;
        write_u32(&mut w, result.threads as u32)?;
        write_u8(
            &mut w,
            if result.method == ScanMethod::Mft {
                1
            } else {
                0
            },
        )?;
        write_u8(&mut w, u8::from(result.cancelled))?;
        let root_b = result.root.as_bytes();
        write_u32(&mut w, root_b.len() as u32)?;
        w.write_all(root_b)?;
        let count = u32::try_from(result.tree.nodes.len())
            .map_err(|_| invalid_data("tree exceeds u32 node limit"))?;
        write_u32(&mut w, count)?;

        for (index, n) in result.tree.nodes.iter().enumerate() {
            if index % 2048 == 0 {
                progress(index)?;
            }
            write_u32(&mut w, n.parent)?;
            write_u32(&mut w, n.first_child)?;
            write_u32(&mut w, n.child_count)?;
            write_u64(&mut w, n.size)?;
            write_u64(&mut w, n.alloc)?;
            write_u64(&mut w, n.modified)?;
            write_u64(&mut w, n.accessed)?;
            write_u32(&mut w, n.files)?;
            write_u8(&mut w, n.flags)?;
            let nb = n.name.as_bytes();
            let nlen = nb.len().min(u16::MAX as usize);
            write_u16(&mut w, nlen as u16)?;
            w.write_all(&nb[..nlen])?;
        }
        w.flush()
    })
}

/// Writes the entire snapshot or leaves the old file intact.
pub fn write_scan(path: &Path, result: &ScanResult, saved_at: i64) -> std::io::Result<()> {
    stage_scan(path, result, saved_at, |_| Ok(()))?.commit()
}

/// Reads a saved scan snapshot back into `(ScanResult, saved_at_unix)`,
/// validating header bounds and tree invariants against corrupt files.
pub fn read_scan(path: &Path) -> std::io::Result<(ScanResult, i64)> {
    let file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut r = BufReader::with_capacity(256 * 1024, file);
    let mut magic = [0u8; 8];
    r.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(invalid_data("invalid scan cache header"));
    }
    let ver = read_u32(&mut r)?;
    if ver != VERSION {
        return Err(invalid_data("unsupported scan cache version"));
    }
    let saved_at = read_i64(&mut r)?;
    let elapsed_ms = read_u64(&mut r)?;
    let files = read_u64(&mut r)?;
    let dirs = read_u64(&mut r)?;
    let denied = read_u64(&mut r)?;
    let threads = read_u32(&mut r)? as usize;
    let method = if read_u8(&mut r)? == 1 {
        ScanMethod::Mft
    } else {
        ScanMethod::Walk
    };
    let cancelled = read_u8(&mut r)? != 0;
    let root_len = read_u32(&mut r)? as usize;
    if root_len > 4096 {
        return Err(invalid_data("root path too long"));
    }
    let mut root_b = vec![0u8; root_len];
    r.read_exact(&mut root_b)?;
    let root = String::from_utf8_lossy(&root_b).into_owned();

    let count = read_u32(&mut r)? as usize;
    let max_possible = (file_len / MIN_NODE_WIRE_BYTES) as usize;
    if count == 0 || count > max_possible {
        return Err(invalid_data("corrupt node count in scan cache"));
    }
    let mut nodes = Vec::with_capacity(count);
    let mut name_buf = Vec::with_capacity(256);
    for i in 0..count {
        let parent = read_u32(&mut r)?;
        let first_child = read_u32(&mut r)?;
        let child_count = read_u32(&mut r)?;
        let size = read_u64(&mut r)?;
        let alloc = read_u64(&mut r)?;
        let modified = read_u64(&mut r)?;
        let accessed = read_u64(&mut r)?;
        let n_files = read_u32(&mut r)?;
        let flags = read_u8(&mut r)?;
        let nlen = read_u16(&mut r)? as usize;

        if i == 0 {
            if parent != NO_PARENT {
                return Err(invalid_data("corrupt root parent in scan cache"));
            }
        } else if (parent as usize) >= i {
            return Err(invalid_data("corrupt parent index in scan cache"));
        }
        if child_count > 0 {
            let Some(end) = first_child.checked_add(child_count) else {
                return Err(invalid_data("corrupt child range overflow in scan cache"));
            };
            if (end as usize) > count || (first_child as usize) <= i {
                return Err(invalid_data("corrupt child range in scan cache"));
            }
        }

        name_buf.resize(nlen, 0);
        r.read_exact(&mut name_buf)?;
        let name: Box<str> = String::from_utf8_lossy(&name_buf).into();
        nodes.push(Node {
            name,
            parent,
            first_child,
            child_count,
            size,
            alloc,
            modified,
            accessed,
            files: n_files,
            flags,
        });
    }

    Ok((
        ScanResult {
            root,
            tree: Tree { nodes },
            elapsed_ms,
            files,
            dirs,
            denied,
            cancelled,
            threads,
            method,
        },
        saved_at,
    ))
}

/// Reads only the header and root node's allocation from a `.sift` file so
/// snapshot history listings stay instantaneous.
pub fn read_scan_meta(path: &Path, id: String) -> std::io::Result<SnapshotMeta> {
    let file = File::open(path)?;
    let mut r = BufReader::with_capacity(4096, file);
    let mut magic = [0u8; 8];
    r.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(invalid_data("invalid scan cache header"));
    }
    let ver = read_u32(&mut r)?;
    if ver != VERSION {
        return Err(invalid_data("unsupported scan cache version"));
    }
    let saved_at = read_i64(&mut r)?;
    let _elapsed_ms = read_u64(&mut r)?;
    let files = read_u64(&mut r)?;
    let dirs = read_u64(&mut r)?;
    let _denied = read_u64(&mut r)?;
    let _threads = read_u32(&mut r)?;
    let method = if read_u8(&mut r)? == 1 {
        ScanMethod::Mft
    } else {
        ScanMethod::Walk
    };
    let _cancelled = read_u8(&mut r)?;
    let root_len = read_u32(&mut r)? as usize;
    if root_len > 4096 {
        return Err(invalid_data("root path too long"));
    }
    let mut root_b = vec![0u8; root_len];
    r.read_exact(&mut root_b)?;
    let root = String::from_utf8_lossy(&root_b).into_owned();
    let count = read_u32(&mut r)?;
    if count == 0 {
        return Err(invalid_data("corrupt zero node count in scan cache"));
    }
    let _parent = read_u32(&mut r)?;
    let _first_child = read_u32(&mut r)?;
    let _child_count = read_u32(&mut r)?;
    let _size = read_u64(&mut r)?;
    let allocated = read_u64(&mut r)?;
    Ok(SnapshotMeta {
        id,
        root,
        saved_at,
        files,
        dirs,
        allocated,
        method,
    })
}

fn validate_snapshot_id(id: &str) -> Option<(&str, &str)> {
    let (key, ts) = id.split_once('/')?;
    if key.is_empty()
        || key.len() > 64
        || ts.is_empty()
        || ts.len() > 20
        || !key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        || !ts.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((key, ts))
}

fn prune_history(dir: &Path, keep: usize) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut entries: Vec<(u64, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("sift") {
                return None;
            }
            let ts = p.file_stem()?.to_str()?.parse::<u64>().ok()?;
            Some((ts, p))
        })
        .collect();
    if entries.len() <= keep {
        return;
    }
    entries.sort_by_key(|(ts, _)| *ts);
    for (_, p) in entries.iter().take(entries.len() - keep) {
        let _ = fs::remove_file(p);
    }
}

/// Reports the outcome of the desktop's optional background save.
#[derive(Debug)]
pub struct SaveReceipt {
    pub saved_at: i64,
    pub history_saved: bool,
}

/// Callback arguments count completed and total records. The history entry is
/// the same file, so it adds none. Returning false discards what was staged.
/// The final (total, total) callback is the last chance to cancel.
pub fn save_latest_with_progress(
    result: &ScanResult,
    progress: impl FnMut(u64, u64) -> bool,
) -> std::io::Result<SaveReceipt> {
    let base = data_dir().ok_or_else(|| std::io::Error::other("LOCALAPPDATA is not set"))?;
    save_in(&base.join("scans"), result, true, progress)
}

/// Saves the latest scan and appends a timestamped entry to rolling history.
pub fn save_latest(result: &ScanResult) -> std::io::Result<i64> {
    save_scan_with_history(result, true)
}

/// Replaces the latest scan after a cleanup without adding a history entry.
pub fn update_latest_in_place(result: &ScanResult) -> std::io::Result<i64> {
    save_scan_with_history(result, false)
}

fn save_scan_with_history(result: &ScanResult, record_history: bool) -> std::io::Result<i64> {
    let Some(base) = data_dir() else {
        return Ok(0);
    };
    save_in(&base.join("scans"), result, record_history, |_, _| true).map(|r| r.saved_at)
}

fn save_in(
    scans: &Path,
    result: &ScanResult,
    record_history: bool,
    mut progress: impl FnMut(u64, u64) -> bool,
) -> std::io::Result<SaveReceipt> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let key = scan_key(&result.root);
    let history = record_history && !result.cancelled && now > 0;
    let total = result.tree.nodes.len() as u64;
    let mut checkpoint = |done| {
        if progress(done, total) {
            Ok(())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "save stopped",
            ))
        }
    };
    let latest = stage_scan(&scans.join(format!("{key}.sift")), result, now, |i| {
        checkpoint(i as u64)
    })?;
    let pointer = StagedFile::create(&scans.join("latest.txt"), |file| {
        file.write_all(result.root.as_bytes())
    })?;
    let hdir = scans.join("history").join(&key);
    // History is best effort. Defer publishing *both* files so cancelling
    // also preserves the previous latest snapshot.
    let snapshot = history
        .then(|| latest.also_at(&hdir.join(format!("{now}.sift"))).ok())
        .flatten();
    checkpoint(total)?;
    latest.commit()?;
    pointer.commit()?;
    let history_saved = snapshot.is_some_and(|file| file.commit().is_ok());
    if history_saved {
        prune_history(&hdir, MAX_HISTORY_PER_ROOT);
    }
    Ok(SaveReceipt {
        saved_at: now,
        history_saved,
    })
}

/// Loads the most recently saved scan, if one exists and is readable.
pub fn load_latest() -> Option<(ScanResult, i64)> {
    let scans = data_dir()?.join("scans");
    let root = fs::read_to_string(scans.join("latest.txt")).ok()?;
    let key = scan_key(root.trim());
    read_scan(&scans.join(format!("{key}.sift"))).ok()
}

/// Loads the latest cached scan for a specific `root`, if present.
pub fn load_for_root(root: &str) -> Option<(ScanResult, i64)> {
    let scans = data_dir()?.join("scans");
    let key = scan_key(root);
    read_scan(&scans.join(format!("{key}.sift"))).ok()
}

/// Lists saved historical snapshots (newest first), optionally filtered to one root.
pub fn list_snapshots(root: Option<&str>) -> Vec<SnapshotMeta> {
    let Some(base) = data_dir() else {
        return Vec::new();
    };
    let hroot = base.join("scans").join("history");
    let dirs: Vec<(String, PathBuf)> = if let Some(r) = root {
        let key = scan_key(r);
        vec![(key.clone(), hroot.join(key))]
    } else {
        let Ok(rd) = fs::read_dir(&hroot) else {
            return Vec::new();
        };
        rd.flatten()
            .filter_map(|e| {
                let p = e.path();
                if !p.is_dir() {
                    return None;
                }
                let key = e.file_name().to_str()?.to_string();
                Some((key, p))
            })
            .collect()
    };

    let mut out = Vec::new();
    for (key, dir) in dirs {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("sift") {
                continue;
            }
            let Some(stem) = p.file_stem().and_then(|x| x.to_str()) else {
                continue;
            };
            let id = format!("{key}/{stem}");
            if validate_snapshot_id(&id).is_none() {
                continue;
            }
            if let Ok(meta) = read_scan_meta(&p, id) {
                out.push(meta);
            }
        }
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.saved_at));
    out
}

/// Loads a historical snapshot by validated `id` (`<key>/<timestamp>`).
pub fn load_snapshot(id: &str) -> Option<(ScanResult, i64)> {
    let (key, ts) = validate_snapshot_id(id)?;
    let path = data_dir()?
        .join("scans")
        .join("history")
        .join(key)
        .join(format!("{ts}.sift"));
    read_scan(&path).ok()
}

/// Loads dismissed suggestion IDs from `ignored.json`.
pub fn load_ignored() -> HashSet<String> {
    let Some(path) = data_dir().map(|d| d.join("ignored.json")) else {
        return HashSet::new();
    };
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
        .map(|v| v.into_iter().collect())
        .unwrap_or_default()
}

/// Persists dismissed suggestion IDs to `ignored.json`.
pub fn save_ignored(ids: &HashSet<String>) -> std::io::Result<()> {
    let Some(base) = data_dir() else {
        return Ok(());
    };
    fs::create_dir_all(&base)?;
    let mut sorted: Vec<&String> = ids.iter().collect();
    sorted.sort();
    let json = serde_json::to_string_pretty(&sorted)?;
    fs::write(base.join("ignored.json"), json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::{FLAG_DIR, NO_PARENT};

    fn sample_scan() -> ScanResult {
        let tree = Tree {
            nodes: vec![
                Node {
                    name: r"C:\".into(),
                    parent: NO_PARENT,
                    first_child: 1,
                    child_count: 1,
                    size: 1234,
                    alloc: 4096,
                    modified: 100,
                    accessed: 555,
                    files: 1,
                    flags: FLAG_DIR,
                },
                Node {
                    name: "hello.bin".into(),
                    parent: 0,
                    first_child: 0,
                    child_count: 0,
                    size: 1234,
                    alloc: 4096,
                    modified: 100,
                    accessed: 777,
                    files: 0,
                    flags: 0,
                },
            ],
        };
        ScanResult {
            root: r"C:\".into(),
            tree,
            elapsed_ms: 420,
            files: 1,
            dirs: 1,
            denied: 0,
            cancelled: false,
            threads: 8,
            method: ScanMethod::Mft,
        }
    }

    #[test]
    fn scan_cache_round_trips() {
        let res = sample_scan();
        let path =
            std::env::temp_dir().join(format!("sift-cache-test-{}.sift", std::process::id()));
        write_scan(&path, &res, 1_700_000_000).unwrap();
        let (loaded, saved_at) = read_scan(&path).unwrap();
        let _ = fs::remove_file(&path);
        assert_eq!(saved_at, 1_700_000_000);
        assert_eq!(loaded.root, r"C:\");
        assert_eq!(loaded.method, ScanMethod::Mft);
        assert_eq!(loaded.tree.nodes.len(), 2);
        assert_eq!(&*loaded.tree.get(1).name, "hello.bin");
        assert_eq!(loaded.tree.get(1).accessed, 777);
        assert_eq!(loaded.tree.get(0).alloc, 4096);
    }

    fn snapshot_dir(test: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sift-{test}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn stopping_a_save_preserves_the_last_good_scan_and_history() {
        let dir = snapshot_dir("cancel");
        let latest = dir.join("drive-c.sift");
        let pointer = dir.join("latest.txt");
        let history = dir.join("history/drive-c");
        let previous = sample_scan();
        write_scan(&latest, &previous, 123).unwrap();
        write_scan(&history.join("123.sift"), &previous, 123).unwrap();
        fs::write(&pointer, r"D:\").unwrap();
        let original = fs::read(&latest).unwrap();

        let mut scan = sample_scan();
        scan.tree.nodes.resize(8192, scan.tree.nodes[1].clone());
        scan.tree.nodes[0].child_count = 8191;
        let count = scan.tree.nodes.len() as u64;
        for stop_at in [0, 2048, 6144, count] {
            let mut last = 0;
            let attempt = save_in(&dir, &scan, true, |done, total| {
                assert_eq!(total, count);
                assert!(done >= last);
                last = done;
                done < stop_at
            });
            assert_eq!(attempt.unwrap_err().kind(), std::io::ErrorKind::Interrupted);
            assert_eq!(last, stop_at);
            assert_eq!(fs::read(&latest).unwrap(), original);
            assert_eq!(fs::read_to_string(&pointer).unwrap(), r"D:\");
            assert_eq!(fs::read(history.join("123.sift")).unwrap(), original);
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 3);
            assert_eq!(fs::read_dir(&history).unwrap().count(), 1);
        }

        let saved = save_in(&dir, &scan, true, |_, _| true).unwrap();
        assert!(saved.history_saved);
        assert_eq!(fs::read_to_string(pointer).unwrap(), scan.root);
        let new_path = history.join(format!("{}.sift", saved.saved_at));
        assert_eq!(fs::read(&latest).unwrap(), fs::read(&new_path).unwrap());
        let (loaded, stamp) = read_scan(&new_path).unwrap();
        assert_eq!(stamp, saved.saved_at);
        assert_eq!(loaded.tree.nodes.len(), scan.tree.nodes.len());
        assert_eq!(fs::read(history.join("123.sift")).unwrap(), original);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn history_stays_as_it_was_when_the_latest_scan_changes() {
        let dir = snapshot_dir("history-link");
        let mut scan = sample_scan();
        let first = save_in(&dir, &scan, true, |_, _| true).unwrap();
        let latest = dir.join("drive-c.sift");
        let entry = dir.join(format!("history/drive-c/{}.sift", first.saved_at));
        let original = fs::read(&entry).unwrap();
        assert_eq!(fs::read(&latest).unwrap(), original);

        // A cleanup replaces the latest scan only.
        scan.tree.nodes[1].size = 99;
        save_in(&dir, &scan, false, |_, _| true).unwrap();
        assert_eq!(read_scan(&latest).unwrap().0.tree.get(1).size, 99);
        assert_eq!(fs::read(&entry).unwrap(), original);

        // Deleting the latest scan leaves the entry readable.
        fs::remove_file(&latest).unwrap();
        assert_eq!(read_scan(&entry).unwrap().0.tree.get(1).size, 1234);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cache_failure_is_reported_and_history_failure_keeps_latest() {
        let dir = snapshot_dir("unwritable");
        let scan = sample_scan();
        fs::write(dir.join("history"), "not a directory").unwrap();
        let saved = save_in(&dir, &scan, true, |_, _| true).unwrap();
        assert!(!saved.history_saved);
        let latest = dir.join("drive-c.sift");
        assert_eq!(read_scan(&latest).unwrap().1, saved.saved_at);
        assert!(save_in(&latest, &scan, true, |_, _| true).is_err());
        assert_eq!(read_scan(&latest).unwrap().1, saved.saved_at);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 3);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rejects_corrupt_cache_counts_and_cycles() {
        let path = std::env::temp_dir().join(format!("sift-cache-bad-{}.sift", std::process::id()));
        // Valid header with bogus count = u32::MAX -> must return Err, never OOM.
        let mut buf = Vec::new();
        buf.extend_from_slice(MAGIC);
        buf.extend_from_slice(&VERSION.to_le_bytes());
        buf.extend_from_slice(&0i64.to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.push(0);
        buf.push(0);
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(br"C:\");
        buf.extend_from_slice(&u32::MAX.to_le_bytes());
        fs::write(&path, &buf).unwrap();
        assert!(read_scan(&path).is_err());

        // Count = 0 -> Err.
        let len = buf.len();
        buf[len - 4..].copy_from_slice(&0u32.to_le_bytes());
        fs::write(&path, &buf).unwrap();
        assert!(read_scan(&path).is_err());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_damaged_snapshot_is_refused_or_still_a_sound_tree() {
        let dir = snapshot_dir("damaged");
        let path = dir.join("scan.sift");
        let mut scan = sample_scan();
        scan.method = ScanMethod::Walk;
        write_scan(&path, &scan, 1_700_000_000).unwrap();
        let whole = fs::read(&path).unwrap();
        let meta = read_scan_meta(&path, "drive-c/1".into()).unwrap();
        assert_eq!(
            (&*meta.root, meta.saved_at, meta.files, meta.dirs),
            (r"C:\", 1_700_000_000, 1, 1)
        );
        assert_eq!((meta.allocated, meta.method), (4096, ScanMethod::Walk));

        for end in 0..whole.len() {
            fs::write(&path, &whole[..end]).unwrap();
            assert!(read_scan(&path).is_err(), "cut at {end}");
        }
        for at in 0..whole.len() {
            for change in [0x01, 0x80, 0xff] {
                let mut bytes = whole.clone();
                bytes[at] ^= change;
                fs::write(&path, &bytes).unwrap();
                let _ = read_scan_meta(&path, "drive-c/1".into());
                let Ok((loaded, _)) = read_scan(&path) else {
                    continue;
                };
                // What is accepted never points outside itself or back up.
                let count = loaded.tree.nodes.len();
                for (i, n) in loaded.tree.nodes.iter().enumerate() {
                    let end = n.first_child as usize + n.child_count as usize;
                    let children = n.first_child as usize > i && end <= count;
                    assert!(n.child_count == 0 || children, "byte {at}");
                    let root = i == 0 && n.parent == NO_PARENT;
                    assert!(root || (n.parent as usize) < i, "byte {at}");
                }
            }
        }
        // Another kind of file, or one from another version, is not read at all.
        for (at, value) in [(0, b'X'), (8, 1), (8, 3)] {
            let mut bytes = whole.clone();
            bytes[at] = value;
            fs::write(&path, &bytes).unwrap();
            assert!(read_scan(&path).is_err());
            assert!(read_scan_meta(&path, "drive-c/1".into()).is_err());
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_snapshot_id_cannot_lead_out_of_the_history() {
        assert_eq!(
            validate_snapshot_id("drive-c/1700000000"),
            Some(("drive-c", "1700000000"))
        );
        for id in [
            "",
            "/",
            "drive-c",
            "drive-c/",
            "/1700000000",
            "../1700000000",
            "drive-c/..",
            "drive-c/1/2",
            r"drive-c\..\x/1",
            "drive-c/1700000000.sift",
            "C:/1",
            "DRIVE-C/1",
            "drive-c/-1",
            "drive-c/123456789012345678901",
        ] {
            assert_eq!(validate_snapshot_id(id), None, "{id}");
        }
        assert!(validate_snapshot_id(&format!("{}/1", "a".repeat(65))).is_none());
        // Every location that can be scanned gets a name that passes.
        for root in [
            r"C:\",
            r"\\server\share$",
            "D:\\B\u{00FC}cher & Co\\..",
            "x",
        ] {
            let id = format!("{}/1", scan_key(root));
            assert!(validate_snapshot_id(&id).is_some(), "{id}");
        }
    }

    #[test]
    fn pruning_removes_only_the_oldest_snapshots() {
        let dir = snapshot_dir("prune");
        // Sorted as text, 99 would be the newest.
        for name in ["99.sift", "100.sift", "101.sift", "102.sift"] {
            fs::write(dir.join(name), name).unwrap();
        }
        for name in ["notes.txt", "1.txt", "old.sift", "5.sift.tmp"] {
            fs::write(dir.join(name), name).unwrap();
        }
        let left = || {
            let mut names: Vec<_> = fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        };
        prune_history(&dir, 4);
        assert_eq!(left().len(), 8);
        prune_history(&dir, 2);
        assert_eq!(
            left(),
            [
                "1.txt",
                "101.sift",
                "102.sift",
                "5.sift.tmp",
                "notes.txt",
                "old.sift"
            ]
        );
        prune_history(&dir.join("missing"), 0);
        fs::remove_dir_all(&dir).unwrap();
    }
}
