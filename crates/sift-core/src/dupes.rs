//! Fast 2-stage duplicate file finder.
//!
//! 1. Groups non-system, non-cloud, non-link files `>= min_bytes` by exact logical size.
//! 2. Opens files with `FILE_OPEN_NO_RECALL`, deduplicates NTFS hard links by
//!    `(volume_serial, file_index)`, checks live file length, and hashes the
//!    first + last 64 KiB (SHA-256) in parallel.
//! 3. Full-hashes only partial-hash collisions in parallel.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use rayon::prelude::*;
use serde::Serialize;
use sha2::{Digest, Sha256};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
};

use crate::rules::Env;
use crate::tree::{Tree, FLAG_CLOUD, FLAG_DELETED, FLAG_LINK};

const SAMPLE_BYTES: usize = 64 * 1024;
const FULL_BUF: usize = 256 * 1024;
const FILE_OPEN_NO_RECALL: u32 = 0x0040_0000;

type FileId = (u32, u32, u32);
type HashBuckets = HashMap<(u64, [u8; 32]), Vec<(String, i64, Option<FileId>)>>;

#[derive(Debug, Clone, Serialize)]
pub struct DuplicateFile {
    pub path: String,
    pub modified: i64,
    pub keep_score: i32,
    pub keep_recommended: bool,
    pub keep_reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DuplicateGroup {
    pub size: u64,
    pub wasted: u64,
    pub hash: String,
    pub files: Vec<DuplicateFile>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DuplicateReport {
    pub groups: Vec<DuplicateGroup>,
    pub wasted_bytes: u64,
    pub candidates: usize,
    pub elapsed_ms: u64,
    pub cancelled: bool,
}

#[derive(Debug, Clone)]
pub struct DupeCandidate {
    pub path: String,
    pub size: u64,
    pub modified: i64,
}

fn under_ci(path: &str, root: &str) -> bool {
    let root = root.trim_end_matches('\\');
    !root.is_empty()
        && path.len() > root.len() + 1
        && path
            .get(..root.len())
            .is_some_and(|h| h.eq_ignore_ascii_case(root))
        && path.as_bytes()[root.len()] == b'\\'
}

fn is_skip_area(path: &str, root_in_appdata: bool, env: &Env) -> bool {
    let sd = &env.system_drive;
    let lower = path.to_ascii_lowercase();
    under_ci(path, &env.windir)
        || under_ci(path, &format!(r"{sd}\Program Files"))
        || under_ci(path, &format!(r"{sd}\Program Files (x86)"))
        || under_ci(path, &format!(r"{sd}\ProgramData"))
        || under_ci(path, &format!(r"{sd}\$Recycle.Bin"))
        || under_ci(path, &format!(r"{sd}\System Volume Information"))
        || under_ci(path, &format!(r"{sd}\Recovery"))
        || (!root_in_appdata && lower.contains(r"\appdata\"))
        || lower.contains(r"\.git\")
        || lower.contains(r"\node_modules\")
        || lower.contains(r"\target\debug\")
        || lower.contains(r"\target\release\")
}

fn open_no_recall(path: &str) -> Option<File> {
    let ext = crate::actions::extended_path(path);
    OpenOptions::new()
        .read(true)
        .custom_flags(FILE_OPEN_NO_RECALL)
        .open(&ext)
        .or_else(|_| {
            OpenOptions::new()
                .read(true)
                .custom_flags(FILE_OPEN_NO_RECALL)
                .open(path)
        })
        .ok()
}

fn file_identity(f: &File) -> Option<FileId> {
    // SAFETY: a plain C struct of numbers and pointers, for which all zeroes is a valid value.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `f` keeps the handle open and `info` is live.
    let ok = unsafe { GetFileInformationByHandle(f.as_raw_handle() as _, &mut info) };
    if ok == 0 {
        return None;
    }
    if info.nNumberOfLinks <= 1 || (info.nFileIndexHigh == 0 && info.nFileIndexLow == 0) {
        return None;
    }
    Some((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    ))
}

fn read_chunk(f: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = f.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn partial_hash(path: &str, expected_size: u64) -> Option<(Option<FileId>, [u8; 32])> {
    let mut f = open_no_recall(path)?;
    let live_size = f.metadata().ok()?.len();
    if live_size != expected_size {
        return None;
    }
    let fid = file_identity(&f);
    let mut h = Sha256::new();
    let mut buf = vec![0u8; SAMPLE_BYTES];
    let n = read_chunk(&mut f, &mut buf).ok()?;
    h.update(&buf[..n]);
    let mut total = n as u64;
    if expected_size > (SAMPLE_BYTES * 2) as u64 {
        if n < SAMPLE_BYTES {
            return None;
        }
        f.seek(SeekFrom::End(-(SAMPLE_BYTES as i64))).ok()?;
        let n2 = read_chunk(&mut f, &mut buf).ok()?;
        if n2 < SAMPLE_BYTES {
            return None;
        }
        h.update(&buf[..n2]);
    } else if expected_size > SAMPLE_BYTES as u64 {
        let n2 = read_chunk(&mut f, &mut buf).ok()?;
        h.update(&buf[..n2]);
        total += n2 as u64;
        if total != expected_size {
            return None;
        }
    } else if total != expected_size {
        return None;
    }
    Some((fid, h.finalize().into()))
}

fn full_hash(path: &str, expected_size: u64, cancel: &AtomicBool) -> Option<[u8; 32]> {
    let mut f = open_no_recall(path)?;
    let live_size = f.metadata().ok()?.len();
    if live_size != expected_size {
        return None;
    }
    let mut h = Sha256::new();
    let mut buf = vec![0u8; FULL_BUF];
    let mut total = 0u64;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        h.update(&buf[..n]);
    }
    if total != expected_size {
        return None;
    }
    Some(h.finalize().into())
}

fn hex_short(digest: &[u8; 32]) -> String {
    let mut s = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Collects candidate duplicate files from `tree` without holding locks during hashing.
pub fn collect_candidates(tree: &Tree, min_bytes: u64, env: &Env) -> Vec<DupeCandidate> {
    let root_in_appdata = tree
        .nodes
        .first()
        .is_some_and(|r| r.name.to_ascii_lowercase().contains(r"\appdata\"));
    let mut by_size: HashMap<u64, Vec<(String, i64)>> = HashMap::new();
    for i in 1..tree.nodes.len() as u32 {
        let n = tree.get(i);
        if n.is_dir()
            || n.size < min_bytes
            || n.alloc == 0
            || n.flags & (FLAG_CLOUD | FLAG_LINK | FLAG_DELETED) != 0
        {
            continue;
        }
        let path = tree.path(i);
        if is_skip_area(&path, root_in_appdata, env) {
            continue;
        }
        by_size
            .entry(n.size)
            .or_default()
            .push((path, crate::ntdir::filetime_to_unix(n.modified)));
    }
    by_size.retain(|_, v| v.len() >= 2);
    by_size
        .into_iter()
        .flat_map(|(size, list)| {
            list.into_iter().map(move |(path, modified)| DupeCandidate {
                path,
                size,
                modified,
            })
        })
        .collect()
}

fn looks_like_copy_suffix(stem: &str) -> bool {
    let lower = stem.to_ascii_lowercase();
    if lower.ends_with(" - copy") || lower.ends_with("_copy") || lower.ends_with(" copy") {
        return true;
    }
    // Matches `name (1)`..`name (99)` without flagging 4-digit years like `Report (2024)`.
    if let Some(open) = lower.rfind('(') {
        if lower.ends_with(')') && open + 1 < lower.len() - 1 {
            let inside = &lower[open + 1..lower.len() - 1];
            if let Ok(n) = inside.parse::<u32>() {
                if (1..=99).contains(&n) {
                    return true;
                }
            }
        }
    }
    false
}

fn score_canonical_copy(path: &str, is_oldest: bool) -> (i32, String) {
    let lower = path.to_ascii_lowercase();
    let mut score = 0i32;
    let mut reasons: Vec<&'static str> = Vec::new();

    if lower.contains(r"\onedrive\") {
        score += 35;
        reasons.push("in OneDrive");
    } else if lower.contains(r"\documents\")
        || lower.contains(r"\pictures\")
        || lower.contains(r"\projects\")
        || lower.contains(r"\music\")
        || lower.contains(r"\videos\")
    {
        score += 25;
        reasons.push("in primary library");
    }

    if lower.contains(r"\downloads\") {
        score -= 30;
        reasons.push("in Downloads");
    } else if lower.contains(r"\temp\") || lower.contains(r"\tmp\") {
        score -= 40;
        reasons.push("in Temp");
    } else if lower.contains(r"\desktop\") {
        score -= 10;
        reasons.push("on Desktop");
    } else if lower.contains(r"\backup") || lower.contains(r"\old\") || lower.contains(r"\archive")
    {
        score -= 12;
        reasons.push("in backup/archive folder");
    }

    let stem = std::path::Path::new(path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if looks_like_copy_suffix(stem) {
        score -= 25;
        reasons.push("copy suffix in filename");
    }

    let depth = path.bytes().filter(|&b| b == b'\\').count() as i32;
    score -= (depth.min(12)) * 2;

    if is_oldest {
        score += 10;
        reasons.push("oldest copy");
    }

    let reason = if reasons.is_empty() {
        "shortest clean path".into()
    } else {
        reasons.join(", ")
    };
    (score, reason)
}

fn rank_duplicate_files(files: Vec<(String, i64)>) -> Vec<DuplicateFile> {
    let oldest_ts = files.iter().map(|(_, m)| *m).min().unwrap_or(0);
    let mut ranked: Vec<DuplicateFile> = files
        .into_iter()
        .map(|(path, modified)| {
            let (keep_score, keep_reason) =
                score_canonical_copy(&path, modified == oldest_ts && oldest_ts > 0);
            DuplicateFile {
                path,
                modified,
                keep_score,
                keep_recommended: false,
                keep_reason,
            }
        })
        .collect();
    ranked.sort_by(|a, b| {
        b.keep_score
            .cmp(&a.keep_score)
            .then_with(|| a.modified.cmp(&b.modified))
            .then_with(|| a.path.len().cmp(&b.path.len()))
            .then_with(|| a.path.cmp(&b.path))
    });
    if let Some(first) = ranked.first_mut() {
        first.keep_recommended = true;
    }
    ranked
}

fn dedupe_hard_links(files: Vec<(String, i64, Option<FileId>)>) -> Vec<(String, i64)> {
    let mut seen_ids: HashSet<FileId> = HashSet::new();
    let mut out = Vec::with_capacity(files.len());
    for (p, m, fid) in files {
        if let Some(id) = fid {
            if !seen_ids.insert(id) {
                continue;
            }
        }
        out.push((p, m));
    }
    out
}

type Stage1Row = (u64, [u8; 32], String, i64, Option<FileId>);
type FullBuckets = HashMap<(u64, [u8; 32]), Vec<(String, i64)>>;

/// Runs the 2-stage SHA-256 duplicate pass on a pre-collected candidate list.
pub fn hash_candidates(candidates_in: Vec<DupeCandidate>, cancel: &AtomicBool) -> DuplicateReport {
    let start = Instant::now();
    let candidates = candidates_in.len();

    // Stage 1: partial hash + live size check + hard-link file ID in parallel.
    let stage1_hashed: Vec<Stage1Row> = candidates_in
        .into_par_iter()
        .filter_map(|c| {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            let (fid, digest) = partial_hash(&c.path, c.size)?;
            Some((c.size, digest, c.path, c.modified, fid))
        })
        .collect();

    let mut by_partial: HashBuckets = HashMap::new();
    for (sz, d, p, m, fid) in stage1_hashed {
        by_partial.entry((sz, d)).or_default().push((p, m, fid));
    }

    // Stage 2: full SHA-256 for partial collisions after hard-link deduplication.
    let mut groups: Vec<DuplicateGroup> = Vec::new();
    let mut need_full: Vec<(u64, String, i64)> = Vec::new();
    for ((sz, d), raw_files) in by_partial {
        let files = dedupe_hard_links(raw_files);
        if files.len() < 2 {
            continue;
        }
        if sz <= (SAMPLE_BYTES * 2) as u64 {
            let wasted = sz.saturating_mul(files.len() as u64 - 1);
            groups.push(DuplicateGroup {
                size: sz,
                wasted,
                hash: hex_short(&d),
                files: rank_duplicate_files(files),
            });
        } else {
            for (p, m) in files {
                need_full.push((sz, p, m));
            }
        }
    }

    let stage2_hashed: Vec<(u64, [u8; 32], String, i64)> = need_full
        .into_par_iter()
        .filter_map(|(sz, p, m)| {
            let digest = full_hash(&p, sz, cancel)?;
            Some((sz, digest, p, m))
        })
        .collect();

    let mut by_full: FullBuckets = HashMap::new();
    for (sz, d, p, m) in stage2_hashed {
        by_full.entry((sz, d)).or_default().push((p, m));
    }
    for ((sz, d), files) in by_full {
        if files.len() < 2 {
            continue;
        }
        let wasted = sz.saturating_mul(files.len() as u64 - 1);
        groups.push(DuplicateGroup {
            size: sz,
            wasted,
            hash: hex_short(&d),
            files: rank_duplicate_files(files),
        });
    }

    groups.sort_by_key(|g| std::cmp::Reverse(g.wasted));
    let wasted_bytes = groups.iter().map(|g| g.wasted).sum();
    DuplicateReport {
        groups,
        wasted_bytes,
        candidates,
        elapsed_ms: start.elapsed().as_millis() as u64,
        cancelled: cancel.load(Ordering::Relaxed),
    }
}

/// Finds duplicate files in `tree` with logical size `>= min_bytes`.
pub fn find_duplicates(
    tree: &Tree,
    min_bytes: u64,
    env: &Env,
    cancel: &AtomicBool,
) -> DuplicateReport {
    let candidates = collect_candidates(tree, min_bytes, env);
    hash_candidates(candidates, cancel)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{scan, Progress, ScanOptions};

    fn dummy_env() -> Env {
        Env {
            user_profile: r"C:\Users\nobody".into(),
            local_app_data: r"C:\Users\nobody\AppData\Local".into(),
            app_data: r"C:\Users\nobody\AppData\Roaming".into(),
            temp: r"C:\Users\nobody\AppData\Local\Temp".into(),
            windir: r"C:\Windows".into(),
            system_drive: "C:".into(),
            now: 0,
        }
    }

    #[test]
    fn detects_exact_duplicates_and_ignores_partial_collisions() {
        let base = std::env::temp_dir().join(format!("sift-dupe-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let mut a = vec![0xABu8; 200_000];
        let b = a.clone();
        a[100_000] = 0xCD;
        std::fs::write(base.join("copy1.bin"), &b).unwrap();
        std::fs::write(base.join("copy2.bin"), &b).unwrap();
        std::fs::write(base.join("diff-mid.bin"), &a).unwrap();
        std::fs::write(base.join("unique.bin"), vec![1u8; 150_000]).unwrap();
        // Hard link to copy1.bin must NOT be counted as a separate wasted duplicate.
        let _ = std::fs::hard_link(base.join("copy1.bin"), base.join("copy1-hardlink.bin"));

        let res = scan(
            base.to_str().unwrap(),
            &ScanOptions::default(),
            &Progress::default(),
        );
        let rep = find_duplicates(&res.tree, 100_000, &dummy_env(), &AtomicBool::new(false));
        let _ = std::fs::remove_dir_all(&base);

        assert_eq!(rep.groups.len(), 1);
        assert_eq!(rep.groups[0].files.len(), 2);
        assert_eq!(rep.wasted_bytes, 200_000);
    }

    #[test]
    fn ignores_grown_cached_files_that_diverged() {
        let base = std::env::temp_dir().join(format!("sift-dupe-grow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let p1 = base.join("a.bin");
        let p2 = base.join("b.bin");
        let prefix = vec![0x11u8; 100_000];
        std::fs::write(&p1, &prefix).unwrap();
        std::fs::write(&p2, &prefix).unwrap();

        let res = scan(
            base.to_str().unwrap(),
            &ScanOptions::default(),
            &Progress::default(),
        );
        // Files grow differently after cached scan (old tree still says 100_000 <= 128 KiB).
        let mut g1 = prefix.clone();
        g1.extend_from_slice(&[0x22u8; 50_000]);
        let mut g2 = prefix;
        g2.extend_from_slice(&[0x33u8; 50_000]);
        std::fs::write(&p1, &g1).unwrap();
        std::fs::write(&p2, &g2).unwrap();

        let rep = find_duplicates(&res.tree, 50_000, &dummy_env(), &AtomicBool::new(false));
        let _ = std::fs::remove_dir_all(&base);
        assert!(rep.groups.is_empty());
    }

    #[test]
    fn ranks_canonical_copy_ahead_of_downloads_copy_suffix() {
        let ranked = rank_duplicate_files(vec![
            (r"C:\Users\me\Downloads\report (1).pdf".into(), 200),
            (r"C:\Users\me\Documents\report.pdf".into(), 100),
            (r"C:\Users\me\Desktop\report - Copy.pdf".into(), 150),
        ]);
        assert_eq!(ranked[0].path, r"C:\Users\me\Documents\report.pdf");
        assert!(ranked[0].keep_recommended);
        assert!(!ranked[1].keep_recommended);
        assert!(!ranked[2].keep_recommended);

        // Year parentheses like `(2024)` must NOT be penalized as duplicate copy suffixes.
        assert!(looks_like_copy_suffix("report (1)"));
        assert!(looks_like_copy_suffix("report (12)"));
        assert!(!looks_like_copy_suffix("report (2024)"));
        assert!(!looks_like_copy_suffix("report (0)"));
    }
}
