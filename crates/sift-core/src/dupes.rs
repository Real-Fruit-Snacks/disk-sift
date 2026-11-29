//! Fast 2-stage duplicate file finder.
//!
//! 1. Groups non-system, non-cloud files `>= min_bytes` by exact logical size.
//! 2. Hashes the first 64 KiB + last 64 KiB (SHA-256) in parallel for buckets
//!    with 2+ files.
//! 3. Full-hashes only partial-hash collisions in parallel.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use rayon::prelude::*;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::rules::Env;
use crate::tree::{Tree, FLAG_CLOUD, FLAG_LINK};

const SAMPLE_BYTES: usize = 64 * 1024;
const FULL_BUF: usize = 256 * 1024;

type HashBuckets = HashMap<(u64, [u8; 32]), Vec<(String, i64)>>;

#[derive(Debug, Clone, Serialize)]
pub struct DuplicateFile {
    pub path: String,
    pub modified: i64,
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

fn is_skip_area(path: &str, root_in_appdata: bool, env: &Env) -> bool {
    let sd = &env.system_drive;
    let lower = path.to_ascii_lowercase();
    let starts = |prefix: &str| {
        path.get(..prefix.len())
            .is_some_and(|h| h.eq_ignore_ascii_case(prefix))
    };
    starts(&env.windir)
        || starts(&format!(r"{sd}\Program Files"))
        || starts(&format!(r"{sd}\ProgramData"))
        || starts(&format!(r"{sd}\$Recycle.Bin"))
        || starts(&format!(r"{sd}\System Volume Information"))
        || starts(&format!(r"{sd}\Recovery"))
        || (!root_in_appdata && lower.contains(r"\appdata\"))
        || lower.contains(r"\.git\")
        || lower.contains(r"\node_modules\")
        || lower.contains(r"\target\")
}

fn partial_hash(path: &str, size: u64) -> Option<[u8; 32]> {
    let mut f = File::open(path).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; SAMPLE_BYTES];
    let n = f.read(&mut buf).ok()?;
    h.update(&buf[..n]);
    if size > (SAMPLE_BYTES * 2) as u64 {
        f.seek(SeekFrom::End(-(SAMPLE_BYTES as i64))).ok()?;
        let n2 = f.read(&mut buf).ok()?;
        h.update(&buf[..n2]);
    } else if size > SAMPLE_BYTES as u64 {
        let n2 = f.read(&mut buf).ok()?;
        h.update(&buf[..n2]);
    }
    Some(h.finalize().into())
}

fn full_hash(path: &str, cancel: &AtomicBool) -> Option<[u8; 32]> {
    let mut f = File::open(path).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; FULL_BUF];
    loop {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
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

/// Finds duplicate files in `tree` with logical size `>= min_bytes`.
pub fn find_duplicates(
    tree: &Tree,
    min_bytes: u64,
    env: &Env,
    cancel: &AtomicBool,
) -> DuplicateReport {
    let start = Instant::now();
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
            || n.flags & (FLAG_CLOUD | FLAG_LINK) != 0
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
    let candidates: usize = by_size.values().map(Vec::len).sum();

    // Stage 1: partial hash in parallel.
    let stage1_items: Vec<(u64, String, i64)> = by_size
        .into_iter()
        .flat_map(|(sz, list)| list.into_iter().map(move |(p, m)| (sz, p, m)))
        .collect();
    let stage1_hashed: Vec<(u64, [u8; 32], String, i64)> = stage1_items
        .into_par_iter()
        .filter_map(|(sz, p, m)| {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            let digest = partial_hash(&p, sz)?;
            Some((sz, digest, p, m))
        })
        .collect();

    let mut by_partial: HashBuckets = HashMap::new();
    for (sz, d, p, m) in stage1_hashed {
        by_partial.entry((sz, d)).or_default().push((p, m));
    }
    by_partial.retain(|_, v| v.len() >= 2);

    // Stage 2: full SHA-256 only for partial collisions (files <= 128 KiB were
    // already hashed in full during stage 1).
    let mut groups: Vec<DuplicateGroup> = Vec::new();
    let mut need_full: Vec<(u64, String, i64)> = Vec::new();
    for ((sz, d), mut files) in by_partial {
        if sz <= (SAMPLE_BYTES * 2) as u64 {
            files.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
            let wasted = sz * (files.len() as u64 - 1);
            groups.push(DuplicateGroup {
                size: sz,
                wasted,
                hash: hex_short(&d),
                files: files
                    .into_iter()
                    .map(|(path, modified)| DuplicateFile { path, modified })
                    .collect(),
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
            let digest = full_hash(&p, cancel)?;
            Some((sz, digest, p, m))
        })
        .collect();

    let mut by_full: HashBuckets = HashMap::new();
    for (sz, d, p, m) in stage2_hashed {
        by_full.entry((sz, d)).or_default().push((p, m));
    }
    for ((sz, d), mut files) in by_full {
        if files.len() < 2 {
            continue;
        }
        files.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
        let wasted = sz * (files.len() as u64 - 1);
        groups.push(DuplicateGroup {
            size: sz,
            wasted,
            hash: hex_short(&d),
            files: files
                .into_iter()
                .map(|(path, modified)| DuplicateFile { path, modified })
                .collect(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{scan, Progress, ScanOptions};

    #[test]
    fn detects_exact_duplicates_and_ignores_partial_collisions() {
        let base = std::env::temp_dir().join(format!("sift-dupe-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let mut a = vec![0xABu8; 200_000];
        let b = a.clone();
        a[100_000] = 0xCD; // differs only in the middle (same first/last 64 KiB)
        std::fs::write(base.join("copy1.bin"), &b).unwrap();
        std::fs::write(base.join("copy2.bin"), &b).unwrap();
        std::fs::write(base.join("diff-mid.bin"), &a).unwrap();
        std::fs::write(base.join("unique.bin"), vec![1u8; 150_000]).unwrap();

        let res = scan(
            base.to_str().unwrap(),
            &ScanOptions::default(),
            &Progress::default(),
        );
        let env = Env {
            user_profile: r"C:\Users\nobody".into(),
            local_app_data: r"C:\Users\nobody\AppData\Local".into(),
            app_data: r"C:\Users\nobody\AppData\Roaming".into(),
            temp: r"C:\Users\nobody\AppData\Local\Temp".into(),
            windir: r"C:\Windows".into(),
            system_drive: "C:".into(),
            now: 0,
        };
        let rep = find_duplicates(&res.tree, 100_000, &env, &AtomicBool::new(false));
        let _ = std::fs::remove_dir_all(&base);

        assert_eq!(rep.groups.len(), 1);
        assert_eq!(rep.groups[0].files.len(), 2);
        assert_eq!(rep.wasted_bytes, 200_000);
    }
}
