//! Compares two scan snapshots to report where disk space grew or shrank.

use std::collections::{HashMap, HashSet};

use serde::Serialize;

use crate::tree::Tree;

#[derive(Debug, Clone, Serialize)]
pub struct DiffEntry {
    pub path: String,
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub delta_bytes: i64,
    pub before_files: u32,
    pub after_files: u32,
    pub delta_files: i64,
    pub is_dir: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffReport {
    pub root: String,
    pub from_saved_at: i64,
    pub to_saved_at: i64,
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub net_bytes: i64,
    pub before_files: u64,
    pub after_files: u64,
    pub net_files: i64,
    pub grown: Vec<DiffEntry>,
    pub shrunk: Vec<DiffEntry>,
}

fn tracked_map(tree: &Tree) -> HashMap<String, (String, u64, u32, bool)> {
    let mut map = HashMap::new();
    for i in 1..tree.nodes.len() as u32 {
        let n = tree.get(i);
        if n.is_deleted() {
            continue;
        }
        // Track all directories plus direct root-level files (e.g. hiberfil.sys).
        if !n.is_dir() && n.parent != 0 {
            continue;
        }
        let path = tree.path(i);
        let key = if path.is_ascii() {
            path.to_ascii_lowercase()
        } else {
            path.to_lowercase()
        };
        map.insert(key, (path, n.alloc, n.files, n.is_dir()));
    }
    map
}

fn parent_key(key: &str) -> Option<&str> {
    let trimmed = key.trim_end_matches('\\');
    let pos = trimmed.rfind('\\')?;
    if pos <= 2 {
        return None;
    }
    Some(&trimmed[..pos])
}

/// Computes folder-level growth and shrinkage between `before` and `after`.
///
/// Suppresses ancestor directories when a single direct child directory
/// accounts for >= 85% of the parent's byte delta so the actual folder that
/// grew or shrank rises to the top.
pub fn diff_trees(
    root: &str,
    before: &Tree,
    from_saved_at: i64,
    after: &Tree,
    to_saved_at: i64,
    min_delta_bytes: u64,
    limit: usize,
) -> DiffReport {
    let b_root = before.nodes.first();
    let a_root = after.nodes.first();
    let before_bytes = b_root.map(|n| n.alloc).unwrap_or(0);
    let after_bytes = a_root.map(|n| n.alloc).unwrap_or(0);
    let before_files = b_root.map(|n| n.files as u64).unwrap_or(0);
    let after_files = a_root.map(|n| n.files as u64).unwrap_or(0);

    let b_dirs = tracked_map(before);
    let a_dirs = tracked_map(after);

    let mut all_keys: HashSet<String> = HashSet::with_capacity(b_dirs.len() + a_dirs.len());
    all_keys.extend(b_dirs.keys().cloned());
    all_keys.extend(a_dirs.keys().cloned());

    let mut deltas: HashMap<String, DiffEntry> = HashMap::with_capacity(all_keys.len());
    for key in all_keys {
        let (b_path, b_alloc, b_files, b_dir) = b_dirs
            .get(&key)
            .map(|(p, a, f, d)| (Some(p.as_str()), *a, *f, *d))
            .unwrap_or((None, 0, 0, false));
        let (a_path, a_alloc, a_files, a_dir) = a_dirs
            .get(&key)
            .map(|(p, a, f, d)| (Some(p.as_str()), *a, *f, *d))
            .unwrap_or((None, 0, 0, false));
        let delta =
            (a_alloc as i128 - b_alloc as i128).clamp(i64::MIN as i128, i64::MAX as i128) as i64;
        if delta.unsigned_abs() < min_delta_bytes {
            continue;
        }
        let path = a_path.or(b_path).unwrap_or("").to_string();
        deltas.insert(
            key,
            DiffEntry {
                path,
                before_bytes: b_alloc,
                after_bytes: a_alloc,
                delta_bytes: delta,
                before_files: b_files,
                after_files: a_files,
                delta_files: a_files as i64 - b_files as i64,
                is_dir: a_dir || b_dir,
            },
        );
    }

    // Track the largest same-sign child delta per parent directory.
    let mut max_pos_child: HashMap<String, i64> = HashMap::new();
    let mut max_neg_child: HashMap<String, i64> = HashMap::new();
    for (key, entry) in &deltas {
        if let Some(pk) = parent_key(key) {
            if entry.delta_bytes > 0 {
                let slot = max_pos_child.entry(pk.to_string()).or_insert(0);
                if entry.delta_bytes > *slot {
                    *slot = entry.delta_bytes;
                }
            } else if entry.delta_bytes < 0 {
                let slot = max_neg_child.entry(pk.to_string()).or_insert(0);
                if entry.delta_bytes < *slot {
                    *slot = entry.delta_bytes;
                }
            }
        }
    }

    let mut grown = Vec::new();
    let mut shrunk = Vec::new();
    for (key, entry) in deltas {
        if entry.delta_bytes > 0 {
            let child = max_pos_child.get(&key).copied().unwrap_or(0);
            if child as i128 * 100 >= entry.delta_bytes as i128 * 85 {
                continue;
            }
            grown.push(entry);
        } else if entry.delta_bytes < 0 {
            let child = max_neg_child.get(&key).copied().unwrap_or(0);
            if child.unsigned_abs() as u128 * 100 >= entry.delta_bytes.unsigned_abs() as u128 * 85 {
                continue;
            }
            shrunk.push(entry);
        }
    }

    let cap = limit.clamp(1, 500);
    grown.sort_by_key(|a| std::cmp::Reverse(a.delta_bytes));
    grown.truncate(cap);
    shrunk.sort_by_key(|a| a.delta_bytes);
    shrunk.truncate(cap);

    DiffReport {
        root: root.to_string(),
        from_saved_at,
        to_saved_at,
        before_bytes,
        after_bytes,
        net_bytes: (after_bytes as i128 - before_bytes as i128)
            .clamp(i64::MIN as i128, i64::MAX as i128) as i64,
        before_files,
        after_files,
        net_files: after_files as i64 - before_files as i64,
        grown,
        shrunk,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::{Node, FLAG_DIR, NO_PARENT};

    fn make_tree(game_size: u64, cache_size: u64) -> Tree {
        let total = game_size + cache_size;
        Tree {
            nodes: vec![
                Node {
                    name: r"C:\".into(),
                    parent: NO_PARENT,
                    first_child: 1,
                    child_count: 1,
                    alloc: total,
                    size: total,
                    files: 2,
                    modified: 0,
                    accessed: 0,
                    flags: FLAG_DIR,
                },
                Node {
                    name: "Data".into(),
                    parent: 0,
                    first_child: 2,
                    child_count: 2,
                    alloc: total,
                    size: total,
                    files: 2,
                    modified: 0,
                    accessed: 0,
                    flags: FLAG_DIR,
                },
                Node {
                    name: "Games".into(),
                    parent: 1,
                    first_child: 0,
                    child_count: 0,
                    alloc: game_size,
                    size: game_size,
                    files: 1,
                    modified: 0,
                    accessed: 0,
                    flags: FLAG_DIR,
                },
                Node {
                    name: "Cache".into(),
                    parent: 1,
                    first_child: 0,
                    child_count: 0,
                    alloc: cache_size,
                    size: cache_size,
                    files: 1,
                    modified: 0,
                    accessed: 0,
                    flags: FLAG_DIR,
                },
            ],
        }
    }

    #[test]
    fn attributes_growth_to_leaf_folder_and_reports_shrinkage() {
        let before = make_tree(10_000_000, 50_000_000);
        let after = make_tree(90_000_000, 10_000_000);
        let rep = diff_trees(r"C:\", &before, 100, &after, 200, 1_000_000, 50);
        assert_eq!(rep.net_bytes, 40_000_000);
        assert_eq!(rep.grown.len(), 1);
        assert_eq!(rep.grown[0].path, r"C:\Data\Games");
        assert_eq!(rep.grown[0].delta_bytes, 80_000_000);
        assert_eq!(rep.shrunk.len(), 1);
        assert_eq!(rep.shrunk[0].path, r"C:\Data\Cache");
        assert_eq!(rep.shrunk[0].delta_bytes, -40_000_000);
    }
}
