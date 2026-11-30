//! Instant drive-wide search over a scanned in-memory [`Tree`].

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::breakdown::classify_ext;
use crate::ntdir::filetime_to_unix;
use crate::tree::{Tree, FLAG_CLOUD, FLAG_LINK, NO_PARENT};

const DAY: i64 = 86_400;
const MAX_QUERY_CHARS: usize = 1024;

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SearchKind {
    #[default]
    All,
    Files,
    Dirs,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SearchQuery {
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub ext: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub min_bytes: Option<u64>,
    #[serde(default)]
    pub min_age_days: Option<i64>,
    #[serde(default)]
    pub kind: SearchKind,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchHit {
    pub id: u32,
    pub name: String,
    pub path: String,
    pub allocated: u64,
    pub files: u32,
    pub modified: i64,
    pub is_dir: bool,
    pub cloud: bool,
    pub link: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchReport {
    pub total_matches: usize,
    pub total_bytes: u64,
    pub items: Vec<SearchHit>,
}

/// Unicode-safe glob matching supporting `*` and `?` over scalar chars.
fn glob_match(pattern: &[char], text: &[char]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < text.len() {
        if pi < pattern.len() && (pattern[pi] == '?' || pattern[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == '*' {
        pi += 1;
    }
    pi == pattern.len()
}

fn fold_case(s: &str) -> String {
    if s.is_ascii() {
        s.to_ascii_lowercase()
    } else {
        s.to_lowercase()
    }
}

/// Searches all non-deleted nodes in `tree` and returns the largest `limit`
/// matching items (default 200, max 1000).
pub fn search_tree(tree: &Tree, q: &SearchQuery, now_unix: i64) -> SearchReport {
    let trimmed_q: String = q.query.trim().chars().take(MAX_QUERY_CHARS).collect();
    let raw_q = fold_case(&trimmed_q);
    let use_glob = raw_q.contains('*') || raw_q.contains('?');
    let match_full_path = raw_q.contains('\\') || raw_q.contains('/');
    let q_norm = if match_full_path {
        raw_q.replace('/', "\\")
    } else {
        raw_q
    };
    let q_chars: Vec<char> = if use_glob {
        q_norm.chars().collect()
    } else {
        Vec::new()
    };
    let ext_filter = q
        .ext
        .as_deref()
        .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|e| !e.is_empty());
    let cat_filter = q
        .category
        .as_deref()
        .map(|c| c.trim().to_ascii_lowercase())
        .filter(|c| !c.is_empty());
    let min_bytes = q.min_bytes.unwrap_or(0);
    let min_age = q.min_age_days.unwrap_or(0);
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);

    let mut matched: Vec<u32> = Vec::new();
    let mut matched_dirs: HashSet<u32> = HashSet::new();
    let mut total_bytes = 0u64;

    for i in 1..tree.nodes.len() as u32 {
        let n = tree.get(i);
        if n.is_deleted() || n.alloc < min_bytes {
            continue;
        }
        match q.kind {
            SearchKind::Files if n.is_dir() => continue,
            SearchKind::Dirs if !n.is_dir() => continue,
            _ => {}
        }
        if ext_filter.is_some() || cat_filter.is_some() {
            if n.is_dir() {
                continue;
            }
            let ext = n
                .name
                .rsplit_once('.')
                .map(|(_, e)| e.to_ascii_lowercase())
                .unwrap_or_default();
            if let Some(ref want) = ext_filter {
                if &ext != want {
                    continue;
                }
            }
            if let Some(ref cat) = cat_filter {
                if classify_ext(&ext) != cat.as_str() {
                    continue;
                }
            }
        }
        if min_age > 0 && now_unix > 0 {
            let latest_ft = n.modified.max(n.accessed);
            let ts = filetime_to_unix(latest_ft);
            if ts <= 0 || (now_unix - ts) / DAY < min_age {
                continue;
            }
        }
        if !q_norm.is_empty() {
            let hay = if match_full_path {
                fold_case(&tree.path(i))
            } else {
                fold_case(&n.name)
            };
            let ok = if use_glob {
                let hay_chars: Vec<char> = hay.chars().collect();
                glob_match(&q_chars, &hay_chars)
            } else {
                hay.contains(&q_norm)
            };
            if !ok {
                continue;
            }
        }
        matched.push(i);
        let mut ancestor_counted = false;
        if !matched_dirs.is_empty() {
            let mut p = n.parent;
            let mut steps = 0usize;
            while p != NO_PARENT && steps < tree.nodes.len() {
                if matched_dirs.contains(&p) {
                    ancestor_counted = true;
                    break;
                }
                p = tree.get(p).parent;
                steps += 1;
            }
        }
        if !ancestor_counted {
            total_bytes = total_bytes.saturating_add(n.alloc);
        }
        if n.is_dir() {
            matched_dirs.insert(i);
        }
    }

    let total_matches = matched.len();
    if matched.len() > limit {
        matched.select_nth_unstable_by(limit, |&a, &b| tree.get(b).alloc.cmp(&tree.get(a).alloc));
        matched.truncate(limit);
    }
    matched.sort_unstable_by(|&a, &b| {
        tree.get(b)
            .alloc
            .cmp(&tree.get(a).alloc)
            .then_with(|| tree.get(a).name.cmp(&tree.get(b).name))
    });

    let items = matched
        .into_iter()
        .map(|i| {
            let n = tree.get(i);
            SearchHit {
                id: i,
                name: n.name.to_string(),
                path: tree.path(i),
                allocated: n.alloc,
                files: n.files,
                modified: filetime_to_unix(n.modified),
                is_dir: n.is_dir(),
                cloud: n.flags & FLAG_CLOUD != 0,
                link: n.flags & FLAG_LINK != 0,
            }
        })
        .collect();

    SearchReport {
        total_matches,
        total_bytes,
        items,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::{Node, FLAG_DIR, NO_PARENT};

    #[test]
    fn supports_glob_extension_and_age_filters() {
        let now = 1_750_000_000i64;
        let old_ft = ((now - 200 * DAY) as u64 + 11_644_473_600) * 10_000_000;
        let new_ft = ((now - 5 * DAY) as u64 + 11_644_473_600) * 10_000_000;
        let tree = Tree {
            nodes: vec![
                Node {
                    name: r"C:\".into(),
                    parent: NO_PARENT,
                    first_child: 1,
                    child_count: 2,
                    alloc: 300,
                    size: 300,
                    files: 2,
                    modified: new_ft,
                    accessed: new_ft,
                    flags: FLAG_DIR,
                },
                Node {
                    name: "ext4.vhdx".into(),
                    parent: 0,
                    first_child: 0,
                    child_count: 0,
                    alloc: 200,
                    size: 200,
                    files: 0,
                    modified: old_ft,
                    accessed: old_ft,
                    flags: 0,
                },
                Node {
                    name: "debug.log".into(),
                    parent: 0,
                    first_child: 0,
                    child_count: 0,
                    alloc: 100,
                    size: 100,
                    files: 0,
                    modified: new_ft,
                    accessed: new_ft,
                    flags: 0,
                },
            ],
        };

        let r1 = search_tree(
            &tree,
            &SearchQuery {
                query: "*.vhdx".into(),
                ..Default::default()
            },
            now,
        );
        assert_eq!(r1.total_matches, 1);
        assert_eq!(r1.items[0].name, "ext4.vhdx");

        let r2 = search_tree(
            &tree,
            &SearchQuery {
                min_age_days: Some(180),
                kind: SearchKind::Files,
                ..Default::default()
            },
            now,
        );
        assert_eq!(r2.total_matches, 1);
        assert_eq!(r2.items[0].name, "ext4.vhdx");

        // Unicode glob `?` matches 1 scalar char; folder totals count once without double-counting.
        let nested = Tree {
            nodes: vec![
                Node {
                    name: r"C:\".into(),
                    parent: NO_PARENT,
                    first_child: 1,
                    child_count: 1,
                    alloc: 500,
                    size: 500,
                    files: 1,
                    modified: new_ft,
                    accessed: new_ft,
                    flags: FLAG_DIR,
                },
                Node {
                    name: "node_modules".into(),
                    parent: 0,
                    first_child: 2,
                    child_count: 1,
                    alloc: 500,
                    size: 500,
                    files: 1,
                    modified: new_ft,
                    accessed: new_ft,
                    flags: FLAG_DIR,
                },
                Node {
                    name: "node_modules".into(),
                    parent: 1,
                    first_child: 3,
                    child_count: 1,
                    alloc: 500,
                    size: 500,
                    files: 1,
                    modified: new_ft,
                    accessed: new_ft,
                    flags: FLAG_DIR,
                },
                Node {
                    name: "café.mp4".into(),
                    parent: 2,
                    first_child: 0,
                    child_count: 0,
                    alloc: 500,
                    size: 500,
                    files: 0,
                    modified: new_ft,
                    accessed: new_ft,
                    flags: 0,
                },
            ],
        };
        let nm = search_tree(
            &nested,
            &SearchQuery {
                query: "node_modules".into(),
                ..Default::default()
            },
            now,
        );
        assert_eq!(nm.total_matches, 2);
        assert_eq!(nm.total_bytes, 500);

        let uni = search_tree(
            &nested,
            &SearchQuery {
                query: "caf?.mp4".into(),
                ..Default::default()
            },
            now,
        );
        assert_eq!(uni.total_matches, 1);
        assert_eq!(uni.items[0].name, "café.mp4");
    }
}
