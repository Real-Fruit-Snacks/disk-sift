//! Flat, index-addressed file tree.
//!
//! Children of a directory are stored next to each other, so a directory is a
//! `(first_child, child_count)` slice of the node array. Parents always sit at
//! a lower index than their children, which lets size roll-up run as one
//! reverse pass.

pub const NO_PARENT: u32 = u32::MAX;

pub const FLAG_DIR: u8 = 1;
/// The directory could not be listed (access denied or I/O error).
pub const FLAG_DENIED: u8 = 2;
/// A junction or symbolic link that was not followed.
pub const FLAG_LINK: u8 = 4;
/// A cloud placeholder (OneDrive and similar) whose data is not stored locally.
pub const FLAG_CLOUD: u8 = 8;
/// Removed after the scan completed (hidden from directory listings and top files).
pub const FLAG_DELETED: u8 = 16;

#[derive(Debug, Clone)]
pub struct Node {
    pub name: Box<str>,
    pub parent: u32,
    pub first_child: u32,
    pub child_count: u32,
    /// Logical size in bytes. Directories hold the total of their subtree.
    pub size: u64,
    /// Bytes allocated on disk. Directories hold the total of their subtree.
    pub alloc: u64,
    /// Last write time as FILETIME. Directories hold the newest in their subtree.
    pub modified: u64,
    /// Last access as FILETIME (files only; 0 for folders).
    pub accessed: u64,
    /// Number of files below a directory (0 for files).
    pub files: u32,
    pub flags: u8,
}

impl Node {
    pub fn is_dir(&self) -> bool {
        self.flags & FLAG_DIR != 0
    }

    pub fn is_deleted(&self) -> bool {
        self.flags & FLAG_DELETED != 0
    }
}

#[derive(Debug, Clone, Default)]
pub struct Tree {
    pub nodes: Vec<Node>,
}

impl Tree {
    pub fn root(&self) -> &Node {
        &self.nodes[0]
    }

    pub fn get(&self, idx: u32) -> &Node {
        &self.nodes[idx as usize]
    }

    pub fn children(&self, idx: u32) -> &[Node] {
        let Some(n) = self.nodes.get(idx as usize) else {
            return &[];
        };
        let start = n.first_child as usize;
        let end = start.saturating_add(n.child_count as usize);
        if end <= self.nodes.len() {
            &self.nodes[start..end]
        } else {
            &[]
        }
    }

    pub fn child_indices(&self, idx: u32) -> std::ops::Range<u32> {
        let Some(n) = self.nodes.get(idx as usize) else {
            return 0..0;
        };
        let Some(end) = n.first_child.checked_add(n.child_count) else {
            return 0..0;
        };
        if (end as usize) <= self.nodes.len() {
            n.first_child..end
        } else {
            0..0
        }
    }

    /// Full path of a node. The root node's name is the scanned path itself.
    pub fn path(&self, mut idx: u32) -> String {
        let mut parts: Vec<&str> = Vec::new();
        let limit = self.nodes.len();
        let mut steps = 0usize;
        while idx != NO_PARENT && steps <= limit {
            let Some(n) = self.nodes.get(idx as usize) else {
                break;
            };
            parts.push(&n.name);
            let next = n.parent;
            if next != NO_PARENT && next >= idx {
                break;
            }
            idx = next;
            steps += 1;
        }
        let mut out = String::new();
        for part in parts.iter().rev() {
            if !out.is_empty() && !out.ends_with('\\') {
                out.push('\\');
            }
            out.push_str(part);
        }
        out
    }

    /// Finds a node by full path, case-insensitively.
    pub fn find(&self, path: &str) -> Option<u32> {
        let root = self.nodes.first()?;
        let root_name = root.name.trim_end_matches('\\');
        let path = path.trim_end_matches('\\');
        if !path.get(..root_name.len())?.eq_ignore_ascii_case(root_name) {
            return None;
        }
        let rest = &path[root_name.len()..];
        if !rest.is_empty() && !rest.starts_with('\\') {
            return None;
        }
        let mut cur = 0u32;
        for part in rest.split('\\').filter(|p| !p.is_empty()) {
            let found = self.child_indices(cur).find(|&c| {
                let n = &self.nodes[c as usize];
                !n.is_deleted() && names_equal(&n.name, part)
            })?;
            cur = found;
        }
        Some(cur)
    }

    /// True when `idx` is `ancestor` or sits below it.
    pub fn is_within(&self, mut idx: u32, ancestor: u32) -> bool {
        let limit = self.nodes.len();
        let mut steps = 0usize;
        while idx != NO_PARENT && steps <= limit {
            if idx == ancestor {
                return true;
            }
            let Some(n) = self.nodes.get(idx as usize) else {
                break;
            };
            let next = n.parent;
            if next != NO_PARENT && next >= idx {
                break;
            }
            idx = next;
            steps += 1;
        }
        false
    }

    /// Indices of the `n` largest files by allocated size, largest first.
    pub fn top_files(&self, n: usize) -> Vec<u32> {
        let mut idx: Vec<u32> = (0..self.nodes.len() as u32)
            .filter(|&i| {
                let node = &self.nodes[i as usize];
                !node.is_dir() && !node.is_deleted()
            })
            .collect();
        let key = |i: &u32| std::cmp::Reverse(self.nodes[*i as usize].alloc);
        if idx.len() > n {
            idx.select_nth_unstable_by_key(n, key);
            idx.truncate(n);
        }
        idx.sort_unstable_by_key(key);
        idx
    }

    /// Child indices of `idx` sorted by allocated size, largest first.
    pub fn sorted_children(&self, idx: u32) -> Vec<u32> {
        let mut v: Vec<u32> = self
            .child_indices(idx)
            .filter(|&c| !self.nodes[c as usize].is_deleted())
            .collect();
        v.sort_unstable_by_key(|&c| std::cmp::Reverse(self.nodes[c as usize].alloc));
        v
    }
}

pub fn names_equal(a: &str, b: &str) -> bool {
    if a.is_ascii() && b.is_ascii() {
        a.eq_ignore_ascii_case(b)
    } else {
        a.to_lowercase() == b.to_lowercase()
    }
}

/// Orders `a` and `b` as their ASCII-lowercase copies would sort, without making
/// the copies. A sort calls this millions of times on a large scan.
pub fn cmp_ignore_ascii_case(a: &str, b: &str) -> std::cmp::Ordering {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    for (x, y) in a.iter().zip(b) {
        if x != y {
            let ord = x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase());
            if ord.is_ne() {
                return ord;
            }
        }
    }
    a.len().cmp(&b.len())
}

/// Keeps the first `limit` items in the order of `cmp` and sorts them. A list shows a few hundred
/// rows of a folder that can hold a million, so the rest are never sorted.
pub fn keep_first<T>(items: &mut Vec<T>, limit: usize, cmp: impl Fn(&T, &T) -> std::cmp::Ordering) {
    if items.len() > limit {
        items.select_nth_unstable_by(limit, &cmp);
        items.truncate(limit);
    }
    items.sort_unstable_by(cmp);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_first_items_in_order() {
        let shuffled: Vec<u32> = (0..1000).map(|n| n * 617 % 1000).collect();
        for limit in [0, 1, 7, 999, 1000, 1001, usize::MAX] {
            let mut items = shuffled.clone();
            keep_first(&mut items, limit, |a, b| b.cmp(a));
            let expected: Vec<u32> = (0..1000).rev().take(limit).collect();
            assert_eq!(items, expected, "limit {limit}");
        }
        keep_first(&mut Vec::<u32>::new(), 0, |a, b| a.cmp(b));
    }

    #[test]
    fn case_insensitive_order_matches_lowercase_copies() {
        let names = [
            "",
            "a",
            "A",
            "ab",
            "AB",
            "b",
            "Z",
            "_",
            "[x]",
            "~",
            "1",
            "10",
            "2",
            "\u{c9}t\u{e9}",
            "\u{e9}t\u{e9}",
            "a.TXT",
            "A.txt",
            "a b",
            "readme",
            "README.md",
        ];
        for a in names {
            for b in names {
                let copies = a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase());
                assert_eq!(cmp_ignore_ascii_case(a, b), copies, "{a:?} and {b:?}");
            }
        }
    }
}
