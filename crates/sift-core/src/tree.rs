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
}

#[derive(Debug, Default)]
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
        let n = &self.nodes[idx as usize];
        let start = n.first_child as usize;
        &self.nodes[start..start + n.child_count as usize]
    }

    pub fn child_indices(&self, idx: u32) -> std::ops::Range<u32> {
        let n = &self.nodes[idx as usize];
        n.first_child..n.first_child + n.child_count
    }

    /// Full path of a node. The root node's name is the scanned path itself.
    pub fn path(&self, mut idx: u32) -> String {
        let mut parts: Vec<&str> = Vec::new();
        while idx != NO_PARENT {
            let n = &self.nodes[idx as usize];
            parts.push(&n.name);
            idx = n.parent;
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
            let found = self
                .child_indices(cur)
                .find(|&c| names_equal(&self.nodes[c as usize].name, part))?;
            cur = found;
        }
        Some(cur)
    }

    /// True when `idx` is `ancestor` or sits below it.
    pub fn is_within(&self, mut idx: u32, ancestor: u32) -> bool {
        while idx != NO_PARENT {
            if idx == ancestor {
                return true;
            }
            idx = self.nodes[idx as usize].parent;
        }
        false
    }

    /// Indices of the `n` largest files by allocated size, largest first.
    pub fn top_files(&self, n: usize) -> Vec<u32> {
        let mut idx: Vec<u32> = (0..self.nodes.len() as u32)
            .filter(|&i| !self.nodes[i as usize].is_dir())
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
        let mut v: Vec<u32> = self.child_indices(idx).collect();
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
