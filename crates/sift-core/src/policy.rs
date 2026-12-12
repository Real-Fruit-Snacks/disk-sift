//! User-owned Never-Touch safety policy enforced in Rust before staging or
//! executing any cleanup plan.
//!
//! Stored at `%LOCALAPPDATA%\tools.rfs.disk-sift\policy.json`. Always layered
//! on top of [`crate::actions::protected_reason`] — a user policy can only
//! tighten protections, never relax hard-coded OS/profile guards.

use std::collections::HashSet;
use std::fs;
use std::os::windows::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::actions::{normalize_local_path, protected_reason, resolve_final_dos_path};
use crate::cache;
use crate::ntdir::filetime_to_unix;
use crate::tree::Tree;

const MAX_PROTECTED_PATHS: usize = 256;
const MAX_PROTECTED_EXTENSIONS: usize = 128;
const MAX_EXT_SCAN_ENTRIES: usize = 50_000;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Policy {
    /// Local folders or files that must never be proposed or modified.
    #[serde(default)]
    pub protected_paths: Vec<String>,
    /// Lowercase file extensions (without leading dot) that must never be deleted
    /// or contained inside a folder targeted for removal.
    #[serde(default)]
    pub protected_extensions: Vec<String>,
    /// Refuse staging non-artifact directories inside a Git repository with
    /// uncommitted or unpushed changes.
    #[serde(default = "default_true")]
    pub protect_dirty_git_repos: bool,
    /// Optional minimum age in days since last modification before a target may
    /// be staged for removal.
    #[serde(default)]
    pub min_age_days: Option<u32>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            protected_paths: Vec::new(),
            protected_extensions: Vec::new(),
            protect_dirty_git_repos: true,
            min_age_days: None,
        }
    }
}

fn eq_ci(a: &str, b: &str) -> bool {
    a.trim_end_matches('\\')
        .eq_ignore_ascii_case(b.trim_end_matches('\\'))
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

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn sanitize_ext(raw: &str) -> Option<String> {
    let cleaned = raw.trim().trim_start_matches('.').to_ascii_lowercase();
    if cleaned.is_empty()
        || cleaned.len() > 24
        || !cleaned
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+'))
    {
        return None;
    }
    Some(cleaned)
}

impl Policy {
    /// Normalizes, validates, and deduplicates policy fields in place.
    pub fn sanitize(mut self) -> Result<Self, String> {
        if self.protected_paths.len() > MAX_PROTECTED_PATHS {
            return Err(format!(
                "too many protected paths (max {MAX_PROTECTED_PATHS})"
            ));
        }
        if self.protected_extensions.len() > MAX_PROTECTED_EXTENSIONS {
            return Err(format!(
                "too many protected extensions (max {MAX_PROTECTED_EXTENSIONS})"
            ));
        }
        let mut seen_paths = HashSet::new();
        let mut clean_paths = Vec::new();
        for raw in self.protected_paths {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm = normalize_local_path(trimmed)
                .map_err(|why| format!("invalid protected path `{trimmed}`: {why}"))?;
            let key = norm.to_ascii_lowercase();
            if seen_paths.insert(key) {
                clean_paths.push(norm);
            }
        }
        let mut seen_exts = HashSet::new();
        let mut clean_exts = Vec::new();
        for raw in self.protected_extensions {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let ext = sanitize_ext(trimmed)
                .ok_or_else(|| format!("invalid protected extension `{trimmed}`"))?;
            if seen_exts.insert(ext.clone()) {
                clean_exts.push(ext);
            }
        }
        if let Some(days) = self.min_age_days {
            if days > 3650 {
                return Err("min_age_days must be 3650 or less".into());
            }
        }
        self.protected_paths = clean_paths;
        self.protected_extensions = clean_exts;
        Ok(self)
    }

    fn match_protected_path(&self, norm: &str) -> Option<String> {
        for raw_prot in &self.protected_paths {
            let Ok(prot) = normalize_local_path(raw_prot) else {
                continue;
            };
            if eq_ci(norm, &prot) || under_ci(norm, &prot) {
                return Some(format!("protected by user policy ({prot})"));
            }
            // Deleting an ancestor would also remove the user-protected path underneath.
            if under_ci(&prot, norm) {
                return Some(format!("contains user-protected path ({prot})"));
            }
            // Also compare against the canonical target if the user pinned a junction/symlink path.
            if let Some(canon_raw) = resolve_final_dos_path(&prot, false) {
                if let Ok(canon) = normalize_local_path(&canon_raw) {
                    if !eq_ci(&canon, &prot) {
                        if eq_ci(norm, &canon) || under_ci(norm, &canon) {
                            return Some(format!("protected by user policy ({prot})"));
                        }
                        if under_ci(&canon, norm) {
                            return Some(format!("contains user-protected path ({prot})"));
                        }
                    }
                }
            }
        }
        None
    }

    fn match_extension_on_name(&self, name: &str) -> Option<String> {
        let (_, ext) = name.rsplit_once('.')?;
        let lower = ext.to_ascii_lowercase();
        if self
            .protected_extensions
            .iter()
            .any(|e| e.eq_ignore_ascii_case(&lower))
        {
            return Some(format!("protected file extension .{lower} (user policy)"));
        }
        None
    }

    fn scan_dir_for_protected_ext(&self, lex: &str, tree: Option<&Tree>) -> Option<String> {
        if self.protected_extensions.is_empty() {
            return None;
        }
        // Fast, unbounded in-memory check when the target is present in the scan tree.
        if let Some(t) = tree {
            if let Some(idx) = t.find(lex) {
                let mut stack = vec![idx];
                while let Some(cur) = stack.pop() {
                    let node = t.get(cur);
                    if node.is_deleted() {
                        continue;
                    }
                    if node.is_dir() {
                        for child in t.child_indices(cur) {
                            stack.push(child);
                        }
                    } else if let Some(why) = self.match_extension_on_name(&node.name) {
                        return Some(format!("contains {why}"));
                    }
                }
                return None;
            }
        }
        // Fallback bounded disk walk (fail-closed if truncated so policy cannot be bypassed).
        let ext_root = PathBuf::from(format!(r"\\?\{lex}"));
        let mut stack = vec![ext_root];
        let mut seen = 0usize;
        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                seen += 1;
                if seen > MAX_EXT_SCAN_ENTRIES {
                    return Some(
                        "directory too large to verify absence of policy-protected extensions; scan first or review manually"
                            .into(),
                    );
                }
                let p = entry.path();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                let ft = meta.file_type();
                if ft.is_symlink_dir() || ft.is_symlink_file() {
                    continue;
                }
                if meta.is_dir() {
                    stack.push(p);
                } else if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    if let Some(why) = self.match_extension_on_name(name) {
                        return Some(format!("contains {why}"));
                    }
                }
            }
        }
        None
    }

    /// Checks only user-policy rules (assuming `actions::protected_reason` is
    /// also enforced). Set `enforce_age` to `true` for destructive actions
    /// (`Recycle` / `ClearContents`) and `false` for non-destructive compression.
    pub fn policy_reason(
        &self,
        path: &str,
        tree: Option<&Tree>,
        enforce_age: bool,
    ) -> Option<String> {
        let lex = match normalize_local_path(path) {
            Ok(v) => v,
            Err(why) => return Some(why),
        };
        if let Some(why) = self.match_protected_path(&lex) {
            return Some(why);
        }
        let ext = format!(r"\\?\{lex}");
        let meta = fs::symlink_metadata(&ext).ok();
        let exists = meta.is_some();
        match resolve_final_dos_path(&lex, true) {
            Some(raw_final) => {
                if let Ok(norm) = normalize_local_path(&raw_final) {
                    if let Some(why) = self.match_protected_path(&norm) {
                        return Some(why);
                    }
                } else {
                    return Some("canonical path could not be normalized".into());
                }
            }
            None if exists => {
                return Some("canonical target could not be verified".into());
            }
            None => {}
        }
        if let Some(target_final) = resolve_final_dos_path(&lex, false) {
            if let Ok(norm) = normalize_local_path(&target_final) {
                if let Some(why) = self.match_protected_path(&norm) {
                    return Some(why);
                }
            } else {
                return Some("resolved link target could not be normalized".into());
            }
        }

        if !self.protected_extensions.is_empty() {
            let is_dir = meta.as_ref().is_some_and(|m| m.is_dir())
                || tree.is_some_and(|t| t.find(&lex).is_some_and(|i| t.get(i).is_dir()));
            if is_dir {
                if let Some(why) = self.scan_dir_for_protected_ext(&lex, tree) {
                    return Some(why);
                }
            } else if let Some(name) = Path::new(&lex).file_name().and_then(|n| n.to_str()) {
                if let Some(why) = self.match_extension_on_name(name) {
                    return Some(why);
                }
            }
        }

        if enforce_age {
            if let Some(min_days) = self.min_age_days {
                if min_days > 0 {
                    let cutoff = now_unix().saturating_sub(i64::from(min_days) * 86_400);
                    let newest = newest_modified_unix(&lex, meta.as_ref(), tree);
                    if let Some(ts) = newest {
                        if ts > cutoff {
                            return Some(format!(
                                "modified within the last {min_days} days (user policy min_age_days)"
                            ));
                        }
                    }
                }
            }
        }
        None
    }

    /// Full safety check combining hard-coded Rust OS/profile protection with
    /// user-configured policy rules.
    pub fn check_path(&self, path: &str, tree: Option<&Tree>, enforce_age: bool) -> Option<String> {
        if let Some(why) = protected_reason(path) {
            return Some(why);
        }
        self.policy_reason(path, tree, enforce_age)
    }
}

fn newest_modified_unix(
    lex: &str,
    meta: Option<&fs::Metadata>,
    tree: Option<&Tree>,
) -> Option<i64> {
    let mut best: Option<i64> = None;
    if let Some(m) = meta {
        if let Ok(t) = m.modified() {
            if let Ok(d) = t.duration_since(UNIX_EPOCH) {
                best = Some(d.as_secs() as i64);
            }
        }
    }
    if let Some(t) = tree {
        if let Some(idx) = t.find(lex) {
            let ts = filetime_to_unix(t.get(idx).modified);
            if ts > 0 {
                best = Some(best.map_or(ts, |b| b.max(ts)));
            }
        }
    }
    best
}

pub fn policy_file_path() -> Option<PathBuf> {
    cache::data_dir().map(|d| d.join("policy.json"))
}

pub fn load() -> Policy {
    let Some(path) = policy_file_path() else {
        return Policy::default();
    };
    load_from(&path)
}

pub fn load_from(path: &Path) -> Policy {
    let Ok(raw) = fs::read_to_string(path) else {
        return Policy::default();
    };
    serde_json::from_str::<Policy>(&raw)
        .ok()
        .and_then(|p| p.sanitize().ok())
        .unwrap_or_default()
}

pub fn save(policy: &Policy) -> Result<Policy, String> {
    let clean = policy.clone().sanitize()?;
    let Some(path) = policy_file_path() else {
        return Err("LOCALAPPDATA is not set".into());
    };
    save_to(&path, &clean)?;
    Ok(clean)
}

pub fn save_to(path: &Path, policy: &Policy) -> Result<(), String> {
    let clean = policy.clone().sanitize()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("could not create policy directory: {e}"))?;
    }
    let json = serde_json::to_string_pretty(&clean)
        .map_err(|e| format!("could not serialize policy: {e}"))?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("json.{}.{seq}.tmp", std::process::id()));
    fs::write(&tmp, json).map_err(|e| format!("could not write temp policy: {e}"))?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("could not persist policy: {e}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_blocks_exact_descendant_and_ancestor_paths() {
        let base = std::env::temp_dir().join(format!("sift-pol-{}", std::process::id()));
        let child = base.join("ClientVault");
        let leaf = child.join("contract.pdf");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&child).unwrap();
        fs::write(&leaf, b"secret").unwrap();

        let pol = Policy {
            protected_paths: vec![child.to_string_lossy().into_owned()],
            protected_extensions: vec!["kdbx".into(), ".env".into()],
            protect_dirty_git_repos: true,
            min_age_days: None,
        }
        .sanitize()
        .unwrap();

        assert_eq!(pol.protected_extensions, vec!["kdbx", "env"]);
        assert!(pol
            .check_path(child.to_str().unwrap(), None, true)
            .is_some());
        assert!(pol.check_path(leaf.to_str().unwrap(), None, true).is_some());
        // Ancestor of a protected path must also be blocked!
        assert!(pol.check_path(base.to_str().unwrap(), None, true).is_some());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn policy_blocks_protected_extensions_and_min_age_and_round_trips() {
        let base = std::env::temp_dir().join(format!("sift-pol-ext-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("nested")).unwrap();
        fs::write(base.join("nested\\vault.kdbx"), b"data").unwrap();
        let plain = base.join("plain.txt");
        fs::write(&plain, b"hi").unwrap();

        let pol = Policy {
            protected_paths: vec![],
            protected_extensions: vec!["kdbx".into()],
            protect_dirty_git_repos: true,
            min_age_days: Some(30),
        }
        .sanitize()
        .unwrap();

        // Directory containing a .kdbx file is blocked.
        let why_dir = pol.check_path(base.to_str().unwrap(), None, false);
        assert!(why_dir.as_deref().is_some_and(|w| w.contains(".kdbx")));

        // Freshly written plain.txt is blocked when enforce_age=true, allowed when false.
        assert!(pol
            .check_path(plain.to_str().unwrap(), None, true)
            .is_some());
        assert!(pol
            .check_path(plain.to_str().unwrap(), None, false)
            .is_none());

        // Round-trip save & load.
        let pol_path = base.join("policy.json");
        save_to(&pol_path, &pol).unwrap();
        assert_eq!(load_from(&pol_path), pol);

        let _ = fs::remove_dir_all(&base);
    }
}
