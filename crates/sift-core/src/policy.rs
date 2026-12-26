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

use crate::actions::{
    extended_path, is_network_path, mapped_network_unc, mapped_network_unc_checked,
    normalize_target_path, protected_reason, resolve_final_dos_path,
    verify_network_canonical_fallback, verify_network_target_fallback,
};
use crate::apps::App;
use crate::cache;
use crate::ntdir::filetime_to_unix;
use crate::rules::{Action, Suggestion};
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
    /// Populated when `policy.json` exists on disk but could not be read, parsed,
    /// or validated. When `Some`, the policy fails closed and blocks all actions
    /// until the user fixes or re-saves the policy.
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub load_error: Option<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            protected_paths: Vec::new(),
            protected_extensions: Vec::new(),
            protect_dirty_git_repos: true,
            min_age_days: None,
            load_error: None,
        }
    }
}

fn lower_path(s: &str) -> String {
    s.trim_end_matches('\\').to_lowercase()
}

fn eq_ci(a: &str, b: &str) -> bool {
    lower_path(a) == lower_path(b)
}

fn under_ci(path: &str, root: &str) -> bool {
    let p = lower_path(path);
    let r = lower_path(root);
    !r.is_empty()
        && p.strip_prefix(&r)
            .is_some_and(|rest| rest.starts_with('\\'))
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
    /// Creates a fail-closed policy representing a corrupt or unreadable `policy.json`.
    pub fn fail_closed(reason: impl Into<String>) -> Self {
        Self {
            load_error: Some(reason.into()),
            ..Self::default()
        }
    }

    pub fn is_fail_closed(&self) -> bool {
        self.load_error.is_some()
    }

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
            let norm = normalize_target_path(trimmed)
                .map_err(|why| format!("invalid protected path `{trimmed}`: {why}"))?;
            let key = lower_path(&norm);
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
        self.load_error = None;
        Ok(self)
    }

    fn match_protected_path(&self, norm: &str) -> Option<String> {
        for raw_prot in &self.protected_paths {
            let Ok(prot) = normalize_target_path(raw_prot) else {
                continue;
            };
            if eq_ci(norm, &prot) || under_ci(norm, &prot) {
                return Some(format!("protected by user policy ({prot})"));
            }
            // Deleting an ancestor would also remove the user-protected path underneath.
            if under_ci(&prot, norm) {
                return Some(format!("contains user-protected path ({prot})"));
            }
            // Also compare against the canonical target if the user pinned a junction/symlink
            // or mapped network drive path (matching `U:\Finance` against `\\server\share\Finance`).
            if let Some(canon_raw) = resolve_final_dos_path(&prot, false) {
                if let Ok(canon) = normalize_target_path(&canon_raw) {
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
            if let Some(unc) = mapped_network_unc(&prot) {
                if !eq_ci(&unc, &prot) {
                    if eq_ci(norm, &unc) || under_ci(norm, &unc) {
                        return Some(format!("protected by user policy ({prot})"));
                    }
                    if under_ci(&unc, norm) {
                        return Some(format!("contains user-protected path ({prot})"));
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

    fn scan_dir_for_protected_ext(&self, lex: &str) -> Option<String> {
        if self.protected_extensions.is_empty() {
            return None;
        }
        // Always walk live disk (never trust a potentially stale/incomplete scan cache)
        // and fail closed on unreadable subdirectories or entry-limit overflow.
        let ext_root = PathBuf::from(extended_path(lex));
        let mut stack = vec![ext_root];
        let mut seen = 0usize;
        while let Some(dir) = stack.pop() {
            let rd = match fs::read_dir(&dir) {
                Ok(r) => r,
                Err(_) => {
                    return Some(
                        "could not inspect subdirectory to verify absence of policy-protected extensions"
                            .into(),
                    );
                }
            };
            for entry in rd {
                let Ok(entry) = entry else {
                    return Some(
                        "could not read directory entry to verify absence of policy-protected extensions"
                            .into(),
                    );
                };
                seen += 1;
                if seen > MAX_EXT_SCAN_ENTRIES {
                    return Some(
                        "directory too large to verify absence of policy-protected extensions; review manually"
                            .into(),
                    );
                }
                let p = entry.path();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    return Some(
                        "could not inspect entry metadata to verify absence of policy-protected extensions"
                            .into(),
                    );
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

    fn check_dir_min_age(&self, lex: &str, cutoff: i64, min_days: u32) -> Option<String> {
        let ext_root = PathBuf::from(extended_path(lex));
        let mut stack = vec![ext_root];
        let mut seen = 0usize;
        while let Some(dir) = stack.pop() {
            let rd = match fs::read_dir(&dir) {
                Ok(r) => r,
                Err(_) => {
                    return Some(format!(
                        "could not inspect subdirectory to verify min_age_days ({min_days}d)"
                    ));
                }
            };
            for entry in rd {
                let Ok(entry) = entry else {
                    return Some(format!(
                        "could not read directory entry to verify min_age_days ({min_days}d)"
                    ));
                };
                seen += 1;
                if seen > MAX_EXT_SCAN_ENTRIES {
                    return Some(format!(
                        "directory too large to verify min_age_days ({min_days}d); review manually"
                    ));
                }
                let p = entry.path();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    return Some(format!(
                        "could not inspect entry metadata to verify min_age_days ({min_days}d)"
                    ));
                };
                let ft = meta.file_type();
                if ft.is_symlink_dir() || ft.is_symlink_file() {
                    continue;
                }
                if let Ok(t) = meta.modified() {
                    if let Ok(d) = t.duration_since(UNIX_EPOCH) {
                        if d.as_secs() as i64 > cutoff {
                            return Some(format!(
                                "contains item modified within the last {min_days} days (user policy min_age_days)"
                            ));
                        }
                    }
                }
                if meta.is_dir() {
                    stack.push(p);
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
        if let Some(ref err) = self.load_error {
            return Some(format!(
                "user policy failed to load (fail-closed; fix or re-save in Tools): {err}"
            ));
        }
        let lex = match normalize_target_path(path) {
            Ok(v) => v,
            Err(why) => return Some(why),
        };
        if let Some(why) = self.match_protected_path(&lex) {
            return Some(why);
        }
        let network = is_network_path(&lex);
        if network {
            match mapped_network_unc_checked(&lex) {
                Ok(Some(unc)) => {
                    if let Some(why) = self.match_protected_path(&unc) {
                        return Some(why);
                    }
                }
                Ok(None) => {}
                Err(why) => return Some(why),
            }
        }
        let ext = extended_path(&lex);
        let meta = fs::symlink_metadata(&ext).ok();
        let exists = meta.is_some();
        match resolve_final_dos_path(&lex, true) {
            Some(raw_final) => {
                if let Ok(norm) = normalize_target_path(&raw_final) {
                    if let Some(why) = self.match_protected_path(&norm) {
                        return Some(why);
                    }
                } else {
                    return Some("canonical path could not be normalized".into());
                }
            }
            None if exists => {
                if !network {
                    return Some("canonical target could not be verified".into());
                }
                match verify_network_canonical_fallback(&lex) {
                    Ok(verified) => {
                        for unc in verified.extra_uncs {
                            if let Some(why) = self.match_protected_path(&unc) {
                                return Some(why);
                            }
                        }
                    }
                    Err(why) => return Some(why),
                }
            }
            None => {}
        }
        match resolve_final_dos_path(&lex, false) {
            Some(target_final) => {
                if let Ok(norm) = normalize_target_path(&target_final) {
                    if let Some(why) = self.match_protected_path(&norm) {
                        return Some(why);
                    }
                } else {
                    return Some("resolved link target could not be normalized".into());
                }
            }
            None if exists && network => match verify_network_target_fallback(&lex) {
                Ok(Some(unc)) => {
                    if let Some(why) = self.match_protected_path(&unc) {
                        return Some(why);
                    }
                }
                Ok(None) => {}
                Err(why) => return Some(why),
            },
            None => {}
        }

        let is_dir = meta.as_ref().is_some_and(|m| m.is_dir())
            || tree.is_some_and(|t| t.find(&lex).is_some_and(|i| t.get(i).is_dir()));
        if !self.protected_extensions.is_empty() {
            if is_dir {
                if let Some(why) = self.scan_dir_for_protected_ext(&lex) {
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
                    if is_dir && exists {
                        if let Some(why) = self.check_dir_min_age(&lex, cutoff, min_days) {
                            return Some(why);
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

    /// Checks whether an installed app uninstall is blocked by user policy
    /// (fail-closed `policy.json` or an install folder overlapping a user-protected
    /// path). Intentionally skips recursive extension scans so bundled CA `.pem`
    /// files or malformed registry `InstallLocation` strings do not block uninstalls.
    pub fn check_app_uninstall(&self, app: &App, _tree: Option<&Tree>) -> Option<String> {
        if let Some(ref err) = self.load_error {
            return Some(format!(
                "user policy failed to load (fail-closed; fix or re-save in Tools): {err}"
            ));
        }
        if self.protected_paths.is_empty() {
            return None;
        }
        let loc = app.install_location.as_deref()?;
        let Ok(lex) = normalize_target_path(loc) else {
            return None;
        };
        if let Some(why) = self.match_protected_path(&lex) {
            return Some(why);
        }
        for open_link in [true, false] {
            if let Some(raw_final) = resolve_final_dos_path(&lex, open_link) {
                if let Ok(norm) = normalize_target_path(&raw_final) {
                    if let Some(why) = self.match_protected_path(&norm) {
                        return Some(why);
                    }
                }
            }
        }
        None
    }

    /// Returns true if a generated suggestion is blocked by this user policy.
    pub fn blocks_suggestion(&self, s: &Suggestion, tree: Option<&Tree>, apps: &[App]) -> bool {
        match &s.action {
            Action::ClearContents { path }
            | Action::Recycle { path }
            | Action::DeletePermanent { path } => self.policy_reason(path, tree, true).is_some(),
            Action::Uninstall { app_id } => {
                if self.is_fail_closed() {
                    return true;
                }
                apps.iter()
                    .find(|a| &a.id == app_id)
                    .is_some_and(|a| self.check_app_uninstall(a, tree).is_some())
            }
            Action::EmptyRecycleBin => self.is_fail_closed(),
            Action::Reveal { .. } | Action::None => false,
        }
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
        return Policy::fail_closed("LOCALAPPDATA is not set");
    };
    load_from(&path)
}

pub fn load_from_checked(path: &Path) -> Result<Policy, String> {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Policy::default()),
        Err(e) => return Err(format!("could not read {}: {e}", path.display())),
    };
    let parsed: Policy = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?;
    parsed
        .sanitize()
        .map_err(|e| format!("invalid policy values in {}: {e}", path.display()))
}

pub fn load_from(path: &Path) -> Policy {
    load_from_checked(path).unwrap_or_else(Policy::fail_closed)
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
            load_error: None,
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
            load_error: None,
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

    #[test]
    fn corrupt_policy_json_fails_closed() {
        let base = std::env::temp_dir().join(format!("sift-pol-corrupt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let pol_path = base.join("policy.json");
        let target = base.join("ordinary.tmp");
        fs::write(&pol_path, "{ invalid json").unwrap();
        fs::write(&target, b"hello").unwrap();

        let loaded = load_from(&pol_path);
        assert!(loaded.is_fail_closed());
        let why = loaded.check_path(target.to_str().unwrap(), None, false);
        assert!(why.as_deref().is_some_and(|w| w.contains("fail-closed")));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn stale_tree_still_detects_new_protected_extension_and_unicode_case() {
        use crate::tree::{Node, FLAG_DIR, NO_PARENT};

        let base = std::env::temp_dir().join(format!("sift-pol-live-{}", std::process::id()));
        let cafe_dir = base.join("Caf\u{00E9}");
        let sub = cafe_dir.join("sub");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&sub).unwrap();

        // Build a stale Tree containing only the directory with no .kdbx file.
        let stale_tree = Tree {
            nodes: vec![Node {
                name: cafe_dir.to_string_lossy().into_owned().into_boxed_str(),
                parent: NO_PARENT,
                first_child: 0,
                child_count: 0,
                size: 0,
                alloc: 0,
                files: 0,
                modified: 0,
                accessed: 0,
                flags: FLAG_DIR,
            }],
        };

        // Write a .kdbx file AFTER the stale tree was captured.
        fs::write(sub.join("secret.kdbx"), b"keys").unwrap();

        let pol_ext = Policy {
            protected_extensions: vec!["kdbx".into()],
            ..Policy::default()
        }
        .sanitize()
        .unwrap();
        let why = pol_ext.policy_reason(cafe_dir.to_str().unwrap(), Some(&stale_tree), false);
        assert!(why.as_deref().is_some_and(|w| w.contains(".kdbx")));

        // Unicode case-folding: protecting `CAFÉ` must block `Café\sub\secret.kdbx`.
        let upper_cafe = base.join("CAF\u{00C9}");
        let pol_uni = Policy {
            protected_paths: vec![upper_cafe.to_string_lossy().into_owned()],
            ..Policy::default()
        }
        .sanitize()
        .unwrap();
        assert!(pol_uni
            .policy_reason(sub.join("secret.kdbx").to_str().unwrap(), None, false)
            .is_some());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn check_app_uninstall_skips_extension_scan_and_check_dir_min_age_catches_nested_file() {
        let base = std::env::temp_dir().join(format!("sift-pol-app-age-{}", std::process::id()));
        let app_dir = base.join("PythonApp");
        let nested_dir = base.join("AgeDir").join("deep");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&app_dir).unwrap();
        fs::create_dir_all(&nested_dir).unwrap();
        fs::write(app_dir.join("cacert.pem"), b"cert").unwrap();
        fs::write(nested_dir.join("fresh.txt"), b"new").unwrap();

        let app = App {
            id: "py-1".into(),
            name: "Python Tool".into(),
            publisher: "Org".into(),
            version: "1.0".into(),
            size: 1024,
            size_measured: true,
            installed: None,
            install_location: Some(app_dir.to_string_lossy().into_owned()),
            uninstall: Some(r"C:\uninstall.exe".into()),
            quiet_uninstall: None,
            icon: None,
            icon_index: 0,
            per_user: false,
            store: false,
            package_full_name: None,
            source: "Desktop",
            is_game: false,
            last_used: None,
            last_used_source: None,
            launch_count: None,
        };

        // Protected `.pem` extension must NOT block uninstalling an app that bundles CA certs.
        let pol_ext = Policy {
            protected_extensions: vec!["pem".into()],
            ..Policy::default()
        }
        .sanitize()
        .unwrap();
        assert!(pol_ext.check_app_uninstall(&app, None).is_none());

        // Protected path MUST block uninstalling the app.
        let pol_path = Policy {
            protected_paths: vec![app_dir.to_string_lossy().into_owned()],
            ..Policy::default()
        }
        .sanitize()
        .unwrap();
        assert!(pol_path.check_app_uninstall(&app, None).is_some());

        // `check_dir_min_age` catches nested fresh files directly even if top-level dir mtime wasn't checked.
        let pol_age = Policy {
            min_age_days: Some(30),
            ..Policy::default()
        }
        .sanitize()
        .unwrap();
        let age_root = normalize_target_path(base.join("AgeDir").to_str().unwrap()).unwrap();
        let cutoff = now_unix().saturating_sub(30 * 86_400);
        assert!(pol_age.check_dir_min_age(&age_root, cutoff, 30).is_some());

        // Policy must accept and enforce UNC protected paths (exact, descendant, ancestor).
        let pol_unc = Policy {
            protected_paths: vec![r"\\fileserver\dept\Finance\".into()],
            ..Policy::default()
        }
        .sanitize()
        .unwrap();
        assert_eq!(pol_unc.protected_paths, vec![r"\\fileserver\dept\Finance"]);
        assert!(pol_unc
            .policy_reason(r"\\fileserver\dept\Finance\q4.xlsx", None, false)
            .is_some());
        assert!(pol_unc
            .policy_reason(r"\\fileserver\dept", None, false)
            .is_some());
        assert!(pol_unc
            .policy_reason(r"\\fileserver\dept\Public\old.iso", None, false)
            .is_none());

        let _ = fs::remove_dir_all(&base);
    }

    fn fixture(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("sift-pol-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        base
    }

    fn junction(link: &Path, target: &Path) {
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .args([link, target])
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
    }

    /// Dates a file or folder `days` back.
    fn age(path: &Path, days: u64) {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        fs::OpenOptions::new()
            .access_mode(FILE_WRITE_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .unwrap()
            .set_modified(SystemTime::now() - std::time::Duration::from_secs(days * 86_400))
            .unwrap();
    }

    #[test]
    fn a_junction_does_not_lead_around_a_protected_path() {
        let base = fixture("junction");
        let real = base.join("real");
        let link = base.join("link");
        fs::create_dir_all(real.join("inside")).unwrap();
        fs::create_dir_all(base.join("other")).unwrap();
        junction(&link, &real);
        let blocks = |pinned: &Path, target: &Path| {
            let pol = Policy {
                protected_paths: vec![pinned.to_string_lossy().into_owned()],
                ..Policy::default()
            }
            .sanitize()
            .unwrap();
            pol.policy_reason(target.to_str().unwrap(), None, false)
        };

        // The real folder is pinned and the target is written through the link.
        assert!(blocks(&real, &link).is_some());
        assert!(blocks(&real, &link.join("inside")).is_some());
        assert!(blocks(&real.join("inside"), &link).is_some());
        // The link is pinned and the target is what it leads to.
        assert!(blocks(&link, &real).is_some());
        assert!(blocks(&link, &real.join("inside")).is_some());
        assert!(blocks(&link.join("inside"), &real).is_some());
        // Neither touches the folder beside them.
        assert_eq!(blocks(&link, &base.join("other")), None);
        assert_eq!(blocks(&real, &base.join("other")), None);

        fs::remove_dir(&link).unwrap();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn only_old_folders_pass_the_minimum_age() {
        let base = fixture("age");
        let old = base.join("old");
        let file = old.join("deep").join("file.txt");
        fs::create_dir_all(old.join("deep")).unwrap();
        fs::write(&file, b"x").unwrap();
        let pol = Policy {
            min_age_days: Some(30),
            ..Policy::default()
        };
        let why = || pol.policy_reason(old.to_str().unwrap(), None, true);
        for path in [&file, &old.join("deep"), &old] {
            age(path, 60);
        }
        assert_eq!(why(), None);
        // One newer file is enough, however deep it is and whatever its folders say.
        age(&file, 10);
        assert!(why().is_some_and(|w| w.contains("contains item modified")));
        age(&file, 60);
        assert_eq!(why(), None);
        // The folder itself counts too. Compressing is not held back by age.
        age(&old, 10);
        assert!(why().is_some_and(|w| w.starts_with("modified within")));
        assert_eq!(pol.policy_reason(old.to_str().unwrap(), None, false), None);

        // A scan that saw something newer than the disk shows now counts as well.
        age(&old, 60);
        let now = (now_unix() as u64 + 11_644_473_600) * 10_000_000;
        let tree = Tree {
            nodes: vec![crate::tree::Node {
                name: old.to_string_lossy().into_owned().into_boxed_str(),
                parent: crate::tree::NO_PARENT,
                first_child: 0,
                child_count: 0,
                size: 0,
                alloc: 0,
                files: 0,
                modified: now,
                accessed: 0,
                flags: crate::tree::FLAG_DIR,
            }],
        };
        assert!(pol
            .policy_reason(old.to_str().unwrap(), Some(&tree), true)
            .is_some());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_protected_file_type_counts_by_its_last_extension_only() {
        let base = fixture("types");
        let pol = Policy {
            protected_extensions: vec!["KDBX".into(), " .env ".into(), "kdbx".into(), " ".into()],
            ..Policy::default()
        }
        .sanitize()
        .unwrap();
        assert_eq!(pol.protected_extensions, ["kdbx", "env"]);
        let why = |name: &str| {
            let path = base.join(name);
            fs::write(&path, b"x").unwrap();
            pol.policy_reason(path.to_str().unwrap(), None, false)
        };
        for name in ["vault.KDBX", "a.b.kdbx", ".env", "prod.env"] {
            assert!(why(name).is_some(), "{name}");
        }
        for name in ["kdbx", "vault.kdbx.txt", "env.txt", "plain"] {
            assert_eq!(why(name), None, "{name}");
        }
        // What a junction leads to stays, so it does not hold up the folder with the link.
        let outside = base.join("outside");
        let folder = base.join("folder");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&folder).unwrap();
        fs::write(outside.join("a.kdbx"), b"x").unwrap();
        junction(&folder.join("link"), &outside);
        let check = |path: &Path| pol.policy_reason(path.to_str().unwrap(), None, false);
        assert_eq!(check(&folder), None);
        assert!(check(&outside).is_some());

        fs::remove_dir(folder.join("link")).unwrap();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_policy_file_with_bad_values_blocks_everything() {
        let base = fixture("values");
        let file = base.join("policy.json");
        let target = base.join("ordinary.tmp");
        fs::write(&target, b"x").unwrap();
        let blocked = |json: &str| {
            fs::write(&file, json).unwrap();
            let pol = load_from(&file);
            let why = pol.check_path(target.to_str().unwrap(), None, false);
            assert_eq!(pol.is_fail_closed(), why.is_some(), "{json}");
            pol.is_fail_closed()
        };
        let many = |n: usize, item: &dyn Fn(usize) -> String| {
            let items: Vec<String> = (0..n).map(|i| format!("{:?}", item(i))).collect();
            items.join(",")
        };
        let paths = |n| many(n, &|i| format!(r"D:\Keep\{i}"));
        let types = |n| many(n, &|i| format!("x{i}"));

        for json in [
            "",
            "5",
            r#"{"protected_paths":["relative\\folder"]}"#,
            r#"{"protected_paths":["D:\\Keep\\..\\Other"]}"#,
            r#"{"protected_paths":"D:\\Keep"}"#,
            r#"{"protected_extensions":["*"]}"#,
            r#"{"protected_extensions":["a/b"]}"#,
            r#"{"protected_extensions":["abcdefghijklmnopqrstuvwxyz"]}"#,
            r#"{"min_age_days":3651}"#,
            r#"{"min_age_days":-1}"#,
            r#"{"protect_dirty_git_repos":"no"}"#,
        ] {
            assert!(blocked(json), "{json}");
        }
        assert!(blocked(&format!(
            r#"{{"protected_paths":[{}]}}"#,
            paths(257)
        )));
        assert!(blocked(&format!(
            r#"{{"protected_extensions":[{}]}}"#,
            types(129)
        )));
        assert!(!blocked(&format!(
            r#"{{"protected_paths":[{}]}}"#,
            paths(256)
        )));
        assert!(!blocked(&format!(
            r#"{{"protected_extensions":[{}]}}"#,
            types(128)
        )));

        // Settings that are left out are the careful ones, and a file cannot claim an error.
        assert!(!blocked(r#"{"load_error":"made up"}"#));
        assert!(load_from(&file).protect_dirty_git_repos);
        // Something that is there but cannot be read is not the same as no file.
        fs::remove_file(&file).unwrap();
        assert_eq!(load_from(&file), Policy::default());
        fs::create_dir(&file).unwrap();
        assert!(load_from(&file).is_fail_closed());
        // Bad values are not saved over a good file.
        let bad = Policy {
            min_age_days: Some(4000),
            ..Policy::default()
        };
        let good = base.join("good.json");
        save_to(&good, &Policy::default()).unwrap();
        assert!(save_to(&good, &bad).is_err());
        assert_eq!(load_from(&good), Policy::default());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_suggestion_is_hidden_when_the_policy_blocks_its_action() {
        let base = fixture("suggestion");
        let kept = base.join("kept");
        let other = base.join("other");
        fs::create_dir_all(&kept).unwrap();
        fs::create_dir_all(&other).unwrap();
        let text = |p: &Path| p.to_string_lossy().into_owned();
        let pol = Policy {
            protected_paths: vec![text(&kept)],
            ..Policy::default()
        }
        .sanitize()
        .unwrap();
        let app = |id: &str, location: Option<String>| App {
            id: id.into(),
            name: id.into(),
            publisher: String::new(),
            version: String::new(),
            size: 0,
            size_measured: false,
            installed: None,
            install_location: location,
            uninstall: None,
            quiet_uninstall: None,
            icon: None,
            icon_index: 0,
            per_user: false,
            store: false,
            package_full_name: None,
            source: "Desktop",
            is_game: false,
            last_used: None,
            last_used_source: None,
            launch_count: None,
        };
        let apps = [
            app("kept", Some(text(&kept.join("bin")))),
            app("other", Some(text(&other))),
            app("nowhere", None),
        ];
        let blocks = |pol: &Policy, action: Action| {
            let s = Suggestion {
                id: "x".into(),
                category: "Test",
                title: "x".into(),
                path: None,
                bytes: 0,
                reason: String::new(),
                risk: crate::rules::Risk::Review,
                action,
                modified: None,
            };
            pol.blocks_suggestion(&s, None, &apps)
        };
        for path in [text(&kept), text(&base)] {
            assert!(blocks(&pol, Action::Recycle { path: path.clone() }));
            assert!(blocks(&pol, Action::ClearContents { path: path.clone() }));
            assert!(blocks(&pol, Action::DeletePermanent { path: path.clone() }));
            assert!(!blocks(&pol, Action::Reveal { path }));
        }
        let uninstall = |id: &str| Action::Uninstall { app_id: id.into() };
        assert!(blocks(&pol, uninstall("kept")));
        let rest = || {
            [
                Action::Recycle { path: text(&other) },
                uninstall("other"),
                uninstall("nowhere"),
                Action::EmptyRecycleBin,
            ]
        };
        for action in rest() {
            let name = format!("{action:?}");
            assert!(!blocks(&pol, action), "{name}");
        }
        // Without a readable policy nothing that changes the disk is offered.
        let broken = Policy::fail_closed("damaged");
        for action in rest() {
            let name = format!("{action:?}");
            assert!(blocks(&broken, action), "{name}");
        }
        assert!(!blocks(&broken, Action::Reveal { path: text(&other) }));
        assert!(!blocks(&broken, Action::None));

        let _ = fs::remove_dir_all(&base);
    }
}
