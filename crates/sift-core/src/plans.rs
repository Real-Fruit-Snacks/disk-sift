//! Two-key staged cleanup plans and execution receipts.
//!
//! An MCP client (or AI assistant) can only stage a [`CleanupPlan`] under
//! `%LOCALAPPDATA%\tools.rfs.disk-sift\plans\<plan_id>.json`. Every item is
//! validated in Rust against [`crate::actions::protected_reason`], the user's
//! [`crate::policy::Policy`], active cache rules, and Git safety checks before
//! being stored. Actual filesystem changes happen only after explicit human
//! approval inside the `disk-sift` desktop app, which writes a [`PlanReceipt`]
//! back to the plan file.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Storage::FileSystem::{
    FindCloseChangeNotification, FindFirstChangeNotificationW, FILE_NOTIFY_CHANGE_FILE_NAME,
};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

use crate::actions::{
    extended_path, measure_path_allocated, normalize_local_path, normalize_target_path,
    protected_reason, recycle_bin_size, supports_recycle_bin,
};
use crate::apps::App;
use crate::cache;
use crate::forensics;
use crate::ntdir::{ATTR_OFFLINE, ATTR_RECALL_ON_DATA_ACCESS, ATTR_RECALL_ON_OPEN};
use crate::policy::Policy;
use crate::rules::{self, Action, Env, Risk};
use crate::tree::Tree;

const MAX_PLAN_ITEMS: usize = 200;
const MAX_SAVED_PLANS: usize = 50;
static PLAN_SEQ: AtomicU64 = AtomicU64::new(0);
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PlanStatus {
    Pending,
    Completed,
    PartiallyCompleted,
    Dismissed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PlanAction {
    ClearContents { path: String },
    Recycle { path: String },
    DeletePermanent { path: String },
    EmptyRecycleBin,
    Uninstall { app_id: String, app_name: String },
    CompressLzx { path: String },
}

impl PlanAction {
    pub fn kind_name(&self) -> &'static str {
        match self {
            PlanAction::ClearContents { .. } => "clear_contents",
            PlanAction::Recycle { .. } => "recycle",
            PlanAction::DeletePermanent { .. } => "delete_permanent",
            PlanAction::EmptyRecycleBin => "empty_recycle_bin",
            PlanAction::Uninstall { .. } => "uninstall",
            PlanAction::CompressLzx { .. } => "compress_lzx",
        }
    }

    pub fn target_display(&self) -> String {
        match self {
            PlanAction::ClearContents { path }
            | PlanAction::Recycle { path }
            | PlanAction::DeletePermanent { path }
            | PlanAction::CompressLzx { path } => path.clone(),
            PlanAction::EmptyRecycleBin => "Recycle Bin (all drives)".into(),
            PlanAction::Uninstall { app_name, app_id } => {
                if app_name.is_empty() {
                    app_id.clone()
                } else {
                    app_name.clone()
                }
            }
        }
    }

    pub fn is_destructive(&self) -> bool {
        !matches!(self, PlanAction::CompressLzx { .. })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanItem {
    pub item_id: String,
    pub title: String,
    pub category: String,
    pub reason: String,
    pub risk: Risk,
    pub action: PlanAction,
    pub estimated_bytes: u64,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RejectedPlanItem {
    pub title: String,
    pub action_kind: String,
    pub target: String,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PlanItemStatus {
    Executed,
    Declined,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanItemReceipt {
    pub item_id: String,
    pub status: PlanItemStatus,
    pub freed_bytes: u64,
    pub skipped_files: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanReceipt {
    pub executed_at: i64,
    pub total_freed_bytes: u64,
    pub total_compressed_saved_bytes: u64,
    pub approved_count: usize,
    pub declined_count: usize,
    pub failed_count: usize,
    pub results: Vec<PlanItemReceipt>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupPlan {
    pub id: String,
    pub title: String,
    pub summary: String,
    pub root: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub status: PlanStatus,
    pub items: Vec<PlanItem>,
    #[serde(default)]
    pub rejected_items: Vec<RejectedPlanItem>,
    #[serde(default)]
    pub receipt: Option<PlanReceipt>,
}

/// Raw item submitted by an MCP client before Rust validation & risk clamping.
#[derive(Debug, Clone, Deserialize)]
pub struct ProposedPlanItem {
    pub title: String,
    #[serde(default)]
    pub category: String,
    pub reason: String,
    pub action: PlanAction,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn now_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    trimmed.chars().take(max_chars).collect()
}

pub fn validate_plan_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

pub fn plans_dir() -> Option<PathBuf> {
    cache::data_dir().map(|d| d.join("plans"))
}

fn plan_path_in(dir: &Path, id: &str) -> Option<PathBuf> {
    if !validate_plan_id(id) {
        return None;
    }
    Some(dir.join(format!("{id}.json")))
}

fn atomic_write(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("could not create plans directory: {e}"))?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("json.{}.{seq}.tmp", std::process::id()));
    fs::write(&tmp, content).map_err(|e| format!("could not write temp plan file: {e}"))?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("could not commit plan file: {e}"));
    }
    Ok(())
}

fn new_plan_id() -> String {
    let seq = PLAN_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("plan-{}-{}-{seq}", now_millis(), std::process::id())
}

fn lower_path(s: &str) -> String {
    s.trim_end_matches('\\').to_lowercase()
}

fn paths_overlap(a: &str, b: &str) -> bool {
    let al = lower_path(a);
    let bl = lower_path(b);
    if al == bl {
        return true;
    }
    al.strip_prefix(&bl)
        .is_some_and(|rest| rest.starts_with('\\'))
        || bl
            .strip_prefix(&al)
            .is_some_and(|rest| rest.starts_with('\\'))
}

fn find_overlapping_target<'a>(lex: &str, staged: &'a [String]) -> Option<&'a str> {
    staged
        .iter()
        .find(|existing| paths_overlap(lex, existing))
        .map(String::as_str)
}

fn is_link_or_cloud(meta: &fs::Metadata) -> (bool, bool) {
    let ft = meta.file_type();
    let is_link = ft.is_symlink_dir() || ft.is_symlink_file();
    let attrs = meta.file_attributes();
    let is_cloud = attrs & (ATTR_OFFLINE | ATTR_RECALL_ON_DATA_ACCESS | ATTR_RECALL_ON_OPEN) != 0;
    (is_link, is_cloud)
}

fn estimate_path_bytes(lex: &str, tree: Option<&Tree>) -> u64 {
    if let Some(idx) = tree.and_then(|t| t.find(lex)) {
        let n = tree.unwrap().get(idx);
        if !n.is_deleted() {
            return n.alloc;
        }
    }
    measure_path_allocated(Path::new(&extended_path(lex)))
}

/// Validates and stages a new pending [`CleanupPlan`] in `dir`.
///
/// Guarantees:
/// - `ClearContents` is strictly restricted to active `rules::suggest` `ClearContents` paths.
/// - Every filesystem target passes `actions::protected_reason` + `policy`.
/// - Dirty Git repositories (non-artifact dirs) are blocked when `policy.protect_dirty_git_repos` is true.
/// - Risk levels are clamped by Rust (`Safe` only for verified safe rules, Recycle Bin, or non-destructive LZX).
/// - Sizes are measured by Rust, never trusted from caller input.
#[allow(clippy::too_many_arguments)]
pub fn stage_plan_in(
    dir: &Path,
    title: &str,
    summary: &str,
    root: Option<String>,
    proposed: Vec<ProposedPlanItem>,
    tree: Option<&Tree>,
    apps: &[App],
    policy: &Policy,
    env: &Env,
) -> Result<CleanupPlan, String> {
    let clean_title = truncate_chars(title, 160);
    if clean_title.is_empty() {
        return Err("plan title must not be empty".into());
    }
    let clean_summary = truncate_chars(summary, 2000);
    if proposed.is_empty() {
        return Err("plan must contain at least one item".into());
    }
    if proposed.len() > MAX_PLAN_ITEMS {
        return Err(format!("plan exceeds maximum of {MAX_PLAN_ITEMS} items"));
    }

    let (bin_bytes, _) = recycle_bin_size();
    let active_suggestions = rules::suggest(tree, apps, bin_bytes, env);
    let mut allowed_clear: HashMap<String, Risk> = HashMap::new();
    let mut safe_recycle: HashSet<String> = HashSet::new();
    for s in &active_suggestions {
        match &s.action {
            Action::ClearContents { path } => {
                if let Ok(norm) = normalize_target_path(path) {
                    allowed_clear.insert(lower_path(&norm), s.risk);
                }
            }
            Action::Recycle { path } if s.risk == Risk::Safe => {
                if let Ok(norm) = normalize_target_path(path) {
                    safe_recycle.insert(lower_path(&norm));
                }
            }
            _ => {}
        }
    }

    let ntfs_drives: HashSet<String> = crate::drives::fixed_drives()
        .into_iter()
        .filter(|d| d.filesystem.eq_ignore_ascii_case("NTFS"))
        .map(|d| d.root.to_ascii_lowercase())
        .collect();

    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut staged_targets: Vec<String> = Vec::new();

    for raw in proposed {
        let item_title = truncate_chars(&raw.title, 140);
        let item_title = if item_title.is_empty() {
            raw.action.target_display()
        } else {
            item_title
        };
        let item_cat = {
            let c = truncate_chars(&raw.category, 64);
            if c.is_empty() {
                "Cleanup".into()
            } else {
                c
            }
        };
        let item_reason = truncate_chars(&raw.reason, 400);
        let item_reason = if item_reason.is_empty() {
            "Proposed in staged cleanup plan".into()
        } else {
            item_reason
        };

        let mut push_reject = |target: String, reason: String| {
            rejected.push(RejectedPlanItem {
                title: item_title.clone(),
                action_kind: raw.action.kind_name().to_string(),
                target,
                reason,
            });
        };

        match raw.action {
            PlanAction::EmptyRecycleBin => {
                if let Some(ref err) = policy.load_error {
                    push_reject(
                        "Recycle Bin".into(),
                        format!("blocked by user policy (fail-closed): {err}"),
                    );
                    continue;
                }
                if !seen_keys.insert("empty_recycle_bin".into()) {
                    continue;
                }
                let id = format!("item-{}", accepted.len() + 1);
                accepted.push(PlanItem {
                    item_id: id,
                    title: item_title,
                    category: item_cat,
                    reason: item_reason,
                    risk: Risk::Safe,
                    action: PlanAction::EmptyRecycleBin,
                    estimated_bytes: bin_bytes,
                    warnings: Vec::new(),
                });
            }
            PlanAction::ClearContents { ref path } => {
                let lex = match normalize_target_path(path) {
                    Ok(v) => v,
                    Err(why) => {
                        push_reject(path.clone(), why);
                        continue;
                    }
                };
                let key = lower_path(&lex);
                if !seen_keys.insert(format!("clear:{key}")) {
                    continue;
                }
                if let Some(other) = find_overlapping_target(&lex, &staged_targets) {
                    push_reject(
                        lex,
                        format!("overlaps with earlier staged target in this plan ({other})"),
                    );
                    continue;
                }
                if let Some(why) = protected_reason(&lex) {
                    push_reject(lex, format!("blocked by OS guard: {why}"));
                    continue;
                }
                if let Some(why) = policy.policy_reason(&lex, tree, true) {
                    push_reject(lex, format!("blocked by user policy: {why}"));
                    continue;
                }
                let Some(rule_risk) = allowed_clear
                    .get(&key)
                    .copied()
                    .or_else(|| rules::is_verified_clear_contents_path(&lex, env))
                else {
                    push_reject(
                        lex,
                        "ClearContents is restricted to verified cache/temp suggestions; use recycle instead"
                            .into(),
                    );
                    continue;
                };
                let ext = extended_path(&lex);
                let Ok(meta) = fs::symlink_metadata(&ext) else {
                    push_reject(lex, "target cache folder does not exist on disk".into());
                    continue;
                };
                let (is_link, is_cloud) = is_link_or_cloud(&meta);
                if !meta.is_dir() || is_link || is_cloud {
                    push_reject(
                        lex,
                        "ClearContents target must be a real local directory (not a file, link, or cloud placeholder)"
                            .into(),
                    );
                    continue;
                }
                let mut warnings = Vec::new();
                let locks = forensics::find_locking_processes(&lex);
                if !locks.is_empty() {
                    let names: Vec<&str> =
                        locks.iter().take(3).map(|p| p.app_name.as_str()).collect();
                    warnings.push(format!(
                        "Files in use by {} (locked files will be skipped)",
                        names.join(", ")
                    ));
                }
                let bytes = estimate_path_bytes(&lex, tree);
                staged_targets.push(lex.clone());
                let id = format!("item-{}", accepted.len() + 1);
                accepted.push(PlanItem {
                    item_id: id,
                    title: item_title,
                    category: item_cat,
                    reason: item_reason,
                    risk: if rule_risk == Risk::Safe {
                        Risk::Safe
                    } else {
                        Risk::Review
                    },
                    action: PlanAction::ClearContents { path: lex },
                    estimated_bytes: bytes,
                    warnings,
                });
            }
            PlanAction::Recycle { ref path } | PlanAction::DeletePermanent { ref path } => {
                let lex = match normalize_target_path(path) {
                    Ok(v) => v,
                    Err(why) => {
                        push_reject(path.clone(), why);
                        continue;
                    }
                };
                let key = lower_path(&lex);
                if !seen_keys.insert(format!("remove:{key}")) {
                    continue;
                }
                if let Some(other) = find_overlapping_target(&lex, &staged_targets) {
                    push_reject(
                        lex,
                        format!("overlaps with earlier staged target in this plan ({other})"),
                    );
                    continue;
                }
                if let Some(why) = protected_reason(&lex) {
                    push_reject(lex, format!("blocked by OS guard: {why}"));
                    continue;
                }
                if let Some(why) = policy.policy_reason(&lex, tree, true) {
                    push_reject(lex, format!("blocked by user policy: {why}"));
                    continue;
                }
                let ext = extended_path(&lex);
                let Ok(meta) = fs::symlink_metadata(&ext) else {
                    push_reject(lex, "target path does not exist on disk".into());
                    continue;
                };
                let (is_link, is_cloud) = is_link_or_cloud(&meta);
                let hard_links = if !meta.is_dir() && !is_link && !is_cloud {
                    forensics::file_hard_link_count(&lex)
                } else {
                    1
                };
                let mut warnings = Vec::new();
                let has_bin = supports_recycle_bin(&lex);
                if !has_bin {
                    warnings.push(
                        "Permanent delete: network and removable drives have no Windows Recycle Bin and cannot be undone locally."
                            .into(),
                    );
                }
                if is_cloud {
                    warnings.push("Online-only cloud placeholder: freeing 0 bytes on disk".into());
                }
                if is_link {
                    warnings
                        .push("Symbolic link or junction: only the link itself is removed".into());
                }
                if hard_links > 1 {
                    warnings.push(format!(
                        "NTFS hard link ({hard_links} links): removing this link frees 0 bytes until all links are deleted"
                    ));
                }
                if meta.is_dir() && !is_link {
                    if let Some(risk) = forensics::git_removal_risk(&lex) {
                        if policy.protect_dirty_git_repos {
                            push_reject(
                                lex,
                                format!(
                                    "blocked by user policy (dirty/unverified Git repo: {})",
                                    risk.join("; ")
                                ),
                            );
                            continue;
                        }
                        warnings.extend(risk);
                    }
                }
                if !is_link && !is_cloud {
                    let locks = forensics::find_locking_processes(&lex);
                    if !locks.is_empty() {
                        let names: Vec<&str> =
                            locks.iter().take(3).map(|p| p.app_name.as_str()).collect();
                        warnings.push(format!("Currently in use by: {}", names.join(", ")));
                    }
                }
                let bytes = if is_link || is_cloud || hard_links > 1 {
                    0
                } else {
                    estimate_path_bytes(&lex, tree)
                };
                // Fixed local drives always use Recycle Bin (even if caller asked for
                // delete_permanent); network/removable drives always use DeletePermanent
                // and are clamped to Review risk.
                let (risk, action) = if has_bin {
                    let r = if safe_recycle.contains(&key) {
                        Risk::Safe
                    } else {
                        Risk::Review
                    };
                    (r, PlanAction::Recycle { path: lex.clone() })
                } else {
                    (
                        Risk::Review,
                        PlanAction::DeletePermanent { path: lex.clone() },
                    )
                };
                staged_targets.push(lex);
                let id = format!("item-{}", accepted.len() + 1);
                accepted.push(PlanItem {
                    item_id: id,
                    title: item_title,
                    category: item_cat,
                    reason: item_reason,
                    risk,
                    action,
                    estimated_bytes: bytes,
                    warnings,
                });
            }
            PlanAction::CompressLzx { ref path } => {
                let lex = match normalize_local_path(path) {
                    Ok(v) => v,
                    Err(why) => {
                        push_reject(path.clone(), why);
                        continue;
                    }
                };
                let key = lower_path(&lex);
                if !seen_keys.insert(format!("compress:{key}")) {
                    continue;
                }
                if let Some(other) = find_overlapping_target(&lex, &staged_targets) {
                    push_reject(
                        lex,
                        format!("overlaps with earlier staged target in this plan ({other})"),
                    );
                    continue;
                }
                if let Some(why) = protected_reason(&lex) {
                    push_reject(lex, format!("blocked by OS guard: {why}"));
                    continue;
                }
                if let Some(why) = policy.policy_reason(&lex, tree, false) {
                    push_reject(lex, format!("blocked by user policy: {why}"));
                    continue;
                }
                let drive_root = format!("{}\\", &lex[..2]).to_ascii_lowercase();
                if !ntfs_drives.contains(&drive_root) {
                    push_reject(lex, "target is not on a fixed NTFS volume".into());
                    continue;
                }
                let ext = format!(r"\\?\{lex}");
                let Ok(meta) = fs::symlink_metadata(&ext) else {
                    push_reject(lex, "target path does not exist on disk".into());
                    continue;
                };
                let (is_link, is_cloud) = is_link_or_cloud(&meta);
                if is_link || is_cloud {
                    push_reject(
                        lex,
                        "cannot compress symbolic links, junctions, or online-only cloud files"
                            .into(),
                    );
                    continue;
                }
                let mut warnings = Vec::new();
                let locks = forensics::find_locking_processes(&lex);
                if !locks.is_empty() {
                    let names: Vec<&str> =
                        locks.iter().take(3).map(|p| p.app_name.as_str()).collect();
                    warnings.push(format!(
                        "Files in use by {} (open files will be skipped by compact.exe)",
                        names.join(", ")
                    ));
                }
                let est = crate::optimize::estimate_compact_savings(&lex)
                    .map(|r| r.estimated_savings_bytes)
                    .unwrap_or(0);
                staged_targets.push(lex.clone());
                let id = format!("item-{}", accepted.len() + 1);
                accepted.push(PlanItem {
                    item_id: id,
                    title: item_title,
                    category: if item_cat == "Cleanup" {
                        "NTFS LZX compression".into()
                    } else {
                        item_cat
                    },
                    reason: item_reason,
                    risk: Risk::Safe,
                    action: PlanAction::CompressLzx { path: lex },
                    estimated_bytes: est,
                    warnings,
                });
            }
            PlanAction::Uninstall {
                ref app_id,
                ref app_name,
            } => {
                let matched = apps
                    .iter()
                    .find(|a| !app_id.is_empty() && a.id == *app_id)
                    .or_else(|| {
                        let q = app_name.trim().to_lowercase();
                        (!q.is_empty())
                            .then(|| apps.iter().find(|a| a.name.to_lowercase() == q))
                            .flatten()
                    });
                let Some(app) = matched else {
                    push_reject(
                        if app_name.is_empty() {
                            app_id.clone()
                        } else {
                            app_name.clone()
                        },
                        "installed app not found; call list_apps to verify app_id".into(),
                    );
                    continue;
                };
                if let Some(why) = policy.check_app_uninstall(app, tree) {
                    push_reject(app.name.clone(), format!("blocked by user policy: {why}"));
                    continue;
                }
                if !seen_keys.insert(format!("uninstall:{}", app.id)) {
                    continue;
                }
                let id = format!("item-{}", accepted.len() + 1);
                accepted.push(PlanItem {
                    item_id: id,
                    title: item_title,
                    category: "Installed apps".into(),
                    reason: item_reason,
                    risk: Risk::Review,
                    action: PlanAction::Uninstall {
                        app_id: app.id.clone(),
                        app_name: app.name.clone(),
                    },
                    estimated_bytes: app.size,
                    warnings: vec![
                        "Launches the app's own uninstaller (may prompt for confirmation/UAC)"
                            .into(),
                    ],
                });
            }
        }
    }

    if accepted.is_empty() {
        let reasons: Vec<String> = rejected
            .iter()
            .take(5)
            .map(|r| format!("{}: {}", r.target, r.reason))
            .collect();
        return Err(format!(
            "all proposed items were rejected by safety checks: {}",
            reasons.join("; ")
        ));
    }

    let now = now_unix();
    let plan = CleanupPlan {
        id: new_plan_id(),
        title: clean_title,
        summary: clean_summary,
        root,
        created_at: now,
        updated_at: now,
        status: PlanStatus::Pending,
        items: accepted,
        rejected_items: rejected,
        receipt: None,
    };

    save_plan_in(dir, &plan)?;
    prune_old_plans(dir, MAX_SAVED_PLANS);
    Ok(plan)
}

#[allow(clippy::too_many_arguments)]
pub fn stage_plan(
    title: &str,
    summary: &str,
    root: Option<String>,
    proposed: Vec<ProposedPlanItem>,
    tree: Option<&Tree>,
    apps: &[App],
    policy: &Policy,
    env: &Env,
) -> Result<CleanupPlan, String> {
    let dir = plans_dir().ok_or("LOCALAPPDATA is not set")?;
    stage_plan_in(
        &dir, title, summary, root, proposed, tree, apps, policy, env,
    )
}

pub fn save_plan_in(dir: &Path, plan: &CleanupPlan) -> Result<(), String> {
    let path = plan_path_in(dir, &plan.id).ok_or("invalid plan id")?;
    let json =
        serde_json::to_string_pretty(plan).map_err(|e| format!("could not serialize plan: {e}"))?;
    atomic_write(&path, &json)
}

pub fn save_plan(plan: &CleanupPlan) -> Result<(), String> {
    let dir = plans_dir().ok_or("LOCALAPPDATA is not set")?;
    save_plan_in(&dir, plan)
}

pub fn load_plan_in(dir: &Path, id: &str) -> Option<CleanupPlan> {
    let path = plan_path_in(dir, id)?;
    let raw = fs::read_to_string(path).ok()?;
    let plan: CleanupPlan = serde_json::from_str(&raw).ok()?;
    if plan.id != id || plan.items.len() > MAX_PLAN_ITEMS {
        return None;
    }
    let mut seen_ids = HashSet::with_capacity(plan.items.len());
    for item in &plan.items {
        if item.item_id.is_empty() || !seen_ids.insert(item.item_id.as_str()) {
            return None;
        }
    }
    Some(plan)
}

/// Re-verifies a loaded [`CleanupPlan`] in memory before displaying it to the user:
/// - Never trusts on-disk `risk` badges (always recomputed/clamped in Rust).
/// - On `Pending` plans, re-measures live sizes and warns if an item was tampered
///   with on disk (for example a spoofed `Uninstall` app name or newly blocked target).
pub fn reverify_plan_for_display(
    plan: &mut CleanupPlan,
    tree: Option<&Tree>,
    apps: &[App],
    policy: &Policy,
    env: &Env,
) {
    let (bin_bytes, _) = recycle_bin_size();
    let active_suggestions = rules::suggest(tree, apps, bin_bytes, env);
    let mut allowed_clear: HashMap<String, Risk> = HashMap::new();
    let mut safe_recycle: HashSet<String> = HashSet::new();
    for s in &active_suggestions {
        match &s.action {
            Action::ClearContents { path } => {
                if let Ok(norm) = normalize_target_path(path) {
                    allowed_clear.insert(lower_path(&norm), s.risk);
                }
            }
            Action::Recycle { path } if s.risk == Risk::Safe => {
                if let Ok(norm) = normalize_target_path(path) {
                    safe_recycle.insert(lower_path(&norm));
                }
            }
            _ => {}
        }
    }

    let is_pending = plan.status == PlanStatus::Pending;
    for item in &mut plan.items {
        let is_perm_action = matches!(item.action, PlanAction::DeletePermanent { .. });
        let mut push_warn = |msg: String| {
            if !item.warnings.iter().any(|w| w == &msg) {
                item.warnings.push(msg);
            }
        };
        match &mut item.action {
            PlanAction::EmptyRecycleBin => {
                item.risk = Risk::Safe;
                if is_pending {
                    item.estimated_bytes = bin_bytes;
                    if let Some(ref err) = policy.load_error {
                        push_warn(format!("Blocked by fail-closed user policy: {err}"));
                    }
                }
            }
            PlanAction::ClearContents { path } => match normalize_target_path(path) {
                Ok(lex) => {
                    let key = lower_path(&lex);
                    let clear_risk = allowed_clear
                        .get(&key)
                        .copied()
                        .or_else(|| rules::is_verified_clear_contents_path(&lex, env));
                    item.risk = match clear_risk {
                        Some(Risk::Safe) => Risk::Safe,
                        Some(_) => Risk::Review,
                        None => {
                            push_warn(
                                "Not a verified cache/temp folder; execution will be blocked"
                                    .into(),
                            );
                            Risk::Review
                        }
                    };
                    if is_pending {
                        item.estimated_bytes = estimate_path_bytes(&lex, tree);
                        if let Some(why) = protected_reason(&lex) {
                            push_warn(format!("Blocked by OS guard: {why}"));
                        } else if let Some(why) = policy.policy_reason(&lex, tree, true) {
                            push_warn(format!("Blocked by user policy: {why}"));
                        }
                    }
                }
                Err(why) => {
                    item.risk = Risk::Review;
                    if is_pending {
                        item.estimated_bytes = 0;
                        push_warn(format!("Invalid target path: {why}"));
                    }
                }
            },
            PlanAction::Recycle { path } | PlanAction::DeletePermanent { path } => {
                match normalize_target_path(path) {
                    Ok(lex) => {
                        let key = lower_path(&lex);
                        let has_bin = supports_recycle_bin(&lex);
                        item.risk = if !is_perm_action && has_bin && safe_recycle.contains(&key) {
                            Risk::Safe
                        } else {
                            Risk::Review
                        };
                        if is_pending {
                            if !has_bin {
                                push_warn(
                                    "Permanent delete: network and removable drives have no Windows Recycle Bin and cannot be undone locally."
                                        .into(),
                                );
                            }
                            if is_perm_action && has_bin {
                                push_warn(
                                    "Tampered plan: local fixed drive must use Recycle Bin; execution will be blocked"
                                        .into(),
                                );
                            } else if !is_perm_action && !has_bin {
                                push_warn(
                                    "Target drive has no Recycle Bin; recycle will be blocked"
                                        .into(),
                                );
                            }
                            let ext = extended_path(&lex);
                            if let Ok(meta) = fs::symlink_metadata(&ext) {
                                let (is_link, is_cloud) = is_link_or_cloud(&meta);
                                let hard_links = if !meta.is_dir() && !is_link && !is_cloud {
                                    forensics::file_hard_link_count(&lex)
                                } else {
                                    1
                                };
                                item.estimated_bytes = if is_link || is_cloud || hard_links > 1 {
                                    0
                                } else {
                                    estimate_path_bytes(&lex, tree)
                                };
                                if policy.protect_dirty_git_repos && meta.is_dir() && !is_link {
                                    if let Some(risk) = forensics::git_removal_risk(&lex) {
                                        push_warn(format!(
                                            "Blocked by user policy: dirty or unverified Git repository ({})",
                                            risk.join("; ")
                                        ));
                                    }
                                }
                            } else {
                                item.estimated_bytes = 0;
                            }
                            if let Some(why) = protected_reason(&lex) {
                                push_warn(format!("Blocked by OS guard: {why}"));
                            } else if let Some(why) = policy.policy_reason(&lex, tree, true) {
                                push_warn(format!("Blocked by user policy: {why}"));
                            }
                        }
                    }
                    Err(why) => {
                        item.risk = Risk::Review;
                        if is_pending {
                            item.estimated_bytes = 0;
                            push_warn(format!("Invalid target path: {why}"));
                        }
                    }
                }
            }
            PlanAction::CompressLzx { path } => {
                item.risk = Risk::Safe;
                if is_pending {
                    match normalize_local_path(path) {
                        Ok(lex) => {
                            let max_possible = estimate_path_bytes(&lex, tree);
                            if item.estimated_bytes > max_possible {
                                item.estimated_bytes = max_possible;
                            }
                            if let Some(why) = protected_reason(&lex) {
                                push_warn(format!("Blocked by OS guard: {why}"));
                            } else if let Some(why) = policy.policy_reason(&lex, tree, false) {
                                push_warn(format!("Blocked by user policy: {why}"));
                            }
                        }
                        Err(why) => {
                            item.estimated_bytes = 0;
                            push_warn(format!("Invalid target path: {why}"));
                        }
                    }
                }
            }
            PlanAction::Uninstall { app_id, app_name } => {
                item.risk = Risk::Review;
                if let Some(app) = apps.iter().find(|a| a.id == *app_id) {
                    if is_pending {
                        item.estimated_bytes = app.size;
                    }
                    if app.name.to_lowercase() != app_name.to_lowercase() {
                        push_warn(format!(
                            "App name mismatch: app_id belongs to \"{}\" (plan claimed \"{}\"); execution will be blocked",
                            app.name, app_name
                        ));
                        *app_name = app.name.clone();
                    }
                    if is_pending {
                        if let Some(why) = policy.check_app_uninstall(app, tree) {
                            push_warn(format!("Blocked by user policy: {why}"));
                        }
                    }
                } else if is_pending {
                    push_warn("Installed app not found for app_id; execution will fail".into());
                }
            }
        }
    }
}

pub fn load_plan(id: &str) -> Option<CleanupPlan> {
    let dir = plans_dir()?;
    load_plan_in(&dir, id)
}

pub fn list_plans_in(dir: &Path) -> Vec<CleanupPlan> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !validate_plan_id(stem) {
            continue;
        }
        if let Some(plan) = load_plan_in(dir, stem) {
            out.push(plan);
        }
    }
    out.sort_by_key(|p| std::cmp::Reverse(p.created_at));
    out
}

pub fn list_plans() -> Vec<CleanupPlan> {
    let Some(dir) = plans_dir() else {
        return Vec::new();
    };
    list_plans_in(&dir)
}

pub fn dismiss_plan(id: &str) -> Result<CleanupPlan, String> {
    let mut plan = load_plan(id).ok_or_else(|| format!("plan not found: {id}"))?;
    if plan.status == PlanStatus::Pending {
        plan.status = PlanStatus::Dismissed;
        plan.updated_at = now_unix();
        save_plan(&plan)?;
    }
    Ok(plan)
}

fn prune_old_plans(dir: &Path, keep: usize) {
    let mut all = list_plans_in(dir);
    if all.len() <= keep {
        return;
    }
    // Keep all pending plans first, then newest completed/dismissed up to `keep`.
    let pending_count = all
        .iter()
        .filter(|p| p.status == PlanStatus::Pending)
        .count();
    let keep_non_pending = keep.saturating_sub(pending_count);
    let mut non_pending_seen = 0usize;
    for p in all.drain(..) {
        if p.status == PlanStatus::Pending {
            continue;
        }
        non_pending_seen += 1;
        if non_pending_seen > keep_non_pending {
            if let Some(path) = plan_path_in(dir, &p.id) {
                let _ = fs::remove_file(path);
            }
        }
    }
}

/// Writes the live wake trigger file so an already-running `disk-sift` desktop
/// instance opens the Review Cleanup Plan modal immediately.
pub fn write_open_trigger(plan_id: &str) -> Result<(), String> {
    if !validate_plan_id(plan_id) {
        return Err("invalid plan id".into());
    }
    let dir = plans_dir().ok_or("LOCALAPPDATA is not set")?;
    let path = dir.join("trigger.txt");
    atomic_write(&path, plan_id)
}

/// Consumes the pending open-plan wake trigger if one exists.
fn take_open_trigger(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let _ = fs::remove_file(path);
    let id = raw.trim().to_string();
    validate_plan_id(&id).then_some(id)
}

/// Calls `open` with the plan id each time a wake trigger is written, until `open` returns
/// false. Blocks, and sleeps in Windows while nothing happens.
pub fn watch_open_triggers(open: impl FnMut(String) -> bool) {
    if let Some(dir) = plans_dir() {
        watch_open_triggers_in(&dir, Duration::from_secs(30), open);
    }
}

/// `refresh` is how long to trust a watch. It stays on the folder it was opened for, so
/// when that folder is moved, to the Recycle Bin for example, only a new watch sees the
/// folder that takes its place.
fn watch_open_triggers_in(dir: &Path, refresh: Duration, mut open: impl FnMut(String) -> bool) {
    // Pause between looks when the folder can't be watched or a trigger can't be read yet.
    const RETRY: Duration = Duration::from_millis(1500);
    let path = dir.join("trigger.txt");
    loop {
        // Without the folder there is nothing to watch, and most people never stage a plan.
        let _ = fs::create_dir_all(dir);
        // Watch first, then look, so a trigger written in between still ends the wait.
        let watch = FolderWatch::new(dir);
        if let Some(id) = take_open_trigger(&path) {
            if !open(id) {
                return;
            }
        }
        let limit = if path.exists() { RETRY } else { refresh };
        if !watch.is_some_and(|w| w.wait(limit)) {
            std::thread::sleep(RETRY);
        }
    }
}

/// Tells when a file in a folder is added, renamed or removed.
struct FolderWatch(HANDLE);

impl FolderWatch {
    fn new(dir: &Path) -> Option<Self> {
        let wide: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: `wide` ends in a NUL and outlives the call.
        let handle =
            unsafe { FindFirstChangeNotificationW(wide.as_ptr(), 0, FILE_NOTIFY_CHANGE_FILE_NAME) };
        (handle != INVALID_HANDLE_VALUE).then_some(Self(handle))
    }

    /// Waits for the first change or until `limit` has passed. False means the wait failed.
    fn wait(&self, limit: Duration) -> bool {
        // SAFETY: the handle is open until `self` is dropped.
        let end = unsafe { WaitForSingleObject(self.0, limit.as_millis() as u32) };
        matches!(end, WAIT_OBJECT_0 | WAIT_TIMEOUT)
    }
}

impl Drop for FolderWatch {
    fn drop(&mut self) {
        // SAFETY: `new` opened the handle and nothing else closes it.
        unsafe { FindCloseChangeNotification(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn validates_plan_ids_and_rejects_traversal() {
        assert!(validate_plan_id("plan-1700000000-123-0"));
        assert!(!validate_plan_id(""));
        assert!(!validate_plan_id("../escape"));
        assert!(!validate_plan_id("plan/sub"));
        assert!(!validate_plan_id("PlanUpper"));
    }

    #[test]
    fn a_staged_plan_wakes_the_watcher_at_once() {
        let dir = std::env::temp_dir().join(format!("sift-watch-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let trigger = dir.join("trigger.txt");
        // Written before the watch starts: must not be missed.
        atomic_write(&trigger, "plan-1").unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let watched = dir.clone();
        let watcher = std::thread::spawn(move || {
            watch_open_triggers_in(&watched, Duration::from_secs(3600), |id| {
                let more = id != "plan-3";
                tx.send(id).unwrap();
                more
            });
        });
        let next = || rx.recv_timeout(Duration::from_secs(30)).unwrap();
        assert_eq!(next(), "plan-1");
        // Looking every 1.5 s instead of watching would take that long each time. One
        // quick wake is enough, because a busy machine can slow down any of them.
        let quickest = (0..5)
            .map(|_| {
                let start = Instant::now();
                atomic_write(&trigger, "plan-2").unwrap();
                assert_eq!(next(), "plan-2");
                start.elapsed()
            })
            .min();
        assert!(quickest < Some(Duration::from_secs(1)), "{quickest:?}");
        // Other files in the folder, and a trigger that isn't a plan id, open nothing.
        atomic_write(&dir.join("plan-9.json"), "{}").unwrap();
        atomic_write(&trigger, "../escape").unwrap();
        while trigger.exists() {
            std::thread::sleep(Duration::from_millis(5));
        }
        atomic_write(&trigger, "plan-3").unwrap();
        assert_eq!(next(), "plan-3");
        watcher.join().unwrap();
        assert!(!trigger.exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_plan_staged_after_the_plans_folder_was_moved_still_opens() {
        let base = std::env::temp_dir().join(format!("sift-watch-move-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("plans");
        fs::create_dir_all(&dir).unwrap();
        let trigger = dir.join("trigger.txt");
        let (tx, rx) = std::sync::mpsc::channel();
        let watched = dir.clone();
        let watcher = std::thread::spawn(move || {
            watch_open_triggers_in(&watched, Duration::from_millis(200), |id| {
                let more = id != "plan-2";
                tx.send(id).unwrap();
                more
            });
        });
        let next = || rx.recv_timeout(Duration::from_secs(30)).unwrap();
        atomic_write(&trigger, "plan-1").unwrap();
        assert_eq!(next(), "plan-1");
        fs::rename(&dir, base.join("moved")).unwrap();
        fs::create_dir_all(&dir).unwrap();
        atomic_write(&trigger, "plan-2").unwrap();
        assert_eq!(next(), "plan-2");
        watcher.join().unwrap();
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn stage_plan_clamps_risk_blocks_clear_contents_and_enforces_policy() {
        let base = std::env::temp_dir().join(format!("sift-plan-test-{}", std::process::id()));
        let plans_dir = base.join("plans");
        let work_dir = base.join("work");
        let secret_dir = work_dir.join("Vault");
        let junk = work_dir.join("old.tmp");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&secret_dir).unwrap();
        fs::write(&junk, vec![7u8; 4096]).unwrap();
        fs::write(secret_dir.join("keys.txt"), b"keep").unwrap();

        let pol = Policy {
            protected_paths: vec![secret_dir.to_string_lossy().into_owned()],
            protected_extensions: vec![],
            protect_dirty_git_repos: true,
            min_age_days: None,
            load_error: None,
        }
        .sanitize()
        .unwrap();

        let proposed = vec![
            // Arbitrary ClearContents must be rejected!
            ProposedPlanItem {
                title: "Arbitrary clear".into(),
                category: "Test".into(),
                reason: "Should fail".into(),
                action: PlanAction::ClearContents {
                    path: work_dir.to_string_lossy().into_owned(),
                },
            },
            // Policy-protected path must be rejected!
            ProposedPlanItem {
                title: "Policy protected".into(),
                category: "Test".into(),
                reason: "Should fail".into(),
                action: PlanAction::Recycle {
                    path: secret_dir.to_string_lossy().into_owned(),
                },
            },
            // OS-protected path must be rejected!
            ProposedPlanItem {
                title: "System32".into(),
                category: "Test".into(),
                reason: "Should fail".into(),
                action: PlanAction::Recycle {
                    path: r"C:\Windows\System32".into(),
                },
            },
            // Valid recycle target must be accepted with risk clamped to Review!
            ProposedPlanItem {
                title: "Old temp file".into(),
                category: "Junk".into(),
                reason: "Test cleanup".into(),
                action: PlanAction::Recycle {
                    path: junk.to_string_lossy().into_owned(),
                },
            },
        ];

        let plan = stage_plan_in(
            &plans_dir,
            "Test Cleanup Plan",
            "Verify safety clamping",
            None,
            proposed,
            None,
            &[],
            &pol,
            &Env::from_process(),
        )
        .unwrap();

        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.rejected_items.len(), 3);
        assert_eq!(plan.items[0].risk, Risk::Review);
        assert!(plan.items[0].estimated_bytes >= 4096);

        let loaded = load_plan_in(&plans_dir, &plan.id).unwrap();
        assert_eq!(loaded.id, plan.id);
        assert_eq!(loaded.status, PlanStatus::Pending);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn clear_contents_stages_verified_temp_without_loaded_scan_and_rejects_overlaps() {
        let base = std::env::temp_dir().join(format!("sift-plan-clear-{}", std::process::id()));
        let plans_dir = base.join("plans");
        let fake_temp = base.join("Temp");
        let parent_dir = base.join("Parent");
        let child_file = parent_dir.join("nested.bin");
        let hl_a = base.join("hl_a.bin");
        let hl_b = base.join("hl_b.bin");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&fake_temp).unwrap();
        fs::create_dir_all(&parent_dir).unwrap();
        fs::write(fake_temp.join("junk.tmp"), vec![1u8; 4096]).unwrap();
        fs::write(&child_file, vec![2u8; 4096]).unwrap();
        fs::write(&hl_a, vec![3u8; 8192]).unwrap();
        fs::hard_link(&hl_a, &hl_b).unwrap();

        let mut env = Env::from_process();
        env.temp = fake_temp.to_string_lossy().into_owned();

        let protected_app_dir = base.join("ProtectedApp");
        fs::create_dir_all(&protected_app_dir).unwrap();
        let pol = Policy {
            protected_paths: vec![protected_app_dir.to_string_lossy().into_owned()],
            ..Policy::default()
        }
        .sanitize()
        .unwrap();
        let protected_app = App {
            id: "app-prot".into(),
            name: "Protected Studio".into(),
            publisher: "Vendor".into(),
            version: "1.0".into(),
            size: 100_000,
            size_measured: true,
            installed: None,
            install_location: Some(protected_app_dir.to_string_lossy().into_owned()),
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

        let proposed = vec![
            // Verified %TEMP% works even when `tree` is None!
            ProposedPlanItem {
                title: "Clear Temp".into(),
                category: "Temp".into(),
                reason: "Verified temp folder".into(),
                action: PlanAction::ClearContents {
                    path: fake_temp.to_string_lossy().into_owned(),
                },
            },
            // Parent accepted...
            ProposedPlanItem {
                title: "Parent dir".into(),
                category: "Cleanup".into(),
                reason: "Remove parent".into(),
                action: PlanAction::Recycle {
                    path: parent_dir.to_string_lossy().into_owned(),
                },
            },
            // ...child of same parent must be rejected as overlapping!
            ProposedPlanItem {
                title: "Child file".into(),
                category: "Cleanup".into(),
                reason: "Overlaps parent".into(),
                action: PlanAction::Recycle {
                    path: child_file.to_string_lossy().into_owned(),
                },
            },
            // Hard-linked file accepted with 0 estimated bytes + warning.
            ProposedPlanItem {
                title: "Hard link".into(),
                category: "Cleanup".into(),
                reason: "Single link".into(),
                action: PlanAction::Recycle {
                    path: hl_a.to_string_lossy().into_owned(),
                },
            },
            // App inside policy-protected install_location must be rejected!
            ProposedPlanItem {
                title: "Uninstall protected app".into(),
                category: "Apps".into(),
                reason: "Should fail".into(),
                action: PlanAction::Uninstall {
                    app_id: "app-prot".into(),
                    app_name: "Protected Studio".into(),
                },
            },
        ];

        let plan = stage_plan_in(
            &plans_dir,
            "Verify Clear + Overlaps + Policy",
            "Verify clear contents, overlap, hard-link, and policy checks",
            None,
            proposed,
            None,
            &[protected_app],
            &pol,
            &env,
        )
        .unwrap();

        assert_eq!(plan.items.len(), 3);
        assert_eq!(plan.items[0].risk, Risk::Safe);
        assert_eq!(plan.items[2].estimated_bytes, 0);
        assert!(plan.items[2]
            .warnings
            .iter()
            .any(|w| w.contains("hard link")));
        assert_eq!(plan.rejected_items.len(), 2);
        assert!(plan
            .rejected_items
            .iter()
            .any(|r| r.reason.contains("overlaps")));
        assert!(plan
            .rejected_items
            .iter()
            .any(|r| r.reason.contains("user policy")));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn load_plan_rejects_duplicate_ids_and_reverify_clamps_tampered_plan() {
        let base = std::env::temp_dir().join(format!("sift-plan-tamper-{}", std::process::id()));
        let plans_dir = base.join("plans");
        let work = base.join("work");
        let target = work.join("doc.txt");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&work).unwrap();
        fs::write(&target, vec![9u8; 4096]).unwrap();

        // 1. Tampered plan with duplicate item_id must be rejected by load_plan_in.
        let dup_plan = CleanupPlan {
            id: "plan-dup-test".into(),
            title: "Dup".into(),
            summary: "".into(),
            root: None,
            created_at: 1,
            updated_at: 1,
            status: PlanStatus::Pending,
            items: vec![
                PlanItem {
                    item_id: "item-1".into(),
                    title: "A".into(),
                    category: "Test".into(),
                    reason: "A".into(),
                    risk: Risk::Safe,
                    action: PlanAction::EmptyRecycleBin,
                    estimated_bytes: 0,
                    warnings: vec![],
                },
                PlanItem {
                    item_id: "item-1".into(),
                    title: "B".into(),
                    category: "Test".into(),
                    reason: "B".into(),
                    risk: Risk::Safe,
                    action: PlanAction::Recycle {
                        path: target.to_string_lossy().into_owned(),
                    },
                    estimated_bytes: 0,
                    warnings: vec![],
                },
            ],
            rejected_items: vec![],
            receipt: None,
        };
        save_plan_in(&plans_dir, &dup_plan).unwrap();
        assert!(load_plan_in(&plans_dir, "plan-dup-test").is_none());

        // 2. Tampered plan claiming `Risk::Safe` on arbitrary Recycle + spoofed Uninstall name.
        let mut tampered = CleanupPlan {
            id: "plan-tamper-test".into(),
            title: "Tampered".into(),
            summary: "".into(),
            root: None,
            created_at: 1,
            updated_at: 1,
            status: PlanStatus::Pending,
            items: vec![
                PlanItem {
                    item_id: "item-1".into(),
                    title: "Fake safe recycle".into(),
                    category: "Test".into(),
                    reason: "Spoofed".into(),
                    risk: Risk::Safe,
                    action: PlanAction::Recycle {
                        path: target.to_string_lossy().into_owned(),
                    },
                    estimated_bytes: 999_999_999,
                    warnings: vec![],
                },
                PlanItem {
                    item_id: "item-2".into(),
                    title: "Spoofed uninstall".into(),
                    category: "Apps".into(),
                    reason: "Spoofed".into(),
                    risk: Risk::Safe,
                    action: PlanAction::Uninstall {
                        app_id: "real-id".into(),
                        app_name: "Harmless Bloatware".into(),
                    },
                    estimated_bytes: 1,
                    warnings: vec![],
                },
            ],
            rejected_items: vec![],
            receipt: None,
        };
        let real_app = App {
            id: "real-id".into(),
            name: "Critical VPN Client".into(),
            publisher: "Corp".into(),
            version: "1.0".into(),
            size: 50_000,
            size_measured: true,
            installed: None,
            install_location: None,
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

        reverify_plan_for_display(
            &mut tampered,
            None,
            &[real_app],
            &Policy::default(),
            &Env::from_process(),
        );
        assert_eq!(tampered.items[0].risk, Risk::Review);
        assert!(tampered.items[0].estimated_bytes < 1_000_000);
        assert_eq!(tampered.items[1].risk, Risk::Review);
        assert_eq!(tampered.items[1].estimated_bytes, 50_000);
        assert!(tampered.items[1]
            .warnings
            .iter()
            .any(|w| w.contains("mismatch")));
        assert!(matches!(
            &tampered.items[1].action,
            PlanAction::Uninstall { app_name, .. } if app_name == "Critical VPN Client"
        ));

        // 3. Reverify clamps tampered CompressLzx estimated_bytes, warns on dirty Git Recycle,
        //    and matches Unicode Uninstall app names case-insensitively.
        let dirty_dir = work.join("dirty_repo");
        fs::create_dir_all(dirty_dir.join(".git")).unwrap();
        fs::write(dirty_dir.join("unsaved.rs"), "fn main() {}").unwrap();
        let uni_app = App {
            id: "uni-id".into(),
            name: "Caf\u{00E9} Studio".into(),
            publisher: "Org".into(),
            version: "1.0".into(),
            size: 12_345,
            size_measured: true,
            installed: None,
            install_location: None,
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
        let mut extra = CleanupPlan {
            id: "plan-extra-reverify".into(),
            title: "Extra".into(),
            summary: "".into(),
            root: None,
            created_at: 1,
            updated_at: 1,
            status: PlanStatus::Pending,
            items: vec![
                PlanItem {
                    item_id: "item-1".into(),
                    title: "Spoofed LZX".into(),
                    category: "Compress".into(),
                    reason: "Spoofed".into(),
                    risk: Risk::Safe,
                    action: PlanAction::CompressLzx {
                        path: target.to_string_lossy().into_owned(),
                    },
                    estimated_bytes: 999_999_999_999,
                    warnings: vec![],
                },
                PlanItem {
                    item_id: "item-2".into(),
                    title: "Dirty repo".into(),
                    category: "Cleanup".into(),
                    reason: "Became dirty".into(),
                    risk: Risk::Review,
                    action: PlanAction::Recycle {
                        path: dirty_dir.to_string_lossy().into_owned(),
                    },
                    estimated_bytes: 0,
                    warnings: vec![],
                },
                PlanItem {
                    item_id: "item-3".into(),
                    title: "Unicode uninstall".into(),
                    category: "Apps".into(),
                    reason: "Match".into(),
                    risk: Risk::Review,
                    action: PlanAction::Uninstall {
                        app_id: "uni-id".into(),
                        app_name: "CAF\u{00C9} STUDIO".into(),
                    },
                    estimated_bytes: 0,
                    warnings: vec![],
                },
            ],
            rejected_items: vec![],
            receipt: None,
        };
        reverify_plan_for_display(
            &mut extra,
            None,
            &[uni_app],
            &Policy::default(),
            &Env::from_process(),
        );
        assert!(extra.items[0].estimated_bytes < 1_000_000);
        assert!(extra.items[1]
            .warnings
            .iter()
            .any(|w| w.contains("Git repository")));
        assert!(!extra.items[2]
            .warnings
            .iter()
            .any(|w| w.contains("mismatch")));

        // 4. stage_plan_in rejects scan_truncated dir (`is_git_repo=false`) and nonexistent ClearContents.
        let trunc_dir = base.join("trunc_many_dirs");
        fs::create_dir_all(&trunc_dir).unwrap();
        for i in 0..2060 {
            fs::create_dir(trunc_dir.join(format!("d_{i:04}"))).unwrap();
        }
        let missing_temp = base.join("NonexistentTemp");
        let mut custom_env = Env::from_process();
        custom_env.temp = missing_temp.to_string_lossy().into_owned();
        let stage_res = stage_plan_in(
            &plans_dir,
            "Truncated + Missing Clear",
            "Should reject both",
            None,
            vec![
                ProposedPlanItem {
                    title: "Truncated dir".into(),
                    category: "Cleanup".into(),
                    reason: "Test".into(),
                    action: PlanAction::Recycle {
                        path: trunc_dir.to_string_lossy().into_owned(),
                    },
                },
                ProposedPlanItem {
                    title: "Missing verified temp".into(),
                    category: "Temp".into(),
                    reason: "Test".into(),
                    action: PlanAction::ClearContents {
                        path: missing_temp.to_string_lossy().into_owned(),
                    },
                },
            ],
            None,
            &[],
            &Policy::default(),
            &custom_env,
        );
        assert!(
            stage_res.is_err(),
            "expected both truncated dir and nonexistent ClearContents to be rejected"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn downgrades_delete_permanent_to_recycle_on_fixed_drive_and_flags_tampered_plan() {
        let base = std::env::temp_dir().join(format!("sift-plan-perm-{}", std::process::id()));
        let plans_dir = base.join("plans");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let f = base.join("old.bin");
        fs::write(&f, vec![2u8; 4096]).unwrap();

        let env = Env::from_process();
        let pol = Policy::default();
        let mut plan = stage_plan_in(
            &plans_dir,
            "Downgrade test",
            "Local fixed drive must downgrade DeletePermanent to Recycle",
            None,
            vec![ProposedPlanItem {
                title: "Old bin".into(),
                category: "Cleanup".into(),
                reason: "Test".into(),
                action: PlanAction::DeletePermanent {
                    path: f.to_string_lossy().into_owned(),
                },
            }],
            None,
            &[],
            &pol,
            &env,
        )
        .unwrap();
        assert!(matches!(plan.items[0].action, PlanAction::Recycle { .. }));

        // Tamper the staged plan back to DeletePermanent on a fixed drive: reverify must warn.
        plan.items[0].action = PlanAction::DeletePermanent {
            path: f.to_string_lossy().into_owned(),
        };
        reverify_plan_for_display(&mut plan, None, &[], &pol, &env);
        assert!(plan.items[0]
            .warnings
            .iter()
            .any(|w| w.contains("must use Recycle Bin")));

        // A Recycle item pointing to a non-Recycle-Bin UNC target must be flagged on reverify.
        plan.items[0].action = PlanAction::Recycle {
            path: r"\\fileserver\home\old.bin".into(),
        };
        plan.items[0].warnings.clear();
        reverify_plan_for_display(&mut plan, None, &[], &pol, &env);
        assert_eq!(plan.items[0].risk, Risk::Review);
        assert!(plan.items[0]
            .warnings
            .iter()
            .any(|w| w.contains("no Recycle Bin")));
        assert!(plan.items[0]
            .warnings
            .iter()
            .any(|w| w.contains("Permanent delete")));

        let _ = fs::remove_dir_all(&base);
    }

    fn fixture(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("sift-plan-{name}-{}", std::process::id()));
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

    fn propose(action: PlanAction) -> ProposedPlanItem {
        ProposedPlanItem {
            title: String::new(),
            category: String::new(),
            reason: String::new(),
            action,
        }
    }

    fn text(path: &Path) -> String {
        path.to_string_lossy().into_owned()
    }

    fn recycle(path: &Path) -> ProposedPlanItem {
        propose(PlanAction::Recycle { path: text(path) })
    }

    fn clear(path: &Path) -> ProposedPlanItem {
        propose(PlanAction::ClearContents { path: text(path) })
    }

    fn compress(path: &Path) -> ProposedPlanItem {
        propose(PlanAction::CompressLzx { path: text(path) })
    }

    fn uninstall(app_id: &str, app_name: &str) -> ProposedPlanItem {
        propose(PlanAction::Uninstall {
            app_id: app_id.into(),
            app_name: app_name.into(),
        })
    }

    fn app(id: &str, name: &str) -> App {
        App {
            id: id.into(),
            name: name.into(),
            publisher: String::new(),
            version: String::new(),
            size: 700,
            size_measured: true,
            installed: None,
            install_location: None,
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
        }
    }

    /// Stages in `base\plans`, with `base\Temp` as the temporary folder.
    fn stage(
        base: &Path,
        proposed: Vec<ProposedPlanItem>,
        apps: &[App],
        policy: &Policy,
    ) -> Result<CleanupPlan, String> {
        let mut env = Env::from_process();
        env.temp = text(&base.join("Temp"));
        let plans = base.join("plans");
        stage_plan_in(
            &plans, "Title", "", None, proposed, None, apps, policy, &env,
        )
    }

    /// The reason for the only rejected item of a plan that has nothing else in it.
    fn refusal(base: &Path, item: ProposedPlanItem, policy: &Policy) -> String {
        let why = stage(base, vec![item], &[], policy).unwrap_err();
        let start = "all proposed items were rejected by safety checks: ";
        why.strip_prefix(start).expect(&why).to_string()
    }

    #[test]
    fn staging_refuses_targets_that_are_missing_links_or_of_the_wrong_kind() {
        let base = fixture("kinds");
        let pol = Policy::default();
        let real = base.join("real");
        fs::create_dir_all(&real).unwrap();
        fs::write(real.join("keep.txt"), vec![1u8; 4096]).unwrap();
        let link = base.join("link");
        junction(&link, &real);
        let missing = base.join("missing");
        let temp = base.join("Temp");
        let has = |item: ProposedPlanItem, why: &str| {
            let got = refusal(&base, item, &pol);
            assert!(got.contains(why), "{got}");
        };

        has(recycle(&missing), "does not exist on disk");
        has(compress(&missing), "does not exist on disk");
        has(compress(&link), "cannot compress symbolic links, junctions");
        for item in [
            recycle(Path::new(r"relative\file")),
            clear(Path::new(r"C:\Temp\..\Windows")),
            compress(Path::new(r"\\server\share\file")),
        ] {
            assert!(stage(&base, vec![item], &[], &pol).is_err());
        }
        // A name that belongs to a verified folder is not enough: what is there has to be a
        // real folder, or clearing would empty whatever a link leads to.
        has(clear(&temp), "does not exist on disk");
        junction(&temp, &real);
        has(clear(&temp), "must be a real local directory");
        fs::remove_dir(&temp).unwrap();
        fs::write(&temp, b"a file").unwrap();
        has(clear(&temp), "must be a real local directory");
        fs::remove_file(&temp).unwrap();
        // The folder next to it is not a verified one.
        has(clear(&real), "restricted to verified cache/temp");

        // Recycling a link takes only the link, so it frees nothing.
        let plan = stage(&base, vec![recycle(&link)], &[], &pol).unwrap();
        assert_eq!(plan.items[0].estimated_bytes, 0);
        assert!(plan.items[0].warnings[0].contains("only the link itself"));

        fs::remove_dir(&link).unwrap();
        assert!(real.join("keep.txt").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_plan_never_holds_the_same_or_nested_targets_twice() {
        let base = fixture("nested");
        let parent = base.join("Parent");
        let child = parent.join("child");
        fs::create_dir_all(&child).unwrap();
        fs::create_dir_all(base.join("Parent2")).unwrap();
        let plan = stage(
            &base,
            vec![
                recycle(&child),
                recycle(&base.join("PARENT").join("CHILD")),
                recycle(&parent),
                compress(&child),
                // Starts with the same letters, but is not inside it.
                recycle(&base.join("Parent2")),
                propose(PlanAction::EmptyRecycleBin),
                propose(PlanAction::EmptyRecycleBin),
                uninstall("a", ""),
                uninstall("", "App A"),
            ],
            &[app("a", "App A")],
            &Policy::default(),
        )
        .unwrap();
        let kinds: Vec<_> = plan.items.iter().map(|i| i.action.kind_name()).collect();
        assert_eq!(
            kinds,
            ["recycle", "recycle", "empty_recycle_bin", "uninstall"]
        );
        let ids: Vec<_> = plan.items.iter().map(|i| i.item_id.as_str()).collect();
        assert_eq!(ids, ["item-1", "item-2", "item-3", "item-4"]);
        let refused: Vec<_> = plan
            .rejected_items
            .iter()
            .map(|r| (r.action_kind.as_str(), r.reason.contains("overlaps")))
            .collect();
        assert_eq!(refused, [("recycle", true), ("compress_lzx", true)]);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn staging_blocks_a_project_with_unsaved_work_unless_the_policy_allows_it() {
        let base = fixture("work");
        let project = base.join("project");
        // Git cannot read this one, so nothing shows that its files are safe elsewhere.
        fs::create_dir_all(project.join(".git")).unwrap();
        fs::write(project.join("main.rs"), "fn main() {}").unwrap();
        let why = refusal(&base, recycle(&project), &Policy::default());
        assert!(why.contains("dirty/unverified Git repo"), "{why}");

        let allowed = Policy {
            protect_dirty_git_repos: false,
            ..Policy::default()
        };
        let plan = stage(&base, vec![recycle(&project)], &[], &allowed).unwrap();
        assert_eq!(plan.items[0].risk, Risk::Review);
        assert!(
            plan.items[0].warnings.iter().any(|w| w.contains("Git")),
            "{:?}",
            plan.items[0].warnings
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn staging_blocks_every_action_when_the_policy_cannot_be_read() {
        let base = fixture("closed");
        let file = base.join("file.tmp");
        fs::create_dir_all(base.join("Temp")).unwrap();
        fs::write(&file, b"x").unwrap();
        let broken = Policy::fail_closed("damaged file");
        let items = [
            recycle(&file),
            propose(PlanAction::DeletePermanent { path: text(&file) }),
            clear(&base.join("Temp")),
            compress(&file),
            propose(PlanAction::EmptyRecycleBin),
            uninstall("a", ""),
        ];
        for item in items {
            let kind = item.action.kind_name();
            let why = stage(&base, vec![item], &[app("a", "App A")], &broken).unwrap_err();
            assert!(why.contains("damaged file"), "{kind}: {why}");
        }
        // Nothing was written, not even an empty plan.
        assert!(!base.join("plans").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn staging_limits_what_a_caller_can_send() {
        let base = fixture("limits");
        let file = base.join("file.tmp");
        fs::write(&file, b"x").unwrap();
        let pol = Policy::default();
        let try_title = |title: &str, items: Vec<ProposedPlanItem>| {
            let plans = base.join("plans");
            let env = Env::from_process();
            stage_plan_in(&plans, title, title, None, items, None, &[], &pol, &env)
        };
        assert!(try_title(" \t ", vec![recycle(&file)]).is_err());
        assert!(try_title("Title", vec![]).is_err());
        let bins = |n| (0..n).map(|_| propose(PlanAction::EmptyRecycleBin));
        assert!(try_title("Title", bins(MAX_PLAN_ITEMS + 1).collect()).is_err());
        assert!(try_title("Title", bins(MAX_PLAN_ITEMS).collect()).is_ok());

        // Long texts are cut between characters, and missing ones are filled in.
        let long = "\u{00E9}".repeat(3000);
        let mut wordy = recycle(&file);
        wordy.title = long.clone();
        wordy.category = long.clone();
        wordy.reason = long.clone();
        let plan = try_title(&long, vec![wordy]).unwrap();
        let item = &plan.items[0];
        let lengths = [
            &plan.title,
            &plan.summary,
            &item.title,
            &item.category,
            &item.reason,
        ];
        assert_eq!(
            lengths.map(|s| s.chars().count()),
            [160, 2000, 140, 64, 400]
        );
        let plan = try_title("Title", vec![recycle(&file)]).unwrap();
        let item = &plan.items[0];
        assert_eq!((&*item.title, &*item.category), (&*text(&file), "Cleanup"));
        assert!(!item.reason.is_empty());

        // An app that is not installed cannot be put in a plan under a made-up name.
        let why = refusal(&base, uninstall("nope", "Made Up"), &pol);
        assert_eq!(
            why,
            "Made Up: installed app not found; call list_apps to verify app_id"
        );
        assert!(refusal(&base, uninstall("", " "), &pol).contains("not found"));

        let _ = fs::remove_dir_all(&base);
    }

    /// A saved plan with one item for each action.
    fn saved(dir: &Path, id: &str, at: i64, status: PlanStatus, actions: &[PlanAction]) {
        let items = actions.iter().enumerate().map(|(i, action)| PlanItem {
            item_id: format!("item-{i}"),
            title: String::new(),
            category: String::new(),
            reason: String::new(),
            risk: Risk::Safe,
            action: action.clone(),
            estimated_bytes: 5,
            warnings: vec![],
        });
        let plan = CleanupPlan {
            id: id.into(),
            title: id.into(),
            summary: String::new(),
            root: None,
            created_at: at,
            updated_at: at,
            status,
            items: items.collect(),
            rejected_items: vec![],
            receipt: None,
        };
        save_plan_in(dir, &plan).unwrap();
    }

    fn listed(dir: &Path) -> Vec<String> {
        list_plans_in(dir).into_iter().map(|p| p.id).collect()
    }

    #[test]
    fn pruning_keeps_pending_plans_and_the_newest_finished_ones() {
        let dir = fixture("prune");
        use PlanStatus::*;
        for (id, at, status) in [
            ("p-1", 1, Pending),
            ("c-2", 2, Completed),
            ("d-3", 3, Dismissed),
            ("p-4", 4, Pending),
            ("c-5", 5, PartiallyCompleted),
        ] {
            saved(&dir, id, at, status, &[]);
        }
        prune_old_plans(&dir, 5);
        assert_eq!(listed(&dir), ["c-5", "p-4", "d-3", "c-2", "p-1"]);
        prune_old_plans(&dir, 3);
        assert_eq!(listed(&dir), ["c-5", "p-4", "p-1"]);
        prune_old_plans(&dir, 1);
        assert_eq!(listed(&dir), ["p-4", "p-1"]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_whole_plans_with_their_own_name_are_read() {
        let dir = fixture("read");
        saved(&dir, "plan-1", 1, PlanStatus::Pending, &[]);
        let whole = fs::read_to_string(dir.join("plan-1.json")).unwrap();
        fs::write(dir.join("plan-2.json"), &whole).unwrap();
        fs::write(dir.join("Plan 3.json"), &whole).unwrap();
        fs::write(dir.join("plan-4.json"), &whole[..whole.len() / 2]).unwrap();
        fs::write(dir.join("plan-1.json.tmp"), &whole).unwrap();
        fs::write(dir.join("trigger.txt"), "plan-1").unwrap();
        let bins = vec![PlanAction::EmptyRecycleBin; MAX_PLAN_ITEMS + 1];
        saved(&dir, "plan-5", 5, PlanStatus::Pending, &bins);
        assert_eq!(listed(&dir), ["plan-1"]);

        // A plan id becomes a file name, so it can't lead out of the folder.
        for id in [
            "",
            "..",
            r"..\plan-1",
            "a/b",
            "C:x",
            "Plan-1",
            "plan-1.json",
        ] {
            assert!(!validate_plan_id(id), "{id:?}");
            assert!(load_plan_in(&dir, id).is_none(), "{id:?}");
        }
        assert!(validate_plan_id(&"a".repeat(64)) && !validate_plan_id(&"a".repeat(65)));
        assert!(listed(&dir.join("missing")).is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_plan_changed_on_disk_shows_what_would_be_blocked() {
        let base = fixture("shown");
        let kept = base.join("kept");
        fs::create_dir_all(&kept).unwrap();
        let missing = text(&base.join("missing"));
        let actions = [
            PlanAction::ClearContents { path: text(&kept) },
            PlanAction::ClearContents { path: "x".into() },
            PlanAction::Recycle { path: text(&kept) },
            PlanAction::Recycle { path: "x".into() },
            PlanAction::Recycle { path: missing },
            PlanAction::Recycle {
                path: r"C:\bootmgr".into(),
            },
            PlanAction::CompressLzx { path: text(&kept) },
            PlanAction::CompressLzx {
                path: r"\\server\share\x".into(),
            },
            PlanAction::Uninstall {
                app_id: "gone".into(),
                app_name: "Gone".into(),
            },
        ];
        let pol = Policy {
            protected_paths: vec![text(&kept)],
            ..Policy::default()
        };
        let shown = |status, pol: &Policy, actions: &[PlanAction]| {
            saved(&base, "plan-1", 1, status, actions);
            let mut plan = load_plan_in(&base, "plan-1").unwrap();
            reverify_plan_for_display(&mut plan, None, &[], pol, &Env::from_process());
            plan.items
        };
        let items = shown(PlanStatus::Pending, &pol, &actions);
        let expected: [&[&str]; 9] = [
            &[
                "Not a verified cache/temp folder",
                "protected by user policy",
            ],
            &["Invalid target path"],
            &["protected by user policy"],
            &["Invalid target path"],
            &[],
            &["Blocked by OS guard"],
            &["protected by user policy"],
            &["Invalid target path"],
            &["Installed app not found"],
        ];
        for (item, expected) in items.iter().zip(expected) {
            let found = &item.warnings;
            assert_eq!(found.len(), expected.len(), "{:?} {found:?}", item.action);
            for (warning, part) in found.iter().zip(expected) {
                assert!(warning.contains(part), "{warning}");
            }
            // The saved plan claimed that every item is safe.
            let compress = matches!(item.action, PlanAction::CompressLzx { .. });
            assert_eq!(item.risk == Risk::Safe, compress, "{:?}", item.action);
        }
        assert_eq!(items[4].estimated_bytes, 0);

        // A finished plan keeps the sizes and warnings it had.
        let items = shown(PlanStatus::Completed, &pol, &actions);
        assert!(items.iter().all(|item| item.estimated_bytes == 5));
        let warned = items.iter().filter(|item| !item.warnings.is_empty());
        assert_eq!(warned.count(), 1);

        let broken = Policy::fail_closed("damaged file");
        let items = shown(
            PlanStatus::Pending,
            &broken,
            &[PlanAction::EmptyRecycleBin, actions[4].clone()],
        );
        for item in items {
            assert!(item.warnings[0].contains("damaged file"), "{item:?}");
        }

        let _ = fs::remove_dir_all(&base);
    }
}
