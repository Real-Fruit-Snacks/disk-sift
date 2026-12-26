// Release builds are GUI programs with no console window.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod icons;
mod scan_job;
mod shell_menu;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use rayon::prelude::*;
use scan_job::{Phase, ScanJob};
use serde::Serialize;
use sift_core::actions::{self, Outcome};
use sift_core::apps::{self, App, Leftover};
use sift_core::breakdown::{self, BreakdownReport};
use sift_core::cache::{self, SnapshotMeta};
use sift_core::diff::{self, DiffReport};
use sift_core::dupes::{self, DuplicateReport};
use sift_core::forensics;
use sift_core::plans::{
    self, CleanupPlan, PlanAction, PlanItemReceipt, PlanItemStatus, PlanReceipt, PlanStatus,
};
use sift_core::policy::{self, Policy};
use sift_core::rules::{self, Action, Env, Suggestion};
use sift_core::search::{self, SearchQuery, SearchReport};
use sift_core::tree::{
    cmp_ignore_ascii_case, keep_first, Tree, FLAG_CLOUD, FLAG_DELETED, FLAG_DENIED, FLAG_LINK,
};
use sift_core::{drives, elevate, ScanMethod, ScanOptions, ScanResult};
use tauri::{Emitter, Manager, State};

/// A finished scan plus everything derived from it.
struct ScanData {
    // Background readers own an immutable snapshot, never the scan lock.
    result: Arc<ScanResult>,
    suggestions: Vec<Suggestion>,
    suggestions_skipped: bool,
    /// Complete the save without waiting for other readers or writing
    /// through a newer scan. This stays with the scan across cleanup edits.
    saved_at: Arc<OnceLock<i64>>,
    cached: bool,
}

#[derive(Default)]
struct AppState {
    scan: RwLock<Option<ScanData>>,
    apps: RwLock<Vec<App>>,
    /// Dismissed suggestion IDs, persisted in `ignored.json`.
    ignored: RwLock<HashSet<String>>,
    /// Normalized leftover paths returned by the backend and eligible for recycling.
    allowed_leftovers: RwLock<HashSet<String>>,
    /// Extracted PNG data URLs cached by `(path, index)` so re-opens are instant.
    icon_cache: RwLock<HashMap<(String, i32), Option<String>>>,
    scan_job: Mutex<Option<Arc<ScanJob>>>,
    /// Serializes background writers only. Never held by a window command.
    cache_writes: Mutex<()>,
    dupe_cancel: Mutex<Option<Arc<AtomicBool>>>,
    /// Optional target folder passed via `--scan <PATH>` (for Explorer context menu).
    initial_scan: Mutex<Option<String>>,
    /// Optional staged cleanup plan ID passed via `--plan <PLAN_ID>`.
    initial_plan: Mutex<Option<String>>,
    /// Plan IDs currently executing (prevents concurrent double-execution).
    executing_plans: Mutex<HashSet<String>>,
}

fn norm_key(path: &str) -> String {
    let trimmed = path.trim().replace('/', "\\");
    let trimmed = if trimmed.len() > 3 {
        trimmed.trim_end_matches('\\')
    } else {
        trimmed.as_str()
    };
    trimmed.to_lowercase()
}

struct PlanExecGuard<'a> {
    lock: &'a Mutex<HashSet<String>>,
    plan_id: String,
}

impl<'a> PlanExecGuard<'a> {
    fn acquire(lock: &'a Mutex<HashSet<String>>, plan_id: &str) -> Result<Self, String> {
        let mut set = lock.lock().unwrap();
        if !set.insert(plan_id.to_string()) {
            return Err(format!("cleanup plan {plan_id} is already running"));
        }
        Ok(Self {
            lock,
            plan_id: plan_id.to_string(),
        })
    }
}

impl Drop for PlanExecGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut set) = self.lock.lock() {
            set.remove(&self.plan_id);
        }
    }
}

fn build_policy_filtered_suggestions(
    tree: Option<&Tree>,
    apps: &[App],
    bin: u64,
    pol: &Policy,
    env: &Env,
) -> Vec<Suggestion> {
    let mut suggs = rules::suggest(tree, apps, bin, env);
    suggs.retain(|s| !pol.blocks_suggestion(s, tree, apps));
    suggs
}

impl AppState {
    fn snapshot(&self) -> Option<Arc<ScanResult>> {
        self.scan
            .read()
            .unwrap()
            .as_ref()
            .map(|d| Arc::clone(&d.result))
    }

    fn saved_snapshot(&self) -> Option<Arc<ScanResult>> {
        let scan = self.scan.read().unwrap();
        let data = scan.as_ref()?;
        // An edit must never implicitly save a stopped or failed scan.
        data.saved_at.get()?;
        Some(Arc::clone(&data.result))
    }

    fn begin_scan(&self, root: String) -> Result<Arc<ScanJob>, String> {
        let mut slot = self.scan_job.lock().unwrap();
        if let Some(previous) = slot.as_ref() {
            if previous.scanning() {
                return Err("a scan is already running".into());
            }
            // Abandon an unfinished save when the user requests a fresh scan.
            previous.stop();
        }
        let id = slot.as_ref().map_or(1, |job| job.id + 1);
        let job = Arc::new(ScanJob::new(id, root));
        *slot = Some(Arc::clone(&job));
        Ok(job)
    }

    fn job(&self, id: u64) -> Result<Arc<ScanJob>, String> {
        self.scan_job
            .lock()
            .unwrap()
            .as_ref()
            .filter(|job| job.id == id)
            .cloned()
            .ok_or_else(|| "This scan has been replaced.".to_owned())
    }
}

#[derive(Serialize, Clone)]
struct ScanSummary {
    root: String,
    elapsed_ms: u64,
    files: u64,
    dirs: u64,
    denied: u64,
    cancelled: bool,
    allocated: u64,
    total: u64,
    free: u64,
    suggestions: usize,
    suggestions_skipped: bool,
    ignored_count: usize,
    reclaim_safe: u64,
    reclaim_review: u64,
    elevated: bool,
    method: ScanMethod,
    cached: bool,
    saved_at: Option<i64>,
    drive_kind: Option<drives::DriveKind>,
    supports_recycle_bin: bool,
}

#[derive(Serialize)]
struct Status {
    version: &'static str,
    elevated: bool,
    active_scan: Option<(u64, String)>,
    summary: Option<ScanSummary>,
}

#[derive(Serialize)]
struct SuggestionsPayload {
    active: Vec<Suggestion>,
    dismissed: Vec<Suggestion>,
}

#[derive(Serialize, Clone)]
struct UninstallFinished {
    app_id: String,
    app_name: String,
    still_installed: bool,
    leftovers: Vec<Leftover>,
}

#[derive(Serialize)]
struct Item {
    id: u32,
    name: String,
    allocated: u64,
    size: u64,
    files: u32,
    modified: i64,
    is_dir: bool,
    children: u32,
    denied: bool,
    link: bool,
    cloud: bool,
}

#[derive(Serialize)]
struct Listing {
    id: u32,
    path: String,
    allocated: u64,
    files: u32,
    crumbs: Vec<(u32, String)>,
    items: Vec<Item>,
    more: usize,
}

#[derive(Serialize)]
struct FileRow {
    id: u32,
    name: String,
    path: String,
    allocated: u64,
    modified: i64,
    cloud: bool,
}

fn item(tree: &Tree, i: u32) -> Item {
    let n = tree.get(i);
    Item {
        id: i,
        name: n.name.to_string(),
        allocated: n.alloc,
        size: n.size,
        files: n.files,
        modified: sift_core::ntdir::filetime_to_unix(n.modified),
        is_dir: n.is_dir(),
        children: n.child_count,
        denied: n.flags & FLAG_DENIED != 0,
        link: n.flags & FLAG_LINK != 0,
        cloud: n.flags & FLAG_CLOUD != 0,
    }
}

fn summary_with_meta(
    data: &ScanData,
    ignored: &HashSet<String>,
    total: u64,
    free: u64,
    drive_kind: Option<drives::DriveKind>,
    supports_recycle_bin: bool,
) -> ScanSummary {
    let r = &data.result;
    let mut safe = 0;
    let mut review = 0;
    let mut active = 0usize;
    let mut ignored_count = 0usize;
    for s in &data.suggestions {
        if ignored.contains(&s.id) {
            ignored_count += 1;
            continue;
        }
        active += 1;
        match s.risk {
            rules::Risk::Safe => safe += s.bytes,
            rules::Risk::Review => review += s.bytes,
            rules::Risk::Info => {}
        }
    }
    ScanSummary {
        root: r.root.clone(),
        elapsed_ms: r.elapsed_ms,
        files: r.files,
        dirs: r.dirs,
        denied: r.denied,
        cancelled: r.cancelled,
        allocated: r.tree.nodes.first().map(|n| n.alloc).unwrap_or(0),
        total,
        free,
        suggestions: active,
        suggestions_skipped: data.suggestions_skipped,
        ignored_count,
        reclaim_safe: safe,
        reclaim_review: review,
        elevated: elevate::is_elevated(),
        method: r.method,
        cached: data.cached,
        saved_at: data.saved_at.get().copied(),
        drive_kind,
        supports_recycle_bin,
    }
}

fn probe_root_meta(root: &str) -> (u64, u64, Option<drives::DriveKind>, bool) {
    let (total, free) = drives::space_for_path_bounded(root);
    let drive_kind = drives::drive_kind_for_path(root);
    let supports_recycle_bin = actions::supports_recycle_bin(root);
    (total, free, drive_kind, supports_recycle_bin)
}

fn load_apps(tree: Option<&Tree>) -> Vec<App> {
    let mut list = apps::installed_apps();
    let signals = sift_core::usage::Signals::collect();
    apps::enrich(&mut list, tree, &signals);
    list
}

#[tauri::command]
async fn status(state: State<'_, AppState>) -> Result<Status, String> {
    let active_scan = state
        .scan_job
        .lock()
        .unwrap()
        .as_ref()
        .filter(|job| job.active())
        .map(|job| (job.id, job.root.clone()));
    let base_summary = {
        let scan = state.scan.read().unwrap();
        let ignored = state.ignored.read().unwrap();
        scan.as_ref()
            .map(|d| summary_with_meta(d, &ignored, 0, 0, None, true))
    };
    let summary = match base_summary {
        Some(mut s) => {
            let root = s.root.clone();
            let (total, free, drive_kind, supports_recycle_bin) =
                tauri::async_runtime::spawn_blocking(move || {
                    let (total, free) = drives::space_for_path_bounded(&root);
                    let kind = drives::drive_kind_for_path(&root);
                    let bin = actions::supports_recycle_bin(&root);
                    (total, free, kind, bin)
                })
                .await
                .unwrap_or((0, 0, None, false));
            s.total = total;
            s.free = free;
            s.drive_kind = drive_kind;
            s.supports_recycle_bin = supports_recycle_bin;
            Some(s)
        }
        None => None,
    };
    Ok(Status {
        version: env!("CARGO_PKG_VERSION"),
        elevated: elevate::is_elevated(),
        active_scan,
        summary,
    })
}

#[tauri::command]
async fn list_drives() -> Vec<drives::Drive> {
    tauri::async_runtime::spawn_blocking(drives::all_drives)
        .await
        .unwrap_or_default()
}

#[tauri::command]
async fn pick_folder() -> Option<String> {
    tauri::async_runtime::spawn_blocking(|| {
        rfd::FileDialog::new()
            .set_title("Choose a folder to scan")
            .pick_folder()
            .map(|p| p.to_string_lossy().into_owned())
    })
    .await
    .ok()
    .flatten()
}

#[tauri::command]
fn start_scan(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    root: String,
) -> Result<u64, String> {
    let root = sift_core::scan::validate_scan_root(&root, true)?;
    let job = state.begin_scan(root)?;
    let id = job.id;
    if let Some(c) = state.dupe_cancel.lock().unwrap().as_ref() {
        c.store(true, Ordering::Relaxed);
    }
    std::thread::spawn(move || {
        let result = sift_core::scan(&job.root, &ScanOptions::default(), &job.progress);
        finish_scan(&app.state::<AppState>(), &job, result);
    });
    Ok(id)
}

fn finish_scan(state: &AppState, job: &ScanJob, result: ScanResult) {
    let apps = if job.begin(Phase::Apps) && !result.cancelled {
        Some(load_apps(Some(&result.tree)))
    } else {
        None
    };
    let checked_apps = apps.as_ref().filter(|_| job.begin(Phase::Suggestions));
    let suggestions = if let Some(list) = checked_apps {
        let (bin, _) = actions::recycle_bin_size();
        build_policy_filtered_suggestions(
            Some(&result.tree),
            list,
            bin,
            &policy::load(),
            &Env::from_process(),
        )
    } else {
        Vec::new()
    };
    job.begin(Phase::Preparing);
    let saved_at = Arc::new(OnceLock::new());
    let data = ScanData {
        result: Arc::new(result),
        suggestions,
        suggestions_skipped: checked_apps.is_none(),
        saved_at: Arc::clone(&saved_at),
        cached: false,
    };
    let (total, free, drive_kind, supports_recycle_bin) = probe_root_meta(&data.result.root);
    let sum = {
        let ignored = state.ignored.read().unwrap();
        summary_with_meta(
            &data,
            &ignored,
            total,
            free,
            drive_kind,
            supports_recycle_bin,
        )
    };
    if let Some(apps) = apps {
        *state.apps.write().unwrap() = apps;
    }
    // Do not hold the lock while freeing millions of previous file names.
    let previous = state.scan.write().unwrap().replace(data);
    let save = job.publish(sum);
    drop(previous);
    if !save {
        return;
    }

    let _writer = state.cache_writes.lock().unwrap();
    // Include any edits made before we acquired the writer. Later edits
    // queue behind us and only update the cache if this save succeeds.
    let result = {
        let scan = state.scan.read().unwrap();
        let Some(data) = scan
            .as_ref()
            .filter(|data| Arc::ptr_eq(&data.saved_at, &saved_at))
        else {
            return;
        };
        Arc::clone(&data.result)
    };
    let receipt =
        cache::save_latest_with_progress(&result, |done, total| job.checkpoint(done, total));
    if let Ok(saved) = &receipt {
        let _ = saved_at.set(saved.saved_at);
    }
    job.finish_save(&receipt);
}

#[tauri::command]
fn scan_update(state: State<'_, AppState>, id: u64) -> Result<scan_job::Update, String> {
    Ok(state.job(id)?.update())
}

#[tauri::command]
fn cancel_scan(state: State<'_, AppState>, id: u64) -> Result<(), String> {
    state.job(id)?.stop();
    Ok(())
}

/// Runs `work` away from the window's thread, which a large scan would freeze.
async fn off_ui_thread<T: Send + 'static>(
    app: tauri::AppHandle,
    work: impl FnOnce(&AppState) -> T + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(move || work(&app.state::<AppState>()))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn children(
    app: tauri::AppHandle,
    id: Option<u32>,
    limit: Option<usize>,
    query: Option<String>,
    sort_key: Option<String>,
    sort_dir: Option<String>,
) -> Result<Listing, String> {
    off_ui_thread(app, move |state| {
        let result = state.snapshot().ok_or("no scan yet")?;
        list_folder(&result.tree, id, limit, query, sort_key, sort_dir)
    })
    .await?
}

fn list_folder(
    tree: &Tree,
    id: Option<u32>,
    limit: Option<usize>,
    query: Option<String>,
    sort_key: Option<String>,
    sort_dir: Option<String>,
) -> Result<Listing, String> {
    let id = id.unwrap_or(0);
    if id as usize >= tree.nodes.len() {
        return Err("unknown folder".into());
    }
    let limit = limit.unwrap_or(500);
    let q = query.unwrap_or_default().trim().to_ascii_lowercase();
    let key = sort_key.as_deref().unwrap_or("allocated");
    let asc = sort_dir.as_deref() == Some("asc");

    let mut matched: Vec<u32> = tree
        .child_indices(id)
        .filter(|&i| {
            let n = tree.get(i);
            !n.is_deleted() && (q.is_empty() || n.name.to_ascii_lowercase().contains(&q))
        })
        .collect();

    let more = matched.len().saturating_sub(limit);
    keep_first(&mut matched, limit, |&a, &b| {
        let (na, nb) = (tree.get(a), tree.get(b));
        let ord = match key {
            "name" => cmp_ignore_ascii_case(&na.name, &nb.name),
            "files" => na.files.cmp(&nb.files),
            "modified" => na.modified.cmp(&nb.modified),
            _ => na.alloc.cmp(&nb.alloc),
        };
        let ord = if asc { ord } else { ord.reverse() };
        ord.then_with(|| nb.alloc.cmp(&na.alloc))
    });

    let items = matched.into_iter().map(|i| item(tree, i)).collect();
    let mut crumbs = Vec::new();
    let mut cur = id;
    let mut depth = 0usize;
    while cur != sift_core::tree::NO_PARENT && depth < tree.nodes.len() {
        crumbs.push((cur, tree.get(cur).name.to_string()));
        cur = tree.get(cur).parent;
        depth += 1;
    }
    crumbs.reverse();
    let n = tree.get(id);
    Ok(Listing {
        id,
        path: tree.path(id),
        allocated: n.alloc,
        files: n.files,
        crumbs,
        items,
        more,
    })
}

#[tauri::command]
async fn find_path(app: tauri::AppHandle, path: String) -> Result<Option<u32>, String> {
    off_ui_thread(app, move |state| folder_of(&state.snapshot()?.tree, &path)).await
}

/// The folder to open for `path`: itself, or the parent of a file.
fn folder_of(tree: &Tree, path: &str) -> Option<u32> {
    let idx = tree.find(path)?;
    let n = tree.get(idx);
    if n.is_dir() {
        Some(idx)
    } else if n.parent != sift_core::tree::NO_PARENT {
        Some(n.parent)
    } else {
        Some(0)
    }
}

#[tauri::command]
async fn top_files(
    app: tauri::AppHandle,
    limit: Option<usize>,
    query: Option<String>,
    sort_key: Option<String>,
    sort_dir: Option<String>,
) -> Result<Vec<FileRow>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let result = state.snapshot().ok_or("no scan yet")?;
        let tree = &result.tree;
        // 0 lists every file.
        let limit = match limit.unwrap_or(500) {
            0 => usize::MAX,
            n => n,
        };
        let q = query.unwrap_or_default().trim().to_ascii_lowercase();
        let key = sort_key.as_deref().unwrap_or("allocated");
        let asc = sort_dir.as_deref() == Some("asc");

        if q.is_empty() && key != "path" {
            let mut idx: Vec<u32> = (1..tree.nodes.len() as u32)
                .filter(|&i| {
                    let n = tree.get(i);
                    !n.is_dir() && !n.is_deleted() && n.alloc > 0
                })
                .collect();
            keep_first(&mut idx, limit, |&a, &b| {
                let (na, nb) = (tree.get(a), tree.get(b));
                let ord = match key {
                    "name" => cmp_ignore_ascii_case(&na.name, &nb.name),
                    "modified" => na.modified.cmp(&nb.modified),
                    _ => na.alloc.cmp(&nb.alloc),
                };
                let ord = if asc { ord } else { ord.reverse() };
                ord.then_with(|| nb.alloc.cmp(&na.alloc))
            });
            return Ok(idx
                .into_iter()
                .map(|i| {
                    let n = tree.get(i);
                    FileRow {
                        id: i,
                        name: n.name.to_string(),
                        path: tree.path(i),
                        allocated: n.alloc,
                        modified: sift_core::ntdir::filetime_to_unix(n.modified),
                        cloud: n.flags & FLAG_CLOUD != 0,
                    }
                })
                .collect());
        }

        let mut rows: Vec<(u32, String)> = (1..tree.nodes.len() as u32)
            .filter_map(|i| {
                let n = tree.get(i);
                if n.is_dir() || n.is_deleted() || n.alloc == 0 {
                    return None;
                }
                let p = tree.path(i);
                if !q.is_empty() && !p.to_ascii_lowercase().contains(&q) {
                    return None;
                }
                Some((i, p))
            })
            .collect();
        keep_first(&mut rows, limit, |a, b| {
            let (na, nb) = (tree.get(a.0), tree.get(b.0));
            let ord = match key {
                "name" => cmp_ignore_ascii_case(&na.name, &nb.name),
                "path" => cmp_ignore_ascii_case(&a.1, &b.1),
                "modified" => na.modified.cmp(&nb.modified),
                _ => na.alloc.cmp(&nb.alloc),
            };
            let ord = if asc { ord } else { ord.reverse() };
            ord.then_with(|| nb.alloc.cmp(&na.alloc))
        });
        Ok(rows
            .into_iter()
            .map(|(i, path)| {
                let n = tree.get(i);
                FileRow {
                    id: i,
                    name: n.name.to_string(),
                    path,
                    allocated: n.alloc,
                    modified: sift_core::ntdir::filetime_to_unix(n.modified),
                    cloud: n.flags & FLAG_CLOUD != 0,
                }
            })
            .collect())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn suggestions(app: tauri::AppHandle) -> Result<SuggestionsPayload, String> {
    off_ui_thread(app, split_suggestions).await
}

fn split_suggestions(state: &AppState) -> SuggestionsPayload {
    let scan = state.scan.read().unwrap();
    let ignored = state.ignored.read().unwrap();
    let mut active = Vec::new();
    let mut dismissed = Vec::new();
    if let Some(d) = scan.as_ref() {
        for s in &d.suggestions {
            if ignored.contains(&s.id) {
                dismissed.push(s.clone());
            } else {
                active.push(s.clone());
            }
        }
    }
    SuggestionsPayload { active, dismissed }
}

#[tauri::command]
fn dismiss_suggestion(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let mut ignored = state.ignored.write().unwrap();
    ignored.insert(id);
    cache::save_ignored(&ignored).map_err(|e| e.to_string())
}

#[tauri::command]
fn restore_suggestion(state: State<'_, AppState>, id: Option<String>) -> Result<(), String> {
    let mut ignored = state.ignored.write().unwrap();
    match id {
        Some(k) => {
            ignored.remove(&k);
        }
        None => ignored.clear(),
    }
    cache::save_ignored(&ignored).map_err(|e| e.to_string())
}

#[tauri::command]
async fn list_apps(state: State<'_, AppState>) -> Result<Vec<App>, String> {
    {
        let apps = state.apps.read().unwrap();
        if !apps.is_empty() {
            return Ok(apps.clone());
        }
    }
    let list = tauri::async_runtime::spawn_blocking(|| load_apps(None))
        .await
        .map_err(|e| e.to_string())?;
    *state.apps.write().unwrap() = list.clone();
    Ok(list)
}

#[tauri::command]
async fn reload_apps(app: tauri::AppHandle) -> Result<Vec<App>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut list = apps::installed_apps();
        let signals = sift_core::usage::Signals::collect();
        let state = app.state::<AppState>();
        {
            let scan = state.scan.read().unwrap();
            apps::enrich(&mut list, scan.as_ref().map(|d| &d.result.tree), &signals);
        }
        state.icon_cache.write().unwrap().clear();
        *state.apps.write().unwrap() = list.clone();
        Ok(list)
    })
    .await
    .map_err(|e| e.to_string())?
}

fn record_allowed_leftovers(state: &AppState, leftovers: &[Leftover]) {
    let mut allowed = state.allowed_leftovers.write().unwrap();
    for item in leftovers {
        if item.can_recycle || item.can_delete_permanent {
            let normalized =
                actions::normalize_target_path(&item.path).unwrap_or_else(|_| item.path.clone());
            allowed.insert(norm_key(&normalized));
        }
    }
}

fn find_leftovers_without_lock(
    state: &AppState,
    app_name: &str,
    install_location: Option<&str>,
    package_full_name: Option<&str>,
    include_install_dir: bool,
) -> Vec<Leftover> {
    let mut candidates = apps::find_leftover_candidates(
        app_name,
        install_location,
        package_full_name,
        include_install_dir,
    );
    {
        let scan = state.scan.read().unwrap();
        if let Some(data) = scan.as_ref() {
            apps::fill_leftover_sizes_from_tree(&mut candidates, &data.result.tree);
        }
    }
    apps::measure_leftovers(candidates)
}

#[tauri::command]
async fn app_leftovers(app: tauri::AppHandle, app_id: String) -> Result<Vec<Leftover>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let found = {
            let apps = state.apps.read().unwrap();
            apps.iter()
                .find(|a| a.id == app_id)
                .cloned()
                .ok_or("app not found")?
        };
        let leftovers = find_leftovers_without_lock(
            &state,
            &found.name,
            found.install_location.as_deref(),
            found.package_full_name.as_deref(),
            false,
        );
        record_allowed_leftovers(&state, &leftovers);
        Ok(leftovers)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn app_icons(state: State<'_, AppState>) -> Result<HashMap<String, String>, String> {
    let apps = state.apps.read().unwrap().clone();
    if apps.is_empty() {
        return Ok(HashMap::new());
    }
    let sources: Vec<(String, Option<(String, i32)>)> = apps
        .iter()
        .map(|a| (a.id.clone(), icons::resolve_source(a)))
        .collect();

    let missing: Vec<(String, i32)> = {
        let cache = state.icon_cache.read().unwrap();
        let mut uniq: Vec<(String, i32)> = sources
            .iter()
            .filter_map(|(_, s)| s.clone())
            .filter(|k| !cache.contains_key(k))
            .collect();
        uniq.sort();
        uniq.dedup();
        uniq
    };

    if !missing.is_empty() {
        let extracted: Vec<((String, i32), Option<String>)> =
            tauri::async_runtime::spawn_blocking(move || {
                missing
                    .into_par_iter()
                    .map(|(p, i)| {
                        let url = icons::extract_from_path(&p, i);
                        ((p, i), url)
                    })
                    .collect()
            })
            .await
            .map_err(|e| e.to_string())?;
        let mut cache = state.icon_cache.write().unwrap();
        for (k, v) in extracted {
            cache.insert(k, v);
        }
    }

    let cache = state.icon_cache.read().unwrap();
    let mut out = HashMap::new();
    for (id, src) in sources {
        if let Some(key) = src {
            if let Some(Some(url)) = cache.get(&key) {
                out.insert(id, url.clone());
            }
        }
    }
    Ok(out)
}

#[tauri::command]
async fn find_duplicates(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    min_mb: u64,
) -> Result<DuplicateReport, String> {
    if state.scan.read().unwrap().is_none() {
        return Err("scan a drive or folder first".into());
    }
    let cancel = Arc::new(AtomicBool::new(false));
    {
        let mut slot = state.dupe_cancel.lock().unwrap();
        if let Some(prev) = slot.as_ref() {
            prev.store(true, Ordering::Relaxed);
        }
        *slot = Some(cancel.clone());
    }
    let min_bytes = min_mb.max(1).saturating_mul(1024 * 1024);
    tauri::async_runtime::spawn_blocking(move || {
        let started = Instant::now();
        let candidates = {
            let state = app.state::<AppState>();
            let result = state.snapshot().ok_or("no scan yet")?;
            dupes::collect_candidates(&result.tree, min_bytes, &Env::from_process())
        };
        let mut report = dupes::hash_candidates(candidates, &cancel);
        report.elapsed_ms = started.elapsed().as_millis() as u64;
        Ok(report)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn cancel_duplicates(state: State<'_, AppState>) {
    if let Some(c) = state.dupe_cancel.lock().unwrap().as_ref() {
        c.store(true, Ordering::Relaxed);
    }
}

fn detach(tree: &mut Tree, idx: u32, sub_alloc: u64, sub_size: u64, removed_files: u32) {
    let mut p = tree.get(idx).parent;
    let mut depth = 0usize;
    while p != sift_core::tree::NO_PARENT && depth < tree.nodes.len() {
        let n = &mut tree.nodes[p as usize];
        n.alloc = n.alloc.saturating_sub(sub_alloc);
        n.size = n.size.saturating_sub(sub_size);
        n.files = n.files.saturating_sub(removed_files);
        p = n.parent;
        depth += 1;
    }
}

fn mark_descendants_deleted(tree: &mut Tree, root_idx: u32) {
    let mut stack: Vec<u32> = tree.child_indices(root_idx).collect();
    while let Some(cur) = stack.pop() {
        let children: Vec<u32> = tree.child_indices(cur).collect();
        stack.extend(children);
        let n = &mut tree.nodes[cur as usize];
        n.alloc = 0;
        n.size = 0;
        n.child_count = 0;
        n.files = 0;
        n.flags |= FLAG_DELETED;
    }
}

fn apply_to_tree(data: &mut ScanData, path: &str, outcome: &Outcome, whole: bool) {
    let Some(idx) = data.result.tree.find(path) else {
        return;
    };
    let result = Arc::make_mut(&mut data.result);
    let tree = &mut result.tree;
    let (old_alloc, old_size, removed_files) = {
        let n = tree.get(idx);
        let rf = if whole {
            if n.is_dir() {
                n.files
            } else {
                1
            }
        } else if outcome.skipped == 0 {
            n.files
        } else {
            0
        };
        (n.alloc, n.size, rf)
    };
    let (sub_alloc, sub_size) = if whole || outcome.skipped == 0 {
        (old_alloc, old_size)
    } else {
        (outcome.freed.min(old_alloc), outcome.freed.min(old_size))
    };
    detach(tree, idx, sub_alloc, sub_size, removed_files);
    result.files = result.files.saturating_sub(removed_files as u64);
    if whole || outcome.skipped == 0 {
        mark_descendants_deleted(tree, idx);
    }
    let n = &mut tree.nodes[idx as usize];
    if whole {
        n.alloc = 0;
        n.size = 0;
        n.child_count = 0;
        n.files = 0;
        n.flags |= FLAG_DELETED;
    } else if outcome.skipped == 0 {
        n.alloc = 0;
        n.size = 0;
        n.child_count = 0;
        n.files = 0;
    } else {
        n.alloc = n.alloc.saturating_sub(sub_alloc);
        n.size = n.size.saturating_sub(sub_size);
    }
}

fn apply_compress_to_tree(data: &mut ScanData, path: &str, saved: u64) {
    if saved == 0 {
        return;
    }
    let Some(idx) = data.result.tree.find(path) else {
        return;
    };
    let result = Arc::make_mut(&mut data.result);
    let tree = &mut result.tree;
    let old_alloc = tree.get(idx).alloc;
    let delta = saved.min(old_alloc);
    if delta == 0 {
        return;
    }
    detach(tree, idx, delta, 0, 0);
    let n = &mut tree.nodes[idx as usize];
    n.alloc = n.alloc.saturating_sub(delta);
}

/// Refuses a folder whose removal could lose Git work, and gives the reasons.
fn check_git_work(path: &str) -> Result<(), String> {
    use std::os::windows::fs::FileTypeExt;
    let Ok(meta) = std::fs::symlink_metadata(actions::extended_path(path)) else {
        return Ok(());
    };
    let is_link = meta.file_type().is_symlink_dir() || meta.file_type().is_symlink_file();
    if !meta.is_dir() || is_link {
        return Ok(());
    }
    match forensics::git_removal_risk(path) {
        Some(risk) => Err(format!(
            "blocked by user policy: dirty or unverified Git repo ({})",
            risk.join("; ")
        )),
        None => Ok(()),
    }
}

fn validate_action_with_policy(
    state: &AppState,
    action: &Action,
    id: Option<&str>,
    pol: &Policy,
) -> Result<(), String> {
    match action {
        Action::ClearContents { path } => {
            let sug_id = id.ok_or("clear_contents requires an active suggestion")?;
            let key = norm_key(path);
            let scan = state.scan.read().unwrap();
            let data = scan.as_ref().ok_or("no scan yet")?;
            if let Some(why) = pol.policy_reason(path, Some(&data.result.tree), true) {
                return Err(format!("blocked by user policy: {why}"));
            }
            let allowed = data.suggestions.iter().any(|s| {
                s.id == sug_id
                    && matches!(&s.action, Action::ClearContents { path: p } if norm_key(p) == key)
            });
            if !allowed {
                return Err("clear_contents is only allowed for active scan suggestions".into());
            }
            Ok(())
        }
        Action::Recycle { path } | Action::DeletePermanent { path } => {
            let is_perm = matches!(action, Action::DeletePermanent { .. });
            let lex = actions::normalize_target_path(path)?;
            let has_bin = actions::supports_recycle_bin(&lex);
            if is_perm && has_bin {
                return Err(
                    "permanent delete is only used on network or removable drives without a Recycle Bin"
                        .into(),
                );
            }
            if !is_perm && !has_bin {
                return Err(
                    "target is on a network or removable drive with no Recycle Bin; confirm permanent delete instead"
                        .into(),
                );
            }
            let key = norm_key(&lex);
            let (in_scan, policy_err) = {
                let scan = state.scan.read().unwrap();
                let tree = scan.as_ref().map(|d| &d.result.tree);
                let perr = pol.policy_reason(&lex, tree, true);
                let found = scan.as_ref().is_some_and(|data| {
                    data.result.tree.find(&lex).is_some_and(|idx| idx != 0)
                        || data.suggestions.iter().any(|s| {
                            matches!(
                                &s.action,
                                Action::Recycle { path: p } | Action::DeletePermanent { path: p }
                                    if norm_key(p) == key
                            )
                        })
                });
                (found, perr)
            };
            if let Some(why) = policy_err {
                return Err(format!("blocked by user policy: {why}"));
            }
            if pol.protect_dirty_git_repos {
                check_git_work(&lex)?;
            }
            let in_leftovers = state.allowed_leftovers.read().unwrap().contains(&key);
            if !in_scan && !in_leftovers {
                return Err("path is not a recognized scan target or app leftover".into());
            }
            Ok(())
        }
        Action::EmptyRecycleBin => {
            if let Some(ref err) = pol.load_error {
                return Err(format!("blocked by user policy (fail-closed): {err}"));
            }
            Ok(())
        }
        Action::Uninstall { app_id } => {
            if let Some(ref err) = pol.load_error {
                return Err(format!("blocked by user policy (fail-closed): {err}"));
            }
            let app = {
                let apps = state.apps.read().unwrap();
                apps.iter().find(|a| &a.id == app_id).cloned()
            };
            if let Some(app) = app {
                let scan = state.scan.read().unwrap();
                let tree = scan.as_ref().map(|d| &d.result.tree);
                if let Some(why) = pol.check_app_uninstall(&app, tree) {
                    return Err(format!("blocked by user policy: {why}"));
                }
            }
            Ok(())
        }
        Action::Reveal { .. } => Ok(()),
        Action::None => Err("nothing to do for this item".into()),
    }
}

fn validate_action(state: &AppState, action: &Action, id: Option<&str>) -> Result<(), String> {
    let pol = policy::load();
    validate_action_with_policy(state, action, id, &pol)
}

fn persist_cache_async(handle: &tauri::AppHandle) {
    let h = handle.clone();
    std::thread::spawn(move || {
        let state = h.state::<AppState>();
        let _writer = state.cache_writes.lock().unwrap();
        if state
            .scan_job
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|job| job.scanning())
        {
            return;
        }
        if let Some(result) = state.saved_snapshot() {
            if !result.cancelled && !result.tree.nodes.is_empty() {
                let _ = cache::update_latest_in_place(&result);
            }
        }
    });
}

/// Refreshes the app list and reports any associated folders left behind so
/// the UI can prompt the user (nothing is removed automatically).
fn finish_uninstall(handle: &tauri::AppHandle, removed: &App, fast_exit: bool) {
    let state = handle.state::<AppState>();
    let mut fresh = Vec::new();
    let mut still_installed = true;
    let attempts = if fast_exit { 3 } else { 1 };
    for attempt in 0..attempts {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(1500));
        }
        let mut list = apps::installed_apps();
        let signals = sift_core::usage::Signals::collect();
        {
            let scan = state.scan.read().unwrap();
            apps::enrich(&mut list, scan.as_ref().map(|d| &d.result.tree), &signals);
        }
        still_installed = list
            .iter()
            .any(|a| a.id == removed.id || a.name.eq_ignore_ascii_case(&removed.name));
        fresh = list;
        if !still_installed {
            break;
        }
    }
    *state.apps.write().unwrap() = fresh.clone();

    let (bin, _) = actions::recycle_bin_size();
    let pol = policy::load();
    {
        let mut scan = state.scan.write().unwrap();
        if let Some(data) = scan.as_mut() {
            data.suggestions = build_policy_filtered_suggestions(
                Some(&data.result.tree),
                &fresh,
                bin,
                &pol,
                &Env::from_process(),
            );
        }
    }

    let leftovers = find_leftovers_without_lock(
        &state,
        &removed.name,
        removed.install_location.as_deref(),
        removed.package_full_name.as_deref(),
        !still_installed,
    );
    record_allowed_leftovers(&state, &leftovers);
    let _ = handle.emit(
        "uninstall-finished",
        UninstallFinished {
            app_id: removed.id.clone(),
            app_name: removed.name.clone(),
            still_installed,
            leftovers,
        },
    );
}

#[tauri::command]
async fn act(
    handle: tauri::AppHandle,
    state: State<'_, AppState>,
    action: Action,
    id: Option<String>,
) -> Result<Outcome, String> {
    validate_action(&state, &action, id.as_deref())?;
    let outcome = match &action {
        Action::Recycle { path } => {
            let p = path.clone();
            tauri::async_runtime::spawn_blocking(move || actions::recycle(&p))
                .await
                .map_err(|e| e.to_string())?
        }
        Action::DeletePermanent { path } => {
            let p = path.clone();
            tauri::async_runtime::spawn_blocking(move || actions::delete_permanent(&p))
                .await
                .map_err(|e| e.to_string())?
        }
        Action::ClearContents { path } => {
            let p = path.clone();
            tauri::async_runtime::spawn_blocking(move || actions::clear_contents(&p))
                .await
                .map_err(|e| e.to_string())?
        }
        Action::EmptyRecycleBin => tauri::async_runtime::spawn_blocking(actions::empty_recycle_bin)
            .await
            .map_err(|e| e.to_string())?,
        Action::Reveal { path } => {
            let p = path.clone();
            tauri::async_runtime::spawn_blocking(move || actions::reveal(&p))
                .await
                .map_err(|e| e.to_string())?
        }
        Action::Uninstall { app_id } => {
            let app = {
                let apps = state.apps.read().unwrap();
                apps.iter()
                    .find(|a| &a.id == app_id)
                    .cloned()
                    .ok_or("app not found; reload the app list")?
            };
            if app.store {
                let pkg = app
                    .package_full_name
                    .clone()
                    .ok_or("Store app has no package name")?;
                let res = tauri::async_runtime::spawn_blocking(move || {
                    actions::uninstall_store_package(&pkg)
                })
                .await
                .map_err(|e| e.to_string())?;
                if res.ok {
                    let h = handle.clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(400));
                        finish_uninstall(&h, &app, false);
                    });
                }
                res
            } else {
                let cmd = app
                    .uninstall
                    .clone()
                    .or_else(|| app.quiet_uninstall.clone())
                    .ok_or("this app has no uninstaller")?;
                match actions::launch_uninstaller(&cmd) {
                    Ok(proc) => {
                        let program = proc.program.clone();
                        let h = handle.clone();
                        std::thread::spawn(move || {
                            let started = Instant::now();
                            proc.wait();
                            let fast_exit = started.elapsed() < Duration::from_secs(2);
                            std::thread::sleep(Duration::from_millis(600));
                            finish_uninstall(&h, &app, fast_exit);
                        });
                        Outcome {
                            ok: true,
                            freed: 0,
                            skipped: 0,
                            message: format!("started the uninstaller: {program}"),
                        }
                    }
                    Err(message) => Outcome {
                        message,
                        ..Default::default()
                    },
                }
            }
        }
        Action::None => return Err("nothing to do for this item".into()),
    };
    if outcome.ok && !matches!(action, Action::Uninstall { .. } | Action::Reveal { .. }) {
        let (bin, _) = tauri::async_runtime::spawn_blocking(actions::recycle_bin_size)
            .await
            .unwrap_or((0, 0));
        let apps = state.apps.read().unwrap().clone();
        let pol = policy::load();
        let mut mutated_tree = false;
        {
            let mut scan = state.scan.write().unwrap();
            if let Some(data) = scan.as_mut() {
                match &action {
                    Action::Recycle { path } => {
                        let norm =
                            actions::normalize_target_path(path).unwrap_or_else(|_| path.clone());
                        apply_to_tree(data, &norm, &outcome, true);
                        mutated_tree = true;
                    }
                    Action::DeletePermanent { path } => {
                        let norm =
                            actions::normalize_target_path(path).unwrap_or_else(|_| path.clone());
                        apply_to_tree(data, &norm, &outcome, outcome.skipped == 0);
                        mutated_tree = true;
                    }
                    Action::ClearContents { path } => {
                        let norm =
                            actions::normalize_target_path(path).unwrap_or_else(|_| path.clone());
                        apply_to_tree(data, &norm, &outcome, false);
                        mutated_tree = true;
                    }
                    _ => {}
                }
                data.suggestions = build_policy_filtered_suggestions(
                    Some(&data.result.tree),
                    &apps,
                    bin,
                    &pol,
                    &Env::from_process(),
                );
                if let Some(id) = &id {
                    if outcome.skipped == 0 {
                        data.suggestions.retain(|s| &s.id != id);
                    }
                }
            }
        }
        if mutated_tree {
            persist_cache_async(&handle);
        }
    }
    Ok(outcome)
}

#[tauri::command]
async fn reveal(path: String) -> Outcome {
    tauri::async_runtime::spawn_blocking(move || actions::reveal(&path))
        .await
        .unwrap_or_else(|e| Outcome {
            message: e.to_string(),
            ..Default::default()
        })
}

#[tauri::command]
fn take_initial_scan(state: State<'_, AppState>) -> Option<String> {
    state.initial_scan.lock().unwrap().take()
}

#[tauri::command]
fn take_initial_plan(state: State<'_, AppState>) -> Option<String> {
    state.initial_plan.lock().unwrap().take()
}

#[derive(Serialize)]
struct McpConfigInfo {
    cli_path: String,
    cli_exists: bool,
    cli_command: String,
    mcp_json: String,
    tool_count: usize,
    prompt_count: usize,
    resource_count: usize,
}

#[tauri::command]
fn mcp_config_info() -> McpConfigInfo {
    let sibling = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("disk-sift-cli.exe")));
    let (cli_path, cli_exists) = match sibling {
        Some(p) if p.is_file() => (p.to_string_lossy().into_owned(), true),
        Some(p) => (p.to_string_lossy().into_owned(), false),
        None => ("disk-sift-cli.exe".into(), false),
    };
    let cli_command = if cli_path.contains(' ') {
        format!("\"{cli_path}\" mcp")
    } else {
        format!("{cli_path} mcp")
    };
    let mcp_json = serde_json::to_string_pretty(&serde_json::json!({
        "mcpServers": {
            "disk-sift": {
                "command": cli_path,
                "args": ["mcp"]
            }
        }
    }))
    .unwrap_or_default();
    McpConfigInfo {
        cli_path,
        cli_exists,
        cli_command,
        mcp_json,
        tool_count: 22,
        prompt_count: 5,
        resource_count: 5,
    }
}

#[tauri::command]
fn get_policy() -> Policy {
    policy::load()
}

#[tauri::command]
async fn save_policy(handle: tauri::AppHandle, policy: Policy) -> Result<Policy, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let saved = policy::save(&policy)?;
        let state = handle.state::<AppState>();
        let apps = state.apps.read().unwrap().clone();
        let (bin, _) = actions::recycle_bin_size();
        let mut scan = state.scan.write().unwrap();
        if let Some(data) = scan.as_mut() {
            data.suggestions = build_policy_filtered_suggestions(
                Some(&data.result.tree),
                &apps,
                bin,
                &saved,
                &Env::from_process(),
            );
        }
        Ok(saved)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn pick_policy_folder() -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        rfd::FileDialog::new()
            .set_title("Choose a folder to protect from cleanup plans")
            .pick_folder()
            .map(|p| p.to_string_lossy().into_owned())
    })
    .await
    .map_err(|e| e.to_string())
}

/// The startup banner only needs metadata. Reading it must never walk
/// cleanup targets or hold a tree lock while a drive scan tries to finish.
#[derive(Serialize)]
struct PlanSummary {
    id: String,
    title: String,
    status: PlanStatus,
    item_count: usize,
}

impl From<CleanupPlan> for PlanSummary {
    fn from(plan: CleanupPlan) -> Self {
        Self {
            id: plan.id,
            title: plan.title,
            status: plan.status,
            item_count: plan.items.len(),
        }
    }
}

#[tauri::command]
async fn list_cleanup_plans() -> Result<Vec<PlanSummary>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        plans::list_plans()
            .into_iter()
            .map(PlanSummary::from)
            .collect()
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_cleanup_plan(
    handle: tauri::AppHandle,
    plan_id: String,
) -> Result<CleanupPlan, String> {
    if !plans::validate_plan_id(&plan_id) {
        return Err("invalid plan id".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let mut plan = plans::load_plan(&plan_id)
            .ok_or_else(|| format!("cleanup plan not found: {plan_id}"))?;
        let state = handle.state::<AppState>();
        // Retain the snapshot, not the read lock. Live validation can take
        // minutes for large directories, even without a previous scan.
        let snapshot = state.snapshot();
        let tree = snapshot.as_ref().map(|r| &r.tree);
        let mut apps = state.apps.read().unwrap().clone();
        if apps.is_empty()
            && plan
                .items
                .iter()
                .any(|it| matches!(it.action, PlanAction::Uninstall { .. }))
        {
            apps = load_apps(tree);
        }
        plans::reverify_plan_for_display(
            &mut plan,
            tree,
            &apps,
            &policy::load(),
            &Env::from_process(),
        );
        Ok(plan)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn dismiss_cleanup_plan(plan_id: String) -> Result<CleanupPlan, String> {
    plans::dismiss_plan(&plan_id)
}

fn validate_plan_item_execution(
    action: &PlanAction,
    tree: Option<&Tree>,
    allowed_clear: &HashSet<String>,
    apps: &[App],
    policy: &Policy,
    env: &Env,
) -> Result<(), String> {
    match action {
        PlanAction::EmptyRecycleBin => {
            if let Some(ref err) = policy.load_error {
                return Err(format!("blocked by user policy (fail-closed): {err}"));
            }
            Ok(())
        }
        PlanAction::Uninstall { app_id, app_name } => {
            if let Some(ref err) = policy.load_error {
                return Err(format!("blocked by user policy (fail-closed): {err}"));
            }
            let app = apps
                .iter()
                .find(|a| a.id == *app_id)
                .ok_or_else(|| "app not found; reload the app list".to_string())?;
            if app.name.to_lowercase() != app_name.to_lowercase() {
                return Err(format!(
                    "tampered plan rejected: app_id belongs to \"{}\" instead of \"{}\"",
                    app.name, app_name
                ));
            }
            if let Some(why) = policy.check_app_uninstall(app, tree) {
                return Err(format!("blocked by user policy: {why}"));
            }
            Ok(())
        }
        PlanAction::ClearContents { path } => {
            let lex = actions::normalize_target_path(path)?;
            if let Some(why) = actions::protected_reason(&lex) {
                return Err(format!("blocked by OS guard: {why}"));
            }
            if let Some(why) = policy.policy_reason(&lex, tree, true) {
                return Err(format!("blocked by user policy: {why}"));
            }
            let key = norm_key(&lex);
            let verified = allowed_clear.contains(&key)
                || rules::is_verified_clear_contents_path(&lex, env).is_some();
            if !verified {
                return Err(
                    "clear_contents is restricted to active verified cache/temp suggestions".into(),
                );
            }
            Ok(())
        }
        PlanAction::Recycle { path } | PlanAction::DeletePermanent { path } => {
            let is_perm = matches!(action, PlanAction::DeletePermanent { .. });
            let lex = actions::normalize_target_path(path)?;
            let has_bin = actions::supports_recycle_bin(&lex);
            if is_perm && has_bin {
                return Err(
                    "tampered plan rejected: local fixed drive must use Recycle Bin".into(),
                );
            }
            if !is_perm && !has_bin {
                return Err(
                    "target drive has no Recycle Bin; use permanent delete plan action".into(),
                );
            }
            if let Some(why) = actions::protected_reason(&lex) {
                return Err(format!("blocked by OS guard: {why}"));
            }
            if let Some(why) = policy.policy_reason(&lex, tree, true) {
                return Err(format!("blocked by user policy: {why}"));
            }
            if policy.protect_dirty_git_repos {
                check_git_work(&lex)?;
            }
            Ok(())
        }
        PlanAction::CompressLzx { path } => {
            let lex = actions::normalize_local_path(path)?;
            if let Some(why) = actions::protected_reason(&lex) {
                return Err(format!("blocked by OS guard: {why}"));
            }
            if let Some(why) = policy.policy_reason(&lex, tree, false) {
                return Err(format!("blocked by user policy: {why}"));
            }
            Ok(())
        }
    }
}

// An approved bin purge must never include files recycled by this same plan.
// Derive the order here as well as in the review. Approval IDs carry no ordering.
fn execution_order<'a>(
    items: &'a [plans::PlanItem],
    approved: &HashSet<String>,
) -> Vec<&'a plans::PlanItem> {
    let mut order: Vec<_> = items.iter().collect();
    if items.iter().any(|item| {
        matches!(item.action, PlanAction::Recycle { .. }) && approved.contains(&item.item_id)
    }) {
        order.sort_by_key(|item| {
            !(matches!(item.action, PlanAction::EmptyRecycleBin)
                && approved.contains(&item.item_id))
        });
    }
    order
}

#[allow(clippy::too_many_arguments)]
fn execute_plan_in_dir(
    dir: &std::path::Path,
    plan_id: &str,
    approved_set: &HashSet<String>,
    state: &AppState,
    apps_snapshot: &[App],
    policy: &Policy,
    env: &Env,
    handle: Option<&tauri::AppHandle>,
) -> Result<CleanupPlan, String> {
    let _exec_guard = PlanExecGuard::acquire(&state.executing_plans, plan_id)?;

    let mut plan = plans::load_plan_in(dir, plan_id)
        .ok_or_else(|| format!("cleanup plan not found or malformed: {plan_id}"))?;
    if plan.status != PlanStatus::Pending {
        return Err(format!("cleanup plan {plan_id} is no longer pending"));
    }

    let (bin_before, _) = actions::recycle_bin_size();
    let allowed_clear: HashSet<String> = {
        let scan_guard = state.scan.read().unwrap();
        let tree = scan_guard.as_ref().map(|d| &d.result.tree);
        rules::suggest(tree, apps_snapshot, bin_before, env)
            .into_iter()
            .filter_map(|s| match s.action {
                Action::ClearContents { path } => actions::normalize_target_path(&path)
                    .ok()
                    .map(|p| norm_key(&p)),
                _ => None,
            })
            .collect()
    };

    let mut results: Vec<PlanItemReceipt> = Vec::with_capacity(plan.items.len());
    let mut total_freed = 0u64;
    let mut total_compressed = 0u64;
    let mut approved_count = 0usize;
    let mut declined_count = 0usize;
    let mut failed_count = 0usize;
    let mut any_succeeded = false;
    let mut tree_updates: Vec<(String, Outcome, bool)> = Vec::new();
    let mut compress_updates: Vec<(String, u64)> = Vec::new();

    for item in execution_order(&plan.items, approved_set) {
        if !approved_set.contains(&item.item_id) {
            declined_count += 1;
            results.push(PlanItemReceipt {
                item_id: item.item_id.clone(),
                status: PlanItemStatus::Declined,
                freed_bytes: 0,
                skipped_files: 0,
                message: "Declined by user".into(),
            });
            continue;
        }
        approved_count += 1;

        let validation = {
            let scan_guard = state.scan.read().unwrap();
            let tree = scan_guard.as_ref().map(|d| &d.result.tree);
            validate_plan_item_execution(
                &item.action,
                tree,
                &allowed_clear,
                apps_snapshot,
                policy,
                env,
            )
        };
        if let Err(why) = validation {
            failed_count += 1;
            results.push(PlanItemReceipt {
                item_id: item.item_id.clone(),
                status: PlanItemStatus::Failed,
                freed_bytes: 0,
                skipped_files: 0,
                message: why,
            });
            continue;
        }

        let out = match &item.action {
            PlanAction::Recycle { path } => {
                let o = actions::recycle(path);
                if o.ok {
                    total_freed = total_freed.saturating_add(o.freed);
                    let norm =
                        actions::normalize_target_path(path).unwrap_or_else(|_| path.clone());
                    tree_updates.push((norm, o.clone(), true));
                }
                o
            }
            PlanAction::DeletePermanent { path } => {
                let o = actions::delete_permanent(path);
                if o.ok {
                    total_freed = total_freed.saturating_add(o.freed);
                    let norm =
                        actions::normalize_target_path(path).unwrap_or_else(|_| path.clone());
                    tree_updates.push((norm, o.clone(), o.skipped == 0));
                }
                o
            }
            PlanAction::ClearContents { path } => {
                let o = actions::clear_contents(path);
                if o.ok {
                    total_freed = total_freed.saturating_add(o.freed);
                    let norm =
                        actions::normalize_target_path(path).unwrap_or_else(|_| path.clone());
                    tree_updates.push((norm, o.clone(), false));
                }
                o
            }
            PlanAction::EmptyRecycleBin => {
                let o = actions::empty_recycle_bin();
                if o.ok {
                    total_freed = total_freed.saturating_add(o.freed);
                }
                o
            }
            PlanAction::CompressLzx { path } => {
                let o = actions::compress_lzx(path);
                if o.ok {
                    total_compressed = total_compressed.saturating_add(o.freed);
                    if o.freed > 0 {
                        compress_updates.push((path.clone(), o.freed));
                    }
                }
                o
            }
            PlanAction::Uninstall { app_id, .. } => {
                if let Some(app) = apps_snapshot.iter().find(|a| &a.id == app_id).cloned() {
                    if app.store {
                        if let Some(pkg) = app.package_full_name.clone() {
                            let o = actions::uninstall_store_package(&pkg);
                            if o.ok {
                                if let Some(h) = handle.cloned() {
                                    std::thread::spawn(move || {
                                        std::thread::sleep(Duration::from_millis(400));
                                        finish_uninstall(&h, &app, false);
                                    });
                                }
                            }
                            o
                        } else {
                            Outcome {
                                message: "Store app has no package name".into(),
                                ..Default::default()
                            }
                        }
                    } else if let Some(cmd) = app
                        .uninstall
                        .clone()
                        .or_else(|| app.quiet_uninstall.clone())
                    {
                        match actions::launch_uninstaller(&cmd) {
                            Ok(proc) => {
                                let program = proc.program.clone();
                                if let Some(h) = handle.cloned() {
                                    std::thread::spawn(move || {
                                        let started = Instant::now();
                                        proc.wait();
                                        let fast_exit = started.elapsed() < Duration::from_secs(2);
                                        std::thread::sleep(Duration::from_millis(600));
                                        finish_uninstall(&h, &app, fast_exit);
                                    });
                                }
                                Outcome {
                                    ok: true,
                                    freed: 0,
                                    skipped: 0,
                                    message: format!("started the uninstaller: {program}"),
                                }
                            }
                            Err(message) => Outcome {
                                message,
                                ..Default::default()
                            },
                        }
                    } else {
                        Outcome {
                            message: "this app has no uninstaller".into(),
                            ..Default::default()
                        }
                    }
                } else {
                    Outcome {
                        message: "app not found; reload the app list".into(),
                        ..Default::default()
                    }
                }
            }
        };

        let status = if out.ok {
            any_succeeded = true;
            PlanItemStatus::Executed
        } else {
            failed_count += 1;
            PlanItemStatus::Failed
        };
        results.push(PlanItemReceipt {
            item_id: item.item_id.clone(),
            status,
            freed_bytes: out.freed,
            skipped_files: out.skipped,
            message: out.message,
        });
    }

    if any_succeeded {
        let (bin_after, _) = actions::recycle_bin_size();
        let mut scan_guard = state.scan.write().unwrap();
        if let Some(data) = scan_guard.as_mut() {
            for (path, out, whole) in &tree_updates {
                apply_to_tree(data, path, out, *whole);
            }
            for (path, saved) in &compress_updates {
                apply_compress_to_tree(data, path, *saved);
            }
            data.suggestions = build_policy_filtered_suggestions(
                Some(&data.result.tree),
                apps_snapshot,
                bin_after,
                policy,
                env,
            );
        }
        drop(scan_guard);
        if !tree_updates.is_empty() || !compress_updates.is_empty() {
            if let Some(h) = handle {
                persist_cache_async(h);
            }
        }
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    plan.status = if approved_count > 0 && failed_count == 0 && declined_count == 0 {
        PlanStatus::Completed
    } else if approved_count == 0 {
        PlanStatus::Dismissed
    } else {
        PlanStatus::PartiallyCompleted
    };
    plan.updated_at = now;
    plan.receipt = Some(PlanReceipt {
        executed_at: now,
        total_freed_bytes: total_freed,
        total_compressed_saved_bytes: total_compressed,
        approved_count,
        declined_count,
        failed_count,
        results,
    });
    plans::save_plan_in(dir, &plan)?;
    Ok(plan)
}

#[tauri::command]
async fn execute_cleanup_plan(
    handle: tauri::AppHandle,
    plan_id: String,
    approved_item_ids: Vec<String>,
) -> Result<CleanupPlan, String> {
    if !plans::validate_plan_id(&plan_id) {
        return Err("invalid plan id".into());
    }
    let approved_set: HashSet<String> = approved_item_ids.into_iter().collect();
    let app_handle = handle.clone();

    tauri::async_runtime::spawn_blocking(move || {
        let dir = plans::plans_dir().ok_or("LOCALAPPDATA is not set")?;
        let state = app_handle.state::<AppState>();
        let policy = policy::load();
        let apps_snapshot = {
            let existing = state.apps.read().unwrap().clone();
            if existing.is_empty() {
                let mut fresh = apps::installed_apps();
                let sig = sift_core::usage::Signals::collect();
                let scan_guard = state.scan.read().unwrap();
                apps::enrich(
                    &mut fresh,
                    scan_guard.as_ref().map(|d| &d.result.tree),
                    &sig,
                );
                fresh
            } else {
                existing
            }
        };
        execute_plan_in_dir(
            &dir,
            &plan_id,
            &approved_set,
            &state,
            &apps_snapshot,
            &policy,
            &Env::from_process(),
            Some(&app_handle),
        )
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn search_scan(app: tauri::AppHandle, query: SearchQuery) -> Result<SearchReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let result = state.snapshot().ok_or("no scan yet")?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Ok(search::search_tree(&result.tree, &query, now))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn category_breakdown(app: tauri::AppHandle) -> Result<BreakdownReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let result = state.snapshot().ok_or("no scan yet")?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Ok(breakdown::compute(&result.tree, now))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn list_snapshots(
    app: tauri::AppHandle,
    root: Option<String>,
) -> Result<Vec<SnapshotMeta>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let filter_root = root.or_else(|| {
            let state = app.state::<AppState>();
            let scan = state.scan.read().unwrap();
            scan.as_ref().map(|d| d.result.root.clone())
        });
        Ok(cache::list_snapshots(filter_root.as_deref()))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn diff_snapshots(
    app: tauri::AppHandle,
    from_id: String,
    min_mb: Option<u64>,
) -> Result<DiffReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let (before_res, before_ts) =
            cache::load_snapshot(&from_id).ok_or("could not load selected snapshot")?;
        let state = app.state::<AppState>();
        let (result, saved_at) = {
            let scan = state.scan.read().unwrap();
            let data = scan.as_ref().ok_or("no active scan to compare against")?;
            (Arc::clone(&data.result), data.saved_at.get().copied())
        };
        if !sift_core::scan::normalize_root(&before_res.root)
            .eq_ignore_ascii_case(&sift_core::scan::normalize_root(&result.root))
        {
            return Err(format!(
                "cannot compare snapshots from different roots ({} vs {})",
                before_res.root, result.root
            ));
        }
        let after_ts = saved_at.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        });
        let min_bytes = min_mb.unwrap_or(5).saturating_mul(1024 * 1024);
        Ok(diff::diff_trees(
            &result.root,
            &before_res.tree,
            before_ts,
            &result.tree,
            after_ts,
            min_bytes,
            100,
        ))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// RFC 4180 CSV cell escaping with spreadsheet formula-injection neutralization.
fn csv_cell(raw: &str) -> String {
    let starts_formula = raw.starts_with(['\n', '\t', '\r'])
        || raw
            .trim_start_matches([' ', '\t', '\r', '\n'])
            .starts_with(['=', '+', '-', '@']);
    let safe = if starts_formula {
        format!("'{raw}")
    } else {
        raw.to_string()
    };
    if safe.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

#[tauri::command]
async fn export_report(
    app: tauri::AppHandle,
    kind: String,
    format: String,
    folder_id: Option<u32>,
    query: Option<String>,
) -> Result<Option<String>, String> {
    // Validate kind and required scan state before opening the native Save dialog.
    match kind.as_str() {
        "folder" | "files" | "suggestions" => {
            let state = app.state::<AppState>();
            let scan = state.scan.read().unwrap();
            let data = scan.as_ref().ok_or("no scan yet")?;
            if kind == "folder" && folder_id.unwrap_or(0) as usize >= data.result.tree.nodes.len() {
                return Err("unknown folder".into());
            }
        }
        "apps" => {}
        other => return Err(format!("unsupported export kind: {other}")),
    }

    let is_json = format.eq_ignore_ascii_case("json");
    let ext = if is_json { "json" } else { "csv" };
    let default_name = format!("disk-sift-{kind}.{ext}");
    let out_path = tauri::async_runtime::spawn_blocking(move || {
        rfd::FileDialog::new()
            .set_title("Export Disk Sift report")
            .set_file_name(&default_name)
            .add_filter(if is_json { "JSON" } else { "CSV" }, &[ext])
            .save_file()
    })
    .await
    .map_err(|e| e.to_string())?;

    let Some(path) = out_path else {
        return Ok(None);
    };

    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let content: String = match kind.as_str() {
            "folder" => {
                let result = state.snapshot().ok_or("no scan yet")?;
                let tree = &result.tree;
                let id = folder_id.unwrap_or(0);
                if id as usize >= tree.nodes.len() {
                    return Err("unknown folder".into());
                }
                let q = query.unwrap_or_default().trim().to_ascii_lowercase();
                let rows: Vec<serde_json::Value> = tree
                    .sorted_children(id)
                    .into_iter()
                    .filter(|&i| q.is_empty() || tree.get(i).name.to_ascii_lowercase().contains(&q))
                    .map(|i| {
                        let n = tree.get(i);
                        serde_json::json!({
                            "name": &*n.name,
                            "path": tree.path(i),
                            "type": if n.is_dir() { "folder" } else { "file" },
                            "allocated_bytes": n.alloc,
                            "files": n.files,
                            "modified_unix": sift_core::ntdir::filetime_to_unix(n.modified),
                        })
                    })
                    .collect();
                if is_json {
                    serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?
                } else {
                    let mut out =
                        String::from("name,path,type,allocated_bytes,files,modified_unix\n");
                    for r in rows {
                        out.push_str(&format!(
                            "{},{},{},{},{},{}\n",
                            csv_cell(r["name"].as_str().unwrap_or("")),
                            csv_cell(r["path"].as_str().unwrap_or("")),
                            csv_cell(r["type"].as_str().unwrap_or("")),
                            r["allocated_bytes"],
                            r["files"],
                            r["modified_unix"]
                        ));
                    }
                    out
                }
            }
            "files" => {
                let result = state.snapshot().ok_or("no scan yet")?;
                let tree = &result.tree;
                let q = query.unwrap_or_default().trim().to_ascii_lowercase();
                let matched_rows: Vec<(u32, String)> = if q.is_empty() {
                    tree.top_files(5000)
                        .into_iter()
                        .filter(|&i| tree.get(i).alloc > 0)
                        .map(|i| (i, tree.path(i)))
                        .collect()
                } else {
                    let mut v: Vec<(u32, String)> = (1..tree.nodes.len() as u32)
                        .filter_map(|i| {
                            let n = tree.get(i);
                            if n.is_dir() || n.is_deleted() || n.alloc == 0 {
                                return None;
                            }
                            let p = tree.path(i);
                            p.to_ascii_lowercase().contains(&q).then_some((i, p))
                        })
                        .collect();
                    if v.len() > 5000 {
                        v.select_nth_unstable_by(5000, |a, b| {
                            tree.get(b.0).alloc.cmp(&tree.get(a.0).alloc)
                        });
                        v.truncate(5000);
                    }
                    v.sort_unstable_by_key(|a| std::cmp::Reverse(tree.get(a.0).alloc));
                    v
                };
                let rows: Vec<serde_json::Value> = matched_rows
                    .into_iter()
                    .map(|(i, p)| {
                        let n = tree.get(i);
                        serde_json::json!({
                            "name": &*n.name,
                            "path": p,
                            "allocated_bytes": n.alloc,
                            "modified_unix": sift_core::ntdir::filetime_to_unix(n.modified),
                        })
                    })
                    .collect();
                if is_json {
                    serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?
                } else {
                    let mut out = String::from("name,path,allocated_bytes,modified_unix\n");
                    for r in rows {
                        out.push_str(&format!(
                            "{},{},{},{}\n",
                            csv_cell(r["name"].as_str().unwrap_or("")),
                            csv_cell(r["path"].as_str().unwrap_or("")),
                            r["allocated_bytes"],
                            r["modified_unix"]
                        ));
                    }
                    out
                }
            }
            "apps" => {
                let apps = state.apps.read().unwrap().clone();
                if is_json {
                    serde_json::to_string_pretty(&apps).map_err(|e| e.to_string())?
                } else {
                    let mut out = String::from(
                        "name,publisher,source,version,size_bytes,installed,last_used_unix,install_location\n",
                    );
                    for a in apps {
                        out.push_str(&format!(
                            "{},{},{},{},{},{},{},{}\n",
                            csv_cell(&a.name),
                            csv_cell(&a.publisher),
                            csv_cell(a.source),
                            csv_cell(&a.version),
                            a.size,
                            csv_cell(a.installed.as_deref().unwrap_or("")),
                            a.last_used.map(|v| v.to_string()).unwrap_or_default(),
                            csv_cell(a.install_location.as_deref().unwrap_or("")),
                        ));
                    }
                    out
                }
            }
            "suggestions" => {
                let scan = state.scan.read().unwrap();
                let data = scan.as_ref().ok_or("no scan yet")?;
                let ignored = state.ignored.read().unwrap();
                let active: Vec<&Suggestion> = data
                    .suggestions
                    .iter()
                    .filter(|s| !ignored.contains(&s.id))
                    .collect();
                if is_json {
                    serde_json::to_string_pretty(&active).map_err(|e| e.to_string())?
                } else {
                    let mut out = String::from("risk,category,title,bytes,path,reason\n");
                    for s in active {
                        let risk = match s.risk {
                            rules::Risk::Safe => "safe",
                            rules::Risk::Review => "review",
                            rules::Risk::Info => "info",
                        };
                        out.push_str(&format!(
                            "{},{},{},{},{},{}\n",
                            risk,
                            csv_cell(s.category),
                            csv_cell(&s.title),
                            s.bytes,
                            csv_cell(s.path.as_deref().unwrap_or("")),
                            csv_cell(&s.reason),
                        ));
                    }
                    out
                }
            }
            other => return Err(format!("unsupported export kind: {other}")),
        };
        std::fs::write(&path, content).map_err(|e| format!("could not write report: {e}"))?;
        Ok(Some(path.to_string_lossy().into_owned()))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn shell_menu_status() -> bool {
    shell_menu::is_installed()
}

#[tauri::command]
fn set_shell_menu(enable: bool) -> Result<bool, String> {
    shell_menu::set_installed(enable)
}

#[tauri::command]
fn restart_elevated(app: tauri::AppHandle) -> Result<(), String> {
    elevate::relaunch_elevated("--elevated")?;
    app.exit(0);
    Ok(())
}

/// Dark or light caption bar to match the page theme (brand: #050507 / #F5F7F9).
#[tauri::command]
fn set_caption(window: tauri::WebviewWindow, light: bool) {
    paint_caption(&window, light);
}

fn paint_caption(window: &tauri::WebviewWindow, light: bool) {
    use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_CAPTION_COLOR: u32 = 35;
    let Ok(hwnd) = window.hwnd() else { return };
    let hwnd = hwnd.0 as _;
    let dark: i32 = if light { 0 } else { 1 };
    let color: u32 = if light { 0x00F9_F7F5 } else { 0x0007_0505 };
    // SAFETY: the window is live, and each value is a live 4-byte integer, the size passed with it.
    unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE as _,
            &dark as *const _ as _,
            4,
        );
        DwmSetWindowAttribute(hwnd, DWMWA_CAPTION_COLOR as _, &color as *const _ as _, 4);
    }
}

fn parse_startup_args() -> (Option<String>, Option<String>) {
    let mut initial_scan = None;
    let mut initial_plan = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        if a == "--scan" {
            if let Some(target) = args.next() {
                initial_scan = sift_core::scan::validate_scan_root(&target, true).ok();
            }
        } else if a == "--plan" {
            if let Some(pid) = args.next() {
                if plans::validate_plan_id(&pid) {
                    initial_plan = Some(pid);
                }
            }
        }
    }
    (initial_scan, initial_plan)
}

fn main() {
    if (std::env::args().any(|a| a == "--elevated") || elevate::is_elevated())
        && elevate::enable_backup_privilege()
    {
        sift_core::ntdir::set_backup_intent(true);
    }
    let (initial_scan, initial_plan) = parse_startup_args();
    let skip_cache_autoload = initial_scan.is_some();
    let state = AppState {
        ignored: RwLock::new(cache::load_ignored()),
        initial_scan: Mutex::new(initial_scan),
        initial_plan: Mutex::new(initial_plan),
        ..Default::default()
    };
    tauri::Builder::default()
        .manage(state)
        .setup(move |app| {
            if let Some(w) = app.get_webview_window("main") {
                paint_caption(&w, false);
            }
            // Open a plan as soon as `open_cleanup_plan` asks for it.
            {
                let watch_handle = app.handle().clone();
                std::thread::spawn(move || {
                    // The page must be listening before a request left on disk is handed to it.
                    std::thread::sleep(Duration::from_millis(1500));
                    plans::watch_open_triggers(|plan_id| {
                        if let Some(w) = watch_handle.get_webview_window("main") {
                            let _ = w.unminimize();
                            let _ = w.set_focus();
                        }
                        let _ = watch_handle.emit("plan-staged", plan_id);
                        true
                    });
                });
            }
            if !skip_cache_autoload {
                // Restore the previous scan snapshot asynchronously so startup stays instant.
                let handle = app.handle().clone();
                std::thread::spawn(move || {
                    if let Some((result, saved_at)) = cache::load_latest() {
                        let apps = load_apps(Some(&result.tree));
                        let (bin, _) = actions::recycle_bin_size();
                        let pol = policy::load();
                        let suggestions = build_policy_filtered_suggestions(
                            Some(&result.tree),
                            &apps,
                            bin,
                            &pol,
                            &Env::from_process(),
                        );
                        let data = ScanData {
                            result: Arc::new(result),
                            suggestions,
                            suggestions_skipped: false,
                            saved_at: Arc::new(OnceLock::from(saved_at)),
                            cached: true,
                        };
                        let state = handle.state::<AppState>();
                        let (total, free, drive_kind, supports_recycle_bin) =
                            probe_root_meta(&data.result.root);
                        let sum = {
                            let ignored = state.ignored.read().unwrap();
                            summary_with_meta(
                                &data,
                                &ignored,
                                total,
                                free,
                                drive_kind,
                                supports_recycle_bin,
                            )
                        };
                        // Check under the write lock so a delayed restore can
                        // never replace a new scan, even one that already ended.
                        {
                            let mut scan = state.scan.write().unwrap();
                            if scan.is_some() || state.scan_job.lock().unwrap().is_some() {
                                return;
                            }
                            *state.apps.write().unwrap() = apps;
                            *scan = Some(data);
                        }
                        let _ = handle.emit("cache-loaded", sum);
                    }
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            status,
            take_initial_scan,
            take_initial_plan,
            mcp_config_info,
            get_policy,
            save_policy,
            pick_policy_folder,
            list_cleanup_plans,
            get_cleanup_plan,
            dismiss_cleanup_plan,
            execute_cleanup_plan,
            list_drives,
            pick_folder,
            start_scan,
            scan_update,
            cancel_scan,
            children,
            find_path,
            top_files,
            search_scan,
            category_breakdown,
            list_snapshots,
            diff_snapshots,
            export_report,
            shell_menu_status,
            set_shell_menu,
            suggestions,
            dismiss_suggestion,
            restore_suggestion,
            list_apps,
            reload_apps,
            app_leftovers,
            app_icons,
            find_duplicates,
            cancel_duplicates,
            act,
            reveal,
            restart_elevated,
            set_caption
        ])
        .run(tauri::generate_context!())
        .expect("Disk Sift failed to start");
}

#[cfg(test)]
mod tests {
    use super::*;
    use sift_core::rules::Risk;
    use sift_core::tree::{Node, FLAG_DIR, NO_PARENT};

    #[test]
    fn only_approved_bin_purges_precede_new_recycling() {
        let item = |id: &str, action| plans::PlanItem {
            item_id: id.into(),
            action,
            title: id.into(),
            category: String::new(),
            reason: String::new(),
            risk: Risk::Safe,
            estimated_bytes: 0,
            warnings: vec![],
        };
        let mut items = vec![
            item("first", PlanAction::Recycle { path: "a".into() }),
            item("skip", PlanAction::EmptyRecycleBin),
            item("second", PlanAction::Recycle { path: "b".into() }),
            item("bin", PlanAction::EmptyRecycleBin),
        ];
        let order = |items: &[plans::PlanItem], ids: &[&str]| {
            let approved = ids.iter().map(|id| id.to_string()).collect();
            execution_order(items, &approved)
                .iter()
                .map(|i| i.item_id.clone())
                .collect::<Vec<_>>()
        };
        let unchanged = ["first", "skip", "second", "bin"];
        assert_eq!(order(&items, &["first", "second"]), unchanged);
        assert_eq!(order(&items, &["bin"]), unchanged);
        assert_eq!(
            order(&items, &["first", "bin", "second"]),
            ["bin", "first", "skip", "second"]
        );
        assert_eq!(
            order(&items, &["first", "bin", "skip"]),
            ["skip", "bin", "first", "second"]
        );
        items.rotate_right(1);
        assert_eq!(
            order(&items, &["first", "bin"]),
            ["bin", "first", "skip", "second"]
        );
    }

    fn sample_state() -> AppState {
        let tree = Tree {
            nodes: vec![
                Node {
                    name: r"C:\".into(),
                    parent: NO_PARENT,
                    first_child: 1,
                    child_count: 1,
                    alloc: 2000,
                    size: 2000,
                    files: 1,
                    modified: 0,
                    accessed: 0,
                    flags: FLAG_DIR,
                },
                Node {
                    name: "cache".into(),
                    parent: 0,
                    first_child: 2,
                    child_count: 1,
                    alloc: 2000,
                    size: 2000,
                    files: 1,
                    modified: 0,
                    accessed: 0,
                    flags: FLAG_DIR,
                },
                Node {
                    name: "a.bin".into(),
                    parent: 1,
                    first_child: 0,
                    child_count: 0,
                    alloc: 2000,
                    size: 2000,
                    files: 0,
                    modified: 0,
                    accessed: 0,
                    flags: 0,
                },
            ],
        };
        let suggestion = Suggestion {
            id: r"known:C:\cache".into(),
            category: "Temporary files",
            title: "Cache".into(),
            path: Some(r"C:\cache".into()),
            bytes: 2000,
            reason: "cache".into(),
            risk: Risk::Safe,
            action: Action::ClearContents {
                path: r"C:\cache".into(),
            },
            modified: None,
        };
        let state = AppState::default();
        *state.scan.write().unwrap() = Some(ScanData {
            result: Arc::new(ScanResult {
                root: r"C:\".into(),
                tree,
                files: 1,
                dirs: 2,
                denied: 0,
                elapsed_ms: 1,
                threads: 1,
                cancelled: false,
                method: ScanMethod::Walk,
            }),
            suggestions: vec![suggestion],
            suggestions_skipped: false,
            saved_at: Arc::default(),
            cached: false,
        });
        state
    }

    fn sample_summary(state: &AppState) -> ScanSummary {
        let data = state.scan.read().unwrap();
        let d = data.as_ref().unwrap();
        let (total, free, drive_kind, supports_recycle_bin) = probe_root_meta(&d.result.root);
        summary_with_meta(
            d,
            &HashSet::new(),
            total,
            free,
            drive_kind,
            supports_recycle_bin,
        )
    }

    #[test]
    fn folder_listing_sorts_names_without_case_and_finds_the_folder_of_a_file() {
        let mut nodes = sample_state().snapshot().unwrap().tree.nodes[..1].to_vec();
        for (name, alloc) in [("beta", 5), ("Alpha", 1), ("gamma", 9), ("ALPHA", 7)] {
            nodes.push(Node {
                name: name.into(),
                parent: 0,
                first_child: 0,
                child_count: 0,
                alloc,
                flags: 0,
                ..nodes[0].clone()
            });
        }
        nodes[0].child_count = 4;
        let tree = Tree { nodes };
        let names = |key: &str, dir: &str, query: &str, limit| {
            let text = |s: &str| Some(s.to_string());
            let list = list_folder(&tree, None, Some(limit), text(query), text(key), text(dir));
            let list = list.unwrap();
            let names: Vec<String> = list.items.into_iter().map(|i| i.name).collect();
            (names.join(" "), list.more)
        };
        // Equal names fall back to size, largest first, in both directions.
        assert_eq!(
            names("name", "asc", "", 9),
            ("ALPHA Alpha beta gamma".into(), 0)
        );
        assert_eq!(
            names("name", "desc", "", 9),
            ("gamma beta ALPHA Alpha".into(), 0)
        );
        assert_eq!(names("allocated", "desc", "", 2), ("gamma ALPHA".into(), 2));
        assert_eq!(names("name", "asc", "alph", 9), ("ALPHA Alpha".into(), 0));
        assert!(list_folder(&tree, Some(99), None, None, None, None).is_err());
        assert_eq!(folder_of(&tree, r"c:\BETA"), Some(0));
        assert_eq!(folder_of(&tree, r"c:\missing"), None);
    }

    #[test]
    fn a_background_plan_review_does_not_hold_up_publication() {
        let state = sample_state();
        let reviewing = state.snapshot().unwrap();
        let mut replacement = reviewing.as_ref().clone();
        replacement.files = 12;
        let job = state.begin_scan(replacement.root.clone()).unwrap();
        // The old startup path retained a read guard even for a missing scan.
        assert!(state.scan.try_write().is_ok());
        job.stop();
        finish_scan(&state, &job, replacement);
        let published = job.update();
        assert_eq!(published.phase, Phase::Stopped);
        assert!(!job.active());
        assert_eq!(published.summary.unwrap().files, 12);
        assert_eq!(state.snapshot().unwrap().files, 12);
        assert_eq!(reviewing.files, 1);
        assert!(state
            .scan
            .read()
            .unwrap()
            .as_ref()
            .unwrap()
            .saved_at
            .get()
            .is_none());
    }

    #[test]
    fn edits_do_not_restart_a_stopped_save_or_mutate_a_readers_snapshot() {
        let state = sample_state();
        let original = state.snapshot().unwrap();
        let completion = Arc::clone(&state.scan.read().unwrap().as_ref().unwrap().saved_at);
        assert!(state.saved_snapshot().is_none());
        {
            let mut scan = state.scan.write().unwrap();
            let data = scan.as_mut().unwrap();
            Arc::make_mut(&mut data.result).files = 0;
        }
        assert_eq!(original.files, 1);
        assert!(state.saved_snapshot().is_none());
        // A long-running reader must not block the final save notification.
        let reader = state.scan.read().unwrap();
        completion.set(123).unwrap();
        assert_eq!(reader.as_ref().unwrap().saved_at.get(), Some(&123));
        drop(reader);
        assert_eq!(state.saved_snapshot().unwrap().files, 0);
    }

    #[test]
    fn stop_after_collection_or_during_save_cannot_cancel_a_new_scan() {
        let state = sample_state();
        let job = state.begin_scan("first".into()).unwrap();
        assert!(state.begin_scan("overlap".into()).is_err());
        assert!(job.begin(Phase::Apps));
        job.stop();
        assert!(!job.begin(Phase::Suggestions));
        assert!(!job.publish(sample_summary(&state)));
        assert_eq!(job.update().phase, Phase::Stopped);

        let saving = state.begin_scan("second".into()).unwrap();
        assert!(saving.publish(sample_summary(&state)));
        assert!(saving.checkpoint(35, 100));
        assert_eq!(saving.update().percent, 35);
        assert!(saving.update().summary.is_some());
        assert!(saving.active() && !saving.scanning());
        let fresh = state.begin_scan("third".into()).unwrap();
        assert!(!saving.checkpoint(36, 100));
        assert!(state.job(saving.id).is_err());
        assert!(!fresh.progress.is_cancelled());
        assert!(fresh.scanning());
    }

    #[test]
    fn stop_before_commit_keeps_the_result_and_stop_after_commit_is_too_late() {
        let state = sample_state();
        let job = state.begin_scan("test".into()).unwrap();
        assert!(job.publish(sample_summary(&state)));
        job.stop();
        assert!(!job.checkpoint(10, 10));
        job.finish_save(&Err(std::io::ErrorKind::Interrupted.into()));
        assert_eq!(job.update().phase, Phase::Stopped);
        assert!(!job.update().summary.unwrap().cancelled);
        let job = state.begin_scan("test".into()).unwrap();
        assert!(job.publish(sample_summary(&state)));
        assert!(job.checkpoint(10, 10));
        job.stop();
        assert!(!job.progress.is_cancelled());
        job.finish_save(&Ok(cache::SaveReceipt {
            saved_at: 123,
            history_saved: true,
        }));
        assert_eq!(job.update().phase, Phase::Saved);
        assert_eq!(job.update().summary.unwrap().saved_at, Some(123));
        assert!(!job.active());
    }

    #[test]
    fn validate_action_blocks_arbitrary_clear_contents_and_recycle() {
        let state = sample_state();
        let default_pol = Policy::default();
        assert!(validate_action_with_policy(
            &state,
            &Action::ClearContents {
                path: r"C:\cache".into()
            },
            Some(r"known:C:\cache"),
            &default_pol
        )
        .is_ok());
        assert!(validate_action_with_policy(
            &state,
            &Action::ClearContents {
                path: r"C:\Users\me\Documents".into()
            },
            Some(r"known:C:\cache"),
            &default_pol
        )
        .is_err());
        assert!(validate_action_with_policy(
            &state,
            &Action::ClearContents {
                path: r"C:\cache".into()
            },
            None,
            &default_pol
        )
        .is_err());
        assert!(validate_action_with_policy(
            &state,
            &Action::Recycle {
                path: r"C:\cache\a.bin".into()
            },
            None,
            &default_pol
        )
        .is_ok());
        assert!(validate_action_with_policy(
            &state,
            &Action::Recycle {
                path: r"C:\".into()
            },
            None,
            &default_pol
        )
        .is_err());
        assert!(validate_action_with_policy(
            &state,
            &Action::Recycle {
                path: r"C:\not-in-scan.txt".into()
            },
            None,
            &default_pol
        )
        .is_err());

        // Policy-protected path and fail-closed policy must block direct desktop actions too!
        let prot_pol = Policy {
            protected_paths: vec![r"C:\cache".into()],
            ..Policy::default()
        }
        .sanitize()
        .unwrap();
        assert!(validate_action_with_policy(
            &state,
            &Action::Recycle {
                path: r"C:\cache\a.bin".into()
            },
            None,
            &prot_pol
        )
        .is_err());
        let fail_closed = Policy::fail_closed("corrupt policy.json");
        assert!(
            validate_action_with_policy(&state, &Action::EmptyRecycleBin, None, &fail_closed)
                .is_err()
        );
    }

    #[test]
    fn apply_to_tree_decrements_files_and_marks_descendants_deleted() {
        let state = sample_state();
        let mut scan = state.scan.write().unwrap();
        let data = scan.as_mut().unwrap();
        let out = Outcome {
            ok: true,
            freed: 0, // Even if live freed differs, whole deletion subtracts scanned alloc/size
            skipped: 0,
            message: String::new(),
        };
        apply_to_tree(data, r"C:\cache", &out, true);
        assert!(data.result.tree.get(1).is_deleted());
        assert!(data.result.tree.get(2).is_deleted());
        assert_eq!(data.result.tree.get(2).alloc, 0);
        assert_eq!(data.result.tree.get(0).files, 0);
        assert_eq!(data.result.tree.get(0).alloc, 0);
        assert_eq!(data.result.files, 0);
        assert!(data.result.tree.top_files(10).is_empty());
    }

    #[test]
    fn csv_cell_escapes_quotes_and_neutralizes_formulas() {
        assert_eq!(csv_cell("plain.txt"), "plain.txt");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0");
        assert_eq!(csv_cell("+1+1"), "'+1+1");
        assert_eq!(csv_cell("-2+3"), "'-2+3");
        assert_eq!(csv_cell("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(csv_cell(" =1+1"), "' =1+1");
        assert_eq!(csv_cell("\n=1+1"), "\"'\n=1+1\"");
    }

    #[test]
    fn plan_execution_guard_rejects_tampered_clear_contents_and_policy_paths() {
        let base = std::env::temp_dir().join(format!("sift-exec-guard-{}", std::process::id()));
        let secret = base.join("Protected");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&secret).unwrap();
        let pol = Policy {
            protected_paths: vec![secret.to_string_lossy().into_owned()],
            protected_extensions: vec![],
            protect_dirty_git_repos: true,
            min_age_days: None,
            load_error: None,
        }
        .sanitize()
        .unwrap();
        let env = Env::from_process();
        let allowed_clear = HashSet::from([r"c:\temp\verified-cache".to_string()]);
        let sample_app = App {
            id: "vpn-1".into(),
            name: "Real VPN".into(),
            publisher: "Corp".into(),
            version: "1.0".into(),
            size: 1000,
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

        assert!(validate_plan_item_execution(
            &PlanAction::ClearContents {
                path: base.to_string_lossy().into_owned()
            },
            None,
            &allowed_clear,
            &[],
            &pol,
            &env,
        )
        .is_err());
        assert!(validate_plan_item_execution(
            &PlanAction::Recycle {
                path: secret.to_string_lossy().into_owned()
            },
            None,
            &allowed_clear,
            &[],
            &pol,
            &env,
        )
        .is_err());
        assert!(validate_plan_item_execution(
            &PlanAction::Recycle {
                path: r"C:\Windows\System32".into()
            },
            None,
            &allowed_clear,
            &[],
            &pol,
            &env,
        )
        .is_err());
        assert!(validate_plan_item_execution(
            &PlanAction::CompressLzx {
                path: secret.to_string_lossy().into_owned()
            },
            None,
            &allowed_clear,
            &[],
            &pol,
            &env,
        )
        .is_err());
        // Tampered Uninstall where app_name disagrees or is empty must fail,
        // while Unicode case-equivalent app_name must pass.
        let uni_app = App {
            id: "vpn-uni".into(),
            name: "Caf\u{00E9} VPN".into(),
            ..sample_app.clone()
        };
        assert!(validate_plan_item_execution(
            &PlanAction::Uninstall {
                app_id: "vpn-1".into(),
                app_name: "Harmless Game".into(),
            },
            None,
            &allowed_clear,
            std::slice::from_ref(&sample_app),
            &pol,
            &env,
        )
        .is_err());
        assert!(validate_plan_item_execution(
            &PlanAction::Uninstall {
                app_id: "vpn-1".into(),
                app_name: String::new(),
            },
            None,
            &allowed_clear,
            std::slice::from_ref(&sample_app),
            &pol,
            &env,
        )
        .is_err());
        assert!(validate_plan_item_execution(
            &PlanAction::Uninstall {
                app_id: "vpn-uni".into(),
                app_name: "CAF\u{00C9} VPN".into(),
            },
            None,
            &allowed_clear,
            std::slice::from_ref(&uni_app),
            &pol,
            &env,
        )
        .is_ok());

        // Plan execution must also reject scan_truncated dirs (`is_git_repo=false`) under protect_dirty_git_repos.
        let trunc_dir = base.join("TruncExecDir");
        std::fs::create_dir_all(&trunc_dir).unwrap();
        for i in 0..2060 {
            std::fs::create_dir(trunc_dir.join(format!("d_{i:04}"))).unwrap();
        }
        let err = validate_plan_item_execution(
            &PlanAction::Recycle {
                path: trunc_dir.to_string_lossy().into_owned(),
            },
            None,
            &allowed_clear,
            &[],
            &pol,
            &env,
        )
        .unwrap_err();
        assert!(err.contains("verify subfolders manually"), "{err}");

        // Direct desktop Action::Recycle must honor policy.protect_dirty_git_repos.
        let dirty_repo = base.join("DirtyRepo");
        std::fs::create_dir_all(dirty_repo.join(".git")).unwrap();
        std::fs::write(dirty_repo.join("unsaved.rs"), "fn main() {}").unwrap();
        let repo_state = AppState::default();
        repo_state
            .allowed_leftovers
            .write()
            .unwrap()
            .insert(norm_key(&dirty_repo.to_string_lossy()));
        let err = validate_action_with_policy(
            &repo_state,
            &Action::Recycle {
                path: dirty_repo.to_string_lossy().into_owned(),
            },
            None,
            &Policy {
                protect_dirty_git_repos: true,
                ..Policy::default()
            },
        )
        .unwrap_err();
        assert!(err.contains("Could not verify Git cleanliness"), "{err}");
        assert!(validate_action_with_policy(
            &repo_state,
            &Action::Recycle {
                path: dirty_repo.to_string_lossy().into_owned(),
            },
            None,
            &Policy {
                protect_dirty_git_repos: false,
                ..Policy::default()
            },
        )
        .is_ok());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn execute_plan_in_dir_runs_clear_contents_without_scan_blocks_concurrency_and_syncs_compress()
    {
        let base = std::env::temp_dir().join(format!("sift-exec-e2e-{}", std::process::id()));
        let plans_dir = base.join("plans");
        let fake_temp = base.join("Temp");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&fake_temp).unwrap();
        let junk = fake_temp.join("cache.tmp");
        std::fs::write(&junk, vec![5u8; 4096]).unwrap();

        let mut env = Env::from_process();
        env.temp = fake_temp.to_string_lossy().into_owned();
        let pol = Policy::default();

        // Stage a plan with verified ClearContents + one Uninstall with spoofed app_name after save.
        let plan = plans::stage_plan_in(
            &plans_dir,
            "E2E Execution Test",
            "Verify execution when state.scan is None",
            None,
            vec![plans::ProposedPlanItem {
                title: "Clear Temp".into(),
                category: "Temp".into(),
                reason: "Verified temp".into(),
                action: PlanAction::ClearContents {
                    path: fake_temp.to_string_lossy().into_owned(),
                },
            }],
            None,
            &[],
            &pol,
            &env,
        )
        .unwrap();

        let state = AppState::default(); // state.scan is None!
        let approved = HashSet::from([plan.items[0].item_id.clone()]);

        // Concurrency guard: while plan_id is held in executing_plans, a second call fails immediately.
        {
            let _held = PlanExecGuard::acquire(&state.executing_plans, &plan.id).unwrap();
            let err = execute_plan_in_dir(
                &plans_dir,
                &plan.id,
                &approved,
                &state,
                &[],
                &pol,
                &env,
                None,
            );
            assert!(err.is_err());
        }

        // Now execute cleanly with state.scan == None!
        let executed = execute_plan_in_dir(
            &plans_dir,
            &plan.id,
            &approved,
            &state,
            &[],
            &pol,
            &env,
            None,
        )
        .unwrap();
        assert_eq!(executed.status, PlanStatus::Completed);
        assert!(!junk.exists());
        let rec = executed.receipt.as_ref().unwrap();
        assert_eq!(rec.approved_count, 1);
        assert_eq!(rec.failed_count, 0);
        assert_eq!(rec.results[0].status, PlanItemStatus::Executed);

        // Re-running a completed plan must fail.
        assert!(execute_plan_in_dir(
            &plans_dir,
            &plan.id,
            &approved,
            &state,
            &[],
            &pol,
            &env,
            None,
        )
        .is_err());

        // apply_compress_to_tree reduces alloc on target and root without altering logical size or file count.
        let state2 = sample_state();
        {
            let mut guard = state2.scan.write().unwrap();
            let data = guard.as_mut().unwrap();
            apply_compress_to_tree(data, r"C:\cache\a.bin", 800);
            assert_eq!(data.result.tree.get(2).alloc, 1200);
            assert_eq!(data.result.tree.get(2).size, 2000);
            assert_eq!(data.result.tree.get(1).alloc, 1200);
            assert_eq!(data.result.tree.get(0).alloc, 1200);
            assert_eq!(data.result.tree.get(0).files, 1);
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_receipt_tells_what_was_done_declined_and_refused() {
        let base = std::env::temp_dir().join(format!("sift-exec-mix-{}", std::process::id()));
        let plans_dir = base.join("plans");
        let _ = std::fs::remove_dir_all(&base);
        let file = |path: &str| {
            let path = base.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, vec![5u8; 4096]).unwrap();
            path
        };
        let junk = file(r"Temp\cache.tmp");
        let declined = file("declined.bin");
        let pinned = file(r"pinned\keep.bin");
        let text = |path: &std::path::Path| path.to_string_lossy().into_owned();
        let mut env = Env::from_process();
        env.temp = text(&base.join("Temp"));
        let action = |action| plans::ProposedPlanItem {
            title: String::new(),
            category: String::new(),
            reason: String::new(),
            action,
        };
        let proposed = || {
            vec![
                action(PlanAction::Recycle {
                    path: text(&declined),
                }),
                action(PlanAction::CompressLzx {
                    path: text(&pinned),
                }),
                action(PlanAction::ClearContents {
                    path: env.temp.clone(),
                }),
            ]
        };
        let pol = Policy::default();
        let stage = || {
            plans::stage_plan_in(
                &plans_dir,
                "Mixed",
                "",
                None,
                proposed(),
                None,
                &[],
                &pol,
                &env,
            )
            .unwrap()
        };
        let state = AppState::default();
        let run = |plan: &CleanupPlan, approved: &[&str], pol: &Policy| {
            let approved = approved.iter().map(|id| id.to_string()).collect();
            execute_plan_in_dir(
                &plans_dir,
                &plan.id,
                &approved,
                &state,
                &[],
                pol,
                &env,
                None,
            )
            .unwrap()
        };

        // Nothing is approved, and an id that is not in the plan changes nothing either.
        let plan = run(&stage(), &["item-9"], &pol);
        assert_eq!(plan.status, PlanStatus::Dismissed);
        let receipt = plan.receipt.unwrap();
        assert_eq!((receipt.approved_count, receipt.declined_count), (0, 3));
        assert!(junk.exists() && declined.exists());

        // The folder was put off limits after the plan was made.
        let plan = stage();
        let stricter = Policy {
            protected_paths: vec![text(&base.join("pinned"))],
            ..Policy::default()
        };
        let plan = run(&plan, &["item-2", "item-3"], &stricter);
        assert_eq!(plan.status, PlanStatus::PartiallyCompleted);
        let receipt = plan.receipt.as_ref().unwrap();
        assert_eq!(
            (
                receipt.approved_count,
                receipt.declined_count,
                receipt.failed_count
            ),
            (2, 1, 1)
        );
        let of = |id: &str| receipt.results.iter().find(|r| r.item_id == id).unwrap();
        assert_eq!(of("item-1").status, PlanItemStatus::Declined);
        assert_eq!(of("item-2").status, PlanItemStatus::Failed);
        assert!(of("item-2").message.contains("user policy"));
        assert_eq!(of("item-3").status, PlanItemStatus::Executed);
        assert_eq!(of("item-3").freed_bytes, receipt.total_freed_bytes);
        assert!(!junk.exists() && base.join("Temp").is_dir());
        assert!(declined.exists() && pinned.exists());
        // The receipt is on disk, and the plan cannot run again.
        let saved = plans::load_plan_in(&plans_dir, &plan.id).unwrap();
        assert_eq!(saved.receipt.unwrap().results.len(), 3);
        let again = HashSet::from(["item-1".to_string()]);
        assert!(
            execute_plan_in_dir(&plans_dir, &plan.id, &again, &state, &[], &pol, &env, None,)
                .is_err()
        );
        assert!(declined.exists());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn enforces_recycle_vs_delete_permanent_boundary() {
        let state = sample_state();
        let pol = Policy::default();
        let env = Env::from_process();
        let allowed_clear = HashSet::new();

        // Fixed local drive C:\ must reject DeletePermanent in both direct actions and plans.
        assert!(validate_action_with_policy(
            &state,
            &Action::DeletePermanent {
                path: r"C:\cache\a.bin".into(),
            },
            None,
            &pol,
        )
        .is_err());
        assert!(validate_plan_item_execution(
            &PlanAction::DeletePermanent {
                path: r"C:\cache\a.bin".into(),
            },
            None,
            &allowed_clear,
            &[],
            &pol,
            &env,
        )
        .is_err());

        // UNC network path must reject Recycle and allow DeletePermanent for non-protected files.
        assert!(validate_action_with_policy(
            &state,
            &Action::Recycle {
                path: r"\\fileserver\share\old.zip".into(),
            },
            None,
            &pol,
        )
        .is_err());
        assert!(validate_plan_item_execution(
            &PlanAction::Recycle {
                path: r"\\fileserver\share\old.zip".into(),
            },
            None,
            &allowed_clear,
            &[],
            &pol,
            &env,
        )
        .is_err());
        assert!(validate_plan_item_execution(
            &PlanAction::DeletePermanent {
                path: r"\\fileserver\share\old.zip".into(),
            },
            None,
            &allowed_clear,
            &[],
            &pol,
            &env,
        )
        .is_ok());

        // Share root and administrative drive shares must always be blocked even for DeletePermanent.
        assert!(validate_plan_item_execution(
            &PlanAction::DeletePermanent {
                path: r"\\fileserver\share".into(),
            },
            None,
            &allowed_clear,
            &[],
            &pol,
            &env,
        )
        .is_err());
        assert!(validate_plan_item_execution(
            &PlanAction::DeletePermanent {
                path: r"\\127.0.0.1\C$\Windows\System32".into(),
            },
            None,
            &allowed_clear,
            &[],
            &pol,
            &env,
        )
        .is_err());

        // Partial DeletePermanent (`ok: true, skipped > 0`) must NOT mark the surviving
        // directory or locked children `FLAG_DELETED` or zero out the remaining bytes.
        let mut scan = state.scan.write().unwrap();
        let data = scan.as_mut().unwrap();
        let partial_out = Outcome {
            ok: true,
            freed: 100,
            skipped: 1,
            message: r"permanently deleted most of C:\cache; 1 item(s) in use were skipped".into(),
        };
        apply_to_tree(data, r"C:\cache", &partial_out, partial_out.skipped == 0);
        assert!(!data.result.tree.get(1).is_deleted());
        assert!(!data.result.tree.get(2).is_deleted());
        assert_eq!(data.result.tree.get(1).alloc, 1900);
        assert_eq!(data.result.tree.get(0).alloc, 1900);
        assert_eq!(data.result.files, 1);
    }
}
