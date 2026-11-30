// Release builds are GUI programs with no console window.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod icons;
mod shell_menu;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use rayon::prelude::*;
use serde::Serialize;
use sift_core::actions::{self, Outcome};
use sift_core::apps::{self, App, Leftover};
use sift_core::breakdown::{self, BreakdownReport};
use sift_core::cache::{self, SnapshotMeta};
use sift_core::diff::{self, DiffReport};
use sift_core::dupes::{self, DuplicateReport};
use sift_core::rules::{self, Action, Env, Suggestion};
use sift_core::search::{self, SearchQuery, SearchReport};
use sift_core::tree::{Tree, FLAG_CLOUD, FLAG_DELETED, FLAG_DENIED, FLAG_LINK};
use sift_core::{drives, elevate, Progress, ScanMethod, ScanOptions, ScanResult};
use tauri::{Emitter, Manager, State};

/// A finished scan plus everything derived from it.
struct ScanData {
    result: ScanResult,
    suggestions: Vec<Suggestion>,
    saved_at: Option<i64>,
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
    progress: Mutex<Option<Arc<Progress>>>,
    dupe_cancel: Mutex<Option<Arc<AtomicBool>>>,
    /// Optional target folder passed via `--scan <PATH>` (for Explorer context menu).
    initial_scan: Mutex<Option<String>>,
    scanning: AtomicBool,
}

fn norm_key(path: &str) -> String {
    let trimmed = path.trim().replace('/', "\\");
    let trimmed = if trimmed.len() > 3 {
        trimmed.trim_end_matches('\\')
    } else {
        trimmed.as_str()
    };
    trimmed.to_ascii_lowercase()
}

struct ScanGuard {
    app: tauri::AppHandle,
    done: Arc<AtomicBool>,
}

impl Drop for ScanGuard {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Relaxed);
        self.app
            .state::<AppState>()
            .scanning
            .store(false, Ordering::SeqCst);
    }
}

#[derive(Serialize, Clone)]
struct ProgressEvent {
    root: String,
    files: u64,
    dirs: u64,
    bytes: u64,
    denied: u64,
    current: String,
    elapsed_ms: u64,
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
    ignored_count: usize,
    reclaim_safe: u64,
    reclaim_review: u64,
    elevated: bool,
    method: ScanMethod,
    cached: bool,
    saved_at: Option<i64>,
}

#[derive(Serialize)]
struct Status {
    version: &'static str,
    elevated: bool,
    scanning: bool,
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

fn summary(data: &ScanData, ignored: &HashSet<String>) -> ScanSummary {
    let r = &data.result;
    let drive = drives::fixed_drives()
        .into_iter()
        .find(|d| r.root.to_ascii_uppercase().starts_with(&d.root[..2]));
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
        total: drive.as_ref().map(|d| d.total).unwrap_or(0),
        free: drive.as_ref().map(|d| d.free).unwrap_or(0),
        suggestions: active,
        ignored_count,
        reclaim_safe: safe,
        reclaim_review: review,
        elevated: elevate::is_elevated(),
        method: r.method,
        cached: data.cached,
        saved_at: data.saved_at,
    }
}

fn load_apps(tree: Option<&Tree>) -> Vec<App> {
    let mut list = apps::installed_apps();
    let signals = sift_core::usage::Signals::collect();
    apps::enrich(&mut list, tree, &signals);
    list
}

#[tauri::command]
fn status(state: State<'_, AppState>) -> Status {
    let scan = state.scan.read().unwrap();
    let ignored = state.ignored.read().unwrap();
    Status {
        version: env!("CARGO_PKG_VERSION"),
        elevated: elevate::is_elevated(),
        scanning: state.scanning.load(Ordering::Relaxed),
        summary: scan.as_ref().map(|d| summary(d, &ignored)),
    }
}

#[tauri::command]
fn list_drives() -> Vec<drives::Drive> {
    drives::fixed_drives()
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
) -> Result<(), String> {
    if state.scanning.swap(true, Ordering::SeqCst) {
        return Err("a scan is already running".into());
    }
    if let Some(c) = state.dupe_cancel.lock().unwrap().as_ref() {
        c.store(true, Ordering::Relaxed);
    }
    let progress = Arc::new(Progress::default());
    *state.progress.lock().unwrap() = Some(progress.clone());
    let done = Arc::new(AtomicBool::new(false));

    {
        let app = app.clone();
        let progress = progress.clone();
        let done = done.clone();
        let root = root.clone();
        std::thread::spawn(move || {
            let start = Instant::now();
            while !done.load(Ordering::Relaxed) {
                let ev = ProgressEvent {
                    root: root.clone(),
                    files: progress.files.load(Ordering::Relaxed),
                    dirs: progress.dirs.load(Ordering::Relaxed),
                    bytes: progress.bytes.load(Ordering::Relaxed),
                    denied: progress.denied.load(Ordering::Relaxed),
                    current: progress
                        .current
                        .lock()
                        .map(|c| c.clone())
                        .unwrap_or_default(),
                    elapsed_ms: start.elapsed().as_millis() as u64,
                };
                let _ = app.emit("scan-progress", ev);
                std::thread::sleep(Duration::from_millis(100));
            }
        });
    }

    std::thread::spawn(move || {
        let guard = ScanGuard {
            app: app.clone(),
            done: done.clone(),
        };
        let result = sift_core::scan(&root, &ScanOptions::default(), &progress);
        done.store(true, Ordering::Relaxed);
        let _ = app.emit(
            "scan-phase",
            "Reading installed apps and building suggestions",
        );
        let apps = load_apps(Some(&result.tree));
        let (bin, _) = actions::recycle_bin_size();
        let suggestions = rules::suggest(Some(&result.tree), &apps, bin, &Env::from_process());
        let saved_at = if !result.cancelled && result.files > 0 {
            let _ = app.emit("scan-phase", "Saving scan cache for instant reopen");
            cache::save_latest(&result).ok()
        } else {
            None
        };
        let data = ScanData {
            result,
            suggestions,
            saved_at,
            cached: false,
        };
        let state = app.state::<AppState>();
        let sum = {
            let ignored = state.ignored.read().unwrap();
            summary(&data, &ignored)
        };
        *state.apps.write().unwrap() = apps;
        *state.scan.write().unwrap() = Some(data);
        drop(guard);
        let _ = app.emit("scan-done", sum);
    });
    Ok(())
}

#[tauri::command]
fn cancel_scan(state: State<'_, AppState>) {
    if let Some(p) = state.progress.lock().unwrap().as_ref() {
        p.cancel();
    }
}

#[tauri::command]
fn children(
    state: State<'_, AppState>,
    id: Option<u32>,
    limit: Option<usize>,
    query: Option<String>,
    sort_key: Option<String>,
    sort_dir: Option<String>,
) -> Result<Listing, String> {
    let scan = state.scan.read().unwrap();
    let data = scan.as_ref().ok_or("no scan yet")?;
    let tree = &data.result.tree;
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

    matched.sort_unstable_by(|&a, &b| {
        let (na, nb) = (tree.get(a), tree.get(b));
        let ord = match key {
            "name" => na
                .name
                .to_ascii_lowercase()
                .cmp(&nb.name.to_ascii_lowercase()),
            "files" => na.files.cmp(&nb.files),
            "modified" => na.modified.cmp(&nb.modified),
            _ => na.alloc.cmp(&nb.alloc),
        };
        let ord = if asc { ord } else { ord.reverse() };
        ord.then_with(|| nb.alloc.cmp(&na.alloc))
    });

    let more = matched.len().saturating_sub(limit);
    let items = matched
        .into_iter()
        .take(limit)
        .map(|i| item(tree, i))
        .collect();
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
fn find_path(state: State<'_, AppState>, path: String) -> Option<u32> {
    let scan = state.scan.read().unwrap();
    let tree = &scan.as_ref()?.result.tree;
    let idx = tree.find(&path)?;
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
        let scan = state.scan.read().unwrap();
        let data = scan.as_ref().ok_or("no scan yet")?;
        let tree = &data.result.tree;
        let limit = limit.unwrap_or(500);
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
            let cmp = |a: &u32, b: &u32| {
                let (na, nb) = (tree.get(*a), tree.get(*b));
                let ord = match key {
                    "name" => na
                        .name
                        .to_ascii_lowercase()
                        .cmp(&nb.name.to_ascii_lowercase()),
                    "modified" => na.modified.cmp(&nb.modified),
                    _ => na.alloc.cmp(&nb.alloc),
                };
                let ord = if asc { ord } else { ord.reverse() };
                ord.then_with(|| nb.alloc.cmp(&na.alloc))
            };
            if idx.len() > limit && limit > 0 {
                idx.select_nth_unstable_by(limit, cmp);
                idx.truncate(limit);
            }
            idx.sort_unstable_by(cmp);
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
        let cmp = |a: &(u32, String), b: &(u32, String)| {
            let (na, nb) = (tree.get(a.0), tree.get(b.0));
            let ord = match key {
                "name" => na
                    .name
                    .to_ascii_lowercase()
                    .cmp(&nb.name.to_ascii_lowercase()),
                "path" => a.1.to_ascii_lowercase().cmp(&b.1.to_ascii_lowercase()),
                "modified" => na.modified.cmp(&nb.modified),
                _ => na.alloc.cmp(&nb.alloc),
            };
            let ord = if asc { ord } else { ord.reverse() };
            ord.then_with(|| nb.alloc.cmp(&na.alloc))
        };
        if rows.len() > limit && limit > 0 {
            rows.select_nth_unstable_by(limit, cmp);
            rows.truncate(limit);
        }
        rows.sort_unstable_by(cmp);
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
fn suggestions(state: State<'_, AppState>) -> SuggestionsPayload {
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
        if item.can_recycle {
            allowed.insert(norm_key(&item.path));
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
            let scan = state.scan.read().unwrap();
            let data = scan.as_ref().ok_or("no scan yet")?;
            dupes::collect_candidates(&data.result.tree, min_bytes, &Env::from_process())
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
    let tree = &mut data.result.tree;
    let Some(idx) = tree.find(path) else { return };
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
    data.result.files = data.result.files.saturating_sub(removed_files as u64);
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

fn validate_action(state: &AppState, action: &Action, id: Option<&str>) -> Result<(), String> {
    match action {
        Action::ClearContents { path } => {
            let sug_id = id.ok_or("clear_contents requires an active suggestion")?;
            let key = norm_key(path);
            let scan = state.scan.read().unwrap();
            let data = scan.as_ref().ok_or("no scan yet")?;
            let allowed = data.suggestions.iter().any(|s| {
                s.id == sug_id
                    && matches!(&s.action, Action::ClearContents { path: p } if norm_key(p) == key)
            });
            if !allowed {
                return Err("clear_contents is only allowed for active scan suggestions".into());
            }
            Ok(())
        }
        Action::Recycle { path } => {
            let key = norm_key(path);
            let in_scan = {
                let scan = state.scan.read().unwrap();
                scan.as_ref().is_some_and(|data| {
                    data.result.tree.find(path).is_some_and(|idx| idx != 0)
                        || data.suggestions.iter().any(|s| {
                            matches!(&s.action, Action::Recycle { path: p } if norm_key(p) == key)
                        })
                })
            };
            let in_leftovers = state.allowed_leftovers.read().unwrap().contains(&key);
            if !in_scan && !in_leftovers {
                return Err("path is not a recognized scan target or app leftover".into());
            }
            Ok(())
        }
        Action::EmptyRecycleBin | Action::Reveal { .. } | Action::Uninstall { .. } => Ok(()),
        Action::None => Err("nothing to do for this item".into()),
    }
}

fn persist_cache_async(handle: &tauri::AppHandle) {
    let h = handle.clone();
    std::thread::spawn(move || {
        let state = h.state::<AppState>();
        if state.scanning.load(Ordering::Relaxed) {
            return;
        }
        let scan = state.scan.read().unwrap();
        if let Some(data) = scan.as_ref() {
            if !data.result.cancelled && !data.result.tree.nodes.is_empty() {
                let _ = cache::update_latest_in_place(&data.result);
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
    {
        let mut scan = state.scan.write().unwrap();
        if let Some(data) = scan.as_mut() {
            data.suggestions =
                rules::suggest(Some(&data.result.tree), &fresh, bin, &Env::from_process());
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
        let mut mutated_tree = false;
        {
            let mut scan = state.scan.write().unwrap();
            if let Some(data) = scan.as_mut() {
                match &action {
                    Action::Recycle { path } => {
                        apply_to_tree(data, path, &outcome, true);
                        mutated_tree = true;
                    }
                    Action::ClearContents { path } => {
                        apply_to_tree(data, path, &outcome, false);
                        mutated_tree = true;
                    }
                    _ => {}
                }
                data.suggestions =
                    rules::suggest(Some(&data.result.tree), &apps, bin, &Env::from_process());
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
async fn search_scan(app: tauri::AppHandle, query: SearchQuery) -> Result<SearchReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let scan = state.scan.read().unwrap();
        let data = scan.as_ref().ok_or("no scan yet")?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Ok(search::search_tree(&data.result.tree, &query, now))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn category_breakdown(app: tauri::AppHandle) -> Result<BreakdownReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let scan = state.scan.read().unwrap();
        let data = scan.as_ref().ok_or("no scan yet")?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Ok(breakdown::compute(&data.result.tree, now))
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
        let scan = state.scan.read().unwrap();
        let data = scan.as_ref().ok_or("no active scan to compare against")?;
        if !sift_core::scan::normalize_root(&before_res.root)
            .eq_ignore_ascii_case(&sift_core::scan::normalize_root(&data.result.root))
        {
            return Err(format!(
                "cannot compare snapshots from different roots ({} vs {})",
                before_res.root, data.result.root
            ));
        }
        let after_ts = data.saved_at.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        });
        let min_bytes = min_mb.unwrap_or(5).saturating_mul(1024 * 1024);
        Ok(diff::diff_trees(
            &data.result.root,
            &before_res.tree,
            before_ts,
            &data.result.tree,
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
            .set_title("Export disk-sift report")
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
                let scan = state.scan.read().unwrap();
                let data = scan.as_ref().ok_or("no scan yet")?;
                let tree = &data.result.tree;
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
                let scan = state.scan.read().unwrap();
                let data = scan.as_ref().ok_or("no scan yet")?;
                let tree = &data.result.tree;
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

fn parse_initial_scan_arg() -> Option<String> {
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        if a == "--scan" {
            let target = args.next()?;
            return sift_core::scan::validate_local_scan_root(&target).ok();
        }
    }
    None
}

fn main() {
    if (std::env::args().any(|a| a == "--elevated") || elevate::is_elevated())
        && elevate::enable_backup_privilege()
    {
        sift_core::ntdir::set_backup_intent(true);
    }
    let initial_scan = parse_initial_scan_arg();
    let skip_cache_autoload = initial_scan.is_some();
    let state = AppState {
        ignored: RwLock::new(cache::load_ignored()),
        initial_scan: Mutex::new(initial_scan),
        ..Default::default()
    };
    tauri::Builder::default()
        .manage(state)
        .setup(move |app| {
            if let Some(w) = app.get_webview_window("main") {
                paint_caption(&w, false);
            }
            if !skip_cache_autoload {
                // Restore the previous scan snapshot asynchronously so startup stays instant.
                let handle = app.handle().clone();
                std::thread::spawn(move || {
                    if let Some((result, saved_at)) = cache::load_latest() {
                        let apps = load_apps(Some(&result.tree));
                        let (bin, _) = actions::recycle_bin_size();
                        let suggestions =
                            rules::suggest(Some(&result.tree), &apps, bin, &Env::from_process());
                        let data = ScanData {
                            result,
                            suggestions,
                            saved_at: Some(saved_at),
                            cached: true,
                        };
                        let state = handle.state::<AppState>();
                        // Don't overwrite if the user already started a fresh scan.
                        if state.scanning.load(Ordering::Relaxed)
                            || state.scan.read().unwrap().is_some()
                        {
                            return;
                        }
                        let sum = {
                            let ignored = state.ignored.read().unwrap();
                            summary(&data, &ignored)
                        };
                        *state.apps.write().unwrap() = apps;
                        *state.scan.write().unwrap() = Some(data);
                        let _ = handle.emit("cache-loaded", sum);
                    }
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            status,
            take_initial_scan,
            list_drives,
            pick_folder,
            start_scan,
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
        .expect("disk-sift failed to start");
}

#[cfg(test)]
mod tests {
    use super::*;
    use sift_core::rules::Risk;
    use sift_core::tree::{Node, FLAG_DIR, NO_PARENT};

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
            result: ScanResult {
                root: r"C:\".into(),
                tree,
                files: 1,
                dirs: 2,
                denied: 0,
                elapsed_ms: 1,
                threads: 1,
                cancelled: false,
                method: ScanMethod::Walk,
            },
            suggestions: vec![suggestion],
            saved_at: None,
            cached: false,
        });
        state
    }

    #[test]
    fn validate_action_blocks_arbitrary_clear_contents_and_recycle() {
        let state = sample_state();
        assert!(validate_action(
            &state,
            &Action::ClearContents {
                path: r"C:\cache".into()
            },
            Some(r"known:C:\cache")
        )
        .is_ok());
        assert!(validate_action(
            &state,
            &Action::ClearContents {
                path: r"C:\Users\me\Documents".into()
            },
            Some(r"known:C:\cache")
        )
        .is_err());
        assert!(validate_action(
            &state,
            &Action::ClearContents {
                path: r"C:\cache".into()
            },
            None
        )
        .is_err());
        assert!(validate_action(
            &state,
            &Action::Recycle {
                path: r"C:\cache\a.bin".into()
            },
            None
        )
        .is_ok());
        assert!(validate_action(
            &state,
            &Action::Recycle {
                path: r"C:\".into()
            },
            None
        )
        .is_err());
        assert!(validate_action(
            &state,
            &Action::Recycle {
                path: r"C:\not-in-scan.txt".into()
            },
            None
        )
        .is_err());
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
}
