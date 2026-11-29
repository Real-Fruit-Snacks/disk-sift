// Release builds are GUI programs with no console window.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod icons;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use rayon::prelude::*;
use serde::Serialize;
use sift_core::actions::{self, Outcome};
use sift_core::apps::{self, App, Leftover};
use sift_core::cache;
use sift_core::dupes::{self, DuplicateReport};
use sift_core::rules::{self, Action, Env, Suggestion};
use sift_core::tree::{Tree, FLAG_CLOUD, FLAG_DENIED, FLAG_LINK};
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
    /// Extracted PNG data URLs cached by `(path, index)` so re-opens are instant.
    icon_cache: RwLock<HashMap<(String, i32), Option<String>>>,
    progress: Mutex<Option<Arc<Progress>>>,
    dupe_cancel: Mutex<Option<Arc<AtomicBool>>>,
    scanning: AtomicBool,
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
        state.scanning.store(false, Ordering::SeqCst);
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
) -> Result<Listing, String> {
    let scan = state.scan.read().unwrap();
    let data = scan.as_ref().ok_or("no scan yet")?;
    let tree = &data.result.tree;
    let id = id.unwrap_or(0);
    if id as usize >= tree.nodes.len() {
        return Err("unknown folder".into());
    }
    let limit = limit.unwrap_or(500);
    let sorted = tree.sorted_children(id);
    let more = sorted.len().saturating_sub(limit);
    let items = sorted
        .into_iter()
        .take(limit)
        .map(|i| item(tree, i))
        .collect();
    let mut crumbs = Vec::new();
    let mut cur = id;
    while cur != sift_core::tree::NO_PARENT {
        crumbs.push((cur, tree.get(cur).name.to_string()));
        cur = tree.get(cur).parent;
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
fn top_files(state: State<'_, AppState>, limit: Option<usize>) -> Result<Vec<FileRow>, String> {
    let scan = state.scan.read().unwrap();
    let data = scan.as_ref().ok_or("no scan yet")?;
    let tree = &data.result.tree;
    Ok(tree
        .top_files(limit.unwrap_or(500))
        .into_iter()
        .filter(|&i| tree.get(i).alloc > 0)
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
        .collect())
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
async fn reload_apps(state: State<'_, AppState>) -> Result<Vec<App>, String> {
    let list = {
        let scan = state.scan.read().unwrap();
        load_apps(scan.as_ref().map(|d| &d.result.tree))
    };
    *state.apps.write().unwrap() = list.clone();
    Ok(list)
}

#[tauri::command]
async fn app_leftovers(
    state: State<'_, AppState>,
    app_id: String,
) -> Result<Vec<Leftover>, String> {
    let app = {
        let apps = state.apps.read().unwrap();
        apps.iter()
            .find(|a| a.id == app_id)
            .cloned()
            .ok_or("app not found")?
    };
    let scan = state.scan.read().unwrap();
    Ok(apps::find_leftovers(
        &app.name,
        app.install_location.as_deref(),
        app.package_full_name.as_deref(),
        scan.as_ref().map(|d| &d.result.tree),
        false,
    ))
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
    *state.dupe_cancel.lock().unwrap() = Some(cancel.clone());
    let min_bytes = min_mb.max(1).saturating_mul(1024 * 1024);
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let scan = state.scan.read().unwrap();
        let data = scan.as_ref().ok_or("no scan yet")?;
        Ok(dupes::find_duplicates(
            &data.result.tree,
            min_bytes,
            &Env::from_process(),
            &cancel,
        ))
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

fn detach(tree: &mut Tree, idx: u32, freed: u64) {
    let mut p = tree.get(idx).parent;
    while p != sift_core::tree::NO_PARENT {
        let n = &mut tree.nodes[p as usize];
        n.alloc = n.alloc.saturating_sub(freed);
        n.size = n.size.saturating_sub(freed);
        p = n.parent;
    }
}

fn apply_to_tree(data: &mut ScanData, path: &str, freed: u64, whole: bool) {
    let tree = &mut data.result.tree;
    let Some(idx) = tree.find(path) else { return };
    detach(tree, idx, freed);
    let n = &mut tree.nodes[idx as usize];
    if whole {
        n.alloc = 0;
        n.size = 0;
        n.child_count = 0;
        n.files = 0;
    } else {
        n.alloc = n.alloc.saturating_sub(freed);
        n.size = n.size.saturating_sub(freed);
        if freed > 0 {
            n.child_count = 0;
        }
    }
}

/// Refreshes the app list and reports any associated folders left behind so
/// the UI can prompt the user (nothing is removed automatically).
fn finish_uninstall(handle: &tauri::AppHandle, removed: &App) {
    let state = handle.state::<AppState>();
    let fresh = {
        let scan = state.scan.read().unwrap();
        load_apps(scan.as_ref().map(|d| &d.result.tree))
    };
    let still_installed = fresh
        .iter()
        .any(|a| a.id == removed.id || a.name.eq_ignore_ascii_case(&removed.name));
    *state.apps.write().unwrap() = fresh;

    let leftovers = {
        let scan = state.scan.read().unwrap();
        apps::find_leftovers(
            &removed.name,
            removed.install_location.as_deref(),
            removed.package_full_name.as_deref(),
            scan.as_ref().map(|d| &d.result.tree),
            !still_installed,
        )
    };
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
    let outcome = match &action {
        Action::Recycle { path } => actions::recycle(path),
        Action::ClearContents { path } => actions::clear_contents(path),
        Action::EmptyRecycleBin => actions::empty_recycle_bin(),
        Action::Reveal { path } => actions::reveal(path),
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
                        finish_uninstall(&h, &app);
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
                            proc.wait();
                            std::thread::sleep(Duration::from_millis(600));
                            finish_uninstall(&h, &app);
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
    if outcome.ok {
        let mut scan = state.scan.write().unwrap();
        if let Some(data) = scan.as_mut() {
            match &action {
                Action::Recycle { path } => apply_to_tree(data, path, outcome.freed, true),
                Action::ClearContents { path } => apply_to_tree(data, path, outcome.freed, false),
                _ => {}
            }
            if let Some(id) = &id {
                if !matches!(action, Action::Uninstall { .. } | Action::Reveal { .. }) {
                    data.suggestions.retain(|s| &s.id != id);
                }
            }
        }
    }
    Ok(outcome)
}

#[tauri::command]
fn reveal(path: String) -> Outcome {
    actions::reveal(&path)
}

#[tauri::command]
fn restart_elevated(app: tauri::AppHandle) -> Result<(), String> {
    elevate::relaunch_elevated("--elevated")?;
    app.exit(0);
    Ok(())
}

/// Dark or light caption bar to match the page theme (brand: #050507 / #EAEEF2).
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
    let color: u32 = if light { 0x00F2_EEEA } else { 0x0007_0505 };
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

fn main() {
    if (std::env::args().any(|a| a == "--elevated") || elevate::is_elevated())
        && elevate::enable_backup_privilege()
    {
        sift_core::ntdir::set_backup_intent(true);
    }
    let state = AppState {
        ignored: RwLock::new(cache::load_ignored()),
        ..Default::default()
    };
    tauri::Builder::default()
        .manage(state)
        .setup(|app| {
            if let Some(w) = app.get_webview_window("main") {
                paint_caption(&w, false);
            }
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
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            status,
            list_drives,
            pick_folder,
            start_scan,
            cancel_scan,
            children,
            find_path,
            top_files,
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
