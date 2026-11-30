//! Read-only Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio.
//!
//! Exposes disk inspection, search, category breakdown, snapshot diffs,
//! duplicate detection, and app inventory tools. No destructive tools are
//! ever registered or executed by this server.

use std::io::{self, BufRead, BufReader, Write};
use std::sync::atomic::AtomicBool;

use serde_json::{json, Value};

use crate::apps::{self, App};
use crate::breakdown;
use crate::cache;
use crate::diff;
use crate::drives;
use crate::dupes;
use crate::rules::{self, Env};
use crate::scan::{self, Progress, ScanOptions, ScanResult};
use crate::search::{self, SearchKind, SearchQuery};
use crate::usage;

const MAX_LINE_BYTES: usize = 1024 * 1024;
const PROTOCOL_VERSION: &str = "2024-11-05";

pub struct Session {
    scan: Option<(ScanResult, i64)>,
    apps: Option<Vec<App>>,
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

impl Session {
    pub fn new() -> Self {
        Self {
            scan: None,
            apps: None,
        }
    }

    fn ensure_scan(&mut self, root: Option<&str>) -> Result<(&ScanResult, i64), String> {
        if let Some(r) = root {
            let norm = scan::normalize_root(r);
            let same = self
                .scan
                .as_ref()
                .is_some_and(|(s, _)| s.root.eq_ignore_ascii_case(&norm));
            if !same {
                if let Some(loaded) = cache::load_for_root(&norm) {
                    self.scan = Some(loaded);
                    self.apps = None;
                } else {
                    return Err(format!(
                        "no cached scan found for {norm}; call scan_path first"
                    ));
                }
            }
        } else if self.scan.is_none() {
            if let Some(loaded) = cache::load_latest() {
                self.scan = Some(loaded);
            } else {
                return Err("no cached scan available; call scan_path first".into());
            }
        }
        let (res, saved_at) = self.scan.as_ref().ok_or("no scan loaded")?;
        Ok((res, *saved_at))
    }

    fn ensure_apps(&mut self) -> &[App] {
        if self.apps.is_none() {
            let mut list = apps::installed_apps();
            let signals = usage::Signals::collect();
            let tree = self.scan.as_ref().map(|(s, _)| &s.tree);
            apps::enrich(&mut list, tree, &signals);
            self.apps = Some(list);
        }
        self.apps.as_deref().unwrap_or(&[])
    }
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn read_only_annotations() -> Value {
    json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    })
}

pub fn tool_definitions() -> Value {
    let ann = read_only_annotations();
    json!([
        {
            "name": "list_drives",
            "description": "List fixed local Windows drives with capacity, free space, label, and filesystem.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": ann
        },
        {
            "name": "scan_status",
            "description": "Return the currently loaded or latest cached scan summary and saved snapshot history.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "root": { "type": "string", "description": "Optional drive or folder root to filter snapshot history." }
                },
                "additionalProperties": false
            },
            "annotations": ann
        },
        {
            "name": "scan_path",
            "description": "Read-only scan of a local drive or folder. Reuses the cached snapshot when use_cache is true and a cache exists.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "root": { "type": "string", "description": "Local drive or folder path (for example C:\\ or C:\\Users\\name\\Downloads)." },
                    "use_cache": { "type": "boolean", "description": "Reuse cached snapshot if available (default true)." },
                    "save_cache": { "type": "boolean", "description": "Persist a fresh scan to the local snapshot cache (default false)." }
                },
                "required": ["root"],
                "additionalProperties": false
            },
            "annotations": ann
        },
        {
            "name": "list_folder",
            "description": "List immediate children of a folder in the scanned tree, sorted and optionally filtered.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Folder path inside the scanned tree. Defaults to the scan root." },
                    "query": { "type": "string", "description": "Case-insensitive substring filter on child names." },
                    "sort_key": { "type": "string", "enum": ["allocated", "name", "files", "modified"] },
                    "sort_dir": { "type": "string", "enum": ["desc", "asc"] },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
                },
                "additionalProperties": false
            },
            "annotations": ann
        },
        {
            "name": "search_files",
            "description": "Instant drive-wide search across the scanned tree by substring/glob, extension, category, minimum size, or age.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Substring or glob pattern (supports * and ?)." },
                    "ext": { "type": "string", "description": "File extension without leading dot (for example vhdx, iso, log)." },
                    "category": { "type": "string", "enum": ["videos", "vm_images", "models_data", "games_assets", "archives", "media_audio", "code_docs", "other"] },
                    "min_mb": { "type": "number", "minimum": 0 },
                    "min_age_days": { "type": "integer", "minimum": 0 },
                    "kind": { "type": "string", "enum": ["all", "files", "dirs"] },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
                },
                "additionalProperties": false
            },
            "annotations": ann
        },
        {
            "name": "file_breakdown",
            "description": "Return a category breakdown of allocated bytes and stale large-file totals for the scanned tree.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "root": { "type": "string" }
                },
                "additionalProperties": false
            },
            "annotations": ann
        },
        {
            "name": "get_suggestions",
            "description": "Return ranked read-only cleanup suggestions (safe, review, info) for the scanned drive and installed apps.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "risk": { "type": "string", "enum": ["all", "safe", "review", "info"] },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                },
                "additionalProperties": false
            },
            "annotations": ann
        },
        {
            "name": "find_duplicates",
            "description": "Find exact duplicate files by size plus 2-stage SHA-256 hashing without hydrating cloud placeholders.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "min_mb": { "type": "integer", "minimum": 1, "maximum": 10000 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                },
                "additionalProperties": false
            },
            "annotations": ann
        },
        {
            "name": "list_apps",
            "description": "List installed desktop, Microsoft Store, and game library apps with measured sizes and last-used signals.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "kind": { "type": "string", "enum": ["all", "desktop", "store", "games"] },
                    "sort": { "type": "string", "enum": ["size", "unused", "name"] },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
                },
                "additionalProperties": false
            },
            "annotations": ann
        },
        {
            "name": "app_leftovers",
            "description": "Inspect associated AppData, ProgramData, and profile folders for an installed app (read-only).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "app_name": { "type": "string", "description": "App display name or partial match." }
                },
                "required": ["app_name"],
                "additionalProperties": false
            },
            "annotations": ann
        },
        {
            "name": "diff_snapshots",
            "description": "Compare two saved scan snapshots (or a saved snapshot against the current scan) to see which folders grew or shrank.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "from_id": { "type": "string", "description": "Earlier snapshot id from scan_status. Defaults to the previous snapshot for the current root." },
                    "to_id": { "type": "string", "description": "Optional later snapshot id. Defaults to the currently loaded/latest scan." },
                    "min_mb": { "type": "number", "minimum": 0 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                },
                "additionalProperties": false
            },
            "annotations": ann
        }
    ])
}

fn ok_tool(payload: Value) -> Value {
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into());
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false
    })
}

fn err_tool(msg: impl Into<String>) -> Value {
    json!({
        "content": [{ "type": "text", "text": msg.into() }],
        "isError": true
    })
}

fn call_tool(session: &mut Session, name: &str, args: &Value) -> Value {
    match name {
        "list_drives" => ok_tool(json!({ "drives": drives::fixed_drives() })),
        "scan_status" => {
            let root = args.get("root").and_then(|v| v.as_str());
            if session.scan.is_none() {
                session.scan = cache::load_latest();
            }
            let current = session.scan.as_ref().map(|(s, saved_at)| {
                json!({
                    "root": s.root,
                    "saved_at": saved_at,
                    "files": s.files,
                    "dirs": s.dirs,
                    "allocated": s.tree.nodes.first().map(|n| n.alloc).unwrap_or(0),
                    "method": s.method,
                    "elapsed_ms": s.elapsed_ms,
                    "denied": s.denied,
                })
            });
            let snapshots = cache::list_snapshots(root);
            ok_tool(json!({ "current": current, "snapshots": snapshots }))
        }
        "scan_path" => {
            let Some(raw_root) = args.get("root").and_then(|v| v.as_str()) else {
                return err_tool("missing required parameter: root");
            };
            let norm = match scan::validate_local_scan_root(raw_root) {
                Ok(n) => n,
                Err(e) => return err_tool(e),
            };
            let use_cache = args
                .get("use_cache")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let save_cache = args
                .get("save_cache")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if use_cache {
                if let Some((cached, saved_at)) = cache::load_for_root(&norm) {
                    let out = json!({
                        "root": cached.root,
                        "cached": true,
                        "saved_at": saved_at,
                        "files": cached.files,
                        "dirs": cached.dirs,
                        "allocated": cached.tree.nodes.first().map(|n| n.alloc).unwrap_or(0),
                        "method": cached.method,
                    });
                    session.scan = Some((cached, saved_at));
                    session.apps = None;
                    return ok_tool(out);
                }
            }
            let progress = Progress::default();
            let result = scan::scan(&norm, &ScanOptions::default(), &progress);
            if result.files == 0 && result.dirs == 0 {
                return err_tool(format!(
                    "could not scan {} - check the path exists and is a folder",
                    result.root
                ));
            }
            let saved_at = if save_cache && !result.cancelled && result.files > 0 {
                cache::save_latest(&result).unwrap_or_else(|_| now_unix())
            } else {
                now_unix()
            };
            let out = json!({
                "root": result.root,
                "cached": false,
                "saved_at": saved_at,
                "files": result.files,
                "dirs": result.dirs,
                "allocated": result.tree.nodes.first().map(|n| n.alloc).unwrap_or(0),
                "method": result.method,
                "elapsed_ms": result.elapsed_ms,
                "denied": result.denied,
            });
            session.scan = Some((result, saved_at));
            session.apps = None;
            ok_tool(out)
        }
        "list_folder" => {
            let (scan_res, _) = match session.ensure_scan(None) {
                Ok(v) => v,
                Err(e) => return err_tool(e),
            };
            let tree = &scan_res.tree;
            let idx = match args.get("path").and_then(|v| v.as_str()) {
                Some(p) if !p.trim().is_empty() => match tree.find(p) {
                    Some(i) => i,
                    None => return err_tool(format!("path not found in current scan: {p}")),
                },
                _ => 0,
            };
            let q = args
                .get("query")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let key = args
                .get("sort_key")
                .and_then(|v| v.as_str())
                .unwrap_or("allocated");
            let asc = args.get("sort_dir").and_then(|v| v.as_str()) == Some("asc");
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(100)
                .clamp(1, 500) as usize;

            let mut children: Vec<u32> = tree
                .child_indices(idx)
                .filter(|&i| {
                    let n = tree.get(i);
                    !n.is_deleted() && (q.is_empty() || n.name.to_ascii_lowercase().contains(&q))
                })
                .collect();
            children.sort_unstable_by(|&a, &b| {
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
                if asc {
                    ord
                } else {
                    ord.reverse()
                }
            });
            let total = children.len();
            let items: Vec<Value> = children
                .into_iter()
                .take(limit)
                .map(|i| {
                    let n = tree.get(i);
                    json!({
                        "name": &*n.name,
                        "path": tree.path(i),
                        "allocated": n.alloc,
                        "files": n.files,
                        "is_dir": n.is_dir(),
                        "modified": crate::ntdir::filetime_to_unix(n.modified),
                    })
                })
                .collect();
            ok_tool(json!({
                "path": tree.path(idx),
                "allocated": tree.get(idx).alloc,
                "total_matching": total,
                "items": items
            }))
        }
        "search_files" => {
            let (scan_res, _) = match session.ensure_scan(None) {
                Ok(v) => v,
                Err(e) => return err_tool(e),
            };
            let min_bytes = args
                .get("min_mb")
                .and_then(|v| v.as_f64())
                .map(|mb| (mb.max(0.0) * 1024.0 * 1024.0) as u64);
            let kind = match args.get("kind").and_then(|v| v.as_str()) {
                Some("files") => SearchKind::Files,
                Some("dirs") => SearchKind::Dirs,
                _ => SearchKind::All,
            };
            let query = SearchQuery {
                query: args
                    .get("query")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                ext: args
                    .get("ext")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                category: args
                    .get("category")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                min_bytes,
                min_age_days: args.get("min_age_days").and_then(|v| v.as_i64()),
                kind,
                limit: args
                    .get("limit")
                    .and_then(|v| v.as_u64())
                    .map(|l| l.clamp(1, 500) as usize),
            };
            let report = search::search_tree(&scan_res.tree, &query, now_unix());
            ok_tool(serde_json::to_value(report).unwrap_or(json!({})))
        }
        "file_breakdown" => {
            let root = args.get("root").and_then(|v| v.as_str());
            let (scan_res, _) = match session.ensure_scan(root) {
                Ok(v) => v,
                Err(e) => return err_tool(e),
            };
            let rep = breakdown::compute(&scan_res.tree, now_unix());
            ok_tool(serde_json::to_value(rep).unwrap_or(json!({})))
        }
        "get_suggestions" => {
            if session.scan.is_none() {
                session.scan = cache::load_latest();
            }
            let apps = session.ensure_apps().to_vec();
            let tree = session.scan.as_ref().map(|(s, _)| &s.tree);
            let (bin, _) = crate::actions::recycle_bin_size();
            let ignored = cache::load_ignored();
            let risk_filter = args.get("risk").and_then(|v| v.as_str()).unwrap_or("all");
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(100)
                .clamp(1, 200) as usize;
            let mut items = rules::suggest(tree, &apps, bin, &Env::from_process());
            items.retain(|s| !ignored.contains(&s.id));
            if risk_filter != "all" {
                items.retain(|s| {
                    matches!(
                        (risk_filter, s.risk),
                        ("safe", rules::Risk::Safe)
                            | ("review", rules::Risk::Review)
                            | ("info", rules::Risk::Info)
                    )
                });
            }
            items.truncate(limit);
            ok_tool(json!({ "count": items.len(), "suggestions": items }))
        }
        "find_duplicates" => {
            let (scan_res, _) = match session.ensure_scan(None) {
                Ok(v) => v,
                Err(e) => return err_tool(e),
            };
            let min_mb = args
                .get("min_mb")
                .and_then(|v| v.as_u64())
                .unwrap_or(25)
                .max(1);
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(50)
                .clamp(1, 200) as usize;
            let cancel = AtomicBool::new(false);
            let mut report = dupes::find_duplicates(
                &scan_res.tree,
                min_mb.saturating_mul(1024 * 1024),
                &Env::from_process(),
                &cancel,
            );
            report.groups.truncate(limit);
            ok_tool(serde_json::to_value(report).unwrap_or(json!({})))
        }
        "list_apps" => {
            if session.scan.is_none() {
                session.scan = cache::load_latest();
            }
            let q = args
                .get("query")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let kind = args.get("kind").and_then(|v| v.as_str()).unwrap_or("all");
            let sort = args.get("sort").and_then(|v| v.as_str()).unwrap_or("size");
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(100)
                .clamp(1, 500) as usize;

            let mut list: Vec<App> = session
                .ensure_apps()
                .iter()
                .filter(|a| {
                    match kind {
                        "desktop" if a.store || a.is_game => return false,
                        "store" if !a.store => return false,
                        "games" if !a.is_game => return false,
                        _ => {}
                    }
                    q.is_empty()
                        || a.name.to_ascii_lowercase().contains(&q)
                        || a.publisher.to_ascii_lowercase().contains(&q)
                })
                .cloned()
                .collect();
            match sort {
                "unused" => list.sort_by(|a, b| {
                    a.last_used
                        .unwrap_or(0)
                        .cmp(&b.last_used.unwrap_or(0))
                        .then_with(|| b.size.cmp(&a.size))
                }),
                "name" => list.sort_by_key(|a| a.name.to_lowercase()),
                _ => list.sort_by_key(|a| std::cmp::Reverse(a.size)),
            }
            let total = list.len();
            list.truncate(limit);
            ok_tool(json!({ "total": total, "apps": list }))
        }
        "app_leftovers" => {
            let Some(name_q) = args.get("app_name").and_then(|v| v.as_str()) else {
                return err_tool("missing required parameter: app_name");
            };
            let q_lower = name_q.trim().to_ascii_lowercase();
            if q_lower.is_empty() {
                return err_tool("app_name must not be empty");
            }
            if session.scan.is_none() {
                session.scan = cache::load_latest();
            }
            let apps_slice = session.ensure_apps();
            let matched = apps_slice
                .iter()
                .find(|a| a.name.to_ascii_lowercase() == q_lower)
                .or_else(|| {
                    apps_slice
                        .iter()
                        .find(|a| a.name.to_ascii_lowercase().contains(&q_lower))
                })
                .cloned();
            let tree = session.scan.as_ref().map(|(s, _)| &s.tree);
            let (app_name, loc, pfn) = match matched {
                Some(a) => (a.name, a.install_location, a.package_full_name),
                None => (name_q.trim().to_string(), None, None),
            };
            let leftovers =
                apps::find_leftovers(&app_name, loc.as_deref(), pfn.as_deref(), tree, false);
            ok_tool(json!({ "app": app_name, "leftovers": leftovers }))
        }
        "diff_snapshots" => {
            let min_bytes = (args
                .get("min_mb")
                .and_then(|v| v.as_f64())
                .unwrap_or(10.0)
                .max(0.0)
                * 1024.0
                * 1024.0) as u64;
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(50)
                .clamp(1, 200) as usize;

            let loaded_to = if let Some(to_id) = args.get("to_id").and_then(|v| v.as_str()) {
                match cache::load_snapshot(to_id) {
                    Some(v) => Some(v),
                    None => return err_tool(format!("snapshot not found: {to_id}")),
                }
            } else {
                if let Err(e) = session.ensure_scan(None) {
                    return err_tool(e);
                }
                None
            };
            let (after_res, after_ts) = match &loaded_to {
                Some((s, ts)) => (s, *ts),
                None => match session.scan.as_ref() {
                    Some((s, ts)) => (s, *ts),
                    None => return err_tool("no scan loaded"),
                },
            };

            let (before_res, before_ts) =
                if let Some(from_id) = args.get("from_id").and_then(|v| v.as_str()) {
                    match cache::load_snapshot(from_id) {
                        Some(v) => v,
                        None => return err_tool(format!("snapshot not found: {from_id}")),
                    }
                } else {
                    let hist = cache::list_snapshots(Some(&after_res.root));
                    let Some(prev) = hist.iter().find(|m| m.saved_at < after_ts) else {
                        return err_tool(
                            "need at least two saved snapshots for this root to compute a diff",
                        );
                    };
                    match cache::load_snapshot(&prev.id) {
                        Some(v) => v,
                        None => return err_tool("failed to load previous snapshot"),
                    }
                };

            if !scan::normalize_root(&before_res.root)
                .eq_ignore_ascii_case(&scan::normalize_root(&after_res.root))
            {
                return err_tool(format!(
                    "cannot diff snapshots from different roots ({} vs {})",
                    before_res.root, after_res.root
                ));
            }
            let rep = diff::diff_trees(
                &after_res.root,
                &before_res.tree,
                before_ts,
                &after_res.tree,
                after_ts,
                min_bytes,
                limit,
            );
            ok_tool(serde_json::to_value(rep).unwrap_or(json!({})))
        }
        other => err_tool(format!("unknown tool: {other}")),
    }
}

/// Processes a single JSON-RPC 2.0 request object and returns an optional
/// response (`None` for valid notifications).
pub fn handle_message(session: &mut Session, req: &Value) -> Option<Value> {
    let Some(obj) = req.as_object() else {
        return Some(json!({
            "jsonrpc": "2.0",
            "id": Value::Null,
            "error": { "code": -32600, "message": "Invalid Request: expected JSON object" }
        }));
    };
    let id = obj.get("id").cloned();
    if let Some(ref iv) = id {
        if !(iv.is_string() || iv.is_number() || iv.is_null()) {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": "Invalid Request: invalid id type" }
            }));
        }
    }
    let version_ok = obj.get("jsonrpc").and_then(|v| v.as_str()) == Some("2.0");
    let method = obj.get("method").and_then(|v| v.as_str());

    if !version_ok || method.is_none() {
        return Some(json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "error": { "code": -32600, "message": "Invalid Request" }
        }));
    }
    let method = method.unwrap();

    // Notifications carry no `id` and expect no reply.
    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }
    let id = id.unwrap();

    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {
                    "tools": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "disk-sift",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        })),
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": tool_definitions()
            }
        })),
        "tools/call" => {
            let Some(params) = obj.get("params").and_then(|v| v.as_object()) else {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": "Invalid params: expected object" }
                }));
            };
            let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": "missing tool name" }
                }));
            };
            let empty = json!({});
            let args = match params.get("arguments") {
                None | Some(Value::Null) => &empty,
                Some(v) if v.is_object() => v,
                Some(_) => {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "Invalid params: arguments must be an object" }
                    }));
                }
            };
            let result = call_tool(session, name, args);
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result
            }))
        }
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("method not found: {method}") }
        })),
    }
}

/// Runs the newline-delimited JSON-RPC 2.0 MCP server on stdin/stdout until EOF.
pub fn run_stdio() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    let mut session = Session::new();
    let mut buf = Vec::new();

    loop {
        buf.clear();
        let mut total = 0usize;
        let mut overflow = false;
        loop {
            let avail = reader.fill_buf()?;
            if avail.is_empty() {
                break;
            }
            if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                let take = pos + 1;
                if total + take <= MAX_LINE_BYTES {
                    buf.extend_from_slice(&avail[..take]);
                } else {
                    overflow = true;
                }
                reader.consume(take);
                total += take;
                break;
            } else {
                let len = avail.len();
                if total + len <= MAX_LINE_BYTES {
                    buf.extend_from_slice(avail);
                } else {
                    overflow = true;
                }
                reader.consume(len);
                total += len;
            }
        }
        if total == 0 {
            break;
        }
        if overflow {
            let resp = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": "message exceeds 1 MiB limit" }
            });
            writeln!(writer, "{resp}")?;
            writer.flush()?;
            continue;
        }
        let line = String::from_utf8_lossy(&buf);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": "invalid JSON" }
                });
                writeln!(writer, "{resp}")?;
                writer.flush()?;
                continue;
            }
        };
        if let Some(resp) = handle_message(&mut session, &req) {
            writeln!(writer, "{resp}")?;
            writer.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_only_read_only_tools_and_handles_initialize() {
        let mut session = Session::new();
        let init = handle_message(
            &mut session,
            &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        )
        .unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "disk-sift");

        let list = handle_message(
            &mut session,
            &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        )
        .unwrap();
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 11);
        for t in tools {
            let name = t["name"].as_str().unwrap();
            assert!(!name.contains("delete"));
            assert!(!name.contains("recycle"));
            assert!(!name.contains("clear"));
            assert!(!name.contains("uninstall"));
            assert_eq!(t["annotations"]["readOnlyHint"], true);
            assert_eq!(t["annotations"]["destructiveHint"], false);
        }

        let drives_resp = handle_message(
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "list_drives", "arguments": {} }
            }),
        )
        .unwrap();
        assert_eq!(drives_resp["result"]["isError"], false);

        let unknown = handle_message(
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "recycle", "arguments": {} }
            }),
        )
        .unwrap();
        assert_eq!(unknown["result"]["isError"], true);

        let bad_req = handle_message(&mut session, &json!({"jsonrpc": "2.0", "id": 5})).unwrap();
        assert_eq!(bad_req["error"]["code"], -32600);

        let bad_args = handle_message(
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": { "name": "search_files", "arguments": "bad" }
            }),
        )
        .unwrap();
        assert_eq!(bad_args["error"]["code"], -32602);

        let unc_scan = handle_message(
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": { "name": "scan_path", "arguments": { "root": "//192.0.2.10/share", "use_cache": false } }
            }),
        )
        .unwrap();
        assert_eq!(unc_scan["result"]["isError"], true);

        let empty_left = handle_message(
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": { "name": "app_leftovers", "arguments": { "app_name": "   " } }
            }),
        )
        .unwrap();
        assert_eq!(empty_left["result"]["isError"], true);
    }
}
