//! Non-destructive Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio.
//!
//! Exposes disk inspection, forensics, search, category breakdown, snapshot
//! diffs, growth anomaly detection, duplicate detection, NTFS LZX estimation,
//! app/orphan inventory, and two-key staged cleanup plan tools, plus guided
//! prompts and live `sift://` resources.
//!
//! No destructive tool is ever registered or executed by this server. Staging a
//! cleanup plan only writes a validated JSON proposal for explicit human review
//! and approval inside the `disk-sift` desktop application.

use std::io::{self, BufRead, BufReader, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{FileTypeExt, MetadataExt};
use std::sync::atomic::AtomicBool;

use serde_json::{json, Value};

use crate::actions;
use crate::apps::{self, App};
use crate::breakdown;
use crate::cache;
use crate::diff;
use crate::drives;
use crate::dupes;
use crate::forensics;
use crate::optimize;
use crate::plans::{self, PlanStatus, ProposedPlanItem};
use crate::policy::{self, Policy};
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

fn non_destructive_handoff_annotations() -> Value {
    json!({
        "readOnlyHint": false,
        "destructiveHint": false,
        "idempotentHint": false,
        "openWorldHint": false
    })
}

pub fn tool_definitions() -> Value {
    let ro = read_only_annotations();
    let handoff = non_destructive_handoff_annotations();
    json!([
        {
            "name": "list_drives",
            "description": "List Windows drives (fixed local, mapped network, removable, and RAM drives) with kind, capacity, free space, remote UNC target, Recycle Bin support, and filesystem.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": ro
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
            "annotations": ro
        },
        {
            "name": "scan_path",
            "description": "Read-only scan of a mounted Windows drive or folder (local fixed, mapped network such as U:\\ or Z:\\, or removable). Reuses the cached snapshot when use_cache is true and a cache exists.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "root": { "type": "string", "description": "Mounted drive or folder path (for example C:\\, U:\\, or Z:\\Projects)." },
                    "use_cache": { "type": "boolean", "description": "Reuse cached snapshot if available (default true)." },
                    "save_cache": { "type": "boolean", "description": "Persist a fresh scan to the local snapshot cache (default false)." }
                },
                "required": ["root"],
                "additionalProperties": false
            },
            "annotations": ro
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
            "annotations": ro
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
            "annotations": ro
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
            "annotations": ro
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
            "annotations": ro
        },
        {
            "name": "find_duplicates",
            "description": "Find exact duplicate files by size plus 2-stage SHA-256 hashing without hydrating cloud placeholders. Each group ranks the recommended canonical copy first.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "min_mb": { "type": "integer", "minimum": 1, "maximum": 10000 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                },
                "additionalProperties": false
            },
            "annotations": ro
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
            "annotations": ro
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
            "annotations": ro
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
            "annotations": ro
        },
        {
            "name": "check_path_safety",
            "description": "Verify whether a Windows path (local, mapped network, or removable) is blocked by OS protected-path guards or the user's Never-Touch Policy before proposing it in a cleanup plan.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Windows path to verify." }
                },
                "required": ["path"],
                "additionalProperties": false
            },
            "annotations": ro
        },
        {
            "name": "inspect_path_forensics",
            "description": "Deep read-only Windows forensic inspection: Restart Manager active file locks, NTFS hard links, WOF/NTFS compression, OneDrive cloud status, PE owner metadata, Recycle Bin support, and safety policy verdict.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Windows file or directory path to inspect." }
                },
                "required": ["path"],
                "additionalProperties": false
            },
            "annotations": ro
        },
        {
            "name": "inspect_repo_safety",
            "description": "Check if a folder is inside or contains a Git repository with uncommitted, untracked, or unpushed work, and whether it is a rebuildable build artifact with a manifest and rebuild command.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Folder or file path to inspect." }
                },
                "required": ["path"],
                "additionalProperties": false
            },
            "annotations": ro
        },
        {
            "name": "find_orphaned_appdata",
            "description": "Hunt for abandoned AppData, ProgramData, Store package, and profile dotfile folders that do not match any installed app, running process, or OS allowlist.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "min_mb": { "type": "number", "minimum": 1, "maximum": 10000 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                },
                "additionalProperties": false
            },
            "annotations": ro
        },
        {
            "name": "estimate_compact_savings",
            "description": "Estimate how much disk space non-destructive Windows NTFS LZX/XPRESS16K transparent compression can reclaim on a local file or folder without deleting anything.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Local NTFS file or folder path to sample." }
                },
                "required": ["path"],
                "additionalProperties": false
            },
            "annotations": ro
        },
        {
            "name": "inspect_vhdx_bloat",
            "description": "Find WSL2, Docker Desktop, and Hyper-V .vhdx virtual disks in the scanned tree with distro attribution and exact safe compaction commands.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "min_mb": { "type": "integer", "minimum": 1, "maximum": 100000 }
                },
                "additionalProperties": false
            },
            "annotations": ro
        },
        {
            "name": "detect_growth_anomalies",
            "description": "Analyze rolling snapshot history to compute daily/weekly growth velocity, estimated days until the drive fills up, and anomalous growth spikes or steady leaks.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "root": { "type": "string", "description": "Optional drive or folder root. Defaults to the currently loaded/latest scan root." },
                    "min_mb": { "type": "number", "minimum": 1 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                },
                "additionalProperties": false
            },
            "annotations": ro
        },
        {
            "name": "disk_health_report",
            "description": "Return a composite storage health briefing covering mounted drives (fixed, mapped network, removable, and RAM), low-space warnings, safe reclaimable totals, file breakdown, top orphaned AppData candidates, VHDX totals, growth runway, pending plans, and active policy.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "root": { "type": "string", "description": "Optional drive or folder root to focus on." }
                },
                "additionalProperties": false
            },
            "annotations": ro
        },
        {
            "name": "list_cleanup_plans",
            "description": "List staged cleanup plans and their human-approved execution receipts, or fetch full details for one plan_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "plan_id": { "type": "string", "description": "Optional plan ID to inspect in detail." },
                    "status": { "type": "string", "enum": ["all", "pending", "completed", "partially_completed", "dismissed"] }
                },
                "additionalProperties": false
            },
            "annotations": ro
        },
        {
            "name": "stage_cleanup_plan",
            "description": "Stage a validated, non-destructive cleanup proposal for explicit human review inside the disk-sift desktop app. Deletes nothing on its own; every item is checked against OS guards, user policy, active cache rules, and Git safety, with sizes measured and risk clamped by Rust.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": { "type": "string", "description": "Short plan title (for example: Recover 25 GB from caches and old ISOs)." },
                    "summary": { "type": "string", "description": "Plain-English summary explaining the cleanup goal and trade-offs." },
                    "root": { "type": "string", "description": "Optional scanned drive or folder root." },
                    "items": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 200,
                        "items": {
                            "type": "object",
                            "properties": {
                                "title": { "type": "string" },
                                "category": { "type": "string" },
                                "reason": { "type": "string" },
                                "action": {
                                    "type": "object",
                                    "description": "One of {kind:'recycle',path}, {kind:'delete_permanent',path}, {kind:'clear_contents',path}, {kind:'compress_lzx',path}, {kind:'empty_recycle_bin'}, or {kind:'uninstall',app_id,app_name}. Network/removable targets are clamped to delete_permanent with review risk; fixed drives always use recycle."
                                }
                            },
                            "required": ["title", "reason", "action"],
                            "additionalProperties": false
                        }
                    }
                },
                "required": ["title", "summary", "items"],
                "additionalProperties": false
            },
            "annotations": handoff
        },
        {
            "name": "open_cleanup_plan",
            "description": "Open or focus the disk-sift desktop app directly on the human Review & Approve modal for a pending staged cleanup plan. Deletes nothing without the user's physical confirmation in the UI.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "plan_id": { "type": "string", "description": "Pending plan ID returned by stage_cleanup_plan." }
                },
                "required": ["plan_id"],
                "additionalProperties": false
            },
            "annotations": handoff
        }
    ])
}

pub fn prompt_definitions() -> Value {
    json!([
        {
            "name": "recover_space_safely",
            "description": "Audit the drive and build a staged, lowest-risk cleanup plan to recover a target amount of disk space for human approval in disk-sift.",
            "arguments": [
                {
                    "name": "target_gb",
                    "description": "Target gigabytes to reclaim (optional, e.g. '30').",
                    "required": false
                }
            ]
        },
        {
            "name": "hunt_orphaned_appdata",
            "description": "Find abandoned AppData/ProgramData folders from uninstalled apps, forensically verify each candidate, and stage a safe review plan.",
            "arguments": []
        },
        {
            "name": "why_did_my_drive_fill_up",
            "description": "Investigate recent disk growth using snapshot diffs and growth anomaly velocity to pinpoint runaway logs, caches, or large files.",
            "arguments": [
                {
                    "name": "root",
                    "description": "Drive or folder root (optional, defaults to latest cached scan).",
                    "required": false
                }
            ]
        },
        {
            "name": "audit_dev_environment",
            "description": "Inspect build caches, node_modules, Cargo targets, virtualenvs, AI model weights, and WSL2/Docker .vhdx disks with Git dirty-tree safety verification.",
            "arguments": []
        },
        {
            "name": "reclaim_without_deleting",
            "description": "Find non-destructive space savings via Windows NTFS LZX transparent compression and WSL2/Docker .vhdx compaction without deleting any files.",
            "arguments": []
        }
    ])
}

fn get_prompt(name: &str, args: &Value) -> Result<Value, String> {
    match name {
        "recover_space_safely" => {
            let goal = args
                .get("target_gb")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|g| format!(" aiming to reclaim about {g} GB"))
                .unwrap_or_default();
            Ok(json!({
                "description": "Safe goal-based disk cleanup playbook",
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": format!(
                            "Audit my Windows drive with disk-sift{goal}. Follow this safe workflow:\n\
                             1. Call `disk_health_report` and `get_suggestions` to see safe caches, review items, and my active Never-Touch Policy.\n\
                             2. Check `find_orphaned_appdata` and `find_duplicates` (respecting `keep_recommended: true`) if more space is needed.\n\
                             3. For any non-cache folder you consider proposing, run `inspect_path_forensics` and `inspect_repo_safety` first so locked files, hard links, cloud placeholders, or dirty Git repos are never surprised.\n\
                             4. Summarize the options clearly (safe caches, non-destructive LZX compression, and review items) and stage a validated proposal via `stage_cleanup_plan`.\n\
                             5. Offer to call `open_cleanup_plan` so I can review the checklist and click Approve inside disk-sift."
                        )
                    }
                }]
            }))
        }
        "hunt_orphaned_appdata" => Ok(json!({
            "description": "Forensic audit of orphaned AppData and ProgramData folders",
            "messages": [{
                "role": "user",
                "content": {
                    "type": "text",
                    "text": "Run `find_orphaned_appdata` to find abandoned folders from uninstalled apps. \
                             For the top candidates, call `inspect_path_forensics` to verify PE owner metadata, active locks, and policy safety. \
                             Explain what each folder appears to belong to, how stale it is, and stage a review-only `stage_cleanup_plan` (using `recycle`, never `clear_contents`) for the highest-confidence ghosts."
                }
            }]
        })),
        "why_did_my_drive_fill_up" => {
            let root_hint = args
                .get("root")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|r| format!(" for `{r}`"))
                .unwrap_or_default();
            Ok(json!({
                "description": "Longitudinal growth and runaway-leak diagnosis",
                "messages": [{
                    "role": "user",
                    "content": {
                        "type": "text",
                        "text": format!(
                            "Diagnose why my drive filled up{root_hint}:\n\
                             1. Call `scan_status` and `detect_growth_anomalies` (and `diff_snapshots` if needed) to find the fastest-growing folders and estimate free-space runway.\n\
                             2. Call `search_files` for recent large `.log`, `.dmp`, `.vhdx`, and installer files.\n\
                             3. Inspect top culprits with `inspect_path_forensics` to see which running process is writing or locking them, then explain the root cause and propose safe next steps."
                        )
                    }
                }]
            }))
        }
        "audit_dev_environment" => Ok(json!({
            "description": "Developer cache, build-output, and virtual-disk audit",
            "messages": [{
                "role": "user",
                "content": {
                    "type": "text",
                    "text": "Audit my developer storage footprint:\n\
                             1. Call `get_suggestions`, `inspect_vhdx_bloat`, and `search_files` for large `node_modules`, `target`, `.venv`, model weights, and `.vhdx` files.\n\
                             2. Run `inspect_repo_safety` on every project/build folder before recommending removal so uncommitted or unpushed Git work is strictly protected.\n\
                             3. Present safe rebuildable wins (with exact rebuild commands), WSL2/Docker compaction steps, and stage a validated cleanup plan for my review."
                }
            }]
        })),
        "reclaim_without_deleting" => Ok(json!({
            "description": "Non-destructive NTFS LZX compression and VHDX compaction advisor",
            "messages": [{
                "role": "user",
                "content": {
                    "type": "text",
                    "text": "Help me reclaim disk space WITHOUT deleting any files:\n\
                             1. Call `list_folder` and `list_apps` to locate large, cold folders (older games, SDKs, archives, logs, assets) and call `inspect_vhdx_bloat` for sparse WSL2/Docker virtual disks.\n\
                             2. Run `estimate_compact_savings` on the top candidate folders.\n\
                             3. Stage a non-destructive `stage_cleanup_plan` using `compress_lzx` actions for folders with >= 15% estimated savings, and provide safe `.vhdx` compaction instructions."
                }
            }]
        })),
        other => Err(format!("unknown prompt: {other}")),
    }
}

pub fn resource_definitions() -> Value {
    json!([
        {
            "uri": "sift://health",
            "name": "Disk Health Report",
            "description": "Composite Windows storage health briefing (drives, reclaimable space, breakdown, orphans, VHDX, growth runway, pending plans, policy).",
            "mimeType": "application/json"
        },
        {
            "uri": "sift://drives",
            "name": "Drives",
            "description": "Live capacity, free space, kind, remote UNC target, Recycle Bin support, and offline status for mounted Windows drives.",
            "mimeType": "application/json"
        },
        {
            "uri": "sift://suggestions",
            "name": "Active Suggestions",
            "description": "Ranked cleanup suggestions from the latest cached scan and installed apps.",
            "mimeType": "application/json"
        },
        {
            "uri": "sift://policy",
            "name": "Never-Touch Safety Policy",
            "description": "User-configured protected paths, protected file extensions, dirty-Git guard, and minimum age rules.",
            "mimeType": "application/json"
        },
        {
            "uri": "sift://plans/pending",
            "name": "Cleanup Plans & Receipts",
            "description": "Staged pending cleanup plans awaiting human approval in disk-sift, plus recent execution receipts.",
            "mimeType": "application/json"
        }
    ])
}

fn read_resource(session: &mut Session, uri: &str) -> Result<Value, String> {
    let payload = match uri {
        "sift://drives" => json!({ "drives": drives::all_drives() }),
        "sift://policy" => serde_json::to_value(policy::load()).unwrap_or(json!({})),
        "sift://plans/pending" => {
            let all = plans::list_plans();
            let pending: Vec<_> = all
                .iter()
                .filter(|p| p.status == PlanStatus::Pending)
                .cloned()
                .collect();
            let recent_completed: Vec<_> = all
                .into_iter()
                .filter(|p| p.status != PlanStatus::Pending)
                .take(10)
                .collect();
            json!({
                "pending": pending,
                "recent": recent_completed
            })
        }
        "sift://suggestions" => {
            if session.scan.is_none() {
                session.scan = cache::load_latest();
            }
            let apps = session.ensure_apps().to_vec();
            let tree = session.scan.as_ref().map(|(s, _)| &s.tree);
            let (bin, _) = actions::recycle_bin_size();
            let ignored = cache::load_ignored();
            let pol = policy::load();
            let mut items = rules::suggest(tree, &apps, bin, &Env::from_process());
            items.retain(|s| !ignored.contains(&s.id) && !pol.blocks_suggestion(s, tree, &apps));
            json!({ "count": items.len(), "suggestions": items })
        }
        "sift://health" => {
            if session.scan.is_none() {
                session.scan = cache::load_latest();
            }
            let apps = session.ensure_apps().to_vec();
            let tree = session.scan.as_ref().map(|(s, _)| &s.tree);
            let root = session.scan.as_ref().map(|(s, _)| s.root.as_str());
            let pol = policy::load();
            serde_json::to_value(optimize::disk_health_report(tree, root, &apps, &pol))
                .unwrap_or(json!({}))
        }
        other => return Err(format!("unknown resource URI: {other}")),
    };
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into());
    Ok(json!({
        "contents": [{
            "uri": uri,
            "mimeType": "application/json",
            "text": text
        }]
    }))
}

fn wide_z(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn is_desktop_app_running() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return false;
    }
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut found = false;
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
    while ok != 0 {
        let end = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
        if name.eq_ignore_ascii_case("disk-sift.exe") {
            found = true;
            break;
        }
        ok = unsafe { Process32NextW(snap, &mut entry) };
    }
    unsafe { CloseHandle(snap) };
    found
}

fn focus_running_desktop_window() -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE,
    };
    for title in ["disk-sift", "disk-sift — Real-Fruit-Snacks"] {
        let wt = wide_z(title);
        let hwnd = unsafe { FindWindowW(std::ptr::null(), wt.as_ptr()) };
        if !hwnd.is_null() {
            unsafe {
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            }
            return true;
        }
    }
    false
}

/// Launches the sibling `disk-sift.exe` GUI completely detached with
/// `bInheritHandles = FALSE` so the desktop window never inherits the MCP
/// server's stdin/stdout pipes.
fn spawn_detached_gui(exe: &std::path::Path, plan_id: &str) -> Result<(), String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS, PROCESS_INFORMATION,
        STARTUPINFOW,
    };

    let app = wide_z(&exe.to_string_lossy());
    let mut cmdline = wide_z(&format!("\"{}\" --plan {plan_id}", exe.display()));
    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        CreateProcessW(
            app.as_ptr(),
            cmdline.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0, // bInheritHandles = FALSE: never leak MCP stdio pipes
            DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
            std::ptr::null(),
            std::ptr::null(),
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(format!(
            "CreateProcessW failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    unsafe {
        if !pi.hThread.is_null() {
            CloseHandle(pi.hThread);
        }
        if !pi.hProcess.is_null() {
            CloseHandle(pi.hProcess);
        }
    }
    Ok(())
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

fn mcp_path_allowed(raw: &str, active_root: Option<&str>) -> Result<String, String> {
    let norm = actions::normalize_target_path(raw)?;
    if !norm.starts_with(r"\\") {
        return Ok(norm);
    }
    // Prevent prompt-injected outbound SMB/NTLM connections by only allowing
    // raw UNC paths inside an existing user-initiated UNC scan root.
    if let Some(root) = active_root {
        if let Ok(root_norm) = actions::normalize_target_path(root) {
            if root_norm.starts_with(r"\\") {
                let nl = norm.to_lowercase();
                let rl = root_norm.to_lowercase();
                if nl == rl || nl.strip_prefix(&rl).is_some_and(|r| r.starts_with('\\')) {
                    return Ok(norm);
                }
            }
        }
    }
    Err(
        "raw UNC paths are not allowed via MCP unless already scanned by the user in disk-sift (or map the share to a drive letter)"
            .into(),
    )
}

fn validate_mcp_optional_root(
    raw: Option<&str>,
    active_root: Option<&str>,
) -> Result<Option<String>, String> {
    match raw {
        Some(r) => mcp_path_allowed(r, active_root).map(Some),
        None => Ok(None),
    }
}

fn call_tool(session: &mut Session, name: &str, args: &Value) -> Value {
    match name {
        "list_drives" => ok_tool(json!({ "drives": drives::all_drives() })),
        "scan_status" => {
            if session.scan.is_none() {
                session.scan = cache::load_latest();
            }
            let active_root = session.scan.as_ref().map(|(s, _)| s.root.as_str());
            let root = match validate_mcp_optional_root(
                args.get("root").and_then(|v| v.as_str()),
                active_root,
            ) {
                Ok(v) => v,
                Err(e) => return err_tool(e),
            };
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
            let snapshots = cache::list_snapshots(root.as_deref());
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
            if session.scan.is_none() {
                session.scan = cache::load_latest();
            }
            let active_root = session.scan.as_ref().map(|(s, _)| s.root.as_str());
            let root = match validate_mcp_optional_root(
                args.get("root").and_then(|v| v.as_str()),
                active_root,
            ) {
                Ok(v) => v,
                Err(e) => return err_tool(e),
            };
            let (scan_res, _) = match session.ensure_scan(root.as_deref()) {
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
            let (bin, _) = actions::recycle_bin_size();
            let ignored = cache::load_ignored();
            let pol = policy::load();
            let risk_filter = args.get("risk").and_then(|v| v.as_str()).unwrap_or("all");
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(100)
                .clamp(1, 200) as usize;
            let mut items = rules::suggest(tree, &apps, bin, &Env::from_process());
            items.retain(|s| !ignored.contains(&s.id) && !pol.blocks_suggestion(s, tree, &apps));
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
        "check_path_safety" => {
            let Some(raw_path) = args.get("path").and_then(|v| v.as_str()) else {
                return err_tool("missing required parameter: path");
            };
            if session.scan.is_none() {
                session.scan = cache::load_latest();
            }
            let active_root = session.scan.as_ref().map(|(s, _)| s.root.as_str());
            if let Err(e) = mcp_path_allowed(raw_path, active_root) {
                return err_tool(e);
            }
            let tree = session.scan.as_ref().map(|(s, _)| &s.tree);
            let pol = policy::load();
            let norm = actions::normalize_target_path(raw_path).ok();
            let os_reason = actions::protected_reason(raw_path);
            let pol_reason = pol.policy_reason(raw_path, tree, true);
            let pol_reason_compress = pol.policy_reason(raw_path, tree, false);
            let meta = norm
                .as_deref()
                .and_then(|lex| std::fs::symlink_metadata(actions::extended_path(lex)).ok());
            let exists = meta.is_some();
            let (is_link, is_cloud) = meta
                .as_ref()
                .map(|m| {
                    let ft = m.file_type();
                    let attrs = m.file_attributes();
                    let link = ft.is_symlink_dir() || ft.is_symlink_file();
                    let cloud = attrs
                        & (crate::ntdir::ATTR_OFFLINE
                            | crate::ntdir::ATTR_RECALL_ON_DATA_ACCESS
                            | crate::ntdir::ATTR_RECALL_ON_OPEN)
                        != 0;
                    (link, cloud)
                })
                .unwrap_or((false, false));
            let drive_kind = norm.as_deref().and_then(drives::drive_kind_for_path);
            let has_bin = norm.as_deref().is_some_and(actions::supports_recycle_bin);
            let is_ntfs = norm.as_deref().is_some_and(|lex| {
                !lex.starts_with(r"\\") && {
                    let drive_root = format!("{}\\", &lex[..2]);
                    drives::fixed_drives().iter().any(|d| {
                        d.root.eq_ignore_ascii_case(&drive_root)
                            && d.filesystem.eq_ignore_ascii_case("NTFS")
                    })
                }
            });
            let git_repo_reason = if pol.protect_dirty_git_repos
                && meta.as_ref().is_some_and(|m| m.is_dir())
                && !is_link
            {
                norm.as_deref()
                    .and_then(|lex| forensics::inspect_repo_safety(lex).ok())
                    .filter(|r| {
                        (r.is_git_repo || r.scan_truncated)
                            && !r.is_rebuildable_artifact
                            && !r.safe_to_delete_target
                    })
                    .map(|r| format!("dirty/unverified Git repo: {}", r.warnings.join("; ")))
            } else {
                None
            };
            let is_verified_clear = norm
                .as_deref()
                .and_then(|lex| rules::is_verified_clear_contents_path(lex, &Env::from_process()))
                .is_some();
            let is_real_dir = meta.as_ref().is_some_and(|m| m.is_dir()) && !is_link && !is_cloud;
            let allowed_remove =
                exists && os_reason.is_none() && pol_reason.is_none() && git_repo_reason.is_none();
            let allowed_recycle = allowed_remove && has_bin;
            let allowed_delete_permanent = allowed_remove && !has_bin;
            let allowed_clear_contents = exists
                && is_real_dir
                && is_verified_clear
                && os_reason.is_none()
                && pol_reason.is_none();
            let allowed_compress = exists
                && is_ntfs
                && !is_link
                && !is_cloud
                && os_reason.is_none()
                && pol_reason_compress.is_none();
            ok_tool(json!({
                "path": raw_path,
                "normalized_path": norm,
                "exists": exists,
                "drive_kind": drive_kind,
                "supports_recycle_bin": has_bin,
                "os_protected_reason": os_reason,
                "policy_reason": pol_reason,
                "git_repo_reason": git_repo_reason,
                "allowed_recycle": allowed_recycle,
                "allowed_delete_permanent": allowed_delete_permanent,
                "allowed_clear_contents": allowed_clear_contents,
                "allowed_compress_lzx": allowed_compress,
                "policy": pol
            }))
        }
        "inspect_path_forensics" => {
            let Some(raw_path) = args.get("path").and_then(|v| v.as_str()) else {
                return err_tool("missing required parameter: path");
            };
            if session.scan.is_none() {
                session.scan = cache::load_latest();
            }
            let active_root = session.scan.as_ref().map(|(s, _)| s.root.as_str());
            if let Err(e) = mcp_path_allowed(raw_path, active_root) {
                return err_tool(e);
            }
            let apps = session.ensure_apps().to_vec();
            let tree = session.scan.as_ref().map(|(s, _)| &s.tree);
            let pol = policy::load();
            match forensics::inspect_path_forensics(raw_path, tree, &apps, &pol) {
                Ok(rep) => ok_tool(serde_json::to_value(rep).unwrap_or(json!({}))),
                Err(e) => err_tool(e),
            }
        }
        "inspect_repo_safety" => {
            let Some(raw_path) = args.get("path").and_then(|v| v.as_str()) else {
                return err_tool("missing required parameter: path");
            };
            if session.scan.is_none() {
                session.scan = cache::load_latest();
            }
            let active_root = session.scan.as_ref().map(|(s, _)| s.root.as_str());
            if let Err(e) = mcp_path_allowed(raw_path, active_root) {
                return err_tool(e);
            }
            match forensics::inspect_repo_safety(raw_path) {
                Ok(rep) => ok_tool(serde_json::to_value(rep).unwrap_or(json!({}))),
                Err(e) => err_tool(e),
            }
        }
        "find_orphaned_appdata" => {
            if session.scan.is_none() {
                session.scan = cache::load_latest();
            }
            let min_mb = args
                .get("min_mb")
                .and_then(|v| v.as_f64())
                .unwrap_or(25.0)
                .max(1.0);
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(50)
                .clamp(1, 200) as usize;
            let apps = session.ensure_apps().to_vec();
            let tree = session.scan.as_ref().map(|(s, _)| &s.tree);
            let pol = policy::load();
            let rep = forensics::find_orphaned_appdata(
                tree,
                &apps,
                &pol,
                (min_mb * 1024.0 * 1024.0) as u64,
                limit,
            );
            ok_tool(serde_json::to_value(rep).unwrap_or(json!({})))
        }
        "estimate_compact_savings" => {
            let Some(raw_path) = args.get("path").and_then(|v| v.as_str()) else {
                return err_tool("missing required parameter: path");
            };
            match optimize::estimate_compact_savings(raw_path) {
                Ok(est) => ok_tool(serde_json::to_value(est).unwrap_or(json!({}))),
                Err(e) => err_tool(e),
            }
        }
        "inspect_vhdx_bloat" => {
            let (scan_res, _) = match session.ensure_scan(None) {
                Ok(v) => v,
                Err(e) => return err_tool(e),
            };
            let min_mb = args
                .get("min_mb")
                .and_then(|v| v.as_u64())
                .unwrap_or(256)
                .max(1);
            let rep =
                optimize::inspect_vhdx_bloat(&scan_res.tree, min_mb.saturating_mul(1024 * 1024));
            ok_tool(serde_json::to_value(rep).unwrap_or(json!({})))
        }
        "detect_growth_anomalies" => {
            if session.scan.is_none() {
                session.scan = cache::load_latest();
            }
            let root = if let Some(r) = args.get("root").and_then(|v| v.as_str()) {
                let active_root = session.scan.as_ref().map(|(s, _)| s.root.as_str());
                match mcp_path_allowed(r, active_root) {
                    Ok(norm) => norm,
                    Err(e) => return err_tool(e),
                }
            } else {
                match session.ensure_scan(None) {
                    Ok((s, _)) => s.root.clone(),
                    Err(e) => return err_tool(e),
                }
            };
            let min_mb = args
                .get("min_mb")
                .and_then(|v| v.as_f64())
                .unwrap_or(10.0)
                .max(1.0);
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(30)
                .clamp(1, 200) as usize;
            match optimize::detect_growth_anomalies(&root, (min_mb * 1024.0 * 1024.0) as u64, limit)
            {
                Ok(rep) => ok_tool(serde_json::to_value(rep).unwrap_or(json!({}))),
                Err(e) => err_tool(e),
            }
        }
        "disk_health_report" => {
            if session.scan.is_none() {
                session.scan = cache::load_latest();
            }
            let active_root = session.scan.as_ref().map(|(s, _)| s.root.as_str());
            let root_arg = match validate_mcp_optional_root(
                args.get("root").and_then(|v| v.as_str()),
                active_root,
            ) {
                Ok(v) => v,
                Err(e) => return err_tool(e),
            };
            let has_matching_scan = if let Some(ref r) = root_arg {
                session.ensure_scan(Some(r)).is_ok()
            } else {
                session.scan.is_some()
            };
            let apps = session.ensure_apps().to_vec();
            let tree = if has_matching_scan {
                session.scan.as_ref().map(|(s, _)| &s.tree)
            } else {
                None
            };
            let root = root_arg.as_deref().or_else(|| {
                if has_matching_scan {
                    session.scan.as_ref().map(|(s, _)| s.root.as_str())
                } else {
                    None
                }
            });
            let pol: Policy = policy::load();
            let rep = optimize::disk_health_report(tree, root, &apps, &pol);
            ok_tool(serde_json::to_value(rep).unwrap_or(json!({})))
        }
        "list_cleanup_plans" => {
            if let Some(id) = args.get("plan_id").and_then(|v| v.as_str()) {
                if !plans::validate_plan_id(id) {
                    return err_tool("invalid plan_id");
                }
                match plans::load_plan(id) {
                    Some(plan) => return ok_tool(serde_json::to_value(plan).unwrap_or(json!({}))),
                    None => return err_tool(format!("cleanup plan not found: {id}")),
                }
            }
            let status_filter = args.get("status").and_then(|v| v.as_str()).unwrap_or("all");
            let mut all = plans::list_plans();
            if status_filter != "all" {
                all.retain(|p| {
                    matches!(
                        (status_filter, p.status),
                        ("pending", PlanStatus::Pending)
                            | ("completed", PlanStatus::Completed)
                            | ("partially_completed", PlanStatus::PartiallyCompleted)
                            | ("dismissed", PlanStatus::Dismissed)
                    )
                });
            }
            ok_tool(json!({ "count": all.len(), "plans": all }))
        }
        "stage_cleanup_plan" => {
            let Some(title) = args.get("title").and_then(|v| v.as_str()) else {
                return err_tool("missing required parameter: title");
            };
            let Some(summary) = args.get("summary").and_then(|v| v.as_str()) else {
                return err_tool("missing required parameter: summary");
            };
            let Some(items_val) = args.get("items") else {
                return err_tool("missing required parameter: items");
            };
            let proposed: Vec<ProposedPlanItem> = match serde_json::from_value(items_val.clone()) {
                Ok(v) => v,
                Err(e) => return err_tool(format!("invalid items array: {e}")),
            };
            if session.scan.is_none() {
                session.scan = cache::load_latest();
            }
            let current_root = session.scan.as_ref().map(|(s, _)| s.root.as_str());
            let root = match validate_mcp_optional_root(
                args.get("root").and_then(|v| v.as_str()),
                current_root,
            ) {
                Ok(v) => v,
                Err(e) => return err_tool(format!("refused root: {e}")),
            };
            let has_matching_scan = if let Some(ref r) = root {
                session.ensure_scan(Some(r)).is_ok()
            } else {
                session.scan.is_some()
            };
            let active_root = session.scan.as_ref().map(|(s, _)| s.root.as_str());
            for item in &proposed {
                let maybe_path = match &item.action {
                    plans::PlanAction::ClearContents { path }
                    | plans::PlanAction::Recycle { path }
                    | plans::PlanAction::DeletePermanent { path }
                    | plans::PlanAction::CompressLzx { path } => Some(path.as_str()),
                    _ => None,
                };
                if let Some(p) = maybe_path {
                    if let Err(e) = mcp_path_allowed(p, active_root) {
                        return err_tool(format!("refused target {p}: {e}"));
                    }
                }
            }
            let apps = session.ensure_apps().to_vec();
            let tree = if has_matching_scan {
                session.scan.as_ref().map(|(s, _)| &s.tree)
            } else {
                None
            };
            let pol = policy::load();
            match plans::stage_plan(
                title,
                summary,
                root.or_else(|| {
                    has_matching_scan
                        .then(|| session.scan.as_ref().map(|(s, _)| s.root.clone()))
                        .flatten()
                }),
                proposed,
                tree,
                &apps,
                &pol,
                &Env::from_process(),
            ) {
                Ok(plan) => ok_tool(json!({
                    "staged": true,
                    "requires_human_approval": true,
                    "plan": plan
                })),
                Err(e) => err_tool(e),
            }
        }
        "open_cleanup_plan" => {
            let Some(plan_id) = args.get("plan_id").and_then(|v| v.as_str()) else {
                return err_tool("missing required parameter: plan_id");
            };
            if !plans::validate_plan_id(plan_id) {
                return err_tool("invalid plan_id");
            }
            let Some(plan) = plans::load_plan(plan_id) else {
                return err_tool(format!("cleanup plan not found: {plan_id}"));
            };
            if plan.status != PlanStatus::Pending {
                return err_tool(format!(
                    "cleanup plan {plan_id} is no longer pending (status: {:?})",
                    plan.status
                ));
            }
            let opened_method = if is_desktop_app_running() {
                if let Err(e) = plans::write_open_trigger(plan_id) {
                    return err_tool(e);
                }
                let _ = focus_running_desktop_window();
                "focused_running_app"
            } else {
                let sibling_gui = std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(|d| d.join("disk-sift.exe")))
                    .filter(|p| p.is_file());
                if let Some(gui) = sibling_gui {
                    match spawn_detached_gui(&gui, plan_id) {
                        Ok(()) => "launched_desktop_app",
                        Err(_) => {
                            if let Err(e) = plans::write_open_trigger(plan_id) {
                                return err_tool(e);
                            }
                            "staged_trigger_only"
                        }
                    }
                } else {
                    if let Err(e) = plans::write_open_trigger(plan_id) {
                        return err_tool(e);
                    }
                    "staged_trigger_only"
                }
            };
            ok_tool(json!({
                "ok": true,
                "plan_id": plan_id,
                "opened_method": opened_method,
                "message": "Cleanup plan queued for explicit human approval in disk-sift."
            }))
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

    // JSON-RPC 2.0 notifications carry no `id` and expect no reply.
    // Any message WITH an `id` is a request and must receive a response.
    let id = id?;

    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {
                    "tools": { "listChanged": false },
                    "prompts": { "listChanged": false },
                    "resources": { "subscribe": false, "listChanged": false }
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
        "prompts/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "prompts": prompt_definitions()
            }
        })),
        "prompts/get" => {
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
                    "error": { "code": -32602, "message": "missing prompt name" }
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
            match get_prompt(name, args) {
                Ok(res) => Some(json!({ "jsonrpc": "2.0", "id": id, "result": res })),
                Err(msg) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": msg }
                })),
            }
        }
        "resources/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "resources": resource_definitions()
            }
        })),
        "resources/read" => {
            let Some(params) = obj.get("params").and_then(|v| v.as_object()) else {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": "Invalid params: expected object" }
                }));
            };
            let Some(uri) = params.get("uri").and_then(|v| v.as_str()) else {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": "missing resource uri" }
                }));
            };
            match read_resource(session, uri) {
                Ok(res) => Some(json!({ "jsonrpc": "2.0", "id": id, "result": res })),
                Err(msg) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": msg }
                })),
            }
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
    fn exposes_only_non_destructive_tools_prompts_and_resources() {
        let mut session = Session::new();
        let init = handle_message(
            &mut session,
            &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        )
        .unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "disk-sift");
        assert!(init["result"]["capabilities"]["prompts"].is_object());
        assert!(init["result"]["capabilities"]["resources"].is_object());

        let list = handle_message(
            &mut session,
            &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        )
        .unwrap();
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 22);
        for t in tools {
            let name = t["name"].as_str().unwrap();
            assert!(!name.contains("delete"));
            assert!(!name.contains("recycle"));
            assert!(!name.contains("clear"));
            assert!(!name.contains("uninstall"));
            assert!(!name.contains("execute"));
            assert_eq!(t["annotations"]["destructiveHint"], false);
        }

        let prompts = handle_message(
            &mut session,
            &json!({"jsonrpc": "2.0", "id": 20, "method": "prompts/list"}),
        )
        .unwrap();
        assert_eq!(prompts["result"]["prompts"].as_array().unwrap().len(), 5);

        let pget = handle_message(
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 21,
                "method": "prompts/get",
                "params": { "name": "recover_space_safely", "arguments": { "target_gb": "40" } }
            }),
        )
        .unwrap();
        assert!(pget["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains("40 GB"));

        let res_list = handle_message(
            &mut session,
            &json!({"jsonrpc": "2.0", "id": 22, "method": "resources/list"}),
        )
        .unwrap();
        assert_eq!(res_list["result"]["resources"].as_array().unwrap().len(), 5);

        let pol_res = handle_message(
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 23,
                "method": "resources/read",
                "params": { "uri": "sift://policy" }
            }),
        )
        .unwrap();
        assert_eq!(pol_res["result"]["contents"][0]["uri"], "sift://policy");

        let bad_res = handle_message(
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 24,
                "method": "resources/read",
                "params": { "uri": "sift://nope" }
            }),
        )
        .unwrap();
        assert_eq!(bad_res["error"]["code"], -32602);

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

        let safety_resp = handle_message(
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 30,
                "method": "tools/call",
                "params": { "name": "check_path_safety", "arguments": { "path": "C:\\Windows\\System32" } }
            }),
        )
        .unwrap();
        assert_eq!(safety_resp["result"]["isError"], false);
        let parsed: Value = serde_json::from_str(
            safety_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(parsed["allowed_recycle"], false);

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

        let bad_plan_open = handle_message(
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": { "name": "open_cleanup_plan", "arguments": { "plan_id": "../escape" } }
            }),
        )
        .unwrap();
        assert_eq!(bad_plan_open["result"]["isError"], true);

        // True notification (no `id`) returns None; notification method WITH `id` returns -32601.
        assert!(handle_message(
            &mut session,
            &json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
        )
        .is_none());
        let notif_with_id = handle_message(
            &mut session,
            &json!({"jsonrpc": "2.0", "id": 99, "method": "notifications/initialized"}),
        )
        .unwrap();
        assert_eq!(notif_with_id["error"]["code"], -32601);

        // check_path_safety must report allowed_recycle=false and allowed_compress_lzx=false for nonexistent paths.
        let missing =
            std::env::temp_dir().join(format!("sift-does-not-exist-{}", std::process::id()));
        let missing_resp = handle_message(
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 31,
                "method": "tools/call",
                "params": { "name": "check_path_safety", "arguments": { "path": missing.to_string_lossy() } }
            }),
        )
        .unwrap();
        let parsed_missing: Value = serde_json::from_str(
            missing_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(parsed_missing["exists"], false);
        assert_eq!(parsed_missing["allowed_recycle"], false);
        assert_eq!(parsed_missing["allowed_compress_lzx"], false);

        // disk_health_report with a non-matching root must NOT reuse an unrelated session scan tree.
        let mut isolated = Session::new();
        isolated.scan = Some((
            ScanResult {
                root: r"C:\FakeScanA".into(),
                tree: crate::tree::Tree {
                    nodes: vec![crate::tree::Node {
                        name: r"C:\FakeScanA".into(),
                        parent: crate::tree::NO_PARENT,
                        first_child: 0,
                        child_count: 0,
                        size: 4096,
                        alloc: 4096,
                        files: 1,
                        modified: 0,
                        accessed: 0,
                        flags: crate::tree::FLAG_DIR,
                    }],
                },
                files: 1,
                dirs: 1,
                denied: 0,
                elapsed_ms: 1,
                threads: 1,
                cancelled: false,
                method: crate::ScanMethod::Walk,
            },
            1_700_000_000,
        ));
        let health_other = handle_message(
            &mut isolated,
            &json!({
                "jsonrpc": "2.0",
                "id": 32,
                "method": "tools/call",
                "params": {
                    "name": "disk_health_report",
                    "arguments": { "root": "Z:\\UnscannedRoot999" }
                }
            }),
        )
        .unwrap();
        let parsed_health: Value = serde_json::from_str(
            health_other["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(parsed_health["scan_root"], "Z:\\UnscannedRoot999");
        assert!(
            parsed_health["breakdown"].is_null(),
            "disk_health_report must not attach FakeScanA tree to Z:\\UnscannedRoot999"
        );

        // Raw unmapped UNC paths must be refused across MCP tools to prevent outbound SMB/NTLM leaks.
        for (id, name, arguments) in [
            (33, "scan_path", json!({ "root": "\\\\192.0.2.55\\share" })),
            (
                34,
                "check_path_safety",
                json!({ "path": "\\\\192.0.2.55\\share\\file.bin" }),
            ),
            (
                35,
                "inspect_path_forensics",
                json!({ "path": "\\\\192.0.2.55\\share\\file.bin" }),
            ),
            (
                36,
                "inspect_repo_safety",
                json!({ "path": "\\\\192.0.2.55\\share\\repo" }),
            ),
            (
                37,
                "stage_cleanup_plan",
                json!({
                    "title": "Bad UNC",
                    "summary": "Should be refused",
                    "items": [{
                        "title": "Remote file",
                        "reason": "test",
                        "action": { "kind": "delete_permanent", "path": "\\\\192.0.2.55\\share\\file.bin" }
                    }]
                }),
            ),
            (
                38,
                "scan_status",
                json!({ "root": "\\\\192.0.2.55\\share" }),
            ),
            (
                39,
                "disk_health_report",
                json!({ "root": "\\\\192.0.2.55\\share" }),
            ),
            (
                40,
                "detect_growth_anomalies",
                json!({ "root": "\\\\192.0.2.55\\share" }),
            ),
            (
                41,
                "file_breakdown",
                json!({ "root": "\\\\192.0.2.55\\share" }),
            ),
            (
                42,
                "estimate_compact_savings",
                json!({ "path": "\\\\192.0.2.55\\share\\file.bin" }),
            ),
            (
                43,
                "stage_cleanup_plan",
                json!({
                    "title": "Bad UNC root",
                    "summary": "Should be refused",
                    "root": "\\\\192.0.2.55\\share",
                    "items": [{
                        "title": "Empty bin",
                        "reason": "test",
                        "action": { "kind": "empty_recycle_bin" }
                    }]
                }),
            ),
            (
                44,
                "check_path_safety",
                json!({ "path": "\\\\?\\UNC\\192.0.2.55\\share\\file.bin" }),
            ),
            (
                45,
                "check_path_safety",
                json!({ "path": "//192.0.2.55/share/file.bin" }),
            ),
        ] {
            let resp = handle_message(
                &mut isolated,
                &json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": arguments }
                }),
            )
            .unwrap();
            assert_eq!(
                resp["result"]["isError"], true,
                "MCP tool {name} must refuse raw unmapped UNC path"
            );
        }

        // User-scanned UNC active_root allows child paths under that share,
        // while blocking sibling shares and prefix-collision share names.
        assert_eq!(
            mcp_path_allowed(
                r"\\fileserver\home\projects\target",
                Some(r"\\fileserver\home")
            )
            .unwrap(),
            r"\\fileserver\home\projects\target"
        );
        assert!(
            mcp_path_allowed(r"\\fileserver\home2\secret", Some(r"\\fileserver\home")).is_err()
        );
        assert!(mcp_path_allowed(r"\\otherhost\home\file", Some(r"\\fileserver\home")).is_err());
        assert!(mcp_path_allowed(r"\\127.0.0.1\C$\Windows", Some(r"\\127.0.0.1\C$")).is_err());
    }
}
