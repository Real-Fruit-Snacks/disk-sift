//! disk-sift-cli: scan a drive, list apps and print removal suggestions.
//!
//! Exit codes: 0 ok, 1 runtime error, 2 usage error.

use std::io::{IsTerminal, Write};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use sift_core::{scan, Progress, ScanOptions};

#[derive(Parser)]
#[command(
    name = "disk-sift-cli",
    version,
    about = "Find large files and unused apps on Windows drives",
    after_help = "Examples\n  disk-sift-cli.exe scan C:\\Projects --top 10\n  disk-sift-cli.exe search \"*.zip\" C:\\Projects --files-only --json\n\nScans stay on this PC. Use scan --save to compare results later."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
    /// Print machine-readable JSON instead of text.
    #[arg(long, global = true)]
    json: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a drive or folder and print the largest files and folders.
    Scan {
        /// Drive or folder, for example C: or C:\Users
        root: String,
        /// How many files and folders to list.
        #[arg(long, default_value_t = 15)]
        top: usize,
        /// Worker threads (0 = one per logical CPU).
        #[arg(long, default_value_t = 0)]
        threads: usize,
        /// Save this scan snapshot to the local cache and history.
        #[arg(long)]
        save: bool,
    },
    /// List fixed, mapped network, removable, and RAM drives with free space.
    Drives,
    /// List installed apps, sizes and last use.
    Apps,
    /// List cleanup suggestions without changing files.
    Suggest {
        /// Drive or folder, for example C:
        root: String,
    },
    /// Find duplicate files without removing them.
    Dupes {
        /// Drive or folder, for example C:\Users
        root: String,
        /// Minimum file size in MiB.
        #[arg(long, default_value_t = 5)]
        min_mb: u64,
    },
    /// Search a saved scan or scan a new folder.
    Search {
        /// Substring or glob pattern (supports * and ?).
        query: String,
        /// Optional drive or folder root (defaults to latest cached scan).
        root: Option<String>,
        /// Filter by file extension without leading dot (e.g. vhdx, iso, log).
        #[arg(long)]
        ext: Option<String>,
        /// Filter by category (videos, vm_images, models_data, games_assets, archives, media_audio, code_docs, other).
        #[arg(long)]
        category: Option<String>,
        /// Minimum size in MiB.
        #[arg(long)]
        min_mb: Option<u64>,
        /// Minimum age in days since last modified/accessed.
        #[arg(long)]
        older_than_days: Option<i64>,
        /// Match files only.
        #[arg(long, conflicts_with = "dirs_only")]
        files_only: bool,
        /// Match folders only.
        #[arg(long, conflicts_with = "files_only")]
        dirs_only: bool,
        /// Maximum results to show.
        #[arg(long, default_value_t = 30)]
        top: usize,
        /// Run a fresh scan instead of reading the cache.
        #[arg(long)]
        fresh: bool,
    },
    /// Group files by type and show large, older files.
    Breakdown {
        /// Optional drive or folder root (defaults to latest cached scan).
        root: Option<String>,
        /// Run a fresh scan instead of reading the cache.
        #[arg(long)]
        fresh: bool,
    },
    /// List saved scan snapshots for change tracking.
    History {
        /// Optional drive or folder root to filter.
        root: Option<String>,
    },
    /// Compare two scans and list changes by folder.
    Diff {
        /// Optional drive or folder root (defaults to latest cached scan).
        root: Option<String>,
        /// Earlier snapshot ID from `history` (defaults to the previous snapshot).
        #[arg(long)]
        since: Option<String>,
        /// Minimum change in MiB to include.
        #[arg(long, default_value_t = 10)]
        min_mb: u64,
        /// Maximum grown/shrunk folders to list.
        #[arg(long, default_value_t = 20)]
        top: usize,
    },
    /// Connect a local MCP client over standard input and output.
    Mcp,
    /// Find folders left behind after uninstalling apps.
    Orphans {
        /// Minimum folder size in MiB.
        #[arg(long, default_value_t = 25)]
        min_mb: u64,
        /// Maximum candidates to list.
        #[arg(long, default_value_t = 30)]
        top: usize,
    },
    /// Show file ownership, locks, links and cleanup restrictions.
    Inspect {
        /// Windows file or folder path (local, mapped network, removable, or UNC).
        path: String,
    },
    /// Estimate space savings from NTFS compression.
    CompactEstimate {
        /// Local NTFS file or folder path.
        path: String,
    },
    /// Summarize storage use and cleanup options.
    Health {
        /// Optional drive or folder root (defaults to latest cached scan).
        root: Option<String>,
    },
    /// Find unusual growth across saved scans.
    Anomalies {
        /// Optional drive or folder root (defaults to latest cached scan).
        root: Option<String>,
        /// Minimum growth in MiB to include.
        #[arg(long, default_value_t = 10)]
        min_mb: u64,
        /// Maximum anomalies to list.
        #[arg(long, default_value_t = 20)]
        top: usize,
    },
    /// List proposed changes and results from approved plans.
    Plans,
}

struct Out {
    color: bool,
    prev_console_mode: Option<u32>,
}

impl Out {
    fn new() -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty())
            || std::env::var("TERM").is_ok_and(|t| t == "dumb");
        let prev_console_mode = if !no_color && std::io::stdout().is_terminal() {
            enable_vt()
        } else {
            None
        };
        Self {
            color: prev_console_mode.is_some(),
            prev_console_mode,
        }
    }
    fn tag(&self, tag: &str, rgb: (u8, u8, u8)) -> String {
        if self.color {
            format!("\x1b[1;38;2;{};{};{}m{tag}\x1b[0m", rgb.0, rgb.1, rgb.2)
        } else {
            tag.to_string()
        }
    }
    fn ok(&self) -> String {
        self.tag("[ok]", (61, 220, 151))
    }
    fn info(&self) -> String {
        self.tag("[i]", (116, 184, 232))
    }
    fn warn(&self) -> String {
        self.tag("[!]", (255, 194, 71))
    }
}

impl Drop for Out {
    fn drop(&mut self) {
        if let Some(prev) = self.prev_console_mode {
            use windows_sys::Win32::System::Console::{
                GetStdHandle, SetConsoleMode, STD_OUTPUT_HANDLE,
            };
            unsafe {
                let h = GetStdHandle(STD_OUTPUT_HANDLE);
                SetConsoleMode(h, prev);
            }
        }
    }
}

fn enable_vt() -> Option<u32> {
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
        STD_OUTPUT_HANDLE,
    };
    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        let mut mode = 0u32;
        if GetConsoleMode(h, &mut mode) == 0 {
            return None;
        }
        if SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0 {
            Some(mode)
        } else {
            None
        }
    }
}

pub fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u > 0 && v >= 1023.95 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n - 3).collect::<String>() + "..."
    }
}

fn load_or_scan(root: Option<&str>, fresh: bool) -> Result<(sift_core::ScanResult, i64), String> {
    if !fresh {
        if let Some(r) = root {
            if let Some(cached) = sift_core::cache::load_for_root(r) {
                return Ok(cached);
            }
        } else if let Some(cached) = sift_core::cache::load_latest() {
            return Ok(cached);
        } else {
            return Err(
                "no cached scan found; pass a drive/folder path or run `scan --save`".into(),
            );
        }
    }
    let Some(r) = root else {
        return Err("pass a drive or folder path when using --fresh".into());
    };
    let progress = Progress::default();
    let res = scan(r, &ScanOptions::default(), &progress);
    if res.files == 0 && res.dirs == 0 {
        return Err(format!(
            "could not list {} - check the path exists and is a folder",
            res.root
        ));
    }
    Ok((res, now()))
}

fn signed_human(delta: i64) -> String {
    let sign = if delta >= 0 { "+" } else { "-" };
    format!("{sign}{}", human(delta.unsigned_abs()))
}

fn run(cli: Cli) -> Result<(), String> {
    if matches!(cli.command, Command::Mcp) {
        return sift_core::mcp::run_stdio().map_err(|e| e.to_string());
    }
    let out = Out::new();
    let mut stdout = std::io::stdout().lock();
    match cli.command {
        Command::Mcp => unreachable!(),
        Command::Search {
            query,
            root,
            ext,
            category,
            min_mb,
            older_than_days,
            files_only,
            dirs_only,
            top,
            fresh,
        } => {
            let (r, _) = load_or_scan(root.as_deref(), fresh)?;
            let kind = if files_only {
                sift_core::search::SearchKind::Files
            } else if dirs_only {
                sift_core::search::SearchKind::Dirs
            } else {
                sift_core::search::SearchKind::All
            };
            let q = sift_core::search::SearchQuery {
                query,
                ext,
                category,
                min_bytes: min_mb.map(|m| m.saturating_mul(1024 * 1024)),
                min_age_days: older_than_days,
                kind,
                limit: Some(top),
            };
            let rep = sift_core::search::search_tree(&r.tree, &q, now());
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&rep).unwrap()).ok();
            } else {
                for h in &rep.items {
                    let kind_tag = if h.is_dir { "dir " } else { "file" };
                    writeln!(
                        stdout,
                        "{} {:>10}  [{kind_tag}]  {}",
                        out.info(),
                        human(h.allocated),
                        h.path
                    )
                    .ok();
                }
                writeln!(
                    stdout,
                    "{} {} matches ({} total)",
                    out.ok(),
                    rep.total_matches,
                    human(rep.total_bytes)
                )
                .ok();
            }
        }
        Command::Breakdown { root, fresh } => {
            let (r, _) = load_or_scan(root.as_deref(), fresh)?;
            let rep = sift_core::breakdown::compute(&r.tree, now());
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&rep).unwrap()).ok();
            } else {
                for c in &rep.categories {
                    writeln!(
                        stdout,
                        "{} {:>10}  {:>5.1}%  {:<22}  ({} files)",
                        out.info(),
                        human(c.bytes),
                        c.share_pct,
                        c.label,
                        c.files
                    )
                    .ok();
                }
                writeln!(
                    stdout,
                    "{} total {} across {} files. {} in {} older files (100 MB or more, 180+ days)",
                    out.ok(),
                    human(rep.total_bytes),
                    rep.total_files,
                    human(rep.stale_large_bytes),
                    rep.stale_large_files
                )
                .ok();
            }
        }
        Command::History { root } => {
            let snaps = sift_core::cache::list_snapshots(root.as_deref());
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&snaps).unwrap()).ok();
            } else if snaps.is_empty() {
                writeln!(
                    stdout,
                    "{} no saved snapshots yet (run a scan in the desktop app or `disk-sift-cli scan <path> --save`)",
                    out.info()
                )
                .ok();
            } else {
                let ts = now();
                for s in &snaps {
                    writeln!(
                        stdout,
                        "{} {:<28}  {:>10}  {:>9} files  {}  ({})",
                        out.info(),
                        s.id,
                        human(s.allocated),
                        s.files,
                        s.root,
                        sift_core::rules::age(ts, s.saved_at)
                    )
                    .ok();
                }
            }
        }
        Command::Diff {
            root,
            since,
            min_mb,
            top,
        } => {
            let (after_res, after_ts) = load_or_scan(root.as_deref(), false)?;
            let (before_res, before_ts) = if let Some(id) = since {
                sift_core::cache::load_snapshot(&id)
                    .ok_or_else(|| format!("snapshot not found: {id}"))?
            } else {
                let hist = sift_core::cache::list_snapshots(Some(&after_res.root));
                let prev = hist
                    .iter()
                    .find(|m| m.saved_at < after_ts)
                    .ok_or("need at least two saved snapshots for this root to compute a diff")?;
                sift_core::cache::load_snapshot(&prev.id)
                    .ok_or("could not load previous snapshot")?
            };
            if !sift_core::scan::normalize_root(&before_res.root)
                .eq_ignore_ascii_case(&sift_core::scan::normalize_root(&after_res.root))
            {
                return Err(format!(
                    "cannot diff snapshots from different roots ({} vs {})",
                    before_res.root, after_res.root
                ));
            }
            let rep = sift_core::diff::diff_trees(
                &after_res.root,
                &before_res.tree,
                before_ts,
                &after_res.tree,
                after_ts,
                min_mb.saturating_mul(1024 * 1024),
                top,
            );
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&rep).unwrap()).ok();
            } else {
                writeln!(
                    stdout,
                    "{} {} net {} ({} -> {})",
                    out.ok(),
                    rep.root,
                    signed_human(rep.net_bytes),
                    human(rep.before_bytes),
                    human(rep.after_bytes)
                )
                .ok();
                if !rep.grown.is_empty() {
                    writeln!(stdout, "\n{} grew most", out.warn()).ok();
                    for g in &rep.grown {
                        writeln!(
                            stdout,
                            "  {:>11}  {}  (now {})",
                            signed_human(g.delta_bytes),
                            g.path,
                            human(g.after_bytes)
                        )
                        .ok();
                    }
                }
                if !rep.shrunk.is_empty() {
                    writeln!(stdout, "\n{} freed most", out.info()).ok();
                    for s in &rep.shrunk {
                        writeln!(
                            stdout,
                            "  {:>11}  {}  (now {})",
                            signed_human(s.delta_bytes),
                            s.path,
                            human(s.after_bytes)
                        )
                        .ok();
                    }
                }
            }
        }
        Command::Apps => {
            let mut apps = sift_core::apps::installed_apps();
            let signals = sift_core::usage::Signals::collect();
            sift_core::apps::enrich(&mut apps, None, &signals);
            apps.sort_by_key(|a| std::cmp::Reverse(a.size));
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&apps).unwrap()).ok();
            } else {
                let now = now();
                for a in &apps {
                    let used = match (a.last_used, a.last_used_source) {
                        (Some(_), Some("running")) => "running now".into(),
                        (Some(t), Some(src)) => {
                            format!("{} ({src})", sift_core::rules::age(now, t))
                        }
                        (Some(t), None) => sift_core::rules::age(now, t),
                        _ => "no record".into(),
                    };
                    writeln!(
                        stdout,
                        "{} {:>10}  {:<44}  {used}",
                        out.info(),
                        human(a.size),
                        trunc(&a.name, 44)
                    )
                    .ok();
                }
                writeln!(stdout, "{} {} apps", out.ok(), apps.len()).ok();
            }
        }
        Command::Suggest { root } => {
            let progress = Progress::default();
            let r = scan(&root, &ScanOptions::default(), &progress);
            if r.files == 0 && r.dirs == 0 {
                return Err(format!(
                    "could not list {} - check the path exists and is a folder",
                    r.root
                ));
            }
            let mut apps = sift_core::apps::installed_apps();
            let signals = sift_core::usage::Signals::collect();
            sift_core::apps::enrich(&mut apps, Some(&r.tree), &signals);
            let (bin, _) = sift_core::actions::recycle_bin_size();
            let list = sift_core::rules::suggest(
                Some(&r.tree),
                &apps,
                bin,
                &sift_core::rules::Env::from_process(),
            );
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&list).unwrap()).ok();
            } else {
                for s in &list {
                    let tag = match s.risk {
                        sift_core::rules::Risk::Safe => out.ok(),
                        sift_core::rules::Risk::Review => out.warn(),
                        sift_core::rules::Risk::Info => out.info(),
                    };
                    writeln!(
                        stdout,
                        "{tag} {:>10}  {}  ({})",
                        human(s.bytes),
                        s.title,
                        s.category
                    )
                    .ok();
                    if let Some(p) = &s.path {
                        writeln!(stdout, "       {p}").ok();
                    }
                    writeln!(stdout, "       {}", s.reason).ok();
                }
                let total: u64 = list
                    .iter()
                    .filter(|s| s.risk != sift_core::rules::Risk::Info)
                    .map(|s| s.bytes)
                    .sum();
                writeln!(
                    stdout,
                    "{} {} suggestions, {} reclaimable; nothing was changed",
                    out.ok(),
                    list.len(),
                    human(total)
                )
                .ok();
            }
        }
        Command::Drives => {
            let drives = sift_core::drives::all_drives();
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&drives).unwrap()).ok();
            } else {
                for d in drives {
                    let kind_tag = match d.kind {
                        sift_core::drives::DriveKind::Fixed => "local",
                        sift_core::drives::DriveKind::Network => "network",
                        sift_core::drives::DriveKind::Removable => "removable",
                        sift_core::drives::DriveKind::RamDisk => "ramdisk",
                    };
                    let space = if d.unavailable {
                        "offline / unavailable".to_string()
                    } else if d.total == 0 {
                        "mounted share (capacity unknown)".to_string()
                    } else {
                        format!("{} free of {}", human(d.free), human(d.total))
                    };
                    let remote = d
                        .remote_path
                        .as_deref()
                        .map(|r| format!("  ({r})"))
                        .unwrap_or_default();
                    let note = if !d.supports_recycle_bin {
                        "  [no Recycle Bin]"
                    } else {
                        ""
                    };
                    writeln!(
                        stdout,
                        "{} {}  [{kind_tag}]  {}  {}  {}{remote}{note}",
                        out.info(),
                        d.root,
                        d.filesystem,
                        space,
                        d.label
                    )
                    .ok();
                }
            }
        }
        Command::Dupes { root, min_mb } => {
            let progress = Progress::default();
            let r = scan(&root, &ScanOptions::default(), &progress);
            if r.files == 0 && r.dirs == 0 {
                return Err(format!(
                    "could not list {} - check the path exists and is a folder",
                    r.root
                ));
            }
            let cancel = std::sync::atomic::AtomicBool::new(false);
            let rep = sift_core::dupes::find_duplicates(
                &r.tree,
                min_mb.saturating_mul(1024 * 1024),
                &sift_core::rules::Env::from_process(),
                &cancel,
            );
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&rep).unwrap()).ok();
            } else {
                for g in rep.groups.iter().take(30) {
                    writeln!(
                        stdout,
                        "{} {:>10} wasted ({} x {}, sha256:{})",
                        out.warn(),
                        human(g.wasted),
                        g.files.len(),
                        human(g.size),
                        g.hash
                    )
                    .ok();
                    for f in &g.files {
                        let tag = if f.keep_recommended {
                            "[keep] "
                        } else {
                            "       "
                        };
                        writeln!(stdout, "  {tag}{}", f.path).ok();
                    }
                }
                writeln!(
                    stdout,
                    "{} {} duplicate groups, {} wasted ({:.2} s); nothing was changed",
                    out.ok(),
                    rep.groups.len(),
                    human(rep.wasted_bytes),
                    rep.elapsed_ms as f64 / 1000.0
                )
                .ok();
            }
        }
        Command::Orphans { min_mb, top } => {
            let cached = sift_core::cache::load_latest();
            let tree = cached.as_ref().map(|(s, _)| &s.tree);
            let mut apps = sift_core::apps::installed_apps();
            let signals = sift_core::usage::Signals::collect();
            sift_core::apps::enrich(&mut apps, tree, &signals);
            let pol = sift_core::policy::load();
            let rep = sift_core::forensics::find_orphaned_appdata(
                tree,
                &apps,
                &pol,
                min_mb.saturating_mul(1024 * 1024),
                top,
            );
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&rep).unwrap()).ok();
            } else {
                for c in &rep.candidates {
                    let tag = if c.confidence == "high" {
                        out.warn()
                    } else {
                        out.info()
                    };
                    writeln!(
                        stdout,
                        "{tag} {:>10}  [{}]  {}  ({})",
                        human(c.bytes),
                        c.confidence,
                        c.path,
                        c.location
                    )
                    .ok();
                    writeln!(stdout, "       {}", c.reason).ok();
                }
                writeln!(
                    stdout,
                    "{} {} orphaned candidates ({} total); nothing was changed",
                    out.ok(),
                    rep.candidates.len(),
                    human(rep.total_bytes)
                )
                .ok();
            }
        }
        Command::Inspect { path } => {
            let cached = sift_core::cache::load_latest();
            let tree = cached.as_ref().map(|(s, _)| &s.tree);
            let mut apps = sift_core::apps::installed_apps();
            let signals = sift_core::usage::Signals::collect();
            sift_core::apps::enrich(&mut apps, tree, &signals);
            let pol = sift_core::policy::load();
            let f = sift_core::forensics::inspect_path_forensics(&path, tree, &apps, &pol)?;
            let repo = sift_core::forensics::inspect_repo_safety(&f.path).ok();
            if cli.json {
                let v = serde_json::json!({ "forensics": f, "repo_safety": repo });
                writeln!(stdout, "{}", serde_json::to_string_pretty(&v).unwrap()).ok();
            } else {
                writeln!(stdout, "{} {}", out.info(), f.path).ok();
                writeln!(
                    stdout,
                    "  exists={} dir={} link={} cloud={} compressed={} hard_links={}",
                    f.exists,
                    f.is_dir,
                    f.is_link_or_junction,
                    f.is_cloud_placeholder,
                    f.is_ntfs_compressed,
                    f.hard_link_count
                )
                .ok();
                writeln!(
                    stdout,
                    "  on_disk={} logical={} estimated_freed={}",
                    human(f.allocated_bytes),
                    human(f.logical_bytes),
                    human(f.estimated_freed_if_deleted)
                )
                .ok();
                writeln!(
                    stdout,
                    "  drive_kind={} supports_recycle_bin={} can_recycle={} can_delete_permanent={} can_clear={} can_compress_lzx={}",
                    f.drive_kind
                        .map(|k| format!("{k:?}").to_ascii_lowercase())
                        .unwrap_or_else(|| "unknown".into()),
                    f.supports_recycle_bin,
                    f.can_recycle,
                    f.can_delete_permanent,
                    f.can_clear_contents,
                    f.can_compress_lzx
                )
                .ok();
                if let Some(ref app) = f.owner.matched_app {
                    writeln!(stdout, "  owner_app={app}").ok();
                }
                if let Some(ref prod) = f.owner.pe_product {
                    writeln!(stdout, "  pe_product={prod}").ok();
                }
                for lp in &f.locking_processes {
                    writeln!(
                        stdout,
                        "  {} locked by {} (PID {}, {})",
                        out.warn(),
                        lp.app_name,
                        lp.pid,
                        lp.kind
                    )
                    .ok();
                }
                if let Some(ref r) = repo {
                    if r.is_git_repo || r.is_rebuildable_artifact || r.scan_truncated {
                        writeln!(
                            stdout,
                            "  git={} dirty={} untracked={} ahead={} rebuildable={} safe_to_delete={}",
                            r.is_git_repo,
                            r.dirty_files,
                            r.untracked_files,
                            r.ahead_commits,
                            r.is_rebuildable_artifact,
                            r.safe_to_delete_target
                        )
                        .ok();
                        if let Some(ref cmd) = r.rebuild_command {
                            writeln!(stdout, "  rebuild_command={cmd}").ok();
                        }
                    }
                    for w in &r.warnings {
                        writeln!(stdout, "  {} {w}", out.warn()).ok();
                    }
                }
                for w in &f.warnings {
                    writeln!(stdout, "  {} {w}", out.warn()).ok();
                }
            }
        }
        Command::CompactEstimate { path } => {
            let est = sift_core::optimize::estimate_compact_savings(&path)?;
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&est).unwrap()).ok();
            } else {
                writeln!(
                    stdout,
                    "{} {} ({} files sampled: {})",
                    out.info(),
                    est.path,
                    est.total_files_scanned,
                    est.sampled_files
                )
                .ok();
                writeln!(
                    stdout,
                    "  allocated={} candidate={} already_compressed={} incompressible={}",
                    human(est.total_allocated_bytes),
                    human(est.candidate_bytes),
                    human(est.already_compressed_bytes),
                    human(est.incompressible_bytes)
                )
                .ok();
                writeln!(
                    stdout,
                    "{} estimated savings: {} ({:.1}%) | recommended: {}",
                    out.ok(),
                    human(est.estimated_savings_bytes),
                    est.estimated_savings_pct,
                    est.recommended_algorithm
                )
                .ok();
                writeln!(stdout, "  {}", est.notes).ok();
            }
        }
        Command::Health { root } => {
            let cached = if let Some(ref r) = root {
                sift_core::cache::load_for_root(r)
            } else {
                sift_core::cache::load_latest()
            };
            let tree = cached.as_ref().map(|(s, _)| &s.tree);
            let effective_root = root
                .as_deref()
                .or_else(|| cached.as_ref().map(|(s, _)| s.root.as_str()));
            let mut apps = sift_core::apps::installed_apps();
            let signals = sift_core::usage::Signals::collect();
            sift_core::apps::enrich(&mut apps, tree, &signals);
            let pol = sift_core::policy::load();
            let rep = sift_core::optimize::disk_health_report(tree, effective_root, &apps, &pol);
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&rep).unwrap()).ok();
            } else {
                for d in &rep.drives {
                    if d.unavailable {
                        writeln!(
                            stdout,
                            "{} {}  offline / unavailable  {}",
                            out.warn(),
                            d.root,
                            d.remote_path.as_deref().unwrap_or(&d.label)
                        )
                        .ok();
                        continue;
                    }
                    let tag = if d.low_space_warning {
                        out.warn()
                    } else {
                        out.ok()
                    };
                    if d.total_bytes == 0 {
                        writeln!(
                            stdout,
                            "{tag} {}  mounted share (capacity unknown)  {}",
                            d.root, d.label
                        )
                        .ok();
                    } else {
                        writeln!(
                            stdout,
                            "{tag} {}  {} free of {} ({:.1}% free)  {}",
                            d.root,
                            human(d.free_bytes),
                            human(d.total_bytes),
                            d.free_pct,
                            d.label
                        )
                        .ok();
                    }
                }
                writeln!(
                    stdout,
                    "{} lower risk: {} | review: {} | orphans: {} ({}) | vhdx: {} ({}) | pending plans: {}",
                    out.info(),
                    human(rep.safe_reclaimable_bytes),
                    human(rep.review_reclaimable_bytes),
                    rep.orphan_count,
                    human(rep.orphan_total_bytes),
                    rep.vhdx_count,
                    human(rep.vhdx_total_bytes),
                    rep.pending_plans_count
                )
                .ok();
                if let Some(ref g) = rep.growth {
                    let runway = g
                        .estimated_days_until_full
                        .map(|d| format!(" (~{d:.0}d runway)"))
                        .unwrap_or_default();
                    writeln!(
                        stdout,
                        "{} growth velocity ({} snapshots over {:.1}d): {}/day{runway}",
                        out.info(),
                        g.snapshot_count,
                        g.span_days,
                        signed_human(g.bytes_per_day as i64)
                    )
                    .ok();
                }
            }
        }
        Command::Anomalies { root, min_mb, top } => {
            let effective_root = if let Some(r) = root {
                r
            } else if let Some((s, _)) = sift_core::cache::load_latest() {
                s.root
            } else {
                return Err("no cached scan found; pass a drive/folder root".into());
            };
            let rep = sift_core::optimize::detect_growth_anomalies(
                &effective_root,
                min_mb.saturating_mul(1024 * 1024),
                top,
            )?;
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&rep).unwrap()).ok();
            } else {
                let runway = rep
                    .estimated_days_until_full
                    .map(|d| format!(" | est. {d:.0} days until full"))
                    .unwrap_or_default();
                writeln!(
                    stdout,
                    "{} {} ({} snapshots, {:.1} days): net {} ({}/day){runway}",
                    out.info(),
                    rep.root,
                    rep.snapshot_count,
                    rep.span_days,
                    signed_human(rep.net_delta_bytes),
                    signed_human(rep.bytes_per_day as i64)
                )
                .ok();
                for a in &rep.anomalies {
                    let tag = if a.severity == "normal" {
                        out.info()
                    } else {
                        out.warn()
                    };
                    writeln!(
                        stdout,
                        "{tag} {:>10} ({}/day) [{}|{}]  {}",
                        signed_human(a.total_delta_bytes),
                        signed_human(a.bytes_per_day as i64),
                        a.severity,
                        a.category_hint,
                        a.path
                    )
                    .ok();
                }
            }
        }
        Command::Plans => {
            let list = sift_core::plans::list_plans();
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&list).unwrap()).ok();
            } else if list.is_empty() {
                writeln!(stdout, "{} no staged cleanup plans", out.info()).ok();
            } else {
                for p in &list {
                    let total: u64 = p.items.iter().map(|i| i.estimated_bytes).sum();
                    writeln!(
                        stdout,
                        "{} {}  [{:?}]  {} items ({})  {}",
                        out.info(),
                        p.id,
                        p.status,
                        p.items.len(),
                        human(total),
                        p.title
                    )
                    .ok();
                    if let Some(ref r) = p.receipt {
                        writeln!(
                            stdout,
                            "       receipt: freed {} (+{} compressed) | approved {} declined {} failed {}",
                            human(r.total_freed_bytes),
                            human(r.total_compressed_saved_bytes),
                            r.approved_count,
                            r.declined_count,
                            r.failed_count
                        )
                        .ok();
                    }
                }
            }
        }
        Command::Scan {
            root,
            top,
            threads,
            save,
        } => {
            let progress = Progress::default();
            let r = scan(
                &root,
                &ScanOptions {
                    threads,
                    allow_mft: true,
                },
                &progress,
            );
            if r.files == 0 && r.dirs == 0 {
                return Err(format!(
                    "could not list {} - check the path exists and is a folder",
                    r.root
                ));
            }
            if save && !r.cancelled {
                sift_core::cache::save_latest(&r)
                    .map_err(|e| format!("could not save scan snapshot: {e}"))?;
            }
            let t = &r.tree;
            let files: Vec<_> = t
                .top_files(top)
                .into_iter()
                .map(|i| (t.path(i), t.get(i).alloc))
                .collect();
            let folders: Vec<_> = t
                .sorted_children(0)
                .into_iter()
                .filter(|&i| t.get(i).is_dir())
                .take(top)
                .map(|i| (t.path(i), t.get(i).alloc))
                .collect();
            if cli.json {
                let v = serde_json::json!({
                    "root": r.root,
                    "elapsed_ms": r.elapsed_ms,
                    "threads": r.threads,
                    "files": r.files,
                    "dirs": r.dirs,
                    "denied_dirs": r.denied,
                    "size": t.root().size,
                    "allocated": t.root().alloc,
                    "top_files": files.iter().map(|(p, b)| serde_json::json!({"path": p, "allocated": b})).collect::<Vec<_>>(),
                    "top_level_folders": folders.iter().map(|(p, b)| serde_json::json!({"path": p, "allocated": b})).collect::<Vec<_>>(),
                });
                writeln!(stdout, "{}", serde_json::to_string_pretty(&v).unwrap()).ok();
            } else {
                writeln!(
                    stdout,
                    "{} scanned {} in {:.2} s\n     files: {}  |  folders: {}  |  on disk: {}  |  threads: {}",
                    out.ok(),
                    r.root,
                    r.elapsed_ms as f64 / 1000.0,
                    r.files,
                    r.dirs,
                    human(t.root().alloc),
                    r.threads
                )
                .ok();
                if r.denied > 0 {
                    writeln!(
                        stdout,
                        "{} folders skipped because access was denied: {}",
                        out.warn(),
                        r.denied
                    )
                    .ok();
                }
                if save && !r.cancelled {
                    writeln!(stdout, "{} saved this scan to local history", out.ok()).ok();
                }
                if !folders.is_empty() {
                    writeln!(stdout, "\n{} largest top-level folders", out.info()).ok();
                }
                for (p, b) in &folders {
                    writeln!(stdout, "  {:>10}  {p}", human(*b)).ok();
                }
                if !files.is_empty() {
                    writeln!(stdout, "\n{} largest files", out.info()).ok();
                }
                for (p, b) in &files {
                    writeln!(stdout, "  {:>10}  {p}", human(*b)).ok();
                }
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 2 } else { 0 };
            let _ = e.print();
            return ExitCode::from(code);
        }
    };
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            if std::io::stderr().is_terminal() {
                eprintln!("{} {msg}", Out::new().tag("[x]", (255, 92, 108)));
            } else {
                eprintln!("[x] {msg}");
            }
            ExitCode::from(1)
        }
    }
}
