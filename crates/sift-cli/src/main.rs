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
    about = "Find large files and unused apps on Windows drives"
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
    },
    /// List fixed drives with free space.
    Drives,
    /// List installed desktop and Microsoft Store apps with size and last use.
    Apps,
    /// Scan a drive or folder and print removal suggestions. Changes nothing.
    Suggest {
        /// Drive or folder, for example C:
        root: String,
    },
    /// Scan a drive or folder and list duplicate files. Changes nothing.
    Dupes {
        /// Drive or folder, for example C:\Users
        root: String,
        /// Minimum file size in MiB.
        #[arg(long, default_value_t = 5)]
        min_mb: u64,
    },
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

fn run(cli: Cli) -> Result<(), String> {
    let out = Out::new();
    let mut stdout = std::io::stdout().lock();
    match cli.command {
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
            let drives = sift_core::drives::fixed_drives();
            if cli.json {
                writeln!(stdout, "{}", serde_json::to_string_pretty(&drives).unwrap()).ok();
            } else {
                for d in drives {
                    writeln!(
                        stdout,
                        "{} {}  {}  {} free of {}  {}",
                        out.info(),
                        d.root,
                        d.filesystem,
                        human(d.free),
                        human(d.total),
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
                        writeln!(stdout, "       {}", f.path).ok();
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
        Command::Scan { root, top, threads } => {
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
                    "{} scanned {} in {:.2} s: {} files, {} folders, {} on disk ({} threads)",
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
                        "{} {} folders could not be read without admin rights",
                        out.warn(),
                        r.denied
                    )
                    .ok();
                }
                writeln!(stdout, "\n{} largest top-level folders", out.info()).ok();
                for (p, b) in &folders {
                    writeln!(stdout, "  {:>10}  {p}", human(*b)).ok();
                }
                writeln!(stdout, "\n{} largest files", out.info()).ok();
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
            let out = Out::new();
            eprintln!("{} {msg}", out.tag("[x]", (255, 92, 108)));
            ExitCode::from(1)
        }
    }
}
