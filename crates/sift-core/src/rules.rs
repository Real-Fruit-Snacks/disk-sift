//! Turns a scan and the app list into ranked removal suggestions.
//!
//! Every suggestion carries a plain reason, a risk level and the one action the
//! app is allowed to take on it. Nothing is ever removed without the user
//! confirming that exact target.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};
use winreg::RegKey;

use crate::apps::App;
use crate::tree::{Tree, FLAG_CLOUD, FLAG_LINK};

const MB: u64 = 1024 * 1024;
const GB: u64 = 1024 * MB;
const DAY: i64 = 86_400;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    /// Rebuilt or re-downloaded automatically. Removing it loses nothing.
    Safe,
    /// Probably not needed, but only the user can tell.
    Review,
    /// Information only: the app shows how to reclaim it but takes no action.
    Info,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    /// Delete everything inside the folder, keep the folder. Files in use are skipped.
    ClearContents { path: String },
    /// Move the file or folder to the Recycle Bin (local fixed drives).
    Recycle { path: String },
    /// Permanently delete the file or folder without a Recycle Bin (network
    /// and removable drives).
    DeletePermanent { path: String },
    /// Run the app's own uninstaller.
    Uninstall { app_id: String },
    /// Empty the Recycle Bin on every drive.
    EmptyRecycleBin,
    /// Open the location in Explorer; the reason explains what to do.
    Reveal { path: String },
    /// No action, the reason explains the command or setting to use.
    None,
}

#[derive(Debug, Clone, Serialize)]
pub struct Suggestion {
    pub id: String,
    pub category: &'static str,
    pub title: String,
    pub path: Option<String>,
    pub bytes: u64,
    pub reason: String,
    pub risk: Risk,
    pub action: Action,
    /// Unix seconds of the newest change inside the target, when known.
    pub modified: Option<i64>,
}

/// Environment-derived folders the rules refer to.
pub struct Env {
    pub user_profile: String,
    pub local_app_data: String,
    pub app_data: String,
    pub temp: String,
    pub windir: String,
    pub system_drive: String,
    pub now: i64,
}

impl Env {
    pub fn from_process() -> Self {
        let get = |k: &str, d: &str| std::env::var(k).unwrap_or_else(|_| d.to_string());
        let user_profile = get("USERPROFILE", r"C:\Users\Default");
        Self {
            local_app_data: get("LOCALAPPDATA", &format!(r"{user_profile}\AppData\Local")),
            app_data: get("APPDATA", &format!(r"{user_profile}\AppData\Roaming")),
            temp: get("TEMP", &format!(r"{user_profile}\AppData\Local\Temp")),
            windir: get("windir", r"C:\Windows"),
            system_drive: get("SystemDrive", "C:"),
            user_profile,
            now: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0),
        }
    }
}

fn unix(ft: u64) -> i64 {
    crate::ntdir::filetime_to_unix(ft)
}

/// "3 months ago", "2 years ago".
pub fn age(now: i64, then: i64) -> String {
    let days = (now - then).max(0) / DAY;
    match days {
        0 => "today".into(),
        1 => "yesterday".into(),
        2..=59 => format!("{days} days ago"),
        60..=364 => format!("{} months ago", days / 30),
        365..=729 => "1 year ago".into(),
        _ => format!("{} years ago", days / 365),
    }
}

struct Known {
    rel: &'static str,
    base: fn(&Env) -> String,
    category: &'static str,
    title: &'static str,
    reason: &'static str,
    min: u64,
}

fn local(e: &Env) -> String {
    e.local_app_data.clone()
}
fn profile(e: &Env) -> String {
    e.user_profile.clone()
}
fn windir(e: &Env) -> String {
    e.windir.clone()
}
fn temp(e: &Env) -> String {
    e.temp.clone()
}

/// Folders whose contents Windows or a tool rebuilds on demand.
const KNOWN: &[Known] = &[
    Known { rel: "", base: temp, category: "Temporary files", title: "Your temporary files", reason: "Scratch space for installers and apps. Files still in use are skipped.", min: 50 * MB },
    Known { rel: "Temp", base: windir, category: "Temporary files", title: "Windows temporary files", reason: "System scratch space. Clearing needs admin rights; files in use are skipped.", min: 50 * MB },
    Known { rel: r"SoftwareDistribution\Download", base: windir, category: "Windows Update", title: "Downloaded Windows updates", reason: "Update packages that are already installed. Windows downloads again anything it still needs. Needs admin rights.", min: 100 * MB },
    Known { rel: "Minidump", base: windir, category: "Crash dumps", title: "Windows crash dumps", reason: "Memory dumps from past crashes, only useful when debugging them.", min: 10 * MB },
    Known { rel: "CrashDumps", base: local, category: "Crash dumps", title: "App crash dumps", reason: "Memory dumps from apps that crashed, only useful when debugging them.", min: 50 * MB },
    Known { rel: r"Microsoft\Windows\WER", base: local, category: "Crash dumps", title: "Windows error reports", reason: "Queued and archived error reports.", min: 50 * MB },
    Known { rel: "D3DSCache", base: local, category: "Shader caches", title: "DirectX shader cache", reason: "Compiled shaders. Games rebuild them, so the first launch after clearing may stutter briefly.", min: 200 * MB },
    Known { rel: r"NVIDIA\DXCache", base: local, category: "Shader caches", title: "NVIDIA DirectX shader cache", reason: "Compiled shaders, rebuilt by the driver on demand.", min: 200 * MB },
    Known { rel: r"NVIDIA\GLCache", base: local, category: "Shader caches", title: "NVIDIA OpenGL shader cache", reason: "Compiled shaders, rebuilt by the driver on demand.", min: 200 * MB },
    Known { rel: r"AMD\DxCache", base: local, category: "Shader caches", title: "AMD shader cache", reason: "Compiled shaders, rebuilt by the driver on demand.", min: 200 * MB },
    Known { rel: "npm-cache", base: local, category: "Package caches", title: "npm cache", reason: "Downloaded npm packages. npm downloads again what a project needs.", min: 200 * MB },
    Known { rel: r"pip\Cache", base: local, category: "Package caches", title: "pip cache", reason: "Downloaded Python wheels. pip downloads again what it needs.", min: 200 * MB },
    Known { rel: r"Yarn\Cache", base: local, category: "Package caches", title: "Yarn cache", reason: "Downloaded Yarn packages, fetched again on the next install.", min: 200 * MB },
    Known { rel: "go-build", base: local, category: "Package caches", title: "Go build cache", reason: "Compiled Go packages, rebuilt on the next go build.", min: 500 * MB },
    Known { rel: r".cargo\registry\cache", base: profile, category: "Package caches", title: "Cargo download cache", reason: "Downloaded crate archives. Cargo fetches again what a build needs.", min: 500 * MB },
    Known { rel: r".cargo\registry\src", base: profile, category: "Package caches", title: "Cargo unpacked crate sources", reason: "Unpacked crate source files. Cargo unpacks them again from the registry when needed.", min: 300 * MB },
    Known { rel: r"uv\cache", base: local, category: "Package caches", title: "uv cache", reason: "Downloaded Python packages and wheels cached by uv.", min: 200 * MB },
    Known { rel: "ms-playwright", base: local, category: "Browser caches", title: "Playwright browser binaries", reason: "Headless browsers installed by Playwright. `playwright install` fetches them again.", min: 300 * MB },
    Known { rel: r".gradle\caches", base: profile, category: "Package caches", title: "Gradle caches", reason: "Downloaded dependencies and build outputs, fetched again by the next build.", min: 500 * MB },
    Known { rel: r".nuget\packages", base: profile, category: "Package caches", title: "NuGet packages", reason: "Downloaded .NET packages, restored again by the next build.", min: GB },
];

/// Large optional developer and model data folders that need user review before removal.
const REVIEW_KNOWN: &[Known] = &[
    Known { rel: r"pnpm\store", base: local, category: "Package caches", title: "pnpm content store", reason: "Hard-linked into pnpm projects. Run `pnpm store prune` to free unreferenced packages without breaking active projects.", min: 500 * MB },
    Known { rel: r".cache\huggingface", base: profile, category: "Model caches", title: "Hugging Face model cache", reason: "Downloaded ML model weights and datasets. Remove unused models with `huggingface-cli delete-cache` or inspect the hub folder.", min: GB },
    Known { rel: r".ollama\models", base: profile, category: "Model caches", title: "Ollama local models", reason: "Downloaded local language models. List with `ollama list` and remove unused ones with `ollama rm <model>`.", min: GB },
    Known { rel: r".lmstudio\models", base: profile, category: "Model caches", title: "LM Studio local models", reason: "Downloaded GGUF/MLX model files. Remove models you no longer run from LM Studio or Explorer.", min: GB },
    Known { rel: r".cache\torch", base: profile, category: "Model caches", title: "PyTorch cache", reason: "Cached PyTorch weights and compiled kernels. Re-downloaded on demand when a script needs them.", min: 500 * MB },
    Known { rel: r".conda\pkgs", base: profile, category: "Package caches", title: "Conda package cache", reason: "Cached Conda tarballs and unpacked packages. Run `conda clean --all` to prune unused packages safely.", min: 500 * MB },
    Known { rel: r"mamba\pkgs", base: local, category: "Package caches", title: "Mamba package cache", reason: "Cached Mamba packages. Run `mamba clean --all` to reclaim unused archives.", min: 500 * MB },
    Known { rel: r".rustup\toolchains", base: profile, category: "Developer toolchains", title: "Rustup toolchains", reason: "Installed Rust compiler toolchains. Run `rustup toolchain list` and remove older ones with `rustup toolchain uninstall <name>`.", min: GB },
    Known { rel: r"Docker\wsl", base: local, category: "Virtual disks", title: "Docker Desktop WSL data", reason: "Docker images, layers, and build cache. Run `docker system df` and `docker system prune` to reclaim space.", min: 2 * GB },
    Known { rel: "JetBrains", base: local, category: "IDE caches", title: "JetBrains IDE caches", reason: "Caches and indexes for JetBrains IDEs, including older versions. Remove caches for versions you no longer use.", min: GB },
    Known { rel: r"Android\Sdk\system-images", base: local, category: "Emulator images", title: "Android emulator system images", reason: "Android Virtual Device OS images. Remove images you no longer test against, or manage them in Android Studio.", min: GB },
    Known { rel: r".android\avd", base: profile, category: "Emulator images", title: "Android virtual devices (AVD)", reason: "Virtual device disks and snapshots. Deleting removes emulator state.", min: GB },
];

/// Browser profile folders that hold a cache directory per profile.
const BROWSERS: &[(&str, &str)] = &[
    (r"Google\Chrome\User Data", "Chrome"),
    (r"Microsoft\Edge\User Data", "Edge"),
    (r"BraveSoftware\Brave-Browser\User Data", "Brave"),
    (r"BraveSoftware\Brave-Origin\User Data", "Brave Origin"),
    (r"Vivaldi\User Data", "Vivaldi"),
];
const BROWSER_CACHES: &[&str] = &[
    "Cache",
    "Code Cache",
    "GPUCache",
    "Service Worker\\CacheStorage",
];

/// Project build output that its tool recreates.
struct DevRule {
    dir: &'static str,
    marker_sibling: &'static [&'static str],
    marker_inside: &'static [&'static str],
    title: &'static str,
    reason: &'static str,
    risk: Risk,
}

const DEV: &[DevRule] = &[
    DevRule { dir: "node_modules", marker_sibling: &["package.json"], marker_inside: &[], title: "node_modules", reason: "Installed npm packages. `npm install` recreates them.", risk: Risk::Safe },
    DevRule { dir: "target", marker_sibling: &["Cargo.toml"], marker_inside: &["CACHEDIR.TAG"], title: "Rust target folder", reason: "Cargo build output. `cargo build` recreates it.", risk: Risk::Safe },
    DevRule { dir: ".next", marker_sibling: &["package.json"], marker_inside: &[], title: "Next.js build cache", reason: "Next.js build output, recreated by the next build.", risk: Risk::Safe },
    DevRule { dir: ".venv", marker_sibling: &[], marker_inside: &["pyvenv.cfg"], title: "Python virtual environment", reason: "Installed Python packages for one project. Recreate with the project's requirements file.", risk: Risk::Review },
    DevRule { dir: "venv", marker_sibling: &[], marker_inside: &["pyvenv.cfg"], title: "Python virtual environment", reason: "Installed Python packages for one project. Recreate with the project's requirements file.", risk: Risk::Review },
    DevRule { dir: "obj", marker_sibling: &[".csproj", ".fsproj", ".vbproj"], marker_inside: &[], title: ".NET obj folder", reason: "Intermediate .NET build output, recreated by the next build.", risk: Risk::Safe },
    DevRule { dir: "build", marker_sibling: &["build.gradle", "build.gradle.kts"], marker_inside: &[], title: "Gradle build folder", reason: "Gradle build output, recreated by the next build.", risk: Risk::Safe },
];

const DISK_IMAGE: &[&str] = &["iso", "img", "vhd", "vhdx", "vmdk", "qcow2", "wim", "esd"];
const INSTALLER: &[&str] = &["exe", "msi", "msix", "msixbundle", "appx"];
const ARCHIVE: &[&str] = &["zip", "7z", "rar", "tar", "gz", "tgz", "xz", "zst", "bz2"];
const VIDEO: &[&str] = &["mp4", "mkv", "mov", "avi", "wmv", "m4v", "webm", "ts"];

fn ext(name: &str) -> String {
    name.rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default()
}

fn starts_with_ci(path: &str, prefix: &str) -> bool {
    path.get(..prefix.len())
        .is_some_and(|h| h.eq_ignore_ascii_case(prefix))
}

/// Folders where files belong to Windows or installed programs. Large-file and
/// dev-folder rules never look inside them.
fn is_system_area(path: &str, env: &Env) -> bool {
    let sd = &env.system_drive;
    let lower = path.to_ascii_lowercase();
    starts_with_ci(path, &env.windir)
        || starts_with_ci(path, &format!(r"{sd}\Program Files"))
        || starts_with_ci(path, &format!(r"{sd}\ProgramData"))
        || starts_with_ci(path, &format!(r"{sd}\$Recycle.Bin"))
        || starts_with_ci(path, &format!(r"{sd}\System Volume Information"))
        || starts_with_ci(path, &format!(r"{sd}\Recovery"))
        || lower.contains(r"\appdata\")
        || lower.ends_with(r"\appdata")
}

/// Reads WSL2 distro `BasePath -> DistributionName` from the current user's registry.
pub(crate) fn wsl_distros() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Ok(lxss) = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(r"Software\Microsoft\Windows\CurrentVersion\Lxss", KEY_READ)
    else {
        return out;
    };
    for sub in lxss.enum_keys().flatten() {
        let Ok(k) = lxss.open_subkey_with_flags(&sub, KEY_READ) else {
            continue;
        };
        let Ok(name) = k.get_value::<String, _>("DistributionName") else {
            continue;
        };
        let Ok(base) = k.get_value::<String, _>("BasePath") else {
            continue;
        };
        let clean_base = base
            .trim()
            .strip_prefix(r"\\?\")
            .unwrap_or(base.trim())
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if !name.trim().is_empty() && clean_base.len() > 3 {
            out.push((clean_base, name.trim().to_string()));
        }
    }
    out
}

struct Builder<'a> {
    tree: &'a Tree,
    env: &'a Env,
    wsl: Vec<(String, String)>,
    supports_recycle: bool,
    out: Vec<Suggestion>,
}

impl Builder<'_> {
    fn push(&mut self, s: Suggestion) {
        self.out.push(s);
    }

    fn known_folders(&mut self) {
        for k in KNOWN {
            let base = (k.base)(self.env);
            let path = if k.rel.is_empty() {
                base
            } else {
                format!("{base}\\{}", k.rel)
            };
            let Some(idx) = self.tree.find(&path) else {
                continue;
            };
            let n = self.tree.get(idx);
            if !n.is_dir() || n.alloc < k.min {
                continue;
            }
            let path = self.tree.path(idx);
            self.push(Suggestion {
                id: format!("known:{path}"),
                category: k.category,
                title: k.title.into(),
                bytes: n.alloc,
                reason: k.reason.into(),
                risk: Risk::Safe,
                action: Action::ClearContents { path: path.clone() },
                modified: Some(unix(n.modified)),
                path: Some(path),
            });
        }

        for k in REVIEW_KNOWN {
            let base = (k.base)(self.env);
            let path = if k.rel.is_empty() {
                base
            } else {
                format!("{base}\\{}", k.rel)
            };
            let Some(idx) = self.tree.find(&path) else {
                continue;
            };
            let n = self.tree.get(idx);
            if !n.is_dir() || n.alloc < k.min {
                continue;
            }
            let path = self.tree.path(idx);
            self.push(Suggestion {
                id: format!("review:{path}"),
                category: k.category,
                title: k.title.into(),
                bytes: n.alloc,
                reason: k.reason.into(),
                risk: Risk::Review,
                action: Action::Reveal { path: path.clone() },
                modified: Some(unix(n.modified)),
                path: Some(path),
            });
        }

        // Windows.old: only Disk Cleanup or Storage settings can remove it cleanly.
        let old = format!(r"{}\Windows.old", self.env.system_drive);
        if let Some(idx) = self.tree.find(&old) {
            let n = self.tree.get(idx);
            if n.alloc > 0 {
                self.push(Suggestion {
                    id: "windows-old".into(),
                    category: "Windows Update",
                    title: "Previous Windows installation".into(),
                    path: Some(self.tree.path(idx)),
                    bytes: n.alloc,
                    reason: "Kept for rolling back a Windows upgrade. Remove it from Settings > System > Storage > Temporary files > Previous Windows installation(s).".into(),
                    risk: Risk::Info,
                    action: Action::None,
                    modified: Some(unix(n.modified)),
                });
            }
        }

        // hiberfil.sys
        let hib = format!(r"{}\hiberfil.sys", self.env.system_drive);
        if let Some(idx) = self.tree.find(&hib) {
            let n = self.tree.get(idx);
            if n.alloc >= GB {
                self.push(Suggestion {
                    id: "hiberfil".into(),
                    category: "System files",
                    title: "Hibernation file".into(),
                    path: Some(self.tree.path(idx)),
                    bytes: n.alloc,
                    reason: "Holds memory contents for hibernate and Fast Startup. If you never hibernate, run `powercfg /h off` in an admin terminal to remove it.".into(),
                    risk: Risk::Info,
                    action: Action::None,
                    modified: None,
                });
            }
        }
    }

    fn browsers(&mut self) {
        for (rel, browser) in BROWSERS {
            let root = format!("{}\\{rel}", self.env.local_app_data);
            let Some(ud) = self.tree.find(&root) else {
                continue;
            };
            let mut total = 0u64;
            let mut paths = Vec::new();
            for profile in self.tree.child_indices(ud) {
                let pn = self.tree.get(profile);
                if !pn.is_dir() || pn.is_deleted() {
                    continue;
                }
                let ppath = self.tree.path(profile);
                for cache in BROWSER_CACHES {
                    if let Some(c) = self.tree.find(&format!("{ppath}\\{cache}")) {
                        let n = self.tree.get(c);
                        if n.alloc >= 20 * MB {
                            total += n.alloc;
                            paths.push((self.tree.path(c), n.alloc));
                        }
                    }
                }
            }
            if total < 200 * MB {
                continue;
            }
            for (p, b) in paths {
                let leaf = p.rsplit('\\').next().unwrap_or("").to_string();
                self.push(Suggestion {
                    id: format!("browser:{p}"),
                    category: "Browser caches",
                    title: format!("{browser} {leaf}"),
                    path: Some(p.clone()),
                    bytes: b,
                    reason: format!("Cached web content. {browser} downloads it again as you browse. Close {browser} first so nothing is skipped."),
                    risk: Risk::Safe,
                    action: Action::ClearContents { path: p },
                    modified: None,
                });
            }
        }
    }

    fn walk(&mut self) {
        let t = self.tree;
        // Index of each directory's child names for sibling checks.
        for i in 1..t.nodes.len() as u32 {
            let n = t.get(i);
            if n.flags & FLAG_LINK != 0 || n.is_deleted() {
                continue;
            }
            if n.is_dir() {
                self.dev_dir(i);
            } else {
                self.large_file(i);
            }
        }
    }

    fn dev_dir(&mut self, i: u32) {
        let t = self.tree;
        let n = t.get(i);
        if n.alloc < 100 * MB {
            return;
        }
        let Some(rule) = DEV.iter().find(|r| r.dir.eq_ignore_ascii_case(&n.name)) else {
            return;
        };
        let parent = n.parent;
        let siblings_ok = rule.marker_sibling.is_empty()
            || t.children(parent).iter().any(|c| {
                !c.is_dir()
                    && !c.is_deleted()
                    && rule.marker_sibling.iter().any(|m| {
                        if m.starts_with('.') {
                            c.name.to_ascii_lowercase().ends_with(m)
                        } else {
                            c.name.eq_ignore_ascii_case(m)
                        }
                    })
            });
        let inside_ok = rule.marker_inside.is_empty()
            || t.children(i).iter().any(|c| {
                !c.is_deleted()
                    && rule
                        .marker_inside
                        .iter()
                        .any(|m| c.name.eq_ignore_ascii_case(m))
            });
        // Rust target folders carry CACHEDIR.TAG even without a sibling Cargo.toml (workspaces).
        let ok = if rule.dir == "target" {
            inside_ok
        } else {
            siblings_ok && inside_ok
        };
        if !ok {
            return;
        }
        let path = t.path(i);
        if is_system_area(&path, self.env) {
            return;
        }
        // Skip nested copies (node_modules inside node_modules).
        let mut p = parent;
        while p != crate::tree::NO_PARENT {
            if t.get(p).name.eq_ignore_ascii_case(rule.dir) {
                return;
            }
            p = t.get(p).parent;
        }
        let project = t.path(parent);
        let sibling_mod = t
            .child_indices(parent)
            .filter(|&c| c != i && !t.get(c).is_deleted())
            .map(|c| t.get(c).modified)
            .max()
            .unwrap_or(0);
        let changed = unix(if sibling_mod > 0 {
            sibling_mod
        } else {
            t.get(parent).modified
        });
        let days = if changed > 0 {
            (self.env.now - changed) / DAY
        } else {
            i64::MAX
        };
        let (risk, note) = if changed <= 0 {
            (rule.risk, String::new())
        } else if rule.risk == Risk::Safe && days < 14 {
            (
                Risk::Review,
                format!(
                    "Active project — last changed {}.",
                    age(self.env.now, changed)
                ),
            )
        } else {
            (
                rule.risk,
                format!("Project last changed {}.", age(self.env.now, changed)),
            )
        };
        let mut reason = if note.is_empty() {
            rule.reason.to_string()
        } else {
            format!("{} {note}", rule.reason)
        };
        let (risk, action) = if self.supports_recycle {
            (risk, Action::Recycle { path: path.clone() })
        } else {
            reason.push_str(" Network or removable drive — deletes permanently (no Recycle Bin).");
            (Risk::Review, Action::DeletePermanent { path: path.clone() })
        };
        self.push(Suggestion {
            id: format!("dev:{path}"),
            category: "Developer build output",
            title: format!(
                "{} in {}",
                rule.title,
                project.rsplit('\\').next().unwrap_or(&project)
            ),
            bytes: n.alloc,
            reason,
            risk,
            action,
            modified: (changed > 0).then_some(changed),
            path: Some(path),
        });
    }

    fn large_file(&mut self, i: u32) {
        let t = self.tree;
        let n = t.get(i);
        if n.alloc < 100 * MB || n.flags & FLAG_CLOUD != 0 || n.is_deleted() {
            return;
        }
        let e = ext(&n.name);
        let path = t.path(i);

        // Large WSL / Hyper-V virtual disks can hold gigabytes of free blocks
        // that Windows only reclaims after compaction (check even under AppData).
        if e == "vhdx" && n.alloc >= 4 * GB {
            let modified = unix(n.modified);
            let lower_path = path.to_ascii_lowercase();
            let distro = self
                .wsl
                .iter()
                .find(|(base, _)| {
                    lower_path.len() > base.len()
                        && lower_path.starts_with(base.as_str())
                        && lower_path.as_bytes()[base.len()] == b'\\'
                })
                .map(|(_, name)| name.as_str());
            let is_wsl = distro.is_some()
                || lower_path.contains("wsl")
                || n.name.eq_ignore_ascii_case("ext4.vhdx");
            let cmd = if is_wsl {
                "Run `wsl --shutdown`, then compact with `Optimize-VHD -Path \"<file>\" -Mode Full` (or `diskpart` -> `select vdisk file=\"<file>\"` -> `compact vdisk`)."
            } else {
                "Shut down the VM, then reclaim unused space with `Optimize-VHD -Path \"<file>\" -Mode Full` (or `diskpart` `compact vdisk`)."
            };
            let label = match distro {
                Some(d) => format!("{} (WSL: {d})", n.name),
                None => format!(
                    "{} ({})",
                    n.name,
                    path.rsplit('\\').nth(1).unwrap_or("virtual disk")
                ),
            };
            self.push(Suggestion {
                id: format!("vhdx:{path}"),
                category: "Virtual disks",
                title: label,
                bytes: n.alloc,
                reason: format!("Virtual disk image. {cmd}"),
                risk: Risk::Info,
                action: Action::Reveal { path: path.clone() },
                modified: Some(modified),
                path: Some(path),
            });
            return;
        }

        if is_system_area(&path, self.env) {
            return;
        }
        let modified = unix(n.modified);
        let days = (self.env.now - modified) / DAY;
        let in_downloads = starts_with_ci(&path, &format!(r"{}\Downloads\", self.env.user_profile));
        let (category, why, min_days, min_size) = if DISK_IMAGE.contains(&e.as_str()) {
            (
                "Disk images",
                "Disk image. If it was used to install something, it is no longer needed.",
                30,
                500 * MB,
            )
        } else if in_downloads && INSTALLER.contains(&e.as_str()) {
            (
                "Old downloads",
                "Installer in Downloads. The program it installed does not need it.",
                30,
                100 * MB,
            )
        } else if in_downloads && ARCHIVE.contains(&e.as_str()) {
            (
                "Old downloads",
                "Archive in Downloads. If it was extracted, the archive is a second copy.",
                30,
                500 * MB,
            )
        } else if VIDEO.contains(&e.as_str()) {
            ("Large videos", "Large video file.", 180, GB)
        } else {
            (
                "Large files",
                "Large file not changed in a long time.",
                180,
                2 * GB,
            )
        };
        if days < min_days || n.alloc < min_size {
            return;
        }
        let mut reason = format!("{why} Last changed {}.", age(self.env.now, modified));
        let action = if self.supports_recycle {
            Action::Recycle { path: path.clone() }
        } else {
            reason.push_str(" Network or removable drive — deletes permanently (no Recycle Bin).");
            Action::DeletePermanent { path: path.clone() }
        };
        self.push(Suggestion {
            id: format!("file:{path}"),
            category,
            title: n.name.to_string(),
            bytes: n.alloc,
            reason,
            risk: Risk::Review,
            action,
            modified: Some(modified),
            path: Some(path),
        });
    }
}

fn app_rules(apps: &[App], env: &Env, out: &mut Vec<Suggestion>) {
    for a in apps {
        if a.size < 300 * MB || a.uninstall.is_none() && a.quiet_uninstall.is_none() {
            continue;
        }
        let installed_days = a
            .installed
            .as_deref()
            .and_then(parse_date)
            .map(|t| (env.now - t) / DAY);
        let (reason, modified) = match a.last_used {
            Some(t) if (env.now - t) / DAY >= 120 => (
                match a.last_used_source {
                    Some("Steam") => format!("Last played {} (from Steam).", age(env.now, t)),
                    src => format!(
                        "Last opened {} (from {}).",
                        age(env.now, t),
                        src.unwrap_or("usage history")
                    ),
                },
                Some(t),
            ),
            Some(_) => continue,
            None if installed_days.is_some_and(|d| d >= 180) && a.size >= GB => (
                format!(
                    "No launch recorded in Windows usage history. Installed {}.",
                    a.installed.clone().unwrap_or_default()
                ),
                None,
            ),
            None => continue,
        };
        out.push(Suggestion {
            id: format!("app:{}", a.id),
            category: "Unused apps",
            title: a.name.clone(),
            path: a.install_location.clone(),
            bytes: a.size,
            reason: format!(
                "{reason} {}",
                if a.size_measured {
                    "Size measured on disk."
                } else {
                    "Size is the installer's estimate."
                }
            ),
            risk: Risk::Review,
            action: Action::Uninstall {
                app_id: a.id.clone(),
            },
            modified,
        });
    }
}

/// `YYYY-MM-DD` to Unix seconds at midnight UTC.
pub fn parse_date(s: &str) -> Option<i64> {
    let mut it = s.split('-');
    let y: i64 = it.next()?.parse().ok()?;
    let m: i64 = it.next()?.parse().ok()?;
    let d: i64 = it.next()?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Days from civil (Howard Hinnant).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * DAY)
}

/// Returns the authoritative [`Risk`] when `path` is an exact verified
/// `ClearContents` cache/temp directory defined in [`KNOWN`] or [`BROWSERS`],
/// independent of whether a scan tree is currently loaded for that drive.
pub fn is_verified_clear_contents_path(path: &str, env: &Env) -> Option<Risk> {
    let lex = crate::actions::normalize_target_path(path).ok()?;
    let lex_lower = lex.to_lowercase();
    for k in KNOWN {
        let base = (k.base)(env);
        let raw = if k.rel.is_empty() {
            base
        } else {
            format!("{base}\\{}", k.rel)
        };
        if let Ok(norm) = crate::actions::normalize_target_path(&raw) {
            if norm.to_lowercase() == lex_lower {
                return Some(Risk::Safe);
            }
        }
    }
    for &(rel, _) in BROWSERS {
        let raw_base = format!("{}\\{rel}", env.local_app_data);
        let Ok(base_norm) = crate::actions::normalize_target_path(&raw_base) else {
            continue;
        };
        let prefix = format!("{}\\", base_norm.to_lowercase());
        let Some(rest) = lex_lower.strip_prefix(&prefix) else {
            continue;
        };
        // Expect `<single-profile-dir>\<browser-cache-subpath>` with no extra nesting.
        let Some((profile_seg, cache_sub)) = rest.split_once('\\') else {
            continue;
        };
        if profile_seg.is_empty() || profile_seg.contains('\\') {
            continue;
        }
        if BROWSER_CACHES.iter().any(|c| c.to_lowercase() == cache_sub) {
            return Some(Risk::Safe);
        }
    }
    None
}

/// Builds suggestions from a scan (optional) and the app list.
pub fn suggest(
    tree: Option<&Tree>,
    apps: &[App],
    recycle_bin_bytes: u64,
    env: &Env,
) -> Vec<Suggestion> {
    let mut out = Vec::new();
    if let Some(tree) = tree {
        let supports_recycle = tree
            .nodes
            .first()
            .is_some_and(|r| crate::actions::supports_recycle_bin(&r.name));
        let mut b = Builder {
            tree,
            env,
            wsl: wsl_distros(),
            supports_recycle,
            out: Vec::new(),
        };
        b.known_folders();
        b.browsers();
        b.walk();
        out = b.out;
    }
    app_rules(apps, env, &mut out);
    if recycle_bin_bytes >= 100 * MB {
        out.push(Suggestion {
            id: "recycle-bin".into(),
            category: "Recycle Bin",
            title: "Recycle Bin".into(),
            path: None,
            bytes: recycle_bin_bytes,
            reason:
                "Files you already deleted. They still use disk space until the bin is emptied."
                    .into(),
            risk: Risk::Safe,
            action: Action::EmptyRecycleBin,
            modified: None,
        });
    }

    // Drop suggestions nested inside another destructive or review-root folder
    // (such as .ollama\models or .cache\huggingface) to prevent double counting
    // and avoid offering raw internal blobs for deletion.
    let mut paths: Vec<String> = out
        .iter()
        .filter(|s| {
            matches!(
                s.action,
                Action::ClearContents { .. }
                    | Action::Recycle { .. }
                    | Action::DeletePermanent { .. }
                    | Action::Uninstall { .. }
            ) || s.id.starts_with("review:")
        })
        .filter_map(|s| s.path.as_ref().map(|p| p.to_ascii_lowercase() + "\\"))
        .collect();
    paths.sort();
    paths.dedup();
    out.retain(|s| {
        let Some(p) = &s.path else { return true };
        let lp = p.to_ascii_lowercase();
        !paths
            .iter()
            .any(|q| lp.len() + 1 > q.len() && lp.starts_with(q.as_str()))
    });

    // Dedupe by id, then rank: safe first, then review, then info; biggest first.
    let mut seen: HashMap<String, ()> = HashMap::new();
    out.retain(|s| seen.insert(s.id.clone(), ()).is_none());
    out.sort_by(|a, b| a.risk.cmp(&b.risk).then(b.bytes.cmp(&a.bytes)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_parse() {
        assert_eq!(parse_date("1970-01-01"), Some(0));
        assert_eq!(parse_date("2000-03-01"), Some(951_868_800));
        assert_eq!(parse_date("2024-13-01"), None);
    }

    #[test]
    fn ages_read_plainly() {
        assert_eq!(age(100 * DAY, 100 * DAY), "today");
        assert_eq!(age(100 * DAY, 90 * DAY), "10 days ago");
        assert_eq!(age(1000 * DAY, 700 * DAY), "10 months ago");
        assert_eq!(age(2000 * DAY, 1000 * DAY), "2 years ago");
    }

    #[test]
    fn verified_clear_contents_matches_known_and_browser_caches_only() {
        let env = Env {
            user_profile: r"C:\Users\me".into(),
            local_app_data: r"C:\Users\me\AppData\Local".into(),
            app_data: r"C:\Users\me\AppData\Roaming".into(),
            temp: r"C:\Users\me\AppData\Local\Temp".into(),
            windir: r"C:\Windows".into(),
            system_drive: "C:".into(),
            now: 0,
        };
        assert_eq!(
            is_verified_clear_contents_path(r"C:\Users\me\AppData\Local\Temp", &env),
            Some(Risk::Safe)
        );
        assert_eq!(
            is_verified_clear_contents_path(r"C:\Users\me\AppData\Local\npm-cache", &env),
            Some(Risk::Safe)
        );
        assert_eq!(
            is_verified_clear_contents_path(
                r"C:\Users\me\AppData\Local\Google\Chrome\User Data\Default\Cache",
                &env
            ),
            Some(Risk::Safe)
        );
        assert_eq!(
            is_verified_clear_contents_path(
                r"C:\Users\me\AppData\Local\Google\Chrome\User Data\Profile 1\Service Worker\CacheStorage",
                &env
            ),
            Some(Risk::Safe)
        );
        // Arbitrary folder or review-only folder must NOT match ClearContents.
        assert_eq!(
            is_verified_clear_contents_path(r"C:\Users\me\Documents", &env),
            None
        );
        assert_eq!(
            is_verified_clear_contents_path(r"C:\Users\me\AppData\Local\pnpm\store", &env),
            None
        );
        assert_eq!(
            is_verified_clear_contents_path(
                r"C:\Users\me\AppData\Local\Google\Chrome\User Data\Default\Bookmarks",
                &env
            ),
            None
        );
    }

    #[test]
    fn system_areas_are_excluded() {
        let env = Env {
            user_profile: r"C:\Users\me".into(),
            local_app_data: r"C:\Users\me\AppData\Local".into(),
            app_data: r"C:\Users\me\AppData\Roaming".into(),
            temp: r"C:\Users\me\AppData\Local\Temp".into(),
            windir: r"C:\Windows".into(),
            system_drive: "C:".into(),
            now: 0,
        };
        assert!(is_system_area(r"C:\Windows\System32\x.dll", &env));
        assert!(is_system_area(r"C:\Program Files (x86)\Steam\a.vpk", &env));
        assert!(is_system_area(
            r"C:\Users\me\AppData\Local\Programs\x\node_modules",
            &env
        ));
        assert!(!is_system_area(r"C:\Users\me\code\app\node_modules", &env));
        assert!(!is_system_area(r"D:\Games\big.iso", &env));
    }

    #[test]
    fn old_downloads_installer_under_500mb_is_suggested_and_deleted_skipped() {
        use crate::tree::{Node, FLAG_DELETED, FLAG_DIR, NO_PARENT};

        let now = 1_750_000_000i64;
        let old_ft = ((now - 45 * DAY) as u64 + 11_644_473_600) * 10_000_000;
        let tree = Tree {
            nodes: vec![
                Node {
                    name: r"C:\".into(),
                    parent: NO_PARENT,
                    first_child: 1,
                    child_count: 1,
                    alloc: 200 * MB,
                    size: 200 * MB,
                    files: 2,
                    modified: old_ft,
                    accessed: 0,
                    flags: FLAG_DIR,
                },
                Node {
                    name: "Users".into(),
                    parent: 0,
                    first_child: 2,
                    child_count: 1,
                    alloc: 200 * MB,
                    size: 200 * MB,
                    files: 2,
                    modified: old_ft,
                    accessed: 0,
                    flags: FLAG_DIR,
                },
                Node {
                    name: "me".into(),
                    parent: 1,
                    first_child: 3,
                    child_count: 1,
                    alloc: 200 * MB,
                    size: 200 * MB,
                    files: 2,
                    modified: old_ft,
                    accessed: 0,
                    flags: FLAG_DIR,
                },
                Node {
                    name: "Downloads".into(),
                    parent: 2,
                    first_child: 4,
                    child_count: 2,
                    alloc: 200 * MB,
                    size: 200 * MB,
                    files: 2,
                    modified: old_ft,
                    accessed: 0,
                    flags: FLAG_DIR,
                },
                Node {
                    name: "setup.exe".into(),
                    parent: 3,
                    first_child: 0,
                    child_count: 0,
                    alloc: 150 * MB,
                    size: 150 * MB,
                    files: 0,
                    modified: old_ft,
                    accessed: 0,
                    flags: 0,
                },
                Node {
                    name: "removed.exe".into(),
                    parent: 3,
                    first_child: 0,
                    child_count: 0,
                    alloc: 150 * MB,
                    size: 150 * MB,
                    files: 0,
                    modified: old_ft,
                    accessed: 0,
                    flags: FLAG_DELETED,
                },
            ],
        };
        let env = Env {
            user_profile: r"C:\Users\me".into(),
            local_app_data: r"C:\Users\me\AppData\Local".into(),
            app_data: r"C:\Users\me\AppData\Roaming".into(),
            temp: r"C:\Users\me\AppData\Local\Temp".into(),
            windir: r"C:\Windows".into(),
            system_drive: "C:".into(),
            now,
        };
        let out = suggest(Some(&tree), &[], 0, &env);
        assert!(out.iter().any(|s| s.title == "setup.exe"));
        assert!(!out.iter().any(|s| s.title == "removed.exe"));
    }

    #[test]
    fn pnpm_store_is_review_reveal_not_clear() {
        assert!(!KNOWN
            .iter()
            .any(|k| k.rel.eq_ignore_ascii_case(r"pnpm\store")));
        assert!(REVIEW_KNOWN
            .iter()
            .any(|k| k.rel.eq_ignore_ascii_case(r"pnpm\store")));
    }

    #[test]
    fn verified_clear_contents_handles_unicode_profile_case_folding() {
        let env = Env {
            user_profile: "C:\\Users\\Caf\u{00E9}".into(),
            local_app_data: "C:\\Users\\Caf\u{00E9}\\AppData\\Local".into(),
            app_data: "C:\\Users\\Caf\u{00E9}\\AppData\\Roaming".into(),
            temp: "C:\\Users\\Caf\u{00E9}\\AppData\\Local\\Temp".into(),
            windir: r"C:\Windows".into(),
            system_drive: "C:".into(),
            now: 0,
        };
        assert_eq!(
            is_verified_clear_contents_path("C:\\Users\\CAF\u{00C9}\\AppData\\Local\\Temp", &env),
            Some(Risk::Safe)
        );
        assert_eq!(
            is_verified_clear_contents_path(
                "C:\\Users\\CAF\u{00C9}\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cache",
                &env
            ),
            Some(Risk::Safe)
        );
    }

    #[test]
    fn non_recycle_bin_tree_downgrades_dev_suggestions_to_review_delete_permanent() {
        use crate::tree::{Node, FLAG_DIR, NO_PARENT};
        let now = 1_750_000_000i64;
        let old_ft = ((now - 60 * DAY) as u64) * 10_000_000 + 116_444_736_000_000_000;
        let tree = Tree {
            nodes: vec![
                Node {
                    name: r"\\fileserver\home".into(),
                    parent: NO_PARENT,
                    first_child: 1,
                    child_count: 1,
                    alloc: 200 * MB,
                    size: 200 * MB,
                    files: 10,
                    modified: old_ft,
                    accessed: 0,
                    flags: FLAG_DIR,
                },
                Node {
                    name: "app".into(),
                    parent: 0,
                    first_child: 2,
                    child_count: 2,
                    alloc: 200 * MB,
                    size: 200 * MB,
                    files: 10,
                    modified: old_ft,
                    accessed: 0,
                    flags: FLAG_DIR,
                },
                Node {
                    name: "package.json".into(),
                    parent: 1,
                    first_child: 0,
                    child_count: 0,
                    alloc: 1024,
                    size: 1024,
                    files: 0,
                    modified: old_ft,
                    accessed: 0,
                    flags: 0,
                },
                Node {
                    name: "node_modules".into(),
                    parent: 1,
                    first_child: 0,
                    child_count: 0,
                    alloc: 200 * MB,
                    size: 200 * MB,
                    files: 10,
                    modified: old_ft,
                    accessed: 0,
                    flags: FLAG_DIR,
                },
            ],
        };
        let env = Env {
            user_profile: r"C:\Users\me".into(),
            local_app_data: r"C:\Users\me\AppData\Local".into(),
            app_data: r"C:\Users\me\AppData\Roaming".into(),
            temp: r"C:\Users\me\AppData\Local\Temp".into(),
            windir: r"C:\Windows".into(),
            system_drive: "C:".into(),
            now,
        };
        let out = suggest(Some(&tree), &[], 0, &env);
        let nm = out
            .iter()
            .find(|s| s.title.contains("node_modules"))
            .expect("node_modules suggestion");
        assert_eq!(nm.risk, Risk::Review);
        assert!(nm.reason.contains("deletes permanently"));
        assert!(matches!(
            &nm.action,
            Action::DeletePermanent { path } if path == r"\\fileserver\home\app\node_modules"
        ));
    }

    const NOW: i64 = 1_750_000_000;

    fn me() -> Env {
        Env {
            user_profile: r"C:\Users\me".into(),
            local_app_data: r"C:\Users\me\AppData\Local".into(),
            app_data: r"C:\Users\me\AppData\Roaming".into(),
            temp: r"C:\Users\me\AppData\Local\Temp".into(),
            windir: r"C:\Windows".into(),
            system_drive: "C:".into(),
            now: NOW,
        }
    }

    /// A scan of drive C with these files: path, size and days since the last change.
    fn scanned(files: &[(&str, u64, i64)]) -> Tree {
        use crate::tree::{Node, FLAG_DIR, NO_PARENT};
        let node = |name: &str, path: &str, parent: u32| {
            let below = format!("{path}\\");
            let of_it = |p: &str| p == path || path.is_empty() || p.starts_with(&below);
            let its = || files.iter().filter(|(p, ..)| of_it(p));
            let days = its().map(|f| f.2).min().unwrap();
            let size = its().map(|f| f.1).sum();
            let file = files.iter().any(|(p, ..)| *p == path);
            Node {
                name: name.into(),
                parent,
                first_child: 0,
                child_count: 0,
                alloc: size,
                size,
                files: 0,
                modified: ((NOW - days * DAY) as u64 + 11_644_473_600) * 10_000_000,
                accessed: 0,
                flags: if file { 0 } else { FLAG_DIR },
            }
        };
        let mut nodes = vec![node(r"C:\", "", NO_PARENT)];
        let mut paths = vec![String::new()];
        let mut at = 0;
        while at < nodes.len() {
            let inside = match &*paths[at] {
                "" => String::new(),
                path => format!("{path}\\"),
            };
            let mut names: Vec<&str> = files
                .iter()
                .filter_map(|(p, ..)| p.strip_prefix(&*inside)?.split('\\').next())
                .collect();
            names.sort_unstable();
            names.dedup();
            nodes[at].first_child = nodes.len() as u32;
            nodes[at].child_count = names.len() as u32;
            for name in names {
                let path = format!("{inside}{name}");
                nodes.push(node(name, &path, at as u32));
                paths.push(path);
            }
            at += 1;
        }
        Tree { nodes }
    }

    fn suggested(files: &[(&str, u64, i64)]) -> Vec<Suggestion> {
        suggest(Some(&scanned(files)), &[], 0, &me())
    }

    #[test]
    fn a_big_file_is_suggested_by_its_kind_size_and_age() {
        for (path, size, days, expected) in [
            (
                r"Users\me\Downloads\setup.exe",
                150 * MB,
                45,
                "Old downloads",
            ),
            (r"Users\me\Downloads\setup.exe", 150 * MB, 29, ""),
            (
                r"Users\me\Downloads\photos.zip",
                600 * MB,
                45,
                "Old downloads",
            ),
            (r"Users\me\Downloads\photos.zip", 400 * MB, 45, ""),
            (r"Users\you\Downloads\setup.exe", 150 * MB, 45, ""),
            (r"Data\photos.zip", 600 * MB, 400, ""),
            (r"Data\photos.zip", 3 * GB, 181, "Large files"),
            (r"Data\photos.zip", 3 * GB, 179, ""),
            (r"Data\film.MKV", 2 * GB - 1, 181, "Large videos"),
            (r"Data\film.MKV", 2 * GB - 1, 179, ""),
            (r"Data\windows.iso", 600 * MB, 45, "Disk images"),
            (r"Data\small.vhdx", 3 * GB, 45, "Disk images"),
            (r"Data\vm\disk.vhdx", 5 * GB, 0, "Virtual disks"),
            (r"Windows\big.bin", 3 * GB, 400, ""),
            (r"Program Files\App\big.bin", 3 * GB, 400, ""),
            (r"ProgramData\App\big.iso", 3 * GB, 400, ""),
        ] {
            let found = suggested(&[(path, size, days)]);
            let kinds: Vec<_> = found.iter().map(|s| s.category).collect();
            let expected: &[&str] = if expected.is_empty() {
                &[]
            } else {
                &[expected]
            };
            assert_eq!(kinds, expected, "{path} {size} {days}");
            for s in found {
                let full = format!(r"C:\{path}");
                // A virtual disk can hold a whole system, so it is only shown.
                let action = match s.category {
                    "Virtual disks" => Action::Reveal { path: full.clone() },
                    _ => Action::Recycle { path: full.clone() },
                };
                assert_eq!((s.path, s.action, s.bytes), (Some(full), action, size));
                assert_ne!(s.risk, Risk::Safe, "{path}");
            }
        }
    }

    #[test]
    fn build_output_needs_its_project_and_an_idle_one_to_be_safe() {
        let found = |files: &[(&str, u64, i64)]| {
            let found = suggested(files);
            let found = found.into_iter().map(|s| (s.path.unwrap(), s.risk));
            found.collect::<Vec<_>>()
        };
        let modules = (r"p\node_modules\a.js", 150 * MB, 60);
        let expected = |risk| vec![(r"C:\p\node_modules".to_string(), risk)];
        assert_eq!(
            found(&[modules, (r"p\package.json", 1, 60)]),
            expected(Risk::Safe)
        );
        // Work on the project makes it a choice, whatever the age of the folder itself.
        assert_eq!(
            found(&[
                modules,
                (r"p\package.json", 1, 60),
                (r"p\src\main.js", 1, 3)
            ]),
            expected(Risk::Review)
        );
        // The name alone says nothing.
        assert_eq!(found(&[modules, (r"p\notes.txt", 1, 60)]), []);
        assert_eq!(found(&[(r"node_modules\a.js", 150 * MB, 60)]), []);
        let small = (modules.0, 99 * MB, 60);
        assert_eq!(found(&[small, (r"p\package.json", 1, 60)]), []);
        // Only the outermost of nested ones.
        assert_eq!(
            found(&[
                (r"p\node_modules\q\node_modules\a.js", 150 * MB, 60),
                (r"p\node_modules\q\package.json", 1, 60),
                (r"p\package.json", 1, 60)
            ]),
            expected(Risk::Safe)
        );

        // Cargo marks its own output. A folder that is only called `target` is left alone.
        let target = (r"r\target\debug\a.rlib", 150 * MB, 60);
        let manifest = (r"r\Cargo.toml", 1, 60);
        assert_eq!(found(&[target, manifest]), []);
        assert_eq!(
            found(&[target, manifest, (r"r\target\CACHEDIR.TAG", 1, 60)]),
            [(r"C:\r\target".to_string(), Risk::Safe)]
        );
        // Another project type goes by the ending of a file next to it.
        let obj = (r"n\obj\a.dll", 150 * MB, 60);
        assert_eq!(found(&[obj, (r"n\csproj", 1, 60)]), []);
        assert_eq!(
            found(&[obj, (r"n\App.csproj", 1, 60)]),
            [(r"C:\n\obj".to_string(), Risk::Safe)]
        );
    }

    #[test]
    fn only_the_cache_folders_themselves_can_be_cleared() {
        let env = me();
        let local = &env.local_app_data;
        let ok = |path: String| is_verified_clear_contents_path(&path, &env).is_some();
        let chrome = format!(r"{local}\Google\Chrome\User Data");
        assert!(ok(env.temp.clone()));
        assert!(ok(format!(r"{chrome}\Profile 2\Code Cache")));
        assert!(ok(format!(r"{chrome}\Default\Service Worker\CacheStorage")));
        for path in [
            // Around it, inside it and beside it.
            local.clone(),
            format!(r"{}\inside", env.temp),
            format!("{}2", env.temp),
            chrome.clone(),
            format!(r"{chrome}\Default"),
            format!(r"{chrome}\Cache"),
            format!(r"{chrome}\Default\Service Worker"),
            format!(r"{chrome}\Default\Cache\inside"),
            format!(r"{chrome}\Default\Login Data"),
            format!(r"{chrome}\Default\Extensions\Cache"),
            format!(r"{chrome}\\Cache"),
            format!(r"{chrome}\Default\..\Cache"),
            format!(r"{local}\Google\Chrome Beta\User Data\Default\Cache"),
            r"D:\Temp".into(),
            r"Temp".into(),
            String::new(),
        ] {
            assert!(!ok(path.clone()), "{path}");
        }
    }
}
