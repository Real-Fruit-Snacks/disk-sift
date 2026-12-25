//! Installed desktop and Microsoft Store (MSIX) apps, plus measured sizes,
//! real last-used dates, and leftover AppData folder detection.
//!
//! Sources of installed apps:
//! - Desktop apps: `Uninstall` keys in HKLM (64-bit and 32-bit views) and HKCU.
//! - Microsoft Store (MSIX) apps: `HKCU\...\AppModel\Repository\Packages` +
//!   `AppxManifest.xml` (no admin, no WinRT overhead).
//!
//! Sources of "last used" (see [`crate::usage`]):
//! - Currently running processes (no admin).
//! - Windows 11 Program Compatibility Assistant launch logs (no admin).
//! - Steam library manifests and `localconfig.vdf` (no admin).
//! - Explorer UserAssist (no admin).
//! - Windows Prefetch (admin only).

use std::collections::HashSet;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use serde::Serialize;
use winreg::enums::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
};
use winreg::RegKey;

use crate::actions::protected_reason;
use crate::tree::Tree;
use crate::usage::Signals;

const UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
const STORE_PACKAGES: &str = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";

/// Executables that run on their own or belong to setup/removal, so launching
/// them does not mean the user used the app.
const HELPER_EXE: &[&str] = &[
    "unins",
    "uninst",
    "updater",
    "update.exe",
    "setup",
    "crashhandler",
    "crashreporter",
    "elevat",
    "vctip",
    "redist",
];

#[link(name = "shlwapi")]
extern "system" {
    fn SHLoadIndirectString(
        source: *const u16,
        out_buf: *mut u16,
        out_len: u32,
        reserved: *mut std::ffi::c_void,
    ) -> i32;
}

#[derive(Debug, Clone, Serialize)]
pub struct App {
    /// Stable id: `<hive>\<view>\<subkey>` or `STORE\<PackageFullName>`.
    pub id: String,
    pub name: String,
    pub version: String,
    pub publisher: String,
    /// `YYYY-MM-DD` when the registry records it.
    pub installed: Option<String>,
    pub install_location: Option<String>,
    /// Size in bytes: measured from the scan when the install folder was scanned,
    /// otherwise the installer's own estimate.
    pub size: u64,
    pub size_measured: bool,
    /// Unix seconds of the last recorded use, if any source has one.
    pub last_used: Option<i64>,
    pub last_used_source: Option<&'static str>,
    pub launch_count: Option<u32>,
    pub uninstall: Option<String>,
    pub quiet_uninstall: Option<String>,
    pub icon: Option<String>,
    /// Resource index inside `icon` (from `DisplayIcon` `path,index`).
    pub icon_index: i32,
    /// Installed for the current user only (HKCU).
    pub per_user: bool,
    /// True for Microsoft Store / MSIX packages.
    pub store: bool,
    /// True when the app belongs to a detected game library (Steam, Epic, GOG, Battle.net, Xbox).
    pub is_game: bool,
    /// Origin label: `"Desktop"`, `"Microsoft Store"`, `"Steam"`, `"Epic Games"`, `"GOG"`, `"Xbox"`, or `"Battle.net"`.
    pub source: &'static str,
    /// Full package name for Store apps (`Remove-AppxPackage` target).
    pub package_full_name: Option<String>,
}

/// Candidate associated/leftover folder belonging to an app.
#[derive(Debug, Clone, Serialize)]
pub struct Leftover {
    pub path: String,
    pub bytes: u64,
    pub location: &'static str,
    /// True when the folder is unprotected and on a local fixed drive with a Recycle Bin.
    pub can_recycle: bool,
    /// True when the folder is unprotected and on a network/removable drive with no Recycle Bin.
    pub can_delete_permanent: bool,
}

/// Splits a registry `DisplayIcon` value into `(path, resource_index)`.
pub fn parse_display_icon(raw: &str) -> Option<(String, i32)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (path, idx) = if let Some((left, right)) = s.rsplit_once(',') {
        match right.trim().parse::<i32>() {
            Ok(i) => (left.trim(), i),
            Err(_) => (s, 0),
        }
    } else {
        (s, 0)
    };
    let path = path.trim_matches('"').trim();
    (!path.is_empty()).then(|| (path.to_string(), idx))
}

fn get_str(key: &RegKey, name: &str) -> Option<String> {
    key.get_value::<String, _>(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn get_u32(key: &RegKey, name: &str) -> Option<u32> {
    key.get_value::<u32, _>(name).ok()
}

fn is_shared_dir(dir: &str) -> bool {
    let lower = dir.trim_end_matches('\\').to_ascii_lowercase();
    if lower.len() <= 3 {
        return true;
    }
    lower.contains(r"\package cache")
        || lower.contains(r"\windows\installer")
        || lower.contains(r"\steam\steam\games")
        || lower.contains(r"\installer2\")
        || lower.ends_with(r"\windows")
        || lower.ends_with(r"\windows\system32")
        || lower.ends_with(r"\windows\syswow64")
        || lower.ends_with(r"\program files")
        || lower.ends_with(r"\program files (x86)")
        || lower.ends_with(r"\common files")
        || lower.ends_with(r"\programdata")
        || lower.ends_with(r"\appdata\local")
        || lower.ends_with(r"\appdata\local\programs")
        || lower.ends_with(r"\appdata\local\packages")
        || lower.ends_with(r"\appdata\roaming")
        || lower.ends_with(r"\downloads")
        || lower.ends_with(r"\temp")
}

/// Shared vendor/platform directory names that must never be matched as a
/// single app's leftover folder.
const GENERIC_VENDORS: &[&str] = &[
    "microsoft",
    "windows",
    "windowsterminal",
    "adobe",
    "google",
    "apple",
    "intel",
    "nvidia",
    "amd",
    "mozilla",
    "python",
    "java",
    "oracle",
    "dotnet",
    "nuget",
    "steam",
    "valve",
    "epic",
    "unity",
    "unreal",
    "jetbrains",
    "packages",
    "programs",
    "temp",
    "commonfiles",
    "system32",
];

fn is_generic_vendor(norm: &str) -> bool {
    GENERIC_VENDORS.contains(&norm)
}

fn norm_ident(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Strips trailing version numbers like `"Filen 3.0.55"` -> `"Filen"`,
/// refusing to collapse vendor-prefixed names like `"Microsoft 365"` or
/// `"Windows 11 Installation Assistant"` into bare vendor roots.
fn base_app_name(name: &str) -> &str {
    let mut end = name.len();
    for (i, _tok) in name.match_indices(' ') {
        let rest = name[i + 1..].trim_start();
        let starts_ver = rest.starts_with(|c: char| c.is_ascii_digit())
            || rest.starts_with('(')
            || rest
                .strip_prefix('v')
                .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()));
        if starts_ver && i >= 3 {
            let candidate = name[..i].trim();
            if !is_generic_vendor(&norm_ident(candidate)) {
                end = i;
            }
            break;
        }
    }
    name[..end].trim()
}

/// When an installer omitted `InstallLocation`, infer it safely from
/// `DisplayIcon`'s parent directory or an exact folder match in standard
/// program roots.
fn infer_install_location(name: &str, icon: Option<&str>) -> Option<String> {
    if let Some(icon_path) = icon {
        if let Some(parent) = Path::new(icon_path).parent().and_then(|p| p.to_str()) {
            let parent = parent.trim_end_matches('\\');
            if !is_shared_dir(parent) && Path::new(parent).is_dir() {
                return Some(parent.to_string());
            }
        }
    }
    let target = norm_ident(base_app_name(name));
    if target.len() < 4 || is_generic_vendor(&target) {
        return None;
    }
    let mut roots: Vec<PathBuf> = Vec::new();
    for var in ["ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(v) = std::env::var(var) {
            let p = PathBuf::from(v);
            if !roots.contains(&p) {
                roots.push(p);
            }
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        roots.push(PathBuf::from(local).join("Programs"));
    }
    for root in roots {
        let Ok(rd) = std::fs::read_dir(&root) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let dir_name = entry.file_name().to_string_lossy().into_owned();
            if norm_ident(&dir_name) == target {
                return Some(p.to_string_lossy().into_owned());
            }
        }
    }
    None
}

fn read_hive(
    root: &RegKey,
    hive: &str,
    view: &str,
    flags: u32,
    per_user: bool,
    out: &mut Vec<App>,
) {
    let Ok(base) = root.open_subkey_with_flags(UNINSTALL, KEY_READ | flags) else {
        return;
    };
    for sub in base.enum_keys().flatten() {
        let Ok(k) = base.open_subkey_with_flags(&sub, KEY_READ | flags) else {
            continue;
        };
        let Some(name) = get_str(&k, "DisplayName") else {
            continue;
        };
        if get_u32(&k, "SystemComponent") == Some(1) || get_str(&k, "ParentKeyName").is_some() {
            continue;
        }
        if let Some(rt) = get_str(&k, "ReleaseType") {
            let rt = rt.to_ascii_lowercase();
            if rt.contains("update") || rt.contains("hotfix") {
                continue;
            }
        }
        let uninstall = get_str(&k, "UninstallString");
        if uninstall.is_none() && get_str(&k, "QuietUninstallString").is_none() {
            continue;
        }
        let installed = get_str(&k, "InstallDate").and_then(|d| {
            let d: String = d.chars().filter(|c| c.is_ascii_digit()).collect();
            if d.len() != 8 {
                return None;
            }
            let y: u32 = d[0..4].parse().ok()?;
            let m: u32 = d[4..6].parse().ok()?;
            let day: u32 = d[6..8].parse().ok()?;
            ((1995..=2100).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&day))
                .then(|| format!("{}-{}-{}", &d[0..4], &d[4..6], &d[6..8]))
        });
        let (icon, icon_index) =
            match get_str(&k, "DisplayIcon").and_then(|s| parse_display_icon(&s)) {
                Some((p, i)) => (Some(p), i),
                None => (None, 0),
            };
        let install_location = get_str(&k, "InstallLocation")
            .map(|s| s.trim_matches('"').trim_end_matches('\\').to_string())
            .filter(|s| s.len() > 3 && !is_shared_dir(s))
            .or_else(|| infer_install_location(&name, icon.as_deref()));

        let (source, is_game) =
            classify_desktop_source(&sub, install_location.as_deref(), uninstall.as_deref());
        out.push(App {
            id: format!("{hive}\\{view}\\{sub}"),
            name,
            version: get_str(&k, "DisplayVersion").unwrap_or_default(),
            publisher: get_str(&k, "Publisher").unwrap_or_default(),
            installed,
            install_location,
            size: get_u32(&k, "EstimatedSize")
                .map(|kb| kb as u64 * 1024)
                .unwrap_or(0),
            size_measured: false,
            last_used: None,
            last_used_source: None,
            launch_count: None,
            uninstall,
            quiet_uninstall: get_str(&k, "QuietUninstallString"),
            icon,
            icon_index,
            per_user,
            store: false,
            is_game,
            source,
            package_full_name: None,
        });
    }
}

fn classify_desktop_source(
    subkey: &str,
    install_location: Option<&str>,
    uninstall: Option<&str>,
) -> (&'static str, bool) {
    if subkey.starts_with("Steam App ") {
        return ("Steam", true);
    }
    let loc = install_location.unwrap_or("").to_ascii_lowercase();
    let un = uninstall.unwrap_or("").to_ascii_lowercase();
    if loc.contains(r"\steamapps\common\") || un.contains("steam://uninstall/") {
        return ("Steam", true);
    }
    if loc.contains(r"\epic games\") || un.contains("com.epicgames.launcher://") {
        return ("Epic Games", true);
    }
    if subkey.ends_with("_is1") && loc.contains(r"\gog galaxy\games\")
        || loc.contains(r"\gog games\")
    {
        return ("GOG", true);
    }
    if loc.contains(r"\xboxgames\") {
        return ("Xbox", true);
    }
    if un.contains("battle.net") && !subkey.eq_ignore_ascii_case("battle.net") {
        return ("Battle.net", true);
    }
    ("Desktop", false)
}

fn epic_games_apps(out: &mut Vec<App>) {
    let Ok(pd) = std::env::var("ProgramData") else {
        return;
    };
    let dir = PathBuf::from(pd)
        .join("Epic")
        .join("EpicGamesLauncher")
        .join("Data")
        .join("Manifests");
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().and_then(|x| x.to_str()) != Some("item") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&p) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        if v.get("bIsIncompleteInstall").and_then(|b| b.as_bool()) == Some(true) {
            continue;
        }
        let Some(name) = v.get("DisplayName").and_then(|s| s.as_str()) else {
            continue;
        };
        let name = name.trim().to_string();
        if name.is_empty() {
            continue;
        }
        let app_name = v
            .get("AppName")
            .and_then(|s| s.as_str())
            .unwrap_or(&name)
            .to_string();
        if let Some(main_game) = v.get("MainGameAppName").and_then(|s| s.as_str()) {
            if !main_game.is_empty() && !main_game.eq_ignore_ascii_case(&app_name) {
                continue;
            }
        }
        let loc = v
            .get("InstallLocation")
            .and_then(|s| s.as_str())
            .map(|s| s.replace('/', "\\").trim_end_matches('\\').to_string())
            .filter(|s| s.len() > 3 && !is_shared_dir(s));
        let size = v.get("InstallSize").and_then(|n| n.as_u64()).unwrap_or(0);
        let version = v
            .get("AppVersionString")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();
        let icon = v
            .get("LaunchExecutable")
            .and_then(|s| s.as_str())
            .and_then(|exe| {
                let rel = exe.trim().replace('/', "\\");
                if rel.is_empty()
                    || rel.starts_with('\\')
                    || rel.contains(':')
                    || rel.split('\\').any(|seg| seg == "..")
                {
                    return None;
                }
                loc.as_ref().map(|l| format!("{l}\\{rel}"))
            })
            .filter(|p| Path::new(p).is_file());
        out.push(App {
            id: format!("EPIC\\{app_name}"),
            name,
            version,
            publisher: "Epic Games".into(),
            installed: None,
            install_location: loc,
            size,
            size_measured: false,
            last_used: None,
            last_used_source: None,
            launch_count: None,
            uninstall: None,
            quiet_uninstall: None,
            icon,
            icon_index: 0,
            per_user: false,
            store: false,
            is_game: true,
            source: "Epic Games",
            package_full_name: None,
        });
    }
}

fn gog_games_apps(out: &mut Vec<App>) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(parent) =
        hklm.open_subkey_with_flags(r"SOFTWARE\GOG.com\Games", KEY_READ | KEY_WOW64_32KEY)
    else {
        return;
    };
    for sub in parent.enum_keys().flatten() {
        let Ok(k) = parent.open_subkey_with_flags(&sub, KEY_READ | KEY_WOW64_32KEY) else {
            continue;
        };
        let Some(name) = get_str(&k, "gameName") else {
            continue;
        };
        let loc = get_str(&k, "path")
            .map(|s| s.trim_matches('"').trim_end_matches('\\').to_string())
            .filter(|s| s.len() > 3 && !is_shared_dir(s));
        let uninstall = get_str(&k, "uninstallCommand");
        let exe = get_str(&k, "exe").filter(|p| Path::new(p).is_file());
        out.push(App {
            id: format!("GOG\\{sub}"),
            name,
            version: get_str(&k, "ver").unwrap_or_default(),
            publisher: "GOG".into(),
            installed: None,
            install_location: loc,
            size: 0,
            size_measured: false,
            last_used: None,
            last_used_source: None,
            launch_count: None,
            uninstall,
            quiet_uninstall: None,
            icon: exe,
            icon_index: 0,
            per_user: false,
            store: false,
            is_game: true,
            source: "GOG",
            package_full_name: None,
        });
    }
}

fn load_indirect_string(raw: &str) -> Option<String> {
    let w: Vec<u16> = std::ffi::OsStr::new(raw)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut buf = vec![0u16; 512];
    // SAFETY: `w` is NUL-terminated and `buf` holds `buf.len()` units.
    let hr = unsafe {
        SHLoadIndirectString(
            w.as_ptr(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            std::ptr::null_mut(),
        )
    };
    if hr != 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let s = String::from_utf16_lossy(&buf[..end]).trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn xml_tag_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let a = xml.find(&open)? + open.len();
    let b = xml[a..].find(&close)?;
    Some(xml[a..a + b].trim())
}

fn xml_attr<'a>(xml: &'a str, attr: &str) -> Option<&'a str> {
    let needle = format!("{attr}=\"");
    let a = xml.find(&needle)? + needle.len();
    let b = xml[a..].find('"')?;
    Some(xml[a..a + b].trim())
}

fn unescape_xml(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn has_application_element(xml: &str) -> bool {
    let mut from = 0;
    while let Some(rel) = xml[from..].find("<Application") {
        let end = from + rel + "<Application".len();
        if xml
            .as_bytes()
            .get(end)
            .is_some_and(|b| b.is_ascii_whitespace() || *b == b'>')
        {
            return true;
        }
        from = end;
    }
    false
}

/// Resolves an AppxManifest logo relative path (`Assets\Logo.png`) to the best
/// existing scaled PNG on disk, rejecting `..` or absolute path escapes.
fn resolve_store_logo(root: &Path, rel: &str) -> Option<String> {
    let rel_norm = rel.replace('/', "\\");
    let rel_path = Path::new(&rel_norm);
    if rel_path.is_absolute()
        || rel_path.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::Prefix(_)
                    | std::path::Component::RootDir
            )
        })
    {
        return None;
    }
    let direct = root.join(rel_path);
    if direct.is_file() {
        return Some(direct.to_string_lossy().into_owned());
    }
    let stem = direct.file_stem()?.to_str()?;
    let ext = direct.extension().and_then(|e| e.to_str()).unwrap_or("png");
    let dir = direct.parent()?;
    for suffix in [
        ".scale-200",
        ".scale-150",
        ".scale-125",
        ".scale-100",
        ".targetsize-48",
        ".targetsize-32",
        ".targetsize-24",
    ] {
        let p = dir.join(format!("{stem}{suffix}.{ext}"));
        if p.is_file() {
            return Some(p.to_string_lossy().into_owned());
        }
    }
    // Last resort: any file starting with `<stem>.` in that asset folder.
    let prefix = format!("{stem}.").to_ascii_lowercase();
    let rd = std::fs::read_dir(dir).ok()?;
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().to_ascii_lowercase();
        if n.starts_with(&prefix) && n.ends_with(".png") && !n.contains("contrast-") {
            return Some(e.path().to_string_lossy().into_owned());
        }
    }
    None
}

/// Enumerates user-facing Microsoft Store (MSIX) packages from the per-user
/// AppModel repository registry.
fn store_apps(out: &mut Vec<App>) {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let Ok(base) = hkcu.open_subkey(STORE_PACKAGES) else {
        return;
    };
    for full_name in base.enum_keys().flatten() {
        let Ok(k) = base.open_subkey(&full_name) else {
            continue;
        };
        let Some(root_str) = get_str(&k, "PackageRootFolder") else {
            continue;
        };
        let lower_root = root_str.to_ascii_lowercase();
        // Skip inbox OS system apps and language/framework packs.
        if lower_root.contains(r"\windows\systemapps\")
            || lower_root.contains(r"\windows\immersivecontrolpanel")
            || lower_root.contains(r"\windows\printdialog")
        {
            continue;
        }
        let root = Path::new(&root_str);
        let manifest_path = root.join("AppxManifest.xml");
        let Ok(xml) = std::fs::read_to_string(&manifest_path) else {
            continue;
        };
        if xml.contains("<Framework>true</Framework>")
            || xml.contains("<ResourcePackage>true</ResourcePackage>")
            || !has_application_element(&xml)
        {
            continue;
        }

        // Resolve DisplayName (registry value or manifest, expanding `@{...}` / `ms-resource:`).
        let raw_name = get_str(&k, "DisplayName")
            .or_else(|| xml_tag_text(&xml, "DisplayName").map(unescape_xml))
            .or_else(|| xml_tag_text(&xml, "uap:DisplayName").map(unescape_xml))
            .unwrap_or_default();
        let name = if raw_name.starts_with('@') {
            load_indirect_string(&raw_name).unwrap_or_default()
        } else if let Some(res) = raw_name.strip_prefix("ms-resource:") {
            let trimmed = res.trim_start_matches('/');
            let uri = if trimmed.starts_with("Resources/") {
                format!("@{{{full_name}?ms-resource://{trimmed}}}")
            } else {
                format!("@{{{full_name}?ms-resource:///Resources/{trimmed}}}")
            };
            load_indirect_string(&uri)
                .or_else(|| {
                    load_indirect_string(&format!("@{{{full_name}?ms-resource://{trimmed}}}"))
                })
                .unwrap_or_default()
        } else {
            raw_name
        };
        let name = name.trim().to_string();
        if name.is_empty()
            || name.starts_with("ms-resource:")
            || name.starts_with("@{")
            || name.contains("VideoExtension")
            || name.contains("ImageExtension")
            || name.contains("StorePurchaseApp")
        {
            continue;
        }

        let publisher = xml_tag_text(&xml, "PublisherDisplayName")
            .map(|p| {
                if p.starts_with("ms-resource:") {
                    String::new()
                } else {
                    unescape_xml(p)
                }
            })
            .unwrap_or_default();

        // Version sits in `<PackageFullName>` as `Name_Version_Arch_Res_PubId`.
        let version = full_name.split('_').nth(1).unwrap_or("").to_string();

        // Icon: prefer Square44x44Logo, then Square150x150Logo, then `<Logo>`.
        let icon = xml_attr(&xml, "Square44x44Logo")
            .or_else(|| xml_attr(&xml, "Square150x150Logo"))
            .or_else(|| xml_tag_text(&xml, "Logo"))
            .and_then(|rel| resolve_store_logo(root, rel));

        // Install date from AppxManifest.xml modified time when present.
        let installed = std::fs::metadata(&manifest_path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| format_unix_date(d.as_secs() as i64));

        let is_xbox_game = root_str.to_ascii_lowercase().contains(r"\xboxgames\");
        out.push(App {
            id: format!("STORE\\{full_name}"),
            name,
            version,
            publisher,
            installed,
            install_location: Some(root_str),
            size: 0,
            size_measured: false,
            last_used: None,
            last_used_source: None,
            launch_count: None,
            uninstall: Some(format!("Remove-AppxPackage -Package {full_name}")),
            quiet_uninstall: None,
            icon,
            icon_index: 0,
            per_user: true,
            store: true,
            is_game: is_xbox_game,
            source: if is_xbox_game {
                "Xbox"
            } else {
                "Microsoft Store"
            },
            package_full_name: Some(full_name),
        });
    }
}

/// Formats Unix seconds as `YYYY-MM-DD` (Howard Hinnant civil from days).
fn format_unix_date(unix: i64) -> String {
    let z = unix.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

/// Reads every installed desktop and Microsoft Store app. Duplicates across
/// views are merged by name and version.
pub fn installed_apps() -> Vec<App> {
    let mut apps = Vec::new();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    read_hive(&hklm, "HKLM", "64", KEY_WOW64_64KEY, false, &mut apps);
    read_hive(&hklm, "HKLM", "32", KEY_WOW64_32KEY, false, &mut apps);
    read_hive(&hkcu, "HKCU", "64", 0, true, &mut apps);

    let mut store = Vec::new();
    store_apps(&mut store);
    apps.extend(store);

    let mut game_extras = Vec::new();
    epic_games_apps(&mut game_extras);
    gog_games_apps(&mut game_extras);
    for g in game_extras {
        if let Some(existing) = apps
            .iter_mut()
            .find(|a| a.name.eq_ignore_ascii_case(&g.name))
        {
            existing.is_game = true;
            if existing.source == "Desktop" {
                existing.source = g.source;
            }
            if existing.install_location.is_none() {
                existing.install_location = g.install_location;
            }
            if existing.icon.is_none() {
                existing.icon = g.icon;
            }
        } else {
            apps.push(g);
        }
    }

    let mut seen = HashSet::new();
    apps.retain(|a| {
        seen.insert((
            a.name.to_lowercase(),
            a.version.clone(),
            a.per_user,
            a.store,
        ))
    });
    apps.sort_by_key(|a| a.name.to_lowercase());
    apps
}

const GENERIC_PREFETCH_EXES: &[&str] = &[
    "PYTHON.EXE",
    "PYTHONW.EXE",
    "JAVA.EXE",
    "JAVAW.EXE",
    "NODE.EXE",
    "LAUNCHER.EXE",
    "CMD.EXE",
    "POWERSHELL.EXE",
    "PWSH.EXE",
    "CONHOST.EXE",
    "DOTNET.EXE",
    "SH.EXE",
    "BASH.EXE",
    "GIT.EXE",
    "RUBY.EXE",
    "PERL.EXE",
    "PHP.EXE",
];

fn exe_is_helper(path_lower: &str) -> bool {
    let file = path_lower.rsplit('\\').next().unwrap_or(path_lower);
    HELPER_EXE.iter().any(|h| file.contains(h))
}

fn steam_appid(app_id: &str) -> Option<&str> {
    let sub = app_id.rsplit('\\').next()?;
    let digits = sub.strip_prefix("Steam App ")?;
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())).then_some(digits)
}

/// Fills in measured sizes (when `tree` is provided) and last-used times from
/// actual execution signals (`Signals`).
pub fn enrich(apps: &mut [App], tree: Option<&Tree>, signals: &Signals) {
    for app in apps.iter_mut() {
        let loc_prefix = app
            .install_location
            .as_deref()
            .map(|l| format!("{}\\", l.trim_end_matches('\\').to_lowercase()));
        let icon_exe = app
            .icon
            .as_deref()
            .map(|i| i.to_lowercase())
            .filter(|i| i.ends_with(".exe") && !exe_is_helper(i));

        let mut best: Option<(i64, &'static str, Option<u32>)> = None;
        let mut consider = |t: i64, src: &'static str, count: Option<u32>| {
            if best.is_none_or(|b| t > b.0) {
                best = Some((t, src, count));
            }
        };

        let matches_app = |exe_lower: &str| -> bool {
            if exe_is_helper(exe_lower) {
                return false;
            }
            if icon_exe.as_deref() == Some(exe_lower) {
                return true;
            }
            if let Some(prefix) = &loc_prefix {
                if exe_lower.starts_with(prefix) {
                    return true;
                }
            }
            false
        };

        // 1. Steam exact LastPlayed (manifests + localconfig.vdf).
        if let Some(aid) = steam_appid(&app.id) {
            if let Some(&t) = signals.steam.get(aid) {
                consider(t, "Steam", None);
            }
        }

        // 2. Currently running processes.
        if signals.running.iter().any(|p| matches_app(p)) {
            consider(signals.now, "running", None);
        }

        // 3. Windows PCA launch logs (no admin).
        for (path, &t) in &signals.pca {
            if matches_app(path) {
                consider(t, "Windows PCA", None);
            }
        }

        // 4. Explorer UserAssist (no admin).
        for (path, u) in &signals.userassist {
            if matches_app(path) {
                consider(u.last_run, "UserAssist", Some(u.count));
            }
        }

        // 5. Measured install-folder size and Prefetch (admin only).
        if let (Some(tree), Some(l)) = (tree, app.install_location.as_deref()) {
            if let Some(idx) = tree.find(l) {
                let node = tree.get(idx);
                if node.is_dir() && node.alloc > 0 {
                    let mut measured = node.alloc;
                    // Avoid double-counting Steam games under Steam's own row.
                    if app.name.eq_ignore_ascii_case("Steam") {
                        let common = format!("{}\\steamapps\\common", l.trim_end_matches('\\'));
                        if let Some(cidx) = tree.find(&common) {
                            measured = measured.saturating_sub(tree.get(cidx).alloc);
                        }
                    }
                    app.size = measured;
                    app.size_measured = true;
                }
                if !signals.prefetch.is_empty() {
                    let mut stack = vec![(idx, 0u8)];
                    let mut seen = 0usize;
                    while let Some((d, depth)) = stack.pop() {
                        for c in tree.child_indices(d) {
                            let n = tree.get(c);
                            if n.is_dir() {
                                if depth < 3 {
                                    stack.push((c, depth + 1));
                                }
                                continue;
                            }
                            let lower = n.name.to_ascii_lowercase();
                            if !lower.ends_with(".exe") || exe_is_helper(&lower) {
                                continue;
                            }
                            seen += 1;
                            let upper = n.name.to_uppercase();
                            if GENERIC_PREFETCH_EXES.contains(&upper.as_str()) {
                                continue;
                            }
                            if let Some(&t) = signals.prefetch.get(&upper) {
                                consider(t, "Prefetch", None);
                            }
                        }
                        if seen > 400 {
                            break;
                        }
                    }
                }
            }
        }

        if let Some((t, src, count)) = best {
            app.last_used = Some(t);
            app.last_used_source = Some(src);
            app.launch_count = count;
        }
    }
}

/// Derives a Microsoft Store Package Family Name (`Name_PublisherId`) from a
/// full package name (`Name_Version_Arch_ResourceId_PublisherId`).
fn package_family_name(full_name: &str) -> Option<String> {
    let name = full_name.split('_').next()?;
    let pub_id = full_name.rsplit('_').next()?;
    if name.is_empty() || pub_id.is_empty() || name == pub_id {
        return None;
    }
    Some(format!("{name}_{pub_id}"))
}

/// Collects candidate leftover folders without measuring sizes on disk.
/// Call `fill_leftover_sizes_from_tree` and `measure_leftovers` to populate byte counts.
pub fn find_leftover_candidates(
    app_name: &str,
    install_location: Option<&str>,
    package_full_name: Option<&str>,
    include_install_dir: bool,
) -> Vec<(Leftover, bool)> {
    let target = norm_ident(base_app_name(app_name));
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut push_dir = |full: String, location: &'static str, allow_protected: bool| {
        let p = Path::new(&full);
        if !p.is_dir() {
            return;
        }
        let key = full.trim_end_matches('\\').to_ascii_lowercase();
        if !seen.insert(key) {
            return;
        }
        let unprotected = protected_reason(&full).is_none();
        let has_bin = crate::actions::supports_recycle_bin(&full);
        let can_recycle = unprotected && has_bin;
        let can_delete_permanent = unprotected && !has_bin;
        if !unprotected && !allow_protected {
            return;
        }
        out.push((
            Leftover {
                path: full,
                bytes: 0,
                location,
                can_recycle,
                can_delete_permanent,
            },
            false,
        ));
    };

    // 1. Remaining install folder after uninstall (only if non-empty).
    if include_install_dir {
        if let Some(loc) = install_location {
            let p = Path::new(loc);
            if p.is_dir() && std::fs::read_dir(p).is_ok_and(|mut rd| rd.next().is_some()) {
                push_dir(loc.to_string(), "Install folder", true);
            }
        }
    }

    // 2. Store app per-user package data under %LOCALAPPDATA%\Packages\<PFN>.
    if let (Some(full_name), Ok(local)) = (package_full_name, std::env::var("LOCALAPPDATA")) {
        if let Some(pfn) = package_family_name(full_name) {
            let pkg_dir = PathBuf::from(local).join("Packages").join(pfn);
            if pkg_dir.is_dir() {
                push_dir(
                    pkg_dir.to_string_lossy().into_owned(),
                    "Store app data",
                    false,
                );
            }
        }
    }

    if target.len() < 4 || is_generic_vendor(&target) {
        return out;
    }

    let install_lower = install_location.map(|s| s.trim_end_matches('\\').to_ascii_lowercase());
    let roots: [(&'static str, Option<String>, bool); 4] = [
        ("AppData\\Roaming", std::env::var("APPDATA").ok(), false),
        ("AppData\\Local", std::env::var("LOCALAPPDATA").ok(), false),
        ("ProgramData", std::env::var("ProgramData").ok(), false),
        ("User profile", std::env::var("USERPROFILE").ok(), true),
    ];

    let base_lower = base_app_name(app_name).to_ascii_lowercase();
    for (label, maybe_root, dotfiles_only) in roots {
        let Some(root) = maybe_root else { continue };
        let Ok(rd) = std::fs::read_dir(&root) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let dir_name = entry.file_name().to_string_lossy().into_owned();
            if dotfiles_only && !dir_name.starts_with('.') {
                continue;
            }
            let norm = norm_ident(&dir_name);
            if norm.len() < 4 || is_generic_vendor(&norm) {
                continue;
            }
            let dir_lower = dir_name.trim_start_matches('.').to_ascii_lowercase();
            let sep_prefix = dir_lower
                .strip_prefix(&base_lower)
                .is_some_and(|rest| rest.starts_with(['-', '_', ' ', '.']));
            let matches = norm == target || sep_prefix;
            if !matches {
                continue;
            }
            let full = p.to_string_lossy().into_owned();
            if !include_install_dir
                && install_lower
                    .as_deref()
                    .is_some_and(|i| full.eq_ignore_ascii_case(i))
            {
                continue;
            }
            push_dir(full, label, false);
        }
    }
    out
}

/// Fills candidate sizes in-memory from a scanned `Tree` without touching disk.
pub fn fill_leftover_sizes_from_tree(items: &mut [(Leftover, bool)], tree: &Tree) {
    for (item, measured) in items {
        if let Some(idx) = tree.find(&item.path) {
            item.bytes = tree.get(idx).alloc;
            *measured = true;
        }
    }
}

/// Measures any candidates not found in the scan tree and returns sorted leftovers.
pub fn measure_leftovers(items: Vec<(Leftover, bool)>) -> Vec<Leftover> {
    let mut out: Vec<Leftover> = items
        .into_iter()
        .map(|(mut item, measured)| {
            if !measured {
                item.bytes = dir_size_limited(Path::new(&item.path), 5_000);
            }
            item
        })
        .collect();
    out.sort_by_key(|l| std::cmp::Reverse(l.bytes));
    out
}

/// Finds associated folders in `%APPDATA%`, `%LOCALAPPDATA%`, `%PROGRAMDATA%`,
/// `%USERPROFILE%\.<app>`, Store `Packages\<PFN>`, and (when
/// `include_install_dir` is true, i.e. after uninstall) any remaining files in
/// `install_location`. Never deletes anything.
pub fn find_leftovers(
    app_name: &str,
    install_location: Option<&str>,
    package_full_name: Option<&str>,
    tree: Option<&Tree>,
    include_install_dir: bool,
) -> Vec<Leftover> {
    let mut items = find_leftover_candidates(
        app_name,
        install_location,
        package_full_name,
        include_install_dir,
    );
    if let Some(t) = tree {
        fill_leftover_sizes_from_tree(&mut items, t);
    }
    measure_leftovers(items)
}

fn dir_size_limited(root: &Path, limit: usize) -> u64 {
    let mut total = 0u64;
    let mut count = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        for e in rd.flatten() {
            count += 1;
            if count > limit {
                return total;
            }
            let Ok(meta) = e.metadata() else { continue };
            if meta.is_dir() {
                stack.push(e.path());
            } else {
                total += meta.len();
            }
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_display_icons() {
        assert_eq!(
            parse_display_icon(r#""C:\Program Files\App\app.exe",0"#),
            Some((r"C:\Program Files\App\app.exe".into(), 0))
        );
        assert_eq!(
            parse_display_icon(r"C:\Windows\System32\shell32.dll,-101"),
            Some((r"C:\Windows\System32\shell32.dll".into(), -101))
        );
        assert_eq!(
            parse_display_icon(r"C:\a,b\icon.ico"),
            Some((r"C:\a,b\icon.ico".into(), 0))
        );
        assert_eq!(parse_display_icon("  "), None);
    }

    #[test]
    fn recognizes_steam_appids() {
        assert_eq!(steam_appid(r"HKLM\64\Steam App 1237970"), Some("1237970"));
        assert_eq!(steam_appid(r"HKLM\64\Steam"), None);
        assert_eq!(steam_appid(r"HKLM\64\Steam App abc"), None);
    }

    #[test]
    fn strips_version_suffixes() {
        assert_eq!(base_app_name("Filen 3.0.55"), "Filen");
        assert_eq!(base_app_name("Notepad++ (64-bit x64)"), "Notepad++");
        assert_eq!(base_app_name("GOG GALAXY"), "GOG GALAXY");
        // Vendor-prefixed names must NOT collapse into bare vendor roots.
        assert_eq!(
            base_app_name("Microsoft 365 - en-us"),
            "Microsoft 365 - en-us"
        );
        assert_eq!(
            base_app_name("Windows 11 Installation Assistant"),
            "Windows 11 Installation Assistant"
        );
        assert_eq!(base_app_name("Python 3.12.4"), "Python 3.12.4");
    }

    #[test]
    fn never_offers_shared_microsoft_appdata_as_leftover() {
        let left = find_leftovers("Microsoft 365 - en-us", None, None, None, false);
        assert!(
            left.iter()
                .all(|l| !l.path.to_ascii_lowercase().ends_with(r"\microsoft")),
            "unexpected Microsoft folder in leftovers: {left:?}"
        );
        let left_win = find_leftovers("Windows 11 Installation Assistant", None, None, None, false);
        assert!(
            left_win
                .iter()
                .all(|l| !l.path.to_ascii_lowercase().ends_with(r"\windows")),
            "unexpected Windows folder in leftovers: {left_win:?}"
        );
    }

    #[test]
    fn formats_dates() {
        assert_eq!(format_unix_date(0), "1970-01-01");
        assert_eq!(format_unix_date(951_868_800), "2000-03-01");
    }

    #[test]
    fn rejects_shared_dirs() {
        assert!(is_shared_dir(r"C:\Program Files"));
        assert!(is_shared_dir(r"C:\ProgramData\Package Cache\{abc}"));
        assert!(is_shared_dir(r"C:\Program Files (x86)\Steam\steam\games"));
        assert!(!is_shared_dir(r"C:\Program Files\Filen"));
        assert!(!is_shared_dir(r"C:\Users\me\AppData\Local\Programs\Kimi"));
    }

    #[test]
    fn derives_package_family_name() {
        assert_eq!(
            package_family_name("ExampleApp_6.28899.6.0_x64__pzs8sxrjxfjjc"),
            Some("ExampleApp_pzs8sxrjxfjjc".into())
        );
        assert_eq!(package_family_name("invalid"), None);
    }

    #[test]
    #[ignore = "reads the installed apps of this PC; CI runs it with --include-ignored"]
    fn reads_some_apps() {
        let apps = installed_apps();
        assert!(!apps.is_empty());
        assert!(apps.iter().all(|a| !a.name.is_empty()));
    }
}
