//! Sources of "when was this app last used?" on Windows.
//!
//! All sources represent actual program execution rather than filesystem reads
//! (NTFS last-access times are intentionally ignored because antivirus passes,
//! search indexers and icon extraction bump them on untouched apps):
//!
//! 1. Running processes (`CreateToolhelp32Snapshot` + `QueryFullProcessImageNameW`),
//!    no admin needed for the current user's processes.
//! 2. Windows Program Compatibility Assistant logs
//!    (`%windir%\appcompat\pca\PcaAppLaunchDic.txt` and `PcaGeneralDb*.txt`),
//!    readable without admin on Windows 11.
//! 3. Steam library manifests (`appmanifest_*.acf`) and account config
//!    (`userdata\*\config\localconfig.vdf`), exact per-game `LastPlayed`.
//! 4. Explorer UserAssist (`HKCU\...\UserAssist`), no admin.
//! 5. Windows Prefetch (`%windir%\Prefetch\*.pf`), admin only.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY};
use winreg::RegKey;

const USERASSIST: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist";

/// One UserAssist launch record.
#[derive(Debug, Clone, Copy)]
pub struct UserAssistRecord {
    pub last_run: i64,
    pub count: u32,
}

/// Collected usage signals across all available sources.
#[derive(Default)]
pub struct Signals {
    /// Lower-case full exe paths of currently running processes.
    pub running: HashSet<String>,
    /// Lower-case full exe path -> last UTC launch timestamp from Windows PCA.
    pub pca: HashMap<String, i64>,
    /// Steam appid (decimal string) -> last played Unix timestamp.
    pub steam: HashMap<String, i64>,
    /// Lower-case full exe path -> Explorer UserAssist record.
    pub userassist: HashMap<String, UserAssistRecord>,
    /// Upper-case exe file name -> Prefetch modified time (admin only).
    pub prefetch: HashMap<String, i64>,
    /// Current Unix seconds when collected.
    pub now: i64,
}

impl Signals {
    pub fn collect() -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Self {
            running: running_exes(),
            pca: pca_launches(),
            steam: steam_last_played(),
            userassist: userassist(),
            prefetch: prefetch(),
            now,
        }
    }
}

/// Full lower-case executable paths for processes we are allowed to query.
pub fn running_exes() -> HashSet<String> {
    let mut out = HashSet::new();
    // SAFETY: takes no pointers.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return out;
    }
    // SAFETY: a plain C struct of numbers and pointers, for which all zeroes is a valid value.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    // SAFETY: `snap` is open and `entry` has its size set.
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) } != 0;
    let mut buf = vec![0u16; 1024];
    while ok {
        let pid = entry.th32ProcessID;
        if pid > 4 {
            // SAFETY: takes no pointers.
            let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if !h.is_null() {
                loop {
                    let mut len = buf.len() as u32;
                    // SAFETY: `h` is open and `len` is the size of `buf`.
                    let q = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) };
                    if q != 0 && len > 0 {
                        let path = String::from_utf16_lossy(&buf[..len as usize]);
                        out.insert(path.to_lowercase());
                        break;
                    }
                    if std::io::Error::last_os_error().raw_os_error() == Some(122)
                        && buf.len() < 32768
                    {
                        buf.resize(buf.len() * 2, 0);
                        continue;
                    }
                    break;
                }
                // SAFETY: `h` was opened above and is closed once.
                unsafe { CloseHandle(h) };
            }
        }
        // SAFETY: as for the first process above.
        ok = unsafe { Process32NextW(snap, &mut entry) } != 0;
    }
    // SAFETY: `snap` was opened above and is closed once.
    unsafe { CloseHandle(snap) };
    out
}

/// Reads a text file that may be UTF-8 or UTF-16LE (with or without BOM).
fn read_text_auto(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    if bytes.is_empty() {
        return Some(String::new());
    }
    let is_utf16le = bytes.starts_with(&[0xFF, 0xFE])
        || (bytes.len() >= 4
            && bytes.len() % 2 == 0
            && bytes
                .iter()
                .take(64)
                .skip(1)
                .step_by(2)
                .filter(|&&b| b == 0)
                .count()
                >= 4);
    if is_utf16le {
        let start = if bytes.starts_with(&[0xFF, 0xFE]) {
            2
        } else {
            0
        };
        let units: Vec<u16> = bytes[start..]
            .as_chunks()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        Some(String::from_utf16_lossy(&units))
    } else {
        let start = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            3
        } else {
            0
        };
        Some(String::from_utf8_lossy(&bytes[start..]).into_owned())
    }
}

/// Parses `YYYY-MM-DD HH:MM:SS[.fff]` (UTC) into Unix seconds.
pub fn parse_utc_timestamp(s: &str) -> Option<i64> {
    let s = s.trim();
    let (date, time) = s.split_once(' ')?;
    let day_start = crate::rules::parse_date(date)?;
    let time = time.split('.').next().unwrap_or(time);
    let mut parts = time.split(':');
    let h: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let sec: i64 = parts.next()?.parse().ok()?;
    if !(0..=23).contains(&h) || !(0..=59).contains(&m) || !(0..=60).contains(&sec) {
        return None;
    }
    Some(day_start + h * 3600 + m * 60 + sec)
}

fn expand_pca_vars(path: &str) -> String {
    let mut out = path.to_string();
    for (token, env) in [
        ("%USERPROFILE%", "USERPROFILE"),
        ("%LOCALAPPDATA%", "LOCALAPPDATA"),
        ("%APPDATA%", "APPDATA"),
        ("%PROGRAMFILES%", "ProgramFiles"),
        ("%PROGRAMFILES(X86)%", "ProgramFiles(x86)"),
        ("%PROGRAMDATA%", "ProgramData"),
        ("%SYSTEMROOT%", "windir"),
        ("%WINDIR%", "windir"),
    ] {
        if out
            .get(..token.len())
            .is_some_and(|h| h.eq_ignore_ascii_case(token))
        {
            if let Ok(val) = std::env::var(env) {
                out = format!("{val}{}", &out[token.len()..]);
            }
            break;
        }
    }
    out
}

fn record_max(map: &mut HashMap<String, i64>, key: String, ts: i64) {
    let e = map.entry(key).or_insert(ts);
    if ts > *e {
        *e = ts;
    }
}

/// Parses `PcaAppLaunchDic.txt` and `PcaGeneralDb*.txt` under `%windir%\appcompat\pca`.
pub fn pca_launches() -> HashMap<String, i64> {
    let mut out = HashMap::new();
    let windir = std::env::var("windir").unwrap_or_else(|_| r"C:\Windows".into());
    let dir = PathBuf::from(windir).join(r"appcompat\pca");

    // PcaAppLaunchDic.txt: `<full_exe_path>|<YYYY-MM-DD HH:MM:SS.fff>`
    if let Some(text) = read_text_auto(&dir.join("PcaAppLaunchDic.txt")) {
        for line in text.lines() {
            let Some((path, ts_str)) = line.rsplit_once('|') else {
                continue;
            };
            let Some(ts) = parse_utc_timestamp(ts_str) else {
                continue;
            };
            let path = expand_pca_vars(path.trim()).to_lowercase();
            if path.ends_with(".exe") {
                record_max(&mut out, path, ts);
            }
        }
    }

    // PcaGeneralDb0.txt / PcaGeneralDb1.txt: `<ts>|<kind>|<path>|...`
    for name in ["PcaGeneralDb0.txt", "PcaGeneralDb1.txt"] {
        let Some(text) = read_text_auto(&dir.join(name)) else {
            continue;
        };
        for line in text.lines() {
            let mut cols = line.split('|');
            let Some(ts_str) = cols.next() else { continue };
            let Some(_kind) = cols.next() else { continue };
            let Some(path) = cols.next() else { continue };
            let Some(ts) = parse_utc_timestamp(ts_str) else {
                continue;
            };
            let path = expand_pca_vars(path.trim()).to_lowercase();
            if path.ends_with(".exe") {
                record_max(&mut out, path, ts);
            }
        }
    }
    out
}

fn steam_root() -> Option<PathBuf> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(k) = hkcu.open_subkey(r"Software\Valve\Steam") {
        if let Ok(p) = k.get_value::<String, _>("SteamPath") {
            let pb = PathBuf::from(p.replace('/', "\\"));
            if pb.is_dir() {
                return Some(pb);
            }
        }
    }
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(k) = hklm.open_subkey_with_flags(r"Software\Valve\Steam", KEY_READ | KEY_WOW64_32KEY)
    {
        if let Ok(p) = k.get_value::<String, _>("InstallPath") {
            let pb = PathBuf::from(p);
            if pb.is_dir() {
                return Some(pb);
            }
        }
    }
    None
}

/// Extracts quoted `"key" "value"` pairs on a single line of a Valve VDF/ACF file.
fn vdf_kv(line: &str) -> Option<(&str, &str)> {
    let mut parts = Vec::with_capacity(2);
    let mut rest = line;
    while let Some(a) = rest.find('"') {
        rest = &rest[a + 1..];
        let b = rest.find('"')?;
        parts.push(&rest[..b]);
        rest = &rest[b + 1..];
        if parts.len() == 2 {
            return Some((parts[0], parts[1]));
        }
    }
    None
}

fn steam_libraries(root: &Path) -> Vec<PathBuf> {
    let mut libs = vec![root.to_path_buf()];
    let vdf = root.join(r"steamapps\libraryfolders.vdf");
    if let Ok(text) = std::fs::read_to_string(&vdf) {
        for line in text.lines() {
            if let Some((k, v)) = vdf_kv(line) {
                if k.eq_ignore_ascii_case("path") {
                    let p = PathBuf::from(v.replace("\\\\", "\\"));
                    if p.is_dir() && !libs.iter().any(|x| x.eq(&p)) {
                        libs.push(p);
                    }
                }
            }
        }
    }
    libs
}

/// Parses `"apps" { "<appid>" { ... "LastPlayed" "<unix>" ... } }` in `localconfig.vdf`.
pub fn parse_localconfig_last_played(text: &str, out: &mut HashMap<String, i64>) {
    // Track brace-nested block names. When we're directly inside an `"apps"`
    // block and enter a numeric `"<appid>"` block, capture its `"LastPlayed"`.
    let mut stack: Vec<String> = Vec::new();
    let mut pending_key: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        if line == "{" {
            stack.push(pending_key.take().unwrap_or_default());
            continue;
        }
        if line == "}" {
            stack.pop();
            pending_key = None;
            continue;
        }
        if let Some((k, v)) = vdf_kv(line) {
            pending_key = None;
            if k.eq_ignore_ascii_case("LastPlayed") && stack.len() >= 2 {
                let app_key = &stack[stack.len() - 1];
                let parent_key = &stack[stack.len() - 2];
                if parent_key.eq_ignore_ascii_case("apps")
                    && !app_key.is_empty()
                    && app_key.bytes().all(|b| b.is_ascii_digit())
                {
                    if let Ok(ts) = v.parse::<i64>() {
                        if ts > 0 {
                            record_max(out, app_key.clone(), ts);
                        }
                    }
                }
            }
        } else if let Some(a) = line.find('"') {
            if let Some(b) = line[a + 1..].find('"') {
                let key = line[a + 1..a + 1 + b].to_string();
                let after = line[a + 1 + b + 1..].trim();
                if after == "{" {
                    stack.push(key);
                    pending_key = None;
                } else {
                    pending_key = Some(key);
                }
            }
        }
    }
}

/// Steam `appid -> last played Unix timestamp` from manifests and `localconfig.vdf`.
pub fn steam_last_played() -> HashMap<String, i64> {
    let mut out = HashMap::new();
    let Some(root) = steam_root() else {
        return out;
    };

    for lib in steam_libraries(&root) {
        let Ok(rd) = std::fs::read_dir(lib.join("steamapps")) else {
            continue;
        };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if !name.starts_with("appmanifest_") || !name.ends_with(".acf") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(entry.path()) else {
                continue;
            };
            let mut appid: Option<String> = None;
            let mut last_played = 0i64;
            for line in text.lines() {
                if let Some((k, v)) = vdf_kv(line) {
                    if k.eq_ignore_ascii_case("appid") {
                        appid = Some(v.to_string());
                    } else if k.eq_ignore_ascii_case("LastPlayed") {
                        last_played = v.parse().unwrap_or(0);
                    }
                }
            }
            if let Some(id) = appid {
                if last_played > 0 {
                    record_max(&mut out, id, last_played);
                }
            }
        }
    }

    if let Ok(rd) = std::fs::read_dir(root.join("userdata")) {
        for user in rd.flatten() {
            let cfg = user.path().join(r"config\localconfig.vdf");
            if let Ok(text) = std::fs::read_to_string(&cfg) {
                parse_localconfig_last_played(&text, &mut out);
            }
        }
    }
    out
}

pub fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + 13) % 26 + b'A') as char,
            _ => c,
        })
        .collect()
}

fn known_folder(guid: &str) -> Option<String> {
    let env = |k: &str| std::env::var(k).ok();
    match guid.to_ascii_uppercase().as_str() {
        "{6D809377-6AF0-444B-8957-A3773F02200E}" => {
            env("ProgramW6432").or_else(|| env("ProgramFiles"))
        }
        "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}" => env("ProgramFiles(x86)"),
        "{F38BF404-1D43-42F2-9305-67DE0B28FC23}" => env("windir"),
        "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}" => env("windir").map(|w| format!("{w}\\System32")),
        "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}" => env("windir").map(|w| format!("{w}\\SysWOW64")),
        "{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}" => env("LOCALAPPDATA"),
        "{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}" => env("APPDATA"),
        "{5E6C858F-0E22-4760-9AFE-EA3317B67173}" => env("USERPROFILE"),
        "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}" => {
            env("USERPROFILE").map(|p| format!("{p}\\Desktop"))
        }
        "{374DE290-123F-4565-9164-39C4925E467B}" => {
            env("USERPROFILE").map(|p| format!("{p}\\Downloads"))
        }
        "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}" => {
            env("USERPROFILE").map(|p| format!("{p}\\Documents"))
        }
        "{F7F1ED05-9F6D-47A2-AAAE-29D317C6F066}" => {
            env("CommonProgramW6432").or_else(|| env("CommonProgramFiles"))
        }
        "{DE974D24-D9C6-4D3E-BF91-F4455120B917}" => env("CommonProgramFiles(x86)"),
        _ => None,
    }
}

/// UserAssist launch history for the current user. Keys are lower-case exe paths.
pub fn userassist() -> HashMap<String, UserAssistRecord> {
    let mut out: HashMap<String, UserAssistRecord> = HashMap::new();
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let Ok(ua) = hkcu.open_subkey(USERASSIST) else {
        return out;
    };
    for guid in ua.enum_keys().flatten() {
        let Ok(count) = ua.open_subkey(format!("{guid}\\Count")) else {
            continue;
        };
        for (name, value) in count.enum_values().flatten() {
            let bytes = value.bytes;
            if bytes.len() < 68 {
                continue;
            }
            let runs = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
            let ft = u64::from_le_bytes(bytes[60..68].try_into().unwrap());
            if ft == 0 {
                continue;
            }
            let mut path = rot13(&name);
            if path.starts_with('{') {
                if let Some(end) = path.find('}') {
                    if let Some(base) = known_folder(&path[..=end]) {
                        path = format!("{base}{}", &path[end + 1..]);
                    }
                }
            }
            if !path.to_ascii_lowercase().ends_with(".exe") {
                continue;
            }
            let usage = UserAssistRecord {
                last_run: crate::ntdir::filetime_to_unix(ft),
                count: runs,
            };
            let key = path.to_lowercase();
            let e = out.entry(key).or_insert(usage);
            if usage.last_run > e.last_run {
                *e = usage;
            }
        }
    }
    out
}

/// Prefetch last-run times keyed by upper-case exe file name. Empty without admin.
pub fn prefetch() -> HashMap<String, i64> {
    let mut out = HashMap::new();
    let dir = format!(
        "{}\\Prefetch",
        std::env::var("windir").unwrap_or_else(|_| r"C:\Windows".into())
    );
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_uppercase();
        let Some(stem) = name.strip_suffix(".PF") else {
            continue;
        };
        let Some(dash) = stem.rfind('-') else {
            continue;
        };
        let exe = stem[..dash].to_string();
        let Ok(meta) = e.metadata() else { continue };
        let Ok(m) = meta.modified() else { continue };
        let Ok(d) = m.duration_since(std::time::UNIX_EPOCH) else {
            continue;
        };
        record_max(&mut out, exe, d.as_secs() as i64);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pca_utc_timestamps() {
        assert_eq!(parse_utc_timestamp("1970-01-01 00:00:00.000"), Some(0));
        assert_eq!(
            parse_utc_timestamp("2026-11-29 13:22:50.820"),
            Some(1_795_958_570)
        );
        assert_eq!(parse_utc_timestamp("bad"), None);
    }

    #[test]
    fn parses_steam_localconfig() {
        let sample = r#"
"UserLocalConfigStore"
{
    "Software"
    {
        "Valve"
        {
            "Steam"
            {
                "apps"
                {
                    "1237970"
                    {
                        "LastPlayed"        "1786900000"
                        "cloud"
                        {
                            "last_sync_state"   "synchronized"
                        }
                    }
                    "1203620"
                    {
                        "LastPlayed"        "1764300000"
                    }
                }
            }
        }
    }
}
"#;
        let mut out = HashMap::new();
        parse_localconfig_last_played(sample, &mut out);
        assert_eq!(out.get("1237970"), Some(&1_786_900_000));
        assert_eq!(out.get("1203620"), Some(&1_764_300_000));
    }

    #[test]
    fn rot13_round_trips() {
        assert_eq!(
            rot13("P:\\Cebtenz Svyrf\\nnn.rkr"),
            "C:\\Program Files\\aaa.exe"
        );
        assert_eq!(rot13(&rot13("Hello")), "Hello");
    }

    #[test]
    fn expand_pca_vars_handles_non_ascii_without_panicking() {
        let non_ascii = r"C:\Users\Jürä\app.exe";
        assert_eq!(expand_pca_vars(non_ascii), non_ascii);
    }
}
