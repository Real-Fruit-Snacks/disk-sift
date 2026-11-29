//! The only code that changes anything on disk.
//!
//! Every entry point re-checks the target against a list of protected
//! locations, whatever the UI asked for.

use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use serde::Serialize;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Threading::{WaitForSingleObject, INFINITE};
use windows_sys::Win32::UI::Shell::{
    SHEmptyRecycleBinW, SHFileOperationW, SHQueryRecycleBinW, ShellExecuteExW, FOF_ALLOWUNDO,
    FOF_NOCONFIRMATION, FOF_WANTNUKEWARNING, FO_DELETE, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS,
    SHELLEXECUTEINFOW, SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND, SHFILEOPSTRUCTW,
    SHQUERYRBINFO,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

#[derive(Debug, Clone, Serialize, Default)]
pub struct Outcome {
    pub ok: bool,
    pub freed: u64,
    pub skipped: u64,
    pub message: String,
}

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn eq_ci(a: &str, b: &str) -> bool {
    a.trim_end_matches('\\')
        .eq_ignore_ascii_case(b.trim_end_matches('\\'))
}

fn under_ci(path: &str, root: &str) -> bool {
    let root = root.trim_end_matches('\\');
    path.len() > root.len() + 1
        && path
            .get(..root.len())
            .is_some_and(|h| h.eq_ignore_ascii_case(root))
        && path.as_bytes()[root.len()] == b'\\'
}

/// Returns why `path` must not be removed, or `None` when it may be.
pub fn protected_reason(path: &str) -> Option<String> {
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    let p = path.trim_end_matches('\\');
    if p.len() <= 3 {
        return Some("a drive root".into());
    }
    if p.contains("..") || !p.as_bytes().get(1).is_some_and(|&b| b == b':') {
        return Some("not a plain local path".into());
    }
    let windir = env("windir");
    let sd = env("SystemDrive");
    let profile = env("USERPROFILE");
    let allowed_in_windows = ["Temp", r"SoftwareDistribution\Download", "Minidump"];
    if eq_ci(p, &windir) || under_ci(p, &windir) {
        let ok = allowed_in_windows.iter().any(|a| {
            let root = format!("{windir}\\{a}");
            eq_ci(p, &root) || under_ci(p, &root)
        });
        if !ok {
            return Some("part of Windows".into());
        }
    }
    for root in [
        format!(r"{sd}\Program Files"),
        format!(r"{sd}\Program Files (x86)"),
        format!(r"{sd}\ProgramData\Microsoft"),
        format!(r"{sd}\System Volume Information"),
        format!(r"{sd}\Recovery"),
        format!(r"{sd}\$Recycle.Bin"),
    ] {
        if eq_ci(p, &root) || under_ci(p, &root) {
            return Some(format!("inside {root}; use the app's uninstaller instead"));
        }
    }
    let keep_roots = [
        format!(r"{sd}\Users"),
        format!(r"{sd}\ProgramData"),
        profile.clone(),
        env("LOCALAPPDATA"),
        env("APPDATA"),
        format!(r"{profile}\AppData"),
        format!(r"{profile}\Documents"),
        format!(r"{profile}\Desktop"),
        format!(r"{profile}\Downloads"),
        format!(r"{profile}\Pictures"),
        format!(r"{profile}\Music"),
        format!(r"{profile}\Videos"),
        format!(r"{profile}\OneDrive"),
    ];
    if keep_roots.iter().any(|r| !r.is_empty() && eq_ci(p, r)) {
        return Some("a top-level user or system folder".into());
    }
    None
}

fn tree_size(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    if meta.file_type().is_symlink() {
        return 0;
    }
    let mut total = 0;
    if let Ok(rd) = std::fs::read_dir(path) {
        for e in rd.flatten() {
            total += tree_size(&e.path());
        }
    }
    total
}

/// Moves a file or folder to the Recycle Bin. Windows warns first if the item
/// is too large for the bin and would be deleted outright.
pub fn recycle(path: &str) -> Outcome {
    if let Some(why) = protected_reason(path) {
        return Outcome {
            message: format!("refused: {path} is {why}"),
            ..Default::default()
        };
    }
    if !Path::new(path).exists() {
        return Outcome {
            message: format!("{path} no longer exists"),
            ..Default::default()
        };
    }
    let size = tree_size(Path::new(path));
    // SHFileOperation takes a double-NUL-terminated list.
    let mut from = wide(path);
    from.push(0);
    let mut op: SHFILEOPSTRUCTW = unsafe { std::mem::zeroed() };
    op.wFunc = FO_DELETE;
    op.pFrom = from.as_ptr();
    op.fFlags = (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_WANTNUKEWARNING) as u16;
    let rc = unsafe { SHFileOperationW(&mut op) };
    if rc != 0 || op.fAnyOperationsAborted != 0 {
        return Outcome {
            message: format!("Windows did not recycle {path} (code {rc:#x}). It may be in use or need admin rights."),
            ..Default::default()
        };
    }
    Outcome {
        ok: true,
        freed: size,
        skipped: 0,
        message: format!("moved {path} to the Recycle Bin"),
    }
}

/// Deletes everything inside `path` and keeps the folder. Items that are in
/// use or locked are skipped and counted.
pub fn clear_contents(path: &str) -> Outcome {
    if let Some(why) = protected_reason(path) {
        return Outcome {
            message: format!("refused: {path} is {why}"),
            ..Default::default()
        };
    }
    let Ok(rd) = std::fs::read_dir(path) else {
        return Outcome {
            message: format!("could not open {path}"),
            ..Default::default()
        };
    };
    let mut freed = 0u64;
    let mut skipped = 0u64;
    for e in rd.flatten() {
        let p = e.path();
        let size = tree_size(&p);
        let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
        let res = if is_dir {
            remove_dir_best_effort(&p, &mut skipped)
        } else {
            std::fs::remove_file(&p).is_ok()
        };
        if res {
            freed += size;
        } else if !is_dir {
            skipped += 1;
        } else {
            // Partially removed folder: count what is gone.
            freed += size.saturating_sub(tree_size(&p));
        }
    }
    Outcome {
        ok: true,
        freed,
        skipped,
        message: if skipped > 0 {
            format!("cleared {path}; {skipped} items in use were skipped")
        } else {
            format!("cleared {path}")
        },
    }
}

/// Removes a folder tree, skipping what cannot be removed. Returns true when
/// the folder itself is gone.
fn remove_dir_best_effort(p: &Path, skipped: &mut u64) -> bool {
    if std::fs::symlink_metadata(p)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return std::fs::remove_dir(p).is_ok();
    }
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            let c = e.path();
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                remove_dir_best_effort(&c, skipped);
            } else if std::fs::remove_file(&c).is_err() {
                *skipped += 1;
            }
        }
    }
    std::fs::remove_dir(p).is_ok()
}

/// Bytes and item count in the Recycle Bin across all drives.
pub fn recycle_bin_size() -> (u64, u64) {
    let mut info: SHQUERYRBINFO = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHQUERYRBINFO>() as u32;
    let rc = unsafe { SHQueryRecycleBinW(std::ptr::null(), &mut info) };
    if rc != 0 {
        return (0, 0);
    }
    (info.i64Size.max(0) as u64, info.i64NumItems.max(0) as u64)
}

pub fn empty_recycle_bin() -> Outcome {
    let (bytes, _) = recycle_bin_size();
    let rc = unsafe {
        SHEmptyRecycleBinW(
            std::ptr::null_mut(),
            std::ptr::null(),
            SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND,
        )
    };
    // S_OK, or E_UNEXPECTED when the bin was already empty.
    if rc == 0 || rc as u32 == 0x8000_FFFF {
        Outcome {
            ok: true,
            freed: bytes,
            skipped: 0,
            message: "emptied the Recycle Bin".into(),
        }
    } else {
        Outcome {
            message: format!(
                "Windows could not empty the Recycle Bin (code {:#x})",
                rc as u32
            ),
            ..Default::default()
        }
    }
}

/// Splits an uninstall command line into program and arguments.
pub fn split_command(cmd: &str) -> (String, String) {
    let cmd = cmd.trim();
    if let Some(rest) = cmd.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return (rest[..end].to_string(), rest[end + 1..].trim().to_string());
        }
    }
    // Unquoted: take up to the first ".exe" so paths with spaces still work.
    let lower = cmd.to_ascii_lowercase();
    if let Some(pos) = lower.find(".exe") {
        let end = pos + 4;
        return (cmd[..end].to_string(), cmd[end..].trim().to_string());
    }
    match cmd.split_once(' ') {
        Some((a, b)) => (a.to_string(), b.trim().to_string()),
        None => (cmd.to_string(), String::new()),
    }
}

/// MsiExec entries often say `/I{GUID}` (repair/modify); uninstall wants `/X{GUID}`.
fn msi_fix(program: &str, args: &str) -> String {
    let prog = program.to_ascii_lowercase();
    if prog.ends_with("msiexec.exe") || prog == "msiexec" {
        let a = args.trim();
        if let Some(rest) = a.strip_prefix("/I").or_else(|| a.strip_prefix("/i")) {
            return format!("/X{rest}");
        }
    }
    args.to_string()
}

/// Handle to a running uninstaller process started via `ShellExecuteExW`.
pub struct UninstallerProcess {
    handle: HANDLE,
    pub program: String,
}

unsafe impl Send for UninstallerProcess {}

impl UninstallerProcess {
    /// Blocks until the uninstaller process exits (if Windows returned a handle).
    pub fn wait(self) {
        if !self.handle.is_null() {
            unsafe { WaitForSingleObject(self.handle, INFINITE) };
        }
    }
}

impl Drop for UninstallerProcess {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { CloseHandle(self.handle) };
        }
    }
}

/// Starts the app's uninstaller through the shell (so Windows can show its own
/// UAC prompt) and returns a waitable process handle.
pub fn launch_uninstaller(command: &str) -> Result<UninstallerProcess, String> {
    let (program, args) = split_command(command);
    let args = msi_fix(&program, &args);
    let wprog = wide(&program);
    let wargs = wide(&args);
    let verb = wide("open");
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS;
    info.lpVerb = verb.as_ptr();
    info.lpFile = wprog.as_ptr();
    info.lpParameters = if args.is_empty() {
        std::ptr::null()
    } else {
        wargs.as_ptr()
    };
    info.nShow = SW_SHOWNORMAL;
    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("could not start {program}: {err}"));
    }
    Ok(UninstallerProcess {
        handle: info.hProcess,
        program,
    })
}

/// Starts the app's uninstaller without waiting for it to finish.
pub fn run_uninstaller(command: &str) -> Outcome {
    match launch_uninstaller(command) {
        Ok(proc) => Outcome {
            ok: true,
            freed: 0,
            skipped: 0,
            message: format!("started the uninstaller: {}", proc.program),
        },
        Err(message) => Outcome {
            message,
            ..Default::default()
        },
    }
}

/// Removes a Microsoft Store (MSIX) package for the current user.
pub fn uninstall_store_package(package_full_name: &str) -> Outcome {
    let ok_chars = !package_full_name.is_empty()
        && package_full_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'));
    if !ok_chars {
        return Outcome {
            message: format!("refused invalid Store package name: {package_full_name}"),
            ..Default::default()
        };
    }
    let script = format!("Remove-AppxPackage -Package '{package_full_name}' -ErrorAction Stop");
    let res = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output();
    match res {
        Ok(o) if o.status.success() => Outcome {
            ok: true,
            freed: 0,
            skipped: 0,
            message: format!("removed Store app {package_full_name}"),
        },
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
            Outcome {
                message: format!(
                    "could not remove Store app {package_full_name}: {}",
                    if err.is_empty() {
                        "PowerShell returned an error"
                    } else {
                        &err
                    }
                ),
                ..Default::default()
            }
        }
        Err(e) => Outcome {
            message: format!("could not run PowerShell to remove Store app: {e}"),
            ..Default::default()
        },
    }
}

/// Opens Explorer with the item selected.
pub fn reveal(path: &str) -> Outcome {
    let res = std::process::Command::new("explorer.exe")
        .raw_arg(format!("/select,\"{path}\""))
        .spawn();
    match res {
        Ok(_) => Outcome {
            ok: true,
            message: format!("opened {path} in Explorer"),
            ..Default::default()
        },
        Err(e) => Outcome {
            message: format!("could not open Explorer: {e}"),
            ..Default::default()
        },
    }
}

use std::os::windows::process::CommandExt;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_commands() {
        assert_eq!(
            split_command(r#""C:\Program Files\App\unins000.exe" /SILENT"#),
            (
                r"C:\Program Files\App\unins000.exe".into(),
                "/SILENT".into()
            )
        );
        assert_eq!(
            split_command(r"C:\Program Files\App\uninstall.exe --x"),
            (r"C:\Program Files\App\uninstall.exe".into(), "--x".into())
        );
        assert_eq!(
            split_command("MsiExec.exe /I{1234}"),
            ("MsiExec.exe".into(), "/I{1234}".into())
        );
        assert_eq!(msi_fix("MsiExec.exe", "/I{1234}"), "/X{1234}");
    }

    #[test]
    fn protects_system_locations() {
        let windir = std::env::var("windir").unwrap();
        let profile = std::env::var("USERPROFILE").unwrap();
        assert!(protected_reason("C:\\").is_some());
        assert!(protected_reason(&format!("{windir}\\System32")).is_some());
        assert!(protected_reason(&format!("{windir}\\Temp")).is_none());
        assert!(protected_reason(r"C:\Program Files\Foo").is_some());
        assert!(protected_reason(&profile).is_some());
        assert!(protected_reason(&format!("{profile}\\Downloads")).is_some());
        assert!(protected_reason(&format!("{profile}\\Downloads\\big.iso")).is_none());
        assert!(protected_reason(r"C:\Users\x\..\..\Windows").is_some());
    }

    #[test]
    fn clears_contents_but_keeps_folder() {
        let base = std::env::temp_dir().join(format!("sift-clear-{}", std::process::id()));
        std::fs::create_dir_all(base.join("sub")).unwrap();
        std::fs::write(base.join("a.tmp"), vec![1u8; 1000]).unwrap();
        std::fs::write(base.join("sub\\b.tmp"), vec![1u8; 2000]).unwrap();
        let out = clear_contents(base.to_str().unwrap());
        assert!(out.ok, "{}", out.message);
        assert_eq!(out.freed, 3000);
        assert!(base.exists());
        assert_eq!(std::fs::read_dir(&base).unwrap().count(), 0);
        std::fs::remove_dir(&base).unwrap();
    }
}
