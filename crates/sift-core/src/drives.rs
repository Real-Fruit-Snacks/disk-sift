//! Windows drive discovery across fixed, mapped network, removable, and RAM drives.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW, GetVolumePathNameW,
};

const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;
const DRIVE_REMOTE: u32 = 4;
const DRIVE_RAMDISK: u32 = 6;

const ERROR_MORE_DATA: u32 = 234;
const ERROR_CONNECTION_UNAVAIL: u32 = 1201;
const NO_ERROR: u32 = 0;
/// Upper bound spent waiting for slow or disconnected network drive probes.
const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);

/// Tracks per-drive-letter (`A`..`Z`) in-flight probe threads so repeated UI
/// refreshes never stack up blocked kernel SMB calls on a hanging share.
static IN_FLIGHT_PROBES: [AtomicBool; 26] = [const { AtomicBool::new(false) }; 26];

struct ProbeSlotGuard(usize);
impl Drop for ProbeSlotGuard {
    fn drop(&mut self) {
        IN_FLIGHT_PROBES[self.0].store(false, Ordering::Release);
    }
}

fn drive_letter_index(letter: char) -> Option<usize> {
    let b = letter.to_ascii_uppercase() as u8;
    if b.is_ascii_uppercase() {
        Some((b - b'A') as usize)
    } else {
        None
    }
}

#[link(name = "mpr")]
extern "system" {
    fn WNetGetConnectionW(
        lp_local_name: *const u16,
        lp_remote_name: *mut u16,
        lpn_length: *mut u32,
    ) -> u32;
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum DriveKind {
    Fixed,
    Network,
    Removable,
    RamDisk,
}

#[derive(Debug, Clone, Serialize)]
pub struct Drive {
    /// `C:\`, `Z:\`, etc.
    pub root: String,
    pub label: String,
    pub filesystem: String,
    pub total: u64,
    pub free: u64,
    pub kind: DriveKind,
    /// UNC remote target for mapped network drives (e.g. `\\server\share`), when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_path: Option<String>,
    /// True when Windows provides a Recycle Bin on this drive (`DRIVE_FIXED` only).
    pub supports_recycle_bin: bool,
    /// True when a mapped network drive did not respond or is currently disconnected.
    pub unavailable: bool,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// Resolves the mapped UNC target (`\\server\share`) for a mapped network drive
/// letter (e.g. `'U'` or `'Z'`) using `WNetGetConnectionW`.
pub fn remote_connection_for_drive(letter: char) -> Option<String> {
    if !letter.is_ascii_alphabetic() {
        return None;
    }
    let local = wide(&format!("{}:", letter.to_ascii_uppercase()));
    let mut len: u32 = 512;
    let mut buf = vec![0u16; len as usize];
    // SAFETY: `local` is NUL-terminated and `len` is the size of `buf`.
    let mut rc = unsafe { WNetGetConnectionW(local.as_ptr(), buf.as_mut_ptr(), &mut len) };
    if rc == ERROR_MORE_DATA && len > 0 && len <= 32_768 {
        buf.resize(len as usize, 0);
        // SAFETY: as above, with `buf` grown to the new `len`.
        rc = unsafe { WNetGetConnectionW(local.as_ptr(), buf.as_mut_ptr(), &mut len) };
    }
    if rc != NO_ERROR && rc != ERROR_CONNECTION_UNAVAIL {
        return None;
    }
    let s = from_wide(&buf).trim().trim_end_matches('\\').to_string();
    if s.starts_with(r"\\") {
        Some(s)
    } else {
        None
    }
}

/// Returns the Windows drive kind for a normalized or raw drive/UNC path.
pub fn drive_kind_for_path(path: &str) -> Option<DriveKind> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let slashed = trimmed.replace('/', "\\");
    let stripped = if let Some(rest) = slashed.strip_prefix(r"\\?\") {
        if rest
            .get(..4)
            .is_some_and(|h| h.eq_ignore_ascii_case(r"UNC\"))
        {
            return Some(DriveKind::Network);
        }
        rest
    } else {
        slashed.as_str()
    };
    if stripped.starts_with(r"\\") {
        // Reject device/NT prefixes like `\\.\...`
        if stripped.starts_with(r"\\.\") || stripped.starts_with(r"\\?\") {
            return None;
        }
        return Some(DriveKind::Network);
    }
    let b = stripped.as_bytes();
    if b.len() < 2 || !b[0].is_ascii_alphabetic() || b[1] != b':' {
        return None;
    }
    let root = format!("{}:\\", (b[0] as char).to_ascii_uppercase());
    let w = wide(&root);
    // SAFETY: `w` is NUL-terminated.
    match unsafe { GetDriveTypeW(w.as_ptr()) } {
        DRIVE_FIXED => Some(DriveKind::Fixed),
        DRIVE_REMOTE => Some(DriveKind::Network),
        DRIVE_REMOVABLE => Some(DriveKind::Removable),
        DRIVE_RAMDISK => Some(DriveKind::RamDisk),
        _ => None,
    }
}

/// Returns the drive kind for `path`, checking the mounted volume root via
/// `GetVolumePathNameW` first so a removable drive mounted inside a fixed
/// folder (e.g. `C:\usb_mount\file.txt`) is classified as `Removable`.
pub fn volume_kind_for_path(path: &str) -> Option<DriveKind> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let slashed = trimmed.replace('/', "\\");
    let stripped = if let Some(rest) = slashed.strip_prefix(r"\\?\") {
        if rest
            .get(..4)
            .is_some_and(|h| h.eq_ignore_ascii_case(r"UNC\"))
        {
            return Some(DriveKind::Network);
        }
        rest
    } else {
        slashed.as_str()
    };
    if stripped.starts_with(r"\\") {
        if stripped.starts_with(r"\\.\") || stripped.starts_with(r"\\?\") {
            return None;
        }
        return Some(DriveKind::Network);
    }
    let w_path = wide(stripped);
    let mut vol_buf = vec![0u16; w_path.len().max(260) + 16];
    let ok =
        // SAFETY: `w_path` is NUL-terminated and `vol_buf` holds the length passed.
        unsafe { GetVolumePathNameW(w_path.as_ptr(), vol_buf.as_mut_ptr(), vol_buf.len() as u32) };
    if ok != 0 {
        let vol = from_wide(&vol_buf);
        if !vol.is_empty() {
            let w_vol = wide(&vol);
            // SAFETY: `w_vol` is NUL-terminated.
            return match unsafe { GetDriveTypeW(w_vol.as_ptr()) } {
                DRIVE_FIXED => Some(DriveKind::Fixed),
                DRIVE_REMOTE => Some(DriveKind::Network),
                DRIVE_REMOVABLE => Some(DriveKind::Removable),
                DRIVE_RAMDISK => Some(DriveKind::RamDisk),
                _ => None,
            };
        }
    }
    drive_kind_for_path(path)
}

fn offline_network_drive(letter: char, remote_path: Option<String>) -> Drive {
    let label = remote_path
        .as_deref()
        .and_then(|r| r.rsplit('\\').find(|s| !s.is_empty()))
        .unwrap_or("Network Drive")
        .to_string();
    Drive {
        root: format!("{letter}:\\"),
        label,
        filesystem: "Network".into(),
        total: 0,
        free: 0,
        kind: DriveKind::Network,
        remote_path,
        supports_recycle_bin: false,
        unavailable: true,
    }
}

fn probe_drive_letter(letter: char, kind: DriveKind) -> Option<Drive> {
    let root = format!("{letter}:\\");
    let w = wide(&root);
    let remote_path = if kind == DriveKind::Network {
        remote_connection_for_drive(letter)
    } else {
        None
    };

    let mut free_caller = 0u64;
    let mut total = 0u64;
    let mut free = 0u64;
    // SAFETY: `w` is NUL-terminated and the three numbers are live.
    let ok = unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut free_caller, &mut total, &mut free) };
    if ok == 0 {
        // Keep disconnected/offline mapped network drives visible so VDI users
        // can see them and reconnect if needed, while skipping empty USB slots.
        if kind == DriveKind::Network {
            return Some(offline_network_drive(letter, remote_path));
        }
        return None;
    }

    let mut label_buf = [0u16; 261];
    let mut fs_buf = [0u16; 261];
    // SAFETY: `w` is NUL-terminated, both buffers hold the lengths passed, and null skips the rest.
    unsafe {
        GetVolumeInformationW(
            w.as_ptr(),
            label_buf.as_mut_ptr(),
            label_buf.len() as u32,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs_buf.as_mut_ptr(),
            fs_buf.len() as u32,
        )
    };
    let mut label = from_wide(&label_buf);
    let mut filesystem = from_wide(&fs_buf);
    if label.is_empty() && kind == DriveKind::Network {
        if let Some(ref remote) = remote_path {
            if let Some(share) = remote.rsplit('\\').next() {
                label = share.to_string();
            }
        }
    }
    if filesystem.is_empty() && kind == DriveKind::Network {
        filesystem = "Network".into();
    }

    Some(Drive {
        root,
        label,
        filesystem,
        total,
        free: free_caller.min(total),
        kind,
        remote_path,
        supports_recycle_bin: kind == DriveKind::Fixed,
        unavailable: false,
    })
}

fn space_query_candidates(path: &str) -> Vec<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let slashed = trimmed.replace('/', "\\");
    let plain = if let Some(rest) = slashed.strip_prefix(r"\\?\") {
        if let Some(unc_rest) = rest
            .get(..4)
            .filter(|h| h.eq_ignore_ascii_case(r"UNC\"))
            .map(|_| &rest[4..])
        {
            format!(r"\\{unc_rest}")
        } else if rest.len() >= 2
            && rest.as_bytes()[0].is_ascii_alphabetic()
            && rest.as_bytes()[1] == b':'
        {
            rest.to_string()
        } else {
            return Vec::new();
        }
    } else if slashed.starts_with(r"\\.\") {
        return Vec::new();
    } else {
        slashed
    };

    let mut out = Vec::new();
    let push_unique = |list: &mut Vec<String>, cand: String| {
        if !list
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&cand))
        {
            list.push(cand);
        }
    };

    if let Some(unc) = plain.strip_prefix(r"\\") {
        let mut segs = unc.split('\\').filter(|s| !s.is_empty());
        let server = segs.next().unwrap_or("");
        let share = segs.next().unwrap_or("");
        if server.is_empty() || share.is_empty() {
            return Vec::new();
        }
        let target_dir = plain.trim_end_matches('\\');
        push_unique(&mut out, format!(r"{target_dir}\"));
        push_unique(&mut out, format!(r"\\{server}\{share}\"));
    } else if plain.len() >= 2
        && plain.as_bytes()[0].is_ascii_alphabetic()
        && plain.as_bytes()[1] == b':'
    {
        let drive = (plain.as_bytes()[0] as char).to_ascii_uppercase();
        let target_dir = plain.trim_end_matches('\\');
        if target_dir.len() > 2 {
            push_unique(&mut out, format!("{drive}:{}\\", &target_dir[2..]));
        }
        push_unique(&mut out, format!("{drive}:\\"));
    }
    out
}

/// Returns `(total, free)` bytes for the directory, drive letter, or UNC share
/// containing `path`, or `(0, 0)` if unavailable. Queries the target directory
/// first (respecting DFS referrals, per-folder quotas, and traverse-restricted
/// parent share roots) and falls back to the drive/share root.
pub fn space_for_path(path: &str) -> (u64, u64) {
    for cand in space_query_candidates(path) {
        let w = wide(&cand);
        let mut free_caller = 0u64;
        let mut total = 0u64;
        let mut free = 0u64;
        let ok =
            // SAFETY: `w` is NUL-terminated and the three numbers are live.
            unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut free_caller, &mut total, &mut free) };
        if ok != 0 {
            return (total, free_caller.min(total));
        }
    }
    (0, 0)
}

/// Bounded variant of [`space_for_path`] that returns immediately for local
/// fixed drives and caps slow/offline network share queries to [`PROBE_TIMEOUT`].
pub fn space_for_path_bounded(path: &str) -> (u64, u64) {
    if drive_kind_for_path(path) == Some(DriveKind::Fixed) {
        return space_for_path(path);
    }
    // If a mapped drive letter already has a stuck kernel probe in flight, avoid
    // stacking another blocked thread and return immediately.
    let trimmed = path.trim();
    if trimmed.len() >= 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
    {
        if let Some(idx) = drive_letter_index(trimmed.as_bytes()[0] as char) {
            if IN_FLIGHT_PROBES[idx].load(Ordering::Acquire) {
                return (0, 0);
            }
        }
    }
    let owned = path.to_string();
    let (tx, rx) = mpsc::channel();
    if std::thread::Builder::new()
        .name("sift-space".into())
        .spawn(move || {
            let _ = tx.send(space_for_path(&owned));
        })
        .is_err()
    {
        return (0, 0);
    }
    rx.recv_timeout(PROBE_TIMEOUT).unwrap_or((0, 0))
}

/// Lists fixed (internal) drives only. Used for local-only operations like
/// NTFS LZX compression and local volume checks.
pub fn fixed_drives() -> Vec<Drive> {
    // SAFETY: takes no arguments.
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let letter = (b'A' + i as u8) as char;
        let root = format!("{letter}:\\");
        let w = wide(&root);
        // SAFETY: `w` is NUL-terminated.
        if unsafe { GetDriveTypeW(w.as_ptr()) } != DRIVE_FIXED {
            continue;
        }
        if let Some(d) = probe_drive_letter(letter, DriveKind::Fixed) {
            out.push(d);
        }
    }
    out
}

/// Lists fixed, mapped network, removable, and RAM drives. Optical drives are
/// omitted. Mapped network drives are probed concurrently with a bounded
/// timeout so slow or offline VPN/VDI shares never stall startup.
pub fn all_drives() -> Vec<Drive> {
    // SAFETY: takes no arguments.
    let mask = unsafe { GetLogicalDrives() };
    let mut fixed = Vec::new();
    let mut async_targets: Vec<(char, DriveKind)> = Vec::new();

    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let letter = (b'A' + i as u8) as char;
        let root = format!("{letter}:\\");
        let w = wide(&root);
        // SAFETY: `w` is NUL-terminated.
        match unsafe { GetDriveTypeW(w.as_ptr()) } {
            DRIVE_FIXED => {
                if let Some(d) = probe_drive_letter(letter, DriveKind::Fixed) {
                    fixed.push(d);
                }
            }
            DRIVE_REMOTE => async_targets.push((letter, DriveKind::Network)),
            DRIVE_REMOVABLE => async_targets.push((letter, DriveKind::Removable)),
            DRIVE_RAMDISK => async_targets.push((letter, DriveKind::RamDisk)),
            _ => {}
        }
    }

    if !async_targets.is_empty() {
        let (tx, rx) = mpsc::channel::<(char, DriveKind, Option<Drive>)>();
        let mut spawned: Vec<(char, DriveKind)> = Vec::new();
        for &(letter, kind) in &async_targets {
            let Some(idx) = drive_letter_index(letter) else {
                continue;
            };
            if IN_FLIGHT_PROBES[idx]
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                // A previous probe for this drive letter is still blocked in the
                // kernel; surface the offline placeholder without stacking threads.
                if kind == DriveKind::Network {
                    fixed.push(offline_network_drive(
                        letter,
                        remote_connection_for_drive(letter),
                    ));
                }
                continue;
            }
            spawned.push((letter, kind));
            let tx = tx.clone();
            if std::thread::Builder::new()
                .name(format!("sift-drv-{letter}"))
                .spawn(move || {
                    let _guard = ProbeSlotGuard(idx);
                    let res = probe_drive_letter(letter, kind);
                    let _ = tx.send((letter, kind, res));
                })
                .is_err()
            {
                IN_FLIGHT_PROBES[idx].store(false, Ordering::Release);
            }
        }
        drop(tx);

        let deadline = Instant::now() + PROBE_TIMEOUT;
        let mut responded = std::collections::HashSet::new();
        while responded.len() < spawned.len() {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            match rx.recv_timeout(rem) {
                Ok((letter, _kind, maybe_drive)) => {
                    responded.insert(letter);
                    if let Some(d) = maybe_drive {
                        fixed.push(d);
                    }
                }
                Err(_) => break,
            }
        }
        // Any mapped network drive that timed out still appears marked unavailable
        // while preserving its remembered UNC remote target when available.
        for &(letter, kind) in &spawned {
            if kind == DriveKind::Network && !responded.contains(&letter) {
                fixed.push(offline_network_drive(
                    letter,
                    remote_connection_for_drive(letter),
                ));
            }
        }
    }

    fixed.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.root.cmp(&b.root)));
    fixed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_drive_kinds_and_rejects_devices() {
        assert_eq!(drive_kind_for_path(r"C:\"), Some(DriveKind::Fixed));
        assert_eq!(
            drive_kind_for_path(r"\\fileserver\share\docs"),
            Some(DriveKind::Network)
        );
        assert_eq!(
            drive_kind_for_path(r"\\?\UNC\fileserver\share\docs"),
            Some(DriveKind::Network)
        );
        assert_eq!(drive_kind_for_path(r"\\.\PhysicalDrive0"), None);
        assert_eq!(drive_kind_for_path(""), None);
    }

    #[test]
    fn fixed_and_all_drives_include_system_drive() {
        let fixed = fixed_drives();
        assert!(!fixed.is_empty());
        assert!(fixed
            .iter()
            .all(|d| d.kind == DriveKind::Fixed && d.supports_recycle_bin));
        let all = all_drives();
        assert!(all.len() >= fixed.len());
    }

    #[test]
    fn space_query_candidates_handles_extended_unc_subfolders_and_devices() {
        assert_eq!(
            space_query_candidates(r"\\?\UNC\vdi-fs01\users\jdoe"),
            vec![
                r"\\vdi-fs01\users\jdoe\".to_string(),
                r"\\vdi-fs01\users\".to_string(),
            ]
        );
        assert_eq!(
            space_query_candidates(r"\\fileserver\home"),
            vec![r"\\fileserver\home\".to_string()]
        );
        assert_eq!(
            space_query_candidates(r"\\?\c:\Windows"),
            vec![r"C:\Windows\".to_string(), r"C:\".to_string()]
        );
        assert!(space_query_candidates(r"\\.\PhysicalDrive0").is_empty());
        assert!(space_query_candidates(r"\\?\GLOBALROOT\Device").is_empty());

        let (total, free) = space_for_path(r"\\?\C:\Windows");
        assert!(total > 0);
        assert!(free <= total);
        assert_eq!(space_for_path(r"\\.\PhysicalDrive0"), (0, 0));
    }

    #[test]
    fn offline_network_drive_preserves_remote_unc_and_label() {
        let d = offline_network_drive('Z', Some(r"\\vpn-nas\archive".into()));
        assert_eq!(d.root, r"Z:\");
        assert_eq!(d.label, "archive");
        assert_eq!(d.remote_path.as_deref(), Some(r"\\vpn-nas\archive"));
        assert!(d.unavailable);
        assert!(!d.supports_recycle_bin);

        let unknown = offline_network_drive('Y', None);
        assert_eq!(unknown.label, "Network Drive");
        assert_eq!(unknown.remote_path, None);
    }
}
