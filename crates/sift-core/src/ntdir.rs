//! Directory listing through `NtQueryDirectoryFile`.
//!
//! One call fills a 64 KiB buffer with dozens to hundreds of entries, each
//! carrying name, sizes, timestamps and attributes. No per-file open or stat
//! call is made. Subdirectories are opened relative to their parent's handle
//! with `NtOpenFile`, so the kernel never re-parses the full path.

use std::ffi::c_void;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};

const FILE_FULL_DIRECTORY_INFORMATION: i32 = 2;
const STATUS_NO_MORE_FILES: i32 = 0x8000_0006_u32 as i32;
const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
const BUFFER_BYTES: usize = 64 * 1024;

const SYNCHRONIZE: u32 = 0x0010_0000;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const FILE_DIRECTORY_FILE: u32 = 0x1;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const FILE_OPEN_FOR_BACKUP_INTENT: u32 = 0x4000;

pub const ATTR_DIRECTORY: u32 = 0x10;
pub const ATTR_REPARSE_POINT: u32 = 0x400;
pub const ATTR_OFFLINE: u32 = 0x1000;
pub const ATTR_RECALL_ON_OPEN: u32 = 0x4_0000;
pub const ATTR_RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;

#[repr(C)]
struct IoStatusBlock {
    status: isize,
    information: usize,
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: HANDLE,
    object_name: *const UnicodeString,
    attributes: u32,
    security_descriptor: *const c_void,
    security_quality_of_service: *const c_void,
}

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryDirectoryFile(
        file: HANDLE,
        event: HANDLE,
        apc_routine: *mut c_void,
        apc_context: *mut c_void,
        io_status: *mut IoStatusBlock,
        buffer: *mut c_void,
        length: u32,
        class: i32,
        return_single_entry: u8,
        file_name: *mut c_void,
        restart_scan: u8,
    ) -> i32;

    fn NtOpenFile(
        handle: *mut HANDLE,
        access: u32,
        attributes: *const ObjectAttributes,
        io_status: *mut IoStatusBlock,
        share: u32,
        options: u32,
    ) -> i32;
}

/// One raw directory entry.
pub struct RawEntry {
    pub name: String,
    /// UTF-16 name, kept for directories so they can be opened exactly.
    pub wide: Option<Vec<u16>>,
    pub size: u64,
    pub alloc: u64,
    pub modified: u64,
    /// Last access as FILETIME. Only meaningful when NTFS access updates are on.
    pub accessed: u64,
    pub attrs: u32,
    /// Reparse tag when `attrs` has `ATTR_REPARSE_POINT`, otherwise 0.
    pub reparse_tag: u32,
}

impl RawEntry {
    pub fn is_dir(&self) -> bool {
        self.attrs & ATTR_DIRECTORY != 0
    }
}

/// Why a directory could not be opened or listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListError {
    Denied,
    Other(u32),
}

/// An open directory handle. Safe to share: relative opens and queries on
/// distinct handles do not interfere.
pub struct DirHandle(HANDLE);
// SAFETY: Windows lets any thread use and close a file handle.
unsafe impl Send for DirHandle {}
// SAFETY: the handle is only used to open names below it and to list it, which Windows allows from
// several threads at once.
unsafe impl Sync for DirHandle {}

impl Drop for DirHandle {
    fn drop(&mut self) {
        // SAFETY: this value owns the handle and closes it once.
        unsafe { CloseHandle(self.0) };
    }
}

thread_local! {
    static BUF: std::cell::RefCell<Vec<u64>> = std::cell::RefCell::new(vec![0u64; BUFFER_BYTES / 8]);
}

/// Encodes `path` as a NUL-terminated wide string with the `\\?\` prefix so
/// paths past 260 characters still open (and `\\server\share` becomes
/// `\\?\UNC\server\share\`).
pub fn wide_path(path: &str) -> Vec<u16> {
    let mut s = String::with_capacity(path.len() + 10);
    if path.starts_with(r"\\?\") || path.starts_with(r"\\.\") {
        s.push_str(path);
    } else if let Some(unc) = path.strip_prefix(r"\\") {
        s.push_str(r"\\?\UNC\");
        s.push_str(unc);
        // Share roots (`\\server\share`) need a trailing backslash for some SMB
        // redirectors when opened via `\\?\UNC\`.
        let trimmed = unc.trim_end_matches('\\');
        if trimmed.matches('\\').count() == 1 && !s.ends_with('\\') {
            s.push('\\');
        }
    } else {
        s.push_str(r"\\?\");
        s.push_str(path);
    }
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Opens a directory by absolute path.
pub fn open_path(dir: &str) -> Result<DirHandle, ListError> {
    let wide = wide_path(dir);
    // SAFETY: `wide` is NUL-terminated, and null is allowed for the rest.
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        // SAFETY: takes nothing. It reads this thread's last error, straight after the call above.
        let code = unsafe { GetLastError() };
        return Err(if code == 5 {
            ListError::Denied
        } else {
            ListError::Other(code)
        });
    }
    Ok(DirHandle(h))
}

/// Backup intent lets an elevated process with SeBackupPrivilege list folders
/// regardless of their ACLs. It is only requested once that privilege is on.
static BACKUP_INTENT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_backup_intent(on: bool) {
    BACKUP_INTENT.store(on, std::sync::atomic::Ordering::Relaxed);
}

fn backup_intent() -> u32 {
    if BACKUP_INTENT.load(std::sync::atomic::Ordering::Relaxed) {
        FILE_OPEN_FOR_BACKUP_INTENT
    } else {
        0
    }
}

/// Opens the subdirectory `name` of an already open directory.
pub fn open_child(parent: &DirHandle, name: &[u16]) -> Result<DirHandle, ListError> {
    let byte_len = name
        .len()
        .checked_mul(2)
        .ok_or(ListError::Other(0xC000_0033))?;
    let byte_len_u16 = u16::try_from(byte_len).map_err(|_| ListError::Other(0xC000_0033))?;
    let us = UnicodeString {
        length: byte_len_u16,
        maximum_length: byte_len_u16,
        buffer: name.as_ptr(),
    };
    let oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: parent.0,
        object_name: &us,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: ptr::null(),
        security_quality_of_service: ptr::null(),
    };
    let mut iosb = IoStatusBlock {
        status: 0,
        information: 0,
    };
    let mut h: HANDLE = ptr::null_mut();
    // SAFETY: `parent` is open. `oa`, the name it points to, `h` and `iosb` outlive the call.
    let status = unsafe {
        NtOpenFile(
            &mut h,
            FILE_LIST_DIRECTORY | SYNCHRONIZE,
            &oa,
            &mut iosb,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | backup_intent(),
        )
    };
    if status < 0 {
        return Err(if status as u32 == STATUS_ACCESS_DENIED {
            ListError::Denied
        } else {
            ListError::Other(status as u32)
        });
    }
    Ok(DirHandle(h))
}

/// Lists every entry in an open directory except `.` and `..`.
pub fn list(handle: &DirHandle, out: &mut Vec<RawEntry>) -> Result<(), ListError> {
    list_until(handle, out, || false)
}

/// Retain the batches already read if Stop arrives in a large directory.
pub(crate) fn list_until(
    handle: &DirHandle,
    out: &mut Vec<RawEntry>,
    stopped: impl Fn() -> bool,
) -> Result<(), ListError> {
    BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        let base = buf.as_mut_ptr() as *mut u8;
        let mut first = true;
        loop {
            if stopped() {
                return Ok(());
            }
            let mut iosb = IoStatusBlock {
                status: 0,
                information: 0,
            };
            // SAFETY: `base` is this thread's buffer of BUFFER_BYTES bytes, borrowed for the whole
            // loop. The handle was opened for synchronous use, so nothing is written after the call
            // returns.
            let status = unsafe {
                NtQueryDirectoryFile(
                    handle.0,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut iosb,
                    base as *mut c_void,
                    BUFFER_BYTES as u32,
                    FILE_FULL_DIRECTORY_INFORMATION,
                    0,
                    ptr::null_mut(),
                    first as u8,
                )
            };
            first = false;
            if status == STATUS_NO_MORE_FILES {
                return Ok(());
            }
            if status < 0 {
                return Err(if status as u32 == STATUS_ACCESS_DENIED {
                    ListError::Denied
                } else {
                    ListError::Other(status as u32)
                });
            }
            let filled = iosb.information.min(BUFFER_BYTES);
            if filled == 0 {
                return Ok(());
            }
            // SAFETY: `filled` is at most BUFFER_BYTES, the size of the buffer at `base`, which
            // starts out zeroed and isn't written while `bytes` is in use.
            let bytes = unsafe { std::slice::from_raw_parts(base as *const u8, filled) };
            parse_dir_buffer(bytes, out);
        }
    })
}

/// Parses a `FILE_FULL_DIRECTORY_INFORMATION` buffer with full bounds and
/// alignment safety (never constructs misaligned `&[u16]` slices).
fn parse_dir_buffer(buf: &[u8], out: &mut Vec<RawEntry>) {
    let mut offset = 0usize;
    while offset + 68 <= buf.len() {
        let entry = &buf[offset..];
        let next = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]) as usize;
        let accessed = u64::from_le_bytes(entry[16..24].try_into().unwrap());
        let modified = u64::from_le_bytes(entry[24..32].try_into().unwrap());
        let size = i64::from_le_bytes(entry[40..48].try_into().unwrap()).max(0) as u64;
        let alloc = i64::from_le_bytes(entry[48..56].try_into().unwrap()).max(0) as u64;
        let attrs = u32::from_le_bytes(entry[56..60].try_into().unwrap());
        let name_bytes = u32::from_le_bytes(entry[60..64].try_into().unwrap()) as usize;
        let ea = u32::from_le_bytes(entry[64..68].try_into().unwrap());

        let Some(name_end) = 68usize.checked_add(name_bytes) else {
            break;
        };
        if name_end > entry.len() {
            break;
        }
        let name = &entry[68..name_end - name_bytes % 2];
        if name != b".\0" && name != b".\0.\0" {
            let is_dir = attrs & ATTR_DIRECTORY != 0;
            out.push(RawEntry {
                name: decode_name(name),
                wide: is_dir.then(|| utf16_units(name).collect()),
                size,
                alloc,
                modified,
                accessed,
                attrs,
                reparse_tag: if attrs & ATTR_REPARSE_POINT != 0 {
                    ea
                } else {
                    0
                },
            });
        }
        if next == 0 {
            break;
        }
        let Some(next_off) = offset.checked_add(next) else {
            break;
        };
        if next_off <= offset || next_off > buf.len() {
            break;
        }
        offset = next_off;
    }
}

fn utf16_units(bytes: &[u8]) -> impl Iterator<Item = u16> + '_ {
    bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
}

/// Decodes a little-endian UTF-16 name where it lies, as `String::from_utf16_lossy` would. A
/// name in plain ASCII, the usual case, takes one allocation of the exact size.
pub(crate) fn decode_name(bytes: &[u8]) -> String {
    let mut name = String::with_capacity(bytes.len() / 2);
    for c in char::decode_utf16(utf16_units(bytes)) {
        name.push(c.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
    name
}

/// Opens `dir` by path and lists it.
pub fn list_dir(dir: &str, out: &mut Vec<RawEntry>) -> Result<(), ListError> {
    let h = open_path(dir)?;
    list(&h, out)
}

/// True for OneDrive and other cloud-sync placeholder tags, which hold real
/// folders and are safe to descend into without downloading anything.
pub fn is_cloud_tag(tag: u32) -> bool {
    tag & 0xFFFF_0FFF == 0x9000_001A
}

/// FILETIME (100 ns ticks since 1601) to Unix seconds.
pub fn filetime_to_unix(ft: u64) -> i64 {
    const UNIX_EPOCH_FT: u64 = 116_444_736_000_000_000;
    if ft < UNIX_EPOCH_FT {
        return 0;
    }
    let secs = (ft - UNIX_EPOCH_FT) / 10_000_000;
    i64::try_from(secs).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stopped_listing_skips_the_next_directory_read() {
        let path = std::env::current_dir().unwrap();
        let handle = open_path(&path.to_string_lossy()).unwrap();
        let mut entries = Vec::new();
        list_until(&handle, &mut entries, || true).unwrap();
        assert!(entries.is_empty());
        list(&handle, &mut entries).unwrap();
        assert!(!entries.is_empty());
    }

    #[test]
    fn dir_buffer_rejects_truncated_and_odd_offsets_safely() {
        let mut buf = vec![0u8; 160];
        buf[0..4].copy_from_slice(&73u32.to_le_bytes()); // odd NextEntryOffset after entry 1
        buf[60..64].copy_from_slice(&4u32.to_le_bytes()); // 2 UTF-16 chars
        buf[68..72].copy_from_slice(&[b'a', 0, b'b', 0]);
        // Entry 2 at odd offset 73 with huge FileNameLength -> must stop without UB/panic.
        buf[73 + 60..73 + 64].copy_from_slice(&0xFFFF_u32.to_le_bytes());
        let mut out = Vec::new();
        parse_dir_buffer(&buf, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, "ab");
    }

    #[test]
    fn dir_buffer_keeps_the_exact_name_of_folders_only() {
        let names: [&[u16]; 6] = [
            &[b'.' as u16],
            &[b'.' as u16, b'.' as u16],
            &[b'.' as u16, b'a' as u16],
            &[b'a' as u16, 0x00e9, 0x4e2d],
            &[0xd83d, 0xde00],
            // Half a surrogate pair, which NTFS allows.
            &[b'x' as u16, 0xd800, b'y' as u16],
        ];
        let mut buf = Vec::new();
        for (i, name) in names.iter().chain(&names).enumerate() {
            let mut entry = vec![0u8; 80];
            entry[0..4].copy_from_slice(&80u32.to_le_bytes());
            let attrs = if i < names.len() { ATTR_DIRECTORY } else { 0 };
            entry[56..60].copy_from_slice(&attrs.to_le_bytes());
            entry[60..64].copy_from_slice(&(name.len() as u32 * 2).to_le_bytes());
            for (k, unit) in name.iter().enumerate() {
                entry[68 + k * 2..70 + k * 2].copy_from_slice(&unit.to_le_bytes());
            }
            buf.extend(entry);
        }
        let mut out = Vec::new();
        parse_dir_buffer(&buf, &mut out);
        let listed: Vec<_> = out.iter().map(|e| (&*e.name, e.wide.as_deref())).collect();
        assert_eq!(
            listed,
            [
                (".a", Some(names[2])),
                ("a\u{e9}\u{4e2d}", Some(names[3])),
                ("\u{1f600}", Some(names[4])),
                ("x\u{fffd}y", Some(names[5])),
                (".a", None),
                ("a\u{e9}\u{4e2d}", None),
                ("\u{1f600}", None),
                ("x\u{fffd}y", None),
            ]
        );
    }

    #[test]
    fn filetime_clamps_sentinels() {
        assert_eq!(filetime_to_unix(0), 0);
        assert_eq!(filetime_to_unix(1), 0);
        assert_eq!(filetime_to_unix(116_444_736_000_000_000), 0);
        assert_eq!(filetime_to_unix(u64::MAX), 1_833_029_933_770);
    }

    #[test]
    fn wide_path_formats_local_and_unc_roots() {
        let decode = |w: Vec<u16>| String::from_utf16_lossy(&w[..w.len() - 1]);
        assert_eq!(decode(wide_path(r"C:\Temp")), r"\\?\C:\Temp");
        assert_eq!(
            decode(wide_path(r"\\fileserver\home")),
            r"\\?\UNC\fileserver\home\"
        );
        assert_eq!(
            decode(wide_path(r"\\fileserver\home\docs")),
            r"\\?\UNC\fileserver\home\docs"
        );
    }
}
