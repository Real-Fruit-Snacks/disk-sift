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
unsafe impl Send for DirHandle {}
unsafe impl Sync for DirHandle {}

impl Drop for DirHandle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

thread_local! {
    static BUF: std::cell::RefCell<Vec<u64>> = std::cell::RefCell::new(vec![0u64; BUFFER_BYTES / 8]);
}

/// Encodes `path` as a NUL-terminated wide string with the `\\?\` prefix so
/// paths past 260 characters still open.
pub fn wide_path(path: &str) -> Vec<u16> {
    let mut s = String::with_capacity(path.len() + 8);
    if !path.starts_with(r"\\?\") {
        if let Some(unc) = path.strip_prefix(r"\\") {
            s.push_str(r"\\?\UNC\");
            s.push_str(unc);
        } else {
            s.push_str(r"\\?\");
            s.push_str(path);
        }
    } else {
        s.push_str(path);
    }
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Opens a directory by absolute path.
pub fn open_path(dir: &str) -> Result<DirHandle, ListError> {
    let wide = wide_path(dir);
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
    let us = UnicodeString {
        length: (name.len() * 2) as u16,
        maximum_length: (name.len() * 2) as u16,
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
    BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        let base = buf.as_mut_ptr() as *mut u8;
        let mut first = true;
        loop {
            let mut iosb = IoStatusBlock {
                status: 0,
                information: 0,
            };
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
            if iosb.information == 0 {
                return Ok(());
            }
            let mut offset = 0usize;
            loop {
                // FILE_FULL_DIR_INFORMATION layout (all little-endian):
                //  0 NextEntryOffset u32 |  4 FileIndex u32
                //  8 CreationTime   i64 | 16 LastAccessTime i64
                // 24 LastWriteTime  i64 | 32 ChangeTime     i64
                // 40 EndOfFile      i64 | 48 AllocationSize i64
                // 56 FileAttributes u32 | 60 FileNameLength u32
                // 64 EaSize (reparse tag for reparse points) u32
                // 68 FileName [u16]
                unsafe {
                    let p = base.add(offset);
                    let next = ptr::read_unaligned(p as *const u32) as usize;
                    let accessed = ptr::read_unaligned(p.add(16) as *const u64);
                    let modified = ptr::read_unaligned(p.add(24) as *const u64);
                    let size = ptr::read_unaligned(p.add(40) as *const i64).max(0) as u64;
                    let alloc = ptr::read_unaligned(p.add(48) as *const i64).max(0) as u64;
                    let attrs = ptr::read_unaligned(p.add(56) as *const u32);
                    let name_bytes = ptr::read_unaligned(p.add(60) as *const u32) as usize;
                    let ea = ptr::read_unaligned(p.add(64) as *const u32);
                    let units = std::slice::from_raw_parts(p.add(68) as *const u16, name_bytes / 2);
                    let dot = units.len() == 1 && units[0] == b'.' as u16;
                    let dotdot =
                        units.len() == 2 && units[0] == b'.' as u16 && units[1] == b'.' as u16;
                    if !dot && !dotdot {
                        let is_dir = attrs & ATTR_DIRECTORY != 0;
                        out.push(RawEntry {
                            name: String::from_utf16_lossy(units),
                            wide: is_dir.then(|| units.to_vec()),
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
                    offset += next;
                }
            }
        }
    })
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
    if ft == 0 {
        return 0;
    }
    (ft / 10_000_000) as i64 - 11_644_473_600
}
