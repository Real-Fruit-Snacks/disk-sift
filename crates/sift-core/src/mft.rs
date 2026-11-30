//! Direct NTFS `$MFT` scanner (admin mode, fixed NTFS drives).
//!
//! Reads `$MFT` sequentially in 2 MiB chunks straight from the volume handle,
//! skipping per-folder `CreateFile` / `NtQueryDirectoryFile` overhead. Each MFT
//! record is counted once, so hard-linked files (such as `C:\Windows\WinSxS`)
//! are not double-counted.

use std::collections::HashMap;
use std::ptr;
use std::sync::atomic::Ordering;
use std::time::Instant;

use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, SetFilePointerEx, FILE_BEGIN, FILE_FLAG_SEQUENTIAL_SCAN,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{FSCTL_GET_NTFS_VOLUME_DATA, NTFS_VOLUME_DATA_BUFFER};
use windows_sys::Win32::System::IO::DeviceIoControl;

use crate::ntdir::{self, ATTR_OFFLINE, ATTR_RECALL_ON_DATA_ACCESS, ATTR_RECALL_ON_OPEN};
use crate::scan::{Progress, ScanMethod, ScanResult};
use crate::tree::{Node, Tree, FLAG_CLOUD, FLAG_DIR, FLAG_LINK, NO_PARENT};

const NTFS_ROOT_REC: u64 = 5;
const CHUNK_BYTES: usize = 2 * 1024 * 1024;

const ATTR_STANDARD_INFO: u32 = 0x10;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_DATA: u32 = 0x80;
const ATTR_REPARSE_POINT: u32 = 0xC0;
const ATTR_END: u32 = 0xFFFF_FFFF;

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// Applies the NTFS Update Sequence Array (fixup) in place to a single `FILE`
/// record. Returns false if the sector signatures do not match.
pub fn apply_fixup(rec: &mut [u8], sector_size: usize) -> bool {
    #[allow(clippy::manual_is_multiple_of)]
    if rec.len() < 48 || sector_size < 512 || rec.len() % sector_size != 0 {
        return false;
    }
    let usa_off = u16::from_le_bytes([rec[4], rec[5]]) as usize;
    let usa_cnt = u16::from_le_bytes([rec[6], rec[7]]) as usize;
    let sectors = rec.len() / sector_size;
    if usa_cnt < 1 + sectors || usa_off + usa_cnt * 2 > rec.len() {
        return false;
    }
    let seq = [rec[usa_off], rec[usa_off + 1]];
    for s in 0..sectors {
        let end = (s + 1) * sector_size - 2;
        if rec[end] != seq[0] || rec[end + 1] != seq[1] {
            return false;
        }
        let rep = usa_off + (s + 1) * 2;
        rec[end] = rec[rep];
        rec[end + 1] = rec[rep + 1];
    }
    true
}

/// Decodes an NTFS data runlist into `(Option<start_lcn>, cluster_count)` runs.
pub fn decode_runlist(runs: &[u8]) -> Vec<(Option<u64>, u64)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut cur_lcn: i64 = 0;
    while i < runs.len() {
        let hdr = runs[i];
        if hdr == 0 {
            break;
        }
        i += 1;
        let len_sz = (hdr & 0x0F) as usize;
        let off_sz = ((hdr >> 4) & 0x0F) as usize;
        if len_sz == 0 || len_sz > 8 || off_sz > 8 || i + len_sz + off_sz > runs.len() {
            break;
        }
        let mut count: u64 = 0;
        for b in 0..len_sz {
            count |= (runs[i + b] as u64) << (b * 8);
        }
        i += len_sz;
        if off_sz == 0 {
            out.push((None, count));
        } else {
            let mut delta: i64 = 0;
            for b in 0..off_sz {
                delta |= (runs[i + b] as i64) << (b * 8);
            }
            // Sign-extend `off_sz`-byte little-endian delta.
            let sign_bit = 1i64 << (off_sz * 8 - 1);
            if delta & sign_bit != 0 {
                delta |= !((1i64 << (off_sz * 8)) - 1);
            }
            i += off_sz;
            cur_lcn = cur_lcn.saturating_add(delta);
            if cur_lcn >= 0 {
                out.push((Some(cur_lcn as u64), count));
            }
        }
    }
    out
}

#[derive(Debug)]
struct MftEntry {
    parent: u64,
    name: Box<str>,
    name_is_dos: bool,
    size: u64,
    alloc: u64,
    modified: u64,
    flags: u8,
}

#[derive(Debug)]
struct ExtRec {
    base: u64,
    parent: u64,
    name: Option<Box<str>>,
    name_is_dos: bool,
    saw_data: bool,
    size: u64,
    alloc: u64,
    reparse_tag: u32,
}

#[derive(Debug)]
enum Parsed {
    Entry(MftEntry),
    Ext(ExtRec),
}

fn u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

/// Parses a single fixup-applied `FILE` record.
fn parse_record(rec: &[u8]) -> Option<Parsed> {
    if rec.len() < 48 || &rec[0..4] != b"FILE" {
        return None;
    }
    let rec_flags = u16_le(rec, 22);
    if rec_flags & 0x0001 == 0 {
        return None; // unused / deleted
    }
    let base_ref = u64_le(rec, 32) & 0x0000_FFFF_FFFF_FFFF;
    let is_dir = rec_flags & 0x0002 != 0;
    let first_attr = u16_le(rec, 20) as usize;
    if first_attr < 42 || first_attr >= rec.len() {
        return None;
    }

    let mut parent: u64 = 0;
    let mut name: Option<String> = None;
    let mut name_is_dos = true;
    let mut size: u64 = 0;
    let mut alloc: u64 = 0;
    let mut saw_data = false;
    let mut modified: u64 = 0;
    let mut file_attrs: u32 = 0;
    let mut reparse_tag: u32 = 0;

    let mut off = first_attr;
    while off + 8 <= rec.len() {
        let attr_type = u32_le(rec, off);
        if attr_type == ATTR_END {
            break;
        }
        let attr_len = u32_le(rec, off + 4) as usize;
        if attr_len < 16 || off + attr_len > rec.len() {
            break;
        }
        let non_resident = rec[off + 8] != 0;
        let name_len = rec[off + 9];
        let attr_flags = u16_le(rec, off + 12);
        let attr = &rec[off..off + attr_len];

        match attr_type {
            ATTR_STANDARD_INFO if !non_resident && attr.len() >= 24 => {
                let c_off = u16_le(attr, 20) as usize;
                let c_len = u32_le(attr, 16) as usize;
                if c_off + c_len <= attr.len() && c_len >= 36 {
                    modified = u64_le(attr, c_off + 8);
                    file_attrs = u32_le(attr, c_off + 32);
                }
            }
            ATTR_FILE_NAME if !non_resident && attr.len() >= 24 => {
                let c_off = u16_le(attr, 20) as usize;
                let c_len = u32_le(attr, 16) as usize;
                if c_off + c_len <= attr.len() && c_len >= 66 {
                    let ns = attr[c_off + 65];
                    let fn_len = attr[c_off + 64] as usize;
                    let is_dos = ns == 2;
                    // Keep the first non-DOS name (hard-link deduplication).
                    let take = name.is_none() || (name_is_dos && !is_dos);
                    if take && c_off + 66 + fn_len * 2 <= attr.len() {
                        parent = u64_le(attr, c_off) & 0x0000_FFFF_FFFF_FFFF;
                        if modified == 0 {
                            modified = u64_le(attr, c_off + 16);
                        }
                        let units: Vec<u16> = (0..fn_len)
                            .map(|k| u16_le(attr, c_off + 66 + k * 2))
                            .collect();
                        name = Some(String::from_utf16_lossy(&units));
                        name_is_dos = is_dos;
                    }
                }
            }
            ATTR_DATA if name_len == 0 && !saw_data => {
                if !non_resident && attr.len() >= 24 {
                    size = u32_le(attr, 16) as u64;
                    alloc = 0;
                    saw_data = true;
                } else if non_resident && attr.len() >= 64 {
                    let vcn_start = u64_le(attr, 16);
                    if vcn_start == 0 {
                        let a = u64_le(attr, 40);
                        let s = u64_le(attr, 48);
                        // Compressed (0x0001) or sparse (0x8000): compressed size sits at +64.
                        let comp = if attr_flags & 0x8001 != 0 && attr.len() >= 72 {
                            u64_le(attr, 64)
                        } else {
                            a
                        };
                        size = s;
                        alloc = comp;
                        saw_data = true;
                    }
                }
            }
            ATTR_REPARSE_POINT if !non_resident && attr.len() >= 24 => {
                let c_off = u16_le(attr, 20) as usize;
                let c_len = u32_le(attr, 16) as usize;
                if c_off + c_len <= attr.len() && c_len >= 4 {
                    reparse_tag = u32_le(attr, c_off);
                }
            }
            _ => {}
        }
        off += attr_len;
    }

    if base_ref != 0 {
        if saw_data || name.is_some() || reparse_tag != 0 {
            return Some(Parsed::Ext(ExtRec {
                base: base_ref,
                parent,
                name: name.map(String::into_boxed_str),
                name_is_dos,
                saw_data,
                size,
                alloc,
                reparse_tag,
            }));
        }
        return None;
    }

    let mut flags = if is_dir { FLAG_DIR } else { 0 };
    if reparse_tag != 0 {
        if ntdir::is_cloud_tag(reparse_tag) {
            flags |= FLAG_CLOUD;
        } else if is_dir {
            flags |= FLAG_LINK;
        }
    }
    // In raw $STANDARD_INFORMATION, 0x0004_0000 is FILE_ATTRIBUTE_EA (extended
    // attributes present), which shares its bit with Win32's RECALL_ON_OPEN.
    // Never mark directories as cloud from $STANDARD_INFORMATION alone, and
    // only treat RECALL_ON_OPEN as cloud on unallocated placeholder files.
    if !is_dir {
        let offline = file_attrs & (ATTR_OFFLINE | ATTR_RECALL_ON_DATA_ACCESS) != 0;
        let recall_unalloc = alloc == 0 && size > 0 && file_attrs & ATTR_RECALL_ON_OPEN != 0;
        if offline || recall_unalloc {
            flags |= FLAG_CLOUD;
        }
    }
    let has_name = name.is_some();
    Some(Parsed::Entry(MftEntry {
        parent,
        name: name.unwrap_or_default().into_boxed_str(),
        name_is_dos: !has_name || name_is_dos,
        size: if is_dir { 0 } else { size },
        alloc: if is_dir { 0 } else { alloc },
        modified,
        flags,
    }))
}

fn merge_extensions(entries: &mut HashMap<u64, MftEntry>, ext_recs: Vec<ExtRec>) {
    for ext in ext_recs {
        let Some(e) = entries.get_mut(&ext.base) else {
            continue;
        };
        if let Some(ext_name) = ext.name {
            if e.name.is_empty() || (e.name_is_dos && !ext.name_is_dos) {
                e.name = ext_name;
                e.parent = ext.parent;
                e.name_is_dos = ext.name_is_dos;
            }
        }
        if ext.reparse_tag != 0 {
            if ntdir::is_cloud_tag(ext.reparse_tag) {
                e.flags |= FLAG_CLOUD;
            } else if e.flags & FLAG_DIR != 0 {
                e.flags |= FLAG_LINK;
            }
        }
        if ext.saw_data && e.flags & FLAG_DIR == 0 && e.size == 0 {
            e.size = ext.size;
            e.alloc = ext.alloc;
        }
    }
    entries.retain(|&id, e| id == NTFS_ROOT_REC || !e.name.is_empty());
}

fn read_exact_at(h: HANDLE, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
    let mut new_pos = 0i64;
    let ok = unsafe { SetFilePointerEx(h, offset as i64, &mut new_pos, FILE_BEGIN) };
    if ok == 0 {
        return Err(format!(
            "seek failed at {offset}: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut total = 0usize;
    while total < buf.len() {
        let mut read = 0u32;
        let r = unsafe {
            ReadFile(
                h,
                buf[total..].as_mut_ptr(),
                (buf.len() - total) as u32,
                &mut read,
                ptr::null_mut(),
            )
        };
        if r == 0 {
            return Err(format!(
                "volume read failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if read == 0 {
            break;
        }
        total += read as usize;
    }
    Ok(total)
}

fn mft_data_runs(rec0: &[u8]) -> Option<Vec<(Option<u64>, u64)>> {
    if rec0.len() < 48 || &rec0[0..4] != b"FILE" {
        return None;
    }
    let mut off = u16_le(rec0, 20) as usize;
    while off + 8 <= rec0.len() {
        let attr_type = u32_le(rec0, off);
        if attr_type == ATTR_END {
            break;
        }
        let attr_len = u32_le(rec0, off + 4) as usize;
        if attr_len < 16 || off + attr_len > rec0.len() {
            break;
        }
        let non_resident = rec0[off + 8] != 0;
        let name_len = rec0[off + 9];
        if attr_type == ATTR_DATA && non_resident && name_len == 0 && attr_len >= 40 {
            let run_off = u16_le(rec0, off + 32) as usize;
            if run_off < attr_len {
                return Some(decode_runlist(&rec0[off + run_off..off + attr_len]));
            }
        }
        off += attr_len;
    }
    None
}

/// Scans an NTFS drive root (`X:\`) by reading `$MFT` directly. Requires admin.
pub fn scan_ntfs_mft(root: &str, progress: &Progress) -> Result<ScanResult, String> {
    let start = Instant::now();
    if root.len() != 3 || !root.ends_with(":\\") {
        return Err("MFT scan only applies to drive roots".into());
    }
    let vol_path = format!(r"\\.\{}:", &root[..1]);
    let w: Vec<u16> = vol_path.encode_utf16().chain(std::iter::once(0)).collect();
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_SEQUENTIAL_SCAN,
            ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(format!(
            "could not open {vol_path}: {}",
            std::io::Error::last_os_error()
        ));
    }
    let handle = Handle(h);

    let mut vol_data: NTFS_VOLUME_DATA_BUFFER = unsafe { std::mem::zeroed() };
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle.0,
            FSCTL_GET_NTFS_VOLUME_DATA,
            ptr::null(),
            0,
            &mut vol_data as *mut _ as *mut _,
            std::mem::size_of::<NTFS_VOLUME_DATA_BUFFER>() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err("volume is not NTFS or did not return NTFS metadata".into());
    }

    let bps = vol_data.BytesPerSector as usize;
    let bpc = vol_data.BytesPerCluster as u64;
    let rec_size = vol_data.BytesPerFileRecordSegment as usize;
    let valid_len = vol_data.MftValidDataLength.max(0) as u64;
    let mft_start = vol_data.MftStartLcn.max(0) as u64;
    if bps < 512 || bpc == 0 || rec_size < 512 || valid_len == 0 {
        return Err("invalid NTFS volume geometry".into());
    }

    // Read MFT record 0 to get the full runlist of $MFT.
    let read0_len = rec_size.max(bps);
    let mut rec0 = vec![0u8; read0_len];
    read_exact_at(handle.0, mft_start * bpc, &mut rec0)?;
    if !apply_fixup(&mut rec0[..rec_size], bps) {
        return Err("MFT record 0 fixup failed".into());
    }
    let runs = mft_data_runs(&rec0[..rec_size]).ok_or("could not decode $MFT runlist")?;
    if runs.is_empty() {
        return Err("$MFT runlist is empty".into());
    }

    let est_records = (valid_len / rec_size as u64) as usize;
    let mut entries: HashMap<u64, MftEntry> = HashMap::with_capacity(est_records / 2);
    let mut ext_recs: Vec<ExtRec> = Vec::new();

    // Ensure chunk buffer is aligned to both sector size and record size.
    let align = bps.max(rec_size);
    let chunk_cap = (CHUNK_BYTES / align) * align;
    let mut buf = vec![0u8; chunk_cap];
    let mut rec_num: u64 = 0;
    let mut bytes_processed: u64 = 0;
    if let Ok(mut cur) = progress.current.try_lock() {
        *cur = format!("Reading NTFS $MFT on {root}");
    }

    for (maybe_lcn, clusters) in runs {
        if progress.is_cancelled() || bytes_processed >= valid_len {
            break;
        }
        let run_bytes = (clusters * bpc).min(valid_len - bytes_processed);
        let Some(lcn) = maybe_lcn else {
            rec_num += run_bytes / rec_size as u64;
            bytes_processed += run_bytes;
            continue;
        };
        let mut run_off: u64 = 0;
        while run_off < run_bytes && !progress.is_cancelled() {
            let want = ((run_bytes - run_off) as usize).min(chunk_cap);
            let aligned_want = want.div_ceil(bps) * bps;
            let got = read_exact_at(handle.0, lcn * bpc + run_off, &mut buf[..aligned_want])?;
            let usable = got.min(want);
            let mut chunk_files = 0u64;
            let mut chunk_dirs = 0u64;
            let mut chunk_bytes = 0u64;

            for chunk in buf[..usable].chunks_exact_mut(rec_size) {
                let id = rec_num;
                rec_num += 1;
                if id != NTFS_ROOT_REC && id < 24 {
                    continue; // NTFS metadata ($MFT, $LogFile, $Bitmap, ...)
                }
                if &chunk[0..4] != b"FILE" {
                    continue;
                }
                if !apply_fixup(chunk, bps) {
                    continue;
                }
                match parse_record(chunk) {
                    Some(Parsed::Entry(e)) => {
                        if e.flags & FLAG_DIR != 0 {
                            chunk_dirs += 1;
                        } else {
                            chunk_files += 1;
                            chunk_bytes += e.alloc;
                        }
                        entries.insert(id, e);
                    }
                    Some(Parsed::Ext(ext)) => {
                        ext_recs.push(ext);
                    }
                    None => {}
                }
            }
            progress.files.fetch_add(chunk_files, Ordering::Relaxed);
            progress.dirs.fetch_add(chunk_dirs, Ordering::Relaxed);
            progress.bytes.fetch_add(chunk_bytes, Ordering::Relaxed);
            run_off += usable as u64;
            bytes_processed += usable as u64;
            if usable == 0 {
                break;
            }
        }
    }

    // Apply names, reparse tags, and sizes discovered in extension records.
    merge_extensions(&mut entries, ext_recs);

    // Group children by parent MFT record id (excluding root self-link and $Extend).
    let mut by_parent: HashMap<u64, Vec<u64>> = HashMap::with_capacity(entries.len() / 8);
    for (&id, e) in &entries {
        if id == NTFS_ROOT_REC {
            continue;
        }
        if e.parent == NTFS_ROOT_REC
            && e.name.starts_with('$')
            && !e.name.eq_ignore_ascii_case("$Recycle.Bin")
        {
            continue;
        }
        by_parent.entry(e.parent).or_default().push(id);
    }

    // Flatten reachable subtree from NTFS_ROOT_REC (5) into a flat Tree.
    let mut nodes: Vec<Node> = Vec::with_capacity(entries.len() + 1);
    let root_mod = entries.get(&NTFS_ROOT_REC).map(|e| e.modified).unwrap_or(0);
    nodes.push(Node {
        name: root.into(),
        parent: NO_PARENT,
        first_child: 0,
        child_count: 0,
        size: 0,
        alloc: 0,
        modified: root_mod,
        accessed: 0,
        files: 0,
        flags: FLAG_DIR,
    });

    let mut stack: Vec<(u32, u64)> = vec![(0, NTFS_ROOT_REC)];
    let mut file_count = 0u64;
    let mut dir_count = 1u64;
    while let Some((node_idx, mft_id)) = stack.pop() {
        let Some(kids) = by_parent.remove(&mft_id) else {
            continue;
        };
        let first = nodes.len() as u32;
        let mut added = 0u32;
        for kid_id in kids {
            let Some(e) = entries.remove(&kid_id) else {
                continue;
            };
            let is_dir = e.flags & FLAG_DIR != 0;
            let is_link = e.flags & FLAG_LINK != 0;
            let idx = first + added;
            added += 1;
            if is_dir {
                dir_count += 1;
                if !is_link && by_parent.contains_key(&kid_id) {
                    stack.push((idx, kid_id));
                }
            } else {
                file_count += 1;
            }
            nodes.push(Node {
                name: e.name,
                parent: node_idx,
                first_child: 0,
                child_count: 0,
                size: e.size,
                alloc: e.alloc,
                modified: e.modified,
                accessed: 0,
                files: 0,
                flags: e.flags,
            });
        }
        let p = &mut nodes[node_idx as usize];
        p.first_child = first;
        p.child_count = added;
    }

    // Roll up sizes, counts, and newest modified timestamps.
    for i in (1..nodes.len()).rev() {
        let (size, alloc, modified, files, parent) = {
            let n = &nodes[i];
            let files = if n.is_dir() { n.files } else { 1 };
            (n.size, n.alloc, n.modified, files, n.parent)
        };
        let p = &mut nodes[parent as usize];
        p.size += size;
        p.alloc += alloc;
        p.files += files;
        if modified > p.modified {
            p.modified = modified;
        }
    }

    Ok(ScanResult {
        root: root.to_string(),
        tree: Tree { nodes },
        elapsed_ms: start.elapsed().as_millis() as u64,
        files: file_count,
        dirs: dir_count,
        denied: 0,
        cancelled: progress.is_cancelled(),
        threads: 1,
        method: ScanMethod::Mft,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_ntfs_runlists() {
        // Run 1: 4 clusters at LCN +0x10 (16)
        // Run 2: 2 clusters at delta -4 (LCN 12)
        // Run 3: sparse 3 clusters
        let runs = [0x11, 0x04, 0x10, 0x11, 0x02, 0xFC, 0x01, 0x03, 0x00];
        let decoded = decode_runlist(&runs);
        assert_eq!(decoded, vec![(Some(16), 4), (Some(12), 2), (None, 3)]);
    }

    #[test]
    fn applies_usa_fixup() {
        let mut rec = vec![0u8; 1024];
        rec[4..6].copy_from_slice(&48u16.to_le_bytes()); // usa_off = 48
        rec[6..8].copy_from_slice(&3u16.to_le_bytes()); // usa_cnt = 1 + 2 sectors
        rec[48..50].copy_from_slice(&[0x34, 0x12]); // sequence
        rec[50..52].copy_from_slice(&[0xAA, 0xBB]); // sector 0 original bytes
        rec[52..54].copy_from_slice(&[0xCC, 0xDD]); // sector 1 original bytes
        rec[510..512].copy_from_slice(&[0x34, 0x12]);
        rec[1022..1024].copy_from_slice(&[0x34, 0x12]);

        assert!(apply_fixup(&mut rec, 512));
        assert_eq!(&rec[510..512], &[0xAA, 0xBB]);
        assert_eq!(&rec[1022..1024], &[0xCC, 0xDD]);
    }

    #[test]
    fn parses_synthetic_file_record() {
        let mut rec = vec![0u8; 1024];
        rec[0..4].copy_from_slice(b"FILE");
        rec[20..22].copy_from_slice(&56u16.to_le_bytes()); // first_attr = 56
        rec[22..24].copy_from_slice(&1u16.to_le_bytes()); // in-use file

        // Attribute 1: $FILE_NAME (0x30) at offset 56, resident.
        let mut off = 56usize;
        let name_u16: Vec<u16> = "demo.bin".encode_utf16().collect();
        let fn_content = 66 + name_u16.len() * 2;
        let fn_len = (24 + fn_content).div_ceil(8) * 8;
        rec[off..off + 4].copy_from_slice(&ATTR_FILE_NAME.to_le_bytes());
        rec[off + 4..off + 8].copy_from_slice(&(fn_len as u32).to_le_bytes());
        rec[off + 16..off + 20].copy_from_slice(&(fn_content as u32).to_le_bytes());
        rec[off + 20..off + 22].copy_from_slice(&24u16.to_le_bytes());
        rec[off + 24..off + 32].copy_from_slice(&NTFS_ROOT_REC.to_le_bytes());
        rec[off + 24 + 64] = name_u16.len() as u8;
        rec[off + 24 + 65] = 1; // Win32 namespace
        for (k, u) in name_u16.iter().enumerate() {
            rec[off + 24 + 66 + k * 2..off + 24 + 66 + k * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        off += fn_len;

        // Attribute 2: non-resident $DATA (0x80).
        let data_len = 64usize;
        rec[off..off + 4].copy_from_slice(&ATTR_DATA.to_le_bytes());
        rec[off + 4..off + 8].copy_from_slice(&(data_len as u32).to_le_bytes());
        rec[off + 8] = 1; // non-resident
        rec[off + 40..off + 48].copy_from_slice(&8192u64.to_le_bytes()); // alloc
        rec[off + 48..off + 56].copy_from_slice(&5000u64.to_le_bytes()); // size
        off += data_len;

        rec[off..off + 4].copy_from_slice(&ATTR_END.to_le_bytes());

        let Some(Parsed::Entry(e)) = parse_record(&rec) else {
            panic!("expected parsed entry");
        };
        assert_eq!(&*e.name, "demo.bin");
        assert_eq!(e.parent, NTFS_ROOT_REC);
        assert_eq!(e.size, 5000);
        assert_eq!(e.alloc, 8192);
        assert_eq!(e.flags & FLAG_DIR, 0);
    }

    fn build_record(
        is_dir: bool,
        base_ref: u64,
        std_attrs: Option<u32>,
        name: Option<(&str, u8, u64)>,
        data: Option<(u64, u64)>,
        reparse_tag: Option<u32>,
    ) -> Vec<u8> {
        let mut rec = vec![0u8; 1024];
        rec[0..4].copy_from_slice(b"FILE");
        rec[20..22].copy_from_slice(&56u16.to_le_bytes());
        let flags = 1u16 | if is_dir { 2u16 } else { 0u16 };
        rec[22..24].copy_from_slice(&flags.to_le_bytes());
        rec[32..40].copy_from_slice(&base_ref.to_le_bytes());
        let mut off = 56usize;
        if let Some(attrs) = std_attrs {
            let len = 72usize;
            rec[off..off + 4].copy_from_slice(&ATTR_STANDARD_INFO.to_le_bytes());
            rec[off + 4..off + 8].copy_from_slice(&(len as u32).to_le_bytes());
            rec[off + 16..off + 20].copy_from_slice(&48u32.to_le_bytes());
            rec[off + 20..off + 22].copy_from_slice(&24u16.to_le_bytes());
            rec[off + 24 + 32..off + 24 + 36].copy_from_slice(&attrs.to_le_bytes());
            off += len;
        }
        if let Some((nm, ns, parent)) = name {
            let u16s: Vec<u16> = nm.encode_utf16().collect();
            let content = 66 + u16s.len() * 2;
            let len = (24 + content).div_ceil(8) * 8;
            rec[off..off + 4].copy_from_slice(&ATTR_FILE_NAME.to_le_bytes());
            rec[off + 4..off + 8].copy_from_slice(&(len as u32).to_le_bytes());
            rec[off + 16..off + 20].copy_from_slice(&(content as u32).to_le_bytes());
            rec[off + 20..off + 22].copy_from_slice(&24u16.to_le_bytes());
            rec[off + 24..off + 32].copy_from_slice(&parent.to_le_bytes());
            rec[off + 24 + 64] = u16s.len() as u8;
            rec[off + 24 + 65] = ns;
            for (k, u) in u16s.iter().enumerate() {
                rec[off + 24 + 66 + k * 2..off + 24 + 66 + k * 2 + 2]
                    .copy_from_slice(&u.to_le_bytes());
            }
            off += len;
        }
        if let Some((sz, alloc)) = data {
            let len = 64usize;
            rec[off..off + 4].copy_from_slice(&ATTR_DATA.to_le_bytes());
            rec[off + 4..off + 8].copy_from_slice(&(len as u32).to_le_bytes());
            rec[off + 8] = 1;
            rec[off + 40..off + 48].copy_from_slice(&alloc.to_le_bytes());
            rec[off + 48..off + 56].copy_from_slice(&sz.to_le_bytes());
            off += len;
        }
        if let Some(tag) = reparse_tag {
            let len = 40usize;
            rec[off..off + 4].copy_from_slice(&ATTR_REPARSE_POINT.to_le_bytes());
            rec[off + 4..off + 8].copy_from_slice(&(len as u32).to_le_bytes());
            rec[off + 16..off + 20].copy_from_slice(&8u32.to_le_bytes());
            rec[off + 20..off + 22].copy_from_slice(&24u16.to_le_bytes());
            rec[off + 24..off + 28].copy_from_slice(&tag.to_le_bytes());
            off += len;
        }
        rec[off..off + 4].copy_from_slice(&ATTR_END.to_le_bytes());
        rec
    }

    #[test]
    fn ea_attribute_bit_does_not_mark_local_dir_or_file_as_cloud() {
        let dir_rec = build_record(
            true,
            0,
            Some(0x30 | ATTR_RECALL_ON_OPEN),
            Some(("Profile", 1, NTFS_ROOT_REC)),
            None,
            None,
        );
        let Some(Parsed::Entry(dir)) = parse_record(&dir_rec) else {
            panic!("expected dir entry");
        };
        assert_eq!(dir.flags & FLAG_CLOUD, 0);

        let local_file = build_record(
            false,
            0,
            Some(0x20 | ATTR_RECALL_ON_OPEN),
            Some(("local.dat", 1, NTFS_ROOT_REC)),
            Some((4096, 4096)),
            None,
        );
        let Some(Parsed::Entry(f)) = parse_record(&local_file) else {
            panic!("expected file entry");
        };
        assert_eq!(f.flags & FLAG_CLOUD, 0);

        let cloud_file = build_record(
            false,
            0,
            Some(0x20 | ATTR_RECALL_ON_OPEN),
            Some(("remote.dat", 1, NTFS_ROOT_REC)),
            Some((4096, 0)),
            None,
        );
        let Some(Parsed::Entry(cf)) = parse_record(&cloud_file) else {
            panic!("expected cloud file entry");
        };
        assert_ne!(cf.flags & FLAG_CLOUD, 0);
    }

    #[test]
    fn merges_long_name_from_extension_record() {
        let base_rec = build_record(true, 0, Some(0x30), Some(("DOWNLO~1", 2, 100)), None, None);
        let ext_rec = build_record(true, 42, None, Some(("Downloads", 1, 100)), None, None);
        let mut entries = HashMap::new();
        let Some(Parsed::Entry(base)) = parse_record(&base_rec) else {
            panic!("expected base entry");
        };
        entries.insert(42, base);
        let Some(Parsed::Ext(ext)) = parse_record(&ext_rec) else {
            panic!("expected ext record");
        };
        merge_extensions(&mut entries, vec![ext]);
        let merged = entries.get(&42).unwrap();
        assert_eq!(&*merged.name, "Downloads");
        assert!(!merged.name_is_dos);
    }
}
