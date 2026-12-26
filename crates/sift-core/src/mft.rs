//! Direct NTFS `$MFT` scanner (admin mode, fixed NTFS drives).
//!
//! Reads `$MFT` sequentially in 2 MiB chunks straight from the volume handle,
//! skipping per-folder `CreateFile` / `NtQueryDirectoryFile` overhead. Each MFT
//! record is counted once, so hard-linked files (such as `C:\Windows\WinSxS`)
//! are not double-counted.

use std::ptr;
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Mutex};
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
/// Threads that parse while the volume is read. More gain nothing: reading takes longer.
const PARSE_THREADS: usize = 4;
/// NTFS Update Sequence Array stride is always 512 bytes, even on 4Kn drives.
const USA_STRIDE: usize = 512;

const ATTR_STANDARD_INFO: u32 = 0x10;
const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_DATA: u32 = 0x80;
const ATTR_REPARSE_POINT: u32 = 0xC0;
const ATTR_END: u32 = 0xFFFF_FFFF;
/// `IO_REPARSE_TAG_WOF`, on a file that `compact /exe` or CompactOS compressed. Windows hides it
/// from programs, so a folder walk sees an ordinary file.
const TAG_COMPRESSED: u32 = 0x8000_0017;

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: this value owns the handle and closes it once.
        unsafe { CloseHandle(self.0) };
    }
}

/// Applies the NTFS Update Sequence Array (fixup) in place to a single `FILE`
/// record using NTFS's fixed 512-byte USA stride. Returns false if the sector
/// signatures do not match.
pub fn apply_fixup(rec: &mut [u8], stride: usize) -> bool {
    if rec.len() < 48 || stride < 512 || !rec.len().is_multiple_of(stride) {
        return false;
    }
    let usa_off = u16::from_le_bytes([rec[4], rec[5]]) as usize;
    let usa_cnt = u16::from_le_bytes([rec[6], rec[7]]) as usize;
    let sectors = rec.len() / stride;
    if usa_cnt < sectors + 1 || usa_off + usa_cnt * 2 > rec.len() {
        return false;
    }
    let seq = [rec[usa_off], rec[usa_off + 1]];
    for i in 0..sectors {
        let end = (i + 1) * stride - 2;
        if rec[end] != seq[0] || rec[end + 1] != seq[1] {
            return false;
        }
        let rep = usa_off + (i + 1) * 2;
        rec[end] = rec[rep];
        rec[end + 1] = rec[rep + 1];
    }
    true
}

/// Decodes an NTFS data runlist into `(Option<start_lcn>, cluster_count)` runs.
pub fn decode_runlist(data: &[u8]) -> Vec<(Option<u64>, u64)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut cur_lcn: i64 = 0;
    while pos < data.len() {
        let hdr = data[pos];
        if hdr == 0 {
            break;
        }
        pos += 1;
        let len_sz = (hdr & 0x0F) as usize;
        let off_sz = ((hdr >> 4) & 0x0F) as usize;
        if len_sz == 0 || len_sz > 8 || off_sz > 8 || pos + len_sz + off_sz > data.len() {
            break;
        }
        let mut count: u64 = 0;
        for i in 0..len_sz {
            count |= (data[pos + i] as u64) << (i * 8);
        }
        pos += len_sz;
        if off_sz == 0 {
            out.push((None, count));
            continue;
        }
        let mut delta: i64 = 0;
        for i in 0..off_sz {
            delta |= (data[pos + i] as i64) << (i * 8);
        }
        // Sign-extend `off_sz`-byte little-endian delta (when off_sz == 8 all 64 bits are filled).
        if off_sz < 8 {
            let sign_bit = 1i64 << (off_sz * 8 - 1);
            if delta & sign_bit != 0 {
                delta |= !((1i64 << (off_sz * 8)) - 1);
            }
        }
        pos += off_sz;
        let Some(next_lcn) = cur_lcn.checked_add(delta) else {
            break;
        };
        if next_lcn < 0 {
            break;
        }
        cur_lcn = next_lcn;
        out.push((Some(cur_lcn as u64), count));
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
    wof_alloc: u64,
    modified: u64,
    accessed: u64,
    has_ea_recall: bool,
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
    wof_alloc: u64,
    reparse_tag: u32,
    reparse_non_resident: bool,
}

#[derive(Debug)]
enum Parsed {
    Entry(MftEntry),
    Ext(ExtRec),
}

/// The entries in record order, and where each record's entry is. Record numbers count up from 0
/// and nearly all are in use, so a list finds an entry faster than a map and takes less memory.
#[derive(Default)]
struct Records {
    entries: Vec<MftEntry>,
    /// By record number: the position in `entries` plus 1, or 0 for none.
    slots: Vec<u32>,
}

impl Records {
    /// Record numbers have to arrive in rising order.
    fn push(&mut self, id: u64, entry: MftEntry) -> Result<(), String> {
        // NTFS numbers its records with 32 bits, so there are never more entries than that.
        u32::try_from(id).map_err(|_| "file record number out of range")?;
        let slot = self.entries.len() as u32 + 1;
        self.slots.resize(id as usize, 0);
        self.slots.push(slot);
        self.entries.push(entry);
        Ok(())
    }

    fn position(&self, id: u64) -> Option<usize> {
        let slot = *self.slots.get(usize::try_from(id).ok()?)?;
        (slot as usize).checked_sub(1)
    }

    fn get(&self, id: u64) -> Option<&MftEntry> {
        Some(&self.entries[self.position(id)?])
    }

    /// Every record number that has an entry, with the entry's position.
    fn ids(&self) -> impl Iterator<Item = (u64, usize)> + '_ {
        let slots = self.slots.iter().enumerate();
        slots.filter_map(|(id, &slot)| Some((id as u64, (slot as usize).checked_sub(1)?)))
    }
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

fn attr_name_is_wof(attr: &[u8], name_len: u8) -> bool {
    const WOF_NAME: &str = "WofCompressedData";
    if name_len as usize != WOF_NAME.len() {
        return false;
    }
    let name_off = u16_le(attr, 10) as usize;
    let byte_len = WOF_NAME.len() * 2;
    if name_off + byte_len > attr.len() {
        return false;
    }
    WOF_NAME
        .bytes()
        .enumerate()
        .all(|(i, b)| u16_le(attr, name_off + i * 2) == b as u16)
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
    let mut wof_alloc: u64 = 0;
    let mut saw_data = false;
    let mut modified: u64 = 0;
    let mut accessed: u64 = 0;
    let mut file_attrs: u32 = 0;
    let mut reparse_tag: u32 = 0;
    let mut reparse_non_resident = false;

    let mut off = first_attr;
    while off + 16 <= rec.len() {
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
                    accessed = u64_le(attr, c_off + 24);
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
                        let at = c_off + 66;
                        name = Some(ntdir::decode_name(&attr[at..at + fn_len * 2]));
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
                        let map_off = u16_le(attr, 32) as usize;
                        // Compressed (0x0001) or sparse (0x8000): CompressedSize sits
                        // at +64 only when MappingPairsOffset >= 72.
                        let comp = if attr_flags & 0x8001 != 0 && map_off >= 72 && attr.len() >= 72
                        {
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
            ATTR_DATA if non_resident && attr.len() >= 64 && attr_name_is_wof(attr, name_len) => {
                let vcn_start = u64_le(attr, 16);
                if vcn_start == 0 {
                    let a = u64_le(attr, 40);
                    let map_off = u16_le(attr, 32) as usize;
                    let comp = if attr_flags & 0x8001 != 0 && map_off >= 72 && attr.len() >= 72 {
                        u64_le(attr, 64)
                    } else {
                        a
                    };
                    wof_alloc = wof_alloc.max(comp);
                }
            }
            ATTR_REPARSE_POINT => {
                if !non_resident && attr.len() >= 24 {
                    let c_off = u16_le(attr, 20) as usize;
                    let c_len = u32_le(attr, 16) as usize;
                    if c_off + c_len <= attr.len() && c_len >= 4 {
                        let tag = u32_le(attr, c_off);
                        if tag != TAG_COMPRESSED {
                            reparse_tag = tag;
                        }
                    }
                } else if non_resident {
                    reparse_non_resident = true;
                }
            }
            _ => {}
        }
        off += attr_len;
    }

    if base_ref != 0 {
        if saw_data || wof_alloc > 0 || name.is_some() || reparse_tag != 0 || reparse_non_resident {
            return Some(Parsed::Ext(ExtRec {
                base: base_ref,
                parent,
                name: name.map(String::into_boxed_str),
                name_is_dos,
                saw_data,
                size,
                alloc,
                wof_alloc,
                reparse_tag,
                reparse_non_resident,
            }));
        }
        return None;
    }

    let eff_alloc = if alloc == 0 && wof_alloc > 0 {
        wof_alloc
    } else {
        alloc
    };

    let mut flags = if is_dir { FLAG_DIR } else { 0 };
    if reparse_tag != 0 {
        if ntdir::is_cloud_tag(reparse_tag) {
            flags |= FLAG_CLOUD;
        } else {
            flags |= FLAG_LINK;
        }
    } else if reparse_non_resident {
        flags |= FLAG_LINK;
    }

    // In raw $STANDARD_INFORMATION, 0x0004_0000 is FILE_ATTRIBUTE_EA (extended
    // attributes present), which shares its bit with Win32's RECALL_ON_OPEN.
    // Never mark directories as cloud from $STANDARD_INFORMATION alone, and
    // only treat RECALL_ON_OPEN as cloud on unallocated placeholder files.
    let has_ea_recall = file_attrs & ATTR_RECALL_ON_OPEN != 0;
    if !is_dir {
        let offline = file_attrs & (ATTR_OFFLINE | ATTR_RECALL_ON_DATA_ACCESS) != 0;
        let recall_unalloc = eff_alloc == 0 && size > 0 && has_ea_recall;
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
        alloc: if is_dir { 0 } else { eff_alloc },
        wof_alloc,
        modified,
        accessed: if is_dir { 0 } else { accessed },
        has_ea_recall,
        flags,
    }))
}

fn merge_extensions(records: &mut Records, ext_recs: Vec<ExtRec>) {
    for ext in ext_recs {
        let Some(at) = records.position(ext.base) else {
            continue;
        };
        let e = &mut records.entries[at];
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
            } else {
                e.flags |= FLAG_LINK;
            }
        } else if ext.reparse_non_resident {
            e.flags |= FLAG_LINK;
        }
        if ext.wof_alloc > e.wof_alloc {
            e.wof_alloc = ext.wof_alloc;
        }
        if ext.saw_data && e.flags & FLAG_DIR == 0 && e.size == 0 {
            e.size = ext.size;
            e.alloc = ext.alloc;
        }
    }
    for e in &mut records.entries {
        if e.flags & FLAG_DIR == 0 {
            if e.alloc == 0 && e.wof_alloc > 0 {
                e.alloc = e.wof_alloc;
            }
            if e.alloc == 0 && e.size > 0 && e.has_ea_recall {
                e.flags |= FLAG_CLOUD;
            }
        }
    }
}

/// Parses record number `id`, or None when it holds nothing to list: free, damaged, or one of
/// NTFS's own ($MFT, $LogFile, $Bitmap, ...).
fn parse_numbered(id: u64, rec: &mut [u8]) -> Option<Parsed> {
    if (id < 16 && id != NTFS_ROOT_REC) || &rec[0..4] != b"FILE" || !apply_fixup(rec, USA_STRIDE) {
        return None;
    }
    let parsed = parse_record(rec)?;
    // Records 16 to 23 are reserved: only extension records there belong to a file.
    if id < 24 && id != NTFS_ROOT_REC && matches!(parsed, Parsed::Entry(_)) {
        return None;
    }
    Some(parsed)
}

/// One read of `$MFT`: the number of its first record, and the part of `bytes` it filled.
struct Chunk {
    first: u64,
    bytes: Vec<u8>,
    len: usize,
}

struct ParsedChunk {
    first: u64,
    entries: Vec<(u64, MftEntry)>,
    extensions: Vec<ExtRec>,
}

fn parse_chunk(chunk: &mut Chunk, rec_size: usize, progress: &Progress) -> ParsedChunk {
    let mut out = ParsedChunk {
        first: chunk.first,
        entries: Vec::with_capacity(chunk.len / rec_size),
        extensions: Vec::new(),
    };
    let mut folders = 0u64;
    let mut allocated = 0u64;
    let records = chunk.bytes[..chunk.len].chunks_exact_mut(rec_size);
    for (id, rec) in (chunk.first..).zip(records) {
        match parse_numbered(id, rec) {
            Some(Parsed::Entry(e)) => {
                if e.flags & FLAG_DIR != 0 {
                    folders += 1;
                } else {
                    allocated = allocated.saturating_add(e.alloc);
                }
                out.entries.push((id, e));
            }
            Some(Parsed::Ext(ext)) => out.extensions.push(ext),
            None => {}
        }
    }
    let files = out.entries.len() as u64 - folders;
    progress.files.fetch_add(files, Ordering::Relaxed);
    progress.dirs.fetch_add(folders, Ordering::Relaxed);
    progress.bytes.fetch_add(allocated, Ordering::Relaxed);
    out
}

/// Runs `read` on this thread and parses its chunks on `threads` others, so the next read never
/// waits for parsing to finish. `read` passes on each chunk and gets a buffer for the next one.
/// Returns the parsed chunks in record order.
fn parse_while_reading(
    threads: usize,
    rec_size: usize,
    progress: &Progress,
    read: impl FnOnce(&mut dyn FnMut(Chunk) -> Vec<u8>) -> Result<(), String>,
) -> Result<Vec<ParsedChunk>, String> {
    let (work, queue) = mpsc::sync_channel::<Chunk>(threads);
    let queue = Mutex::new(queue);
    let (done, parsed) = mpsc::channel();
    let (spare, spares) = mpsc::channel::<Vec<u8>>();
    let mut chunks = Vec::new();
    std::thread::scope(|scope| {
        for _ in 0..threads {
            let (queue, done, spare) = (&queue, done.clone(), spare.clone());
            scope.spawn(move || loop {
                let next = queue.lock().unwrap().recv();
                let Ok(mut chunk) = next else {
                    break; // read everything
                };
                let _ = done.send(parse_chunk(&mut chunk, rec_size, progress));
                let _ = spare.send(chunk.bytes);
            });
        }
        let result = read(&mut |chunk| match work.try_send(chunk) {
            Ok(()) => spares.try_recv().unwrap_or_default(),
            // Every parser is busy, so help out instead of waiting.
            Err(
                mpsc::TrySendError::Full(mut chunk) | mpsc::TrySendError::Disconnected(mut chunk),
            ) => {
                chunks.push(parse_chunk(&mut chunk, rec_size, progress));
                chunk.bytes
            }
        });
        drop(work);
        result
    })?;
    drop(done);
    chunks.extend(parsed);
    chunks.sort_unstable_by_key(|c| c.first);
    Ok(chunks)
}

/// Lays out everything reachable from the root folder as a [`Tree`]'s nodes, and counts the files
/// and folders.
fn build_nodes(root: &str, mut records: Records) -> (Vec<Node>, u64, u64) {
    // Children by parent record, as one list: those of record `p` are at `starts[p]..starts[p + 1]`.
    // Leaves out the root's link to itself, NTFS's own files and records without a name.
    let listed = |id: u64, e: &MftEntry| {
        id != NTFS_ROOT_REC
            && !e.name.is_empty()
            && (e.parent as usize) < records.slots.len()
            && !(e.parent == NTFS_ROOT_REC
                && e.name.starts_with('$')
                && !e.name.eq_ignore_ascii_case("$Recycle.Bin"))
    };
    let mut starts = vec![0u32; records.slots.len() + 2];
    for (id, at) in records.ids() {
        let e = &records.entries[at];
        if listed(id, e) {
            starts[e.parent as usize + 2] += 1;
        }
    }
    for i in 2..starts.len() {
        starts[i] += starts[i - 1];
    }
    // `starts[p + 1]` moves from the start to the end of p's children as they are filled in.
    let mut children = vec![0u32; starts[starts.len() - 1] as usize];
    for (id, at) in records.ids() {
        let e = &records.entries[at];
        if listed(id, e) {
            let next = &mut starts[e.parent as usize + 1];
            children[*next as usize] = id as u32;
            *next += 1;
        }
    }
    let kids_of = |id: u64| {
        let id = id as usize;
        starts[id] as usize..starts[id + 1] as usize
    };

    let mut nodes: Vec<Node> = Vec::with_capacity(records.entries.len() + 1);
    nodes.push(Node {
        name: root.into(),
        parent: NO_PARENT,
        first_child: 0,
        child_count: 0,
        size: 0,
        alloc: 0,
        modified: records.get(NTFS_ROOT_REC).map_or(0, |e| e.modified),
        accessed: 0,
        files: 0,
        flags: FLAG_DIR,
    });
    let mut file_count = 0u64;
    let mut dir_count = 1u64;
    if records.slots.len() <= NTFS_ROOT_REC as usize {
        return (nodes, file_count, dir_count);
    }
    // Each record is listed under one parent, so nothing is visited twice, even in a damaged
    // $MFT whose folders form a loop.
    let mut stack: Vec<(u32, u64)> = vec![(0, NTFS_ROOT_REC)];
    while let Some((node_idx, id)) = stack.pop() {
        let kids = kids_of(id);
        let Ok(first) = u32::try_from(nodes.len()) else {
            break;
        };
        let mut added = 0u32;
        for &kid in &children[kids] {
            let Some(idx) = first.checked_add(added) else {
                break;
            };
            let Some(at) = records.position(kid as u64) else {
                continue;
            };
            let e = &mut records.entries[at];
            added += 1;
            if e.flags & FLAG_DIR != 0 {
                dir_count += 1;
                if e.flags & FLAG_LINK == 0 && !kids_of(kid as u64).is_empty() {
                    stack.push((idx, kid as u64));
                }
            } else {
                file_count += 1;
            }
            nodes.push(Node {
                name: std::mem::take(&mut e.name),
                parent: node_idx,
                first_child: 0,
                child_count: 0,
                size: e.size,
                alloc: e.alloc,
                modified: e.modified,
                accessed: e.accessed,
                files: 0,
                flags: e.flags,
            });
        }
        let p = &mut nodes[node_idx as usize];
        p.first_child = first;
        p.child_count = added;
    }
    (nodes, file_count, dir_count)
}

fn read_exact_at(h: HANDLE, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
    let off_i64 = i64::try_from(offset).map_err(|_| format!("volume offset overflow: {offset}"))?;
    let mut new_pos = 0i64;
    // SAFETY: the caller keeps `h` open and `new_pos` is live.
    let ok = unsafe { SetFilePointerEx(h, off_i64, &mut new_pos, FILE_BEGIN) };
    if ok == 0 {
        return Err(format!(
            "seek failed at {offset}: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut total = 0usize;
    while total < buf.len() {
        let mut read = 0u32;
        // SAFETY: the rest of `buf` has the length passed, `read` is live and the read is
        // synchronous.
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

fn mft_data_runs(rec0: &[u8]) -> Result<Vec<(Option<u64>, u64)>, String> {
    if rec0.len() < 48 || &rec0[0..4] != b"FILE" {
        return Err("invalid MFT record 0".into());
    }
    let mut off = u16_le(rec0, 20) as usize;
    let mut runs: Option<Vec<(Option<u64>, u64)>> = None;
    while off + 16 <= rec0.len() {
        let attr_type = u32_le(rec0, off);
        if attr_type == ATTR_END {
            break;
        }
        let attr_len = u32_le(rec0, off + 4) as usize;
        if attr_len < 16 || off + attr_len > rec0.len() {
            break;
        }
        if attr_type == ATTR_ATTRIBUTE_LIST {
            return Err("fragmented $MFT uses $ATTRIBUTE_LIST; falling back to folder walk".into());
        }
        let non_resident = rec0[off + 8] != 0;
        let name_len = rec0[off + 9];
        if attr_type == ATTR_DATA && non_resident && name_len == 0 && attr_len >= 40 {
            let run_off = u16_le(rec0, off + 32) as usize;
            if run_off < attr_len {
                runs = Some(decode_runlist(&rec0[off + run_off..off + attr_len]));
            }
        }
        off += attr_len;
    }
    runs.ok_or_else(|| "could not decode $MFT runlist".into())
}

/// Scans an NTFS drive root (`X:\`) by reading `$MFT` directly. Requires admin.
pub fn scan_ntfs_mft(root: &str, progress: &Progress) -> Result<ScanResult, String> {
    let start = Instant::now();
    if root.len() != 3 || !root.ends_with(":\\") {
        return Err("MFT scan only applies to drive roots".into());
    }
    let vol_path = format!(r"\\.\{}:", &root[..1]);
    let w: Vec<u16> = vol_path.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `w` is NUL-terminated, and null is allowed for the rest.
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
            "cannot open volume {vol_path}: {}",
            std::io::Error::last_os_error()
        ));
    }
    let handle = Handle(h);

    // SAFETY: a plain C struct of numbers and pointers, for which all zeroes is a valid value.
    let mut vol_data: NTFS_VOLUME_DATA_BUFFER = unsafe { std::mem::zeroed() };
    let mut returned = 0u32;
    // SAFETY: `handle` is open and `vol_data` has the size passed.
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
        return Err(format!(
            "not an NTFS volume or FSCTL_GET_NTFS_VOLUME_DATA failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let volume = Volume {
        sector: vol_data.BytesPerSector as usize,
        cluster: vol_data.BytesPerCluster as u64,
        record: vol_data.BytesPerFileRecordSegment as usize,
        mft_start: vol_data.MftStartLcn.max(0) as u64,
        mft_len: vol_data.MftValidDataLength.max(0) as u64,
    };
    let mut result = scan_volume(root, &volume, progress, |offset, buf| {
        read_exact_at(handle.0, offset, buf)
    })?;
    result.elapsed_ms = start.elapsed().as_millis() as u64;
    Ok(result)
}

/// What reading a volume's `$MFT` needs to know about it, in bytes and clusters.
#[doc(hidden)]
pub struct Volume {
    pub sector: usize,
    pub cluster: u64,
    /// Bytes in one file record.
    pub record: usize,
    /// First cluster of `$MFT`, which starts with its own record.
    pub mft_start: u64,
    /// Bytes of `$MFT` in use.
    pub mft_len: u64,
}

/// Reads every record of `$MFT` and builds the tree. `read_at` fills a buffer from an offset on
/// the volume, so the tests and benchmarks can use one made up in memory.
#[doc(hidden)]
pub fn scan_volume(
    root: &str,
    volume: &Volume,
    progress: &Progress,
    mut read_at: impl FnMut(u64, &mut [u8]) -> Result<usize, String>,
) -> Result<ScanResult, String> {
    let start = Instant::now();
    let &Volume {
        sector: bps,
        cluster: bpc,
        record: rec_size,
        mft_start,
        mft_len: valid_len,
    } = volume;
    if bps < 512
        || bpc == 0
        || rec_size < 512
        || valid_len == 0
        || !bps.is_power_of_two()
        || !rec_size.is_power_of_two()
        || bps.max(rec_size) > CHUNK_BYTES
    {
        return Err("invalid NTFS volume geometry".into());
    }

    // Read MFT record 0 to get the full runlist of $MFT.
    let read0_len = rec_size.max(bps);
    let mut rec0 = vec![0u8; read0_len];
    let rec0_off = mft_start
        .checked_mul(bpc)
        .ok_or("MFT start offset overflow")?;
    read_at(rec0_off, &mut rec0)?;
    if !apply_fixup(&mut rec0[..rec_size], USA_STRIDE) {
        return Err("MFT record 0 fixup failed".into());
    }
    let runs = mft_data_runs(&rec0[..rec_size])?;
    if runs.is_empty() {
        return Err("$MFT runlist is empty".into());
    }
    let covered_bytes = runs.iter().try_fold(0u64, |acc, &(_, clusters)| {
        clusters.checked_mul(bpc).and_then(|rb| acc.checked_add(rb))
    });
    match covered_bytes {
        Some(total) if total >= valid_len => {}
        _ => {
            return Err(
                "$MFT runlist does not cover MftValidDataLength; falling back to folder walk"
                    .into(),
            )
        }
    }

    if let Ok(mut cur) = progress.current.try_lock() {
        *cur = format!("Reading NTFS $MFT on {root}");
    }
    // Ensure chunks are aligned to both sector size and record size.
    let align = bps.max(rec_size);
    let chunk_cap = (CHUNK_BYTES / align) * align;
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(PARSE_THREADS));
    let chunks = parse_while_reading(threads, rec_size, progress, |parse| {
        let mut buf = Vec::new();
        let mut rec_num: u64 = 0;
        let mut bytes_processed: u64 = 0;
        for (maybe_lcn, clusters) in runs {
            if progress.is_cancelled() || bytes_processed >= valid_len {
                break;
            }
            let Some(run_total) = clusters.checked_mul(bpc) else {
                return Err("corrupt $MFT run cluster count overflow".into());
            };
            let run_bytes = run_total.min(valid_len - bytes_processed);
            let Some(lcn) = maybe_lcn else {
                return Err("$MFT has a gap; falling back to folder walk".into());
            };
            let Some(lcn_byte_off) = lcn.checked_mul(bpc) else {
                return Err("corrupt $MFT run LCN offset overflow".into());
            };
            let mut run_off: u64 = 0;
            while run_off < run_bytes && !progress.is_cancelled() {
                let want = ((run_bytes - run_off) as usize).min(chunk_cap);
                let aligned_want = want.div_ceil(bps) * bps;
                let read_off = lcn_byte_off
                    .checked_add(run_off)
                    .ok_or("$MFT read offset overflow")?;
                buf.resize(chunk_cap, 0);
                let got = read_at(read_off, &mut buf[..aligned_want])?;
                let usable = got.min(want);
                if usable == 0 {
                    break;
                }
                buf = parse(Chunk {
                    first: rec_num,
                    bytes: buf,
                    len: usable,
                });
                rec_num += (usable / rec_size) as u64;
                run_off = run_off.saturating_add(usable as u64);
                bytes_processed = bytes_processed.saturating_add(usable as u64);
            }
        }
        Ok(())
    })?;

    let mut records = Records::default();
    let entry_count = chunks.iter().map(|c| c.entries.len()).sum();
    records.entries.reserve_exact(entry_count);
    let mut ext_recs: Vec<ExtRec> = Vec::new();
    for chunk in chunks {
        ext_recs.extend(chunk.extensions);
        for (id, entry) in chunk.entries {
            records.push(id, entry)?;
        }
    }
    // Apply names, reparse tags, and sizes discovered in extension records.
    merge_extensions(&mut records, ext_recs);
    let (mut nodes, file_count, dir_count) = build_nodes(root, records);

    // Roll up sizes, counts, and newest modified timestamps with saturating math.
    for i in (1..nodes.len()).rev() {
        let (size, alloc, modified, files, parent) = {
            let n = &nodes[i];
            let files = if n.is_dir() { n.files } else { 1 };
            (n.size, n.alloc, n.modified, files, n.parent)
        };
        let p = &mut nodes[parent as usize];
        p.size = p.size.saturating_add(size);
        p.alloc = p.alloc.saturating_add(alloc);
        p.files = p.files.saturating_add(files);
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
        threads,
        method: ScanMethod::Mft,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_ntfs_runlists_including_8_byte_negative_delta() {
        // Run 1: 4 clusters at LCN +0x10 (16)
        // Run 2: 2 clusters at delta -4 (LCN 12)
        // Run 3: sparse 3 clusters
        // Run 4: 8-byte negative delta -2 (LCN 10)
        let runs = [
            0x11, 0x04, 0x10, 0x11, 0x02, 0xFC, 0x01, 0x03, 0x81, 0x05, 0xFE, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0x00,
        ];
        let decoded = decode_runlist(&runs);
        assert_eq!(
            decoded,
            vec![(Some(16), 4), (Some(12), 2), (None, 3), (Some(10), 5)]
        );
    }

    #[test]
    fn applies_usa_fixup_512_stride_even_for_4k_records() {
        let mut rec = vec![0u8; 4096];
        rec[4..6].copy_from_slice(&48u16.to_le_bytes()); // usa_off = 48
        rec[6..8].copy_from_slice(&9u16.to_le_bytes()); // usa_cnt = 1 + 8 * 512-byte sectors
        rec[48..50].copy_from_slice(&[0x34, 0x12]);
        for i in 0..8 {
            rec[50 + i * 2..52 + i * 2].copy_from_slice(&[(0xA0 + i as u8), (0xB0 + i as u8)]);
            let end = (i + 1) * 512 - 2;
            rec[end..end + 2].copy_from_slice(&[0x34, 0x12]);
        }
        assert!(apply_fixup(&mut rec, USA_STRIDE));
        for i in 0..8 {
            let end = (i + 1) * 512 - 2;
            assert_eq!(&rec[end..end + 2], &[(0xA0 + i as u8), (0xB0 + i as u8)]);
        }
    }

    #[test]
    fn parses_synthetic_file_record() {
        let mut rec = vec![0u8; 1024];
        rec[0..4].copy_from_slice(b"FILE");
        rec[20..22].copy_from_slice(&56u16.to_le_bytes()); // first_attr = 56
        rec[22..24].copy_from_slice(&1u16.to_le_bytes()); // in-use file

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

        // Non-resident compressed $DATA with MappingPairsOffset == 64 (must NOT read +64).
        let data_len = 72usize;
        rec[off..off + 4].copy_from_slice(&ATTR_DATA.to_le_bytes());
        rec[off + 4..off + 8].copy_from_slice(&(data_len as u32).to_le_bytes());
        rec[off + 8] = 1; // non-resident
        rec[off + 12..off + 14].copy_from_slice(&0x8000u16.to_le_bytes()); // sparse flag
        rec[off + 32..off + 34].copy_from_slice(&64u16.to_le_bytes()); // MappingPairsOffset = 64
        rec[off + 40..off + 48].copy_from_slice(&8192u64.to_le_bytes()); // alloc
        rec[off + 48..off + 56].copy_from_slice(&5000u64.to_le_bytes()); // size
        rec[off + 64..off + 72].copy_from_slice(&0xDEAD_BEEFu64.to_le_bytes()); // runlist bytes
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
            rec[off + 32..off + 34].copy_from_slice(&64u16.to_le_bytes());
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

    /// Adds an attribute at the end of a record.
    fn add(rec: &mut [u8], attribute: &[u8]) {
        let mut off = u16_le(rec, 20) as usize;
        while u32_le(rec, off) != ATTR_END {
            off += u32_le(rec, off + 4) as usize;
        }
        let end = off + attribute.len();
        rec[off..end].copy_from_slice(attribute);
        rec[end..end + 4].copy_from_slice(&ATTR_END.to_le_bytes());
    }

    /// A `$DATA` stream outside its record. A sparse one also says how much it really takes.
    fn stream(name: &str, size: u64, alloc: u64, sparse: Option<u64>) -> Vec<u8> {
        let header = if sparse.is_some() { 72 } else { 64 };
        let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let runs = (header + name.len()).next_multiple_of(8);
        let mut a = vec![0u8; runs + 8];
        let len = a.len() as u32;
        a[0..4].copy_from_slice(&ATTR_DATA.to_le_bytes());
        a[4..8].copy_from_slice(&len.to_le_bytes());
        a[8] = 1;
        a[9] = (name.len() / 2) as u8;
        a[10..12].copy_from_slice(&(header as u16).to_le_bytes());
        a[32..34].copy_from_slice(&(runs as u16).to_le_bytes());
        a[40..48].copy_from_slice(&alloc.to_le_bytes());
        a[48..56].copy_from_slice(&size.to_le_bytes());
        if let Some(taken) = sparse {
            a[12..14].copy_from_slice(&0x8000u16.to_le_bytes());
            a[64..72].copy_from_slice(&taken.to_le_bytes());
        }
        a[header..header + name.len()].copy_from_slice(&name);
        a
    }

    /// A file as `compact /exe:lzx` leaves it: the contents are in a second stream, the first is
    /// a hole of the full size, and a reparse point tells Windows to put them together.
    fn compressed_file(name: &str) -> Vec<u8> {
        let mut rec = build_record(
            false,
            0,
            Some(0x20),
            Some((name, 1, NTFS_ROOT_REC)),
            None,
            Some(TAG_COMPRESSED),
        );
        add(&mut rec, &stream("", 100_000, 102_400, Some(0)));
        add(&mut rec, &stream("WofCompressedData", 9_000, 12_288, None));
        rec
    }

    #[test]
    fn a_file_compressed_by_windows_is_no_link_and_takes_its_compressed_size() {
        let Some(Parsed::Entry(e)) = parse_record(&compressed_file("tool.exe")) else {
            panic!("expected a file");
        };
        assert_eq!((e.size, e.alloc, e.flags), (100_000, 12_288, 0));

        // The same when the streams did not fit in the file's first record.
        let base = build_record(
            false,
            0,
            Some(0x20),
            Some(("tool.exe", 1, NTFS_ROOT_REC)),
            None,
            None,
        );
        let mut more = build_record(false, 42, None, None, None, Some(TAG_COMPRESSED));
        add(&mut more, &stream("", 100_000, 102_400, Some(0)));
        add(&mut more, &stream("WofCompressedData", 9_000, 12_288, None));
        let mut records = Records::default();
        let (Some(Parsed::Entry(base)), Some(Parsed::Ext(more))) =
            (parse_record(&base), parse_record(&more))
        else {
            panic!("expected a file and the rest of it");
        };
        records.push(42, base).unwrap();
        merge_extensions(&mut records, vec![more]);
        let e = records.get(42).unwrap();
        assert_eq!((e.size, e.alloc, e.flags), (100_000, 12_288, 0));

        // Another stream of a file is not its compressed contents.
        let mut other = build_record(
            false,
            0,
            None,
            Some(("a.txt", 1, NTFS_ROOT_REC)),
            None,
            None,
        );
        add(&mut other, &stream("", 5_000, 8_192, Some(4_096)));
        add(
            &mut other,
            &stream("WofCompressedDatb", 9_000, 12_288, None),
        );
        add(&mut other, &stream("notes", 9_000, 12_288, None));
        let Some(Parsed::Entry(e)) = parse_record(&other) else {
            panic!("expected a file");
        };
        assert_eq!((e.size, e.alloc, e.flags), (5_000, 4_096, 0));
    }

    #[test]
    fn a_link_stays_a_link_wherever_its_tag_is() {
        let named = |tag| {
            build_record(
                true,
                0,
                None,
                Some(("Documents", 1, NTFS_ROOT_REC)),
                None,
                tag,
            )
        };
        let mut far = named(None);
        let mut outside = vec![0u8; 64];
        outside[0..4].copy_from_slice(&ATTR_REPARSE_POINT.to_le_bytes());
        outside[4..8].copy_from_slice(&64u32.to_le_bytes());
        outside[8] = 1;
        add(&mut far, &outside);
        let mut rest = build_record(true, 42, None, None, None, None);
        add(&mut rest, &outside);
        for (first, rest, flags) in [
            (named(Some(0xA000_0003)), None, FLAG_DIR | FLAG_LINK),
            (named(Some(0x9000_601A)), None, FLAG_DIR | FLAG_CLOUD),
            (far, None, FLAG_DIR | FLAG_LINK),
            (named(None), Some(rest), FLAG_DIR | FLAG_LINK),
            (
                named(None),
                Some(build_record(true, 42, None, None, None, Some(0xA000_0003))),
                FLAG_DIR | FLAG_LINK,
            ),
            (
                named(None),
                Some(build_record(true, 42, None, None, None, Some(0x9000_601A))),
                FLAG_DIR | FLAG_CLOUD,
            ),
        ] {
            let mut records = Records::default();
            let Some(Parsed::Entry(entry)) = parse_record(&first) else {
                panic!("expected a folder");
            };
            records.push(42, entry).unwrap();
            let rest = rest.map(|r| match parse_record(&r) {
                Some(Parsed::Ext(ext)) => ext,
                _ => panic!("expected the rest of a folder"),
            });
            merge_extensions(&mut records, rest.into_iter().collect());
            assert_eq!(records.get(42).unwrap().flags, flags);
        }
    }

    #[test]
    fn a_damaged_record_is_read_without_a_crash() {
        let mut whole = compressed_file("tool.exe");
        whole[4..6].copy_from_slice(&48u16.to_le_bytes());
        whole[6..8].copy_from_slice(&3u16.to_le_bytes());
        for len in 0..whole.len() {
            let _ = parse_record(&whole[..len]);
        }
        for at in 0..whole.len() {
            for value in [0, 1, 0x3F, 0x7F, 0x80, 0xFE, 0xFF] {
                let mut rec = whole.clone();
                rec[at] = value;
                let _ = parse_record(&rec);
                let _ = parse_numbered(100, &mut rec);
                let _ = mft_data_runs(&rec);
            }
        }
    }

    #[test]
    fn merges_long_name_from_extension_record() {
        let base_rec = build_record(true, 0, Some(0x30), Some(("DOWNLO~1", 2, 100)), None, None);
        let ext_rec = build_record(true, 42, None, Some(("Downloads", 1, 100)), None, None);
        let mut records = Records::default();
        let Some(Parsed::Entry(base)) = parse_record(&base_rec) else {
            panic!("expected base entry");
        };
        records.push(42, base).unwrap();
        let Some(Parsed::Ext(ext)) = parse_record(&ext_rec) else {
            panic!("expected ext record");
        };
        merge_extensions(&mut records, vec![ext]);
        let merged = records.get(42).unwrap();
        assert_eq!(&*merged.name, "Downloads");
        assert!(!merged.name_is_dos);
    }

    /// A made-up volume whose `$MFT` starts at cluster 1. Records not given are free.
    fn volume(records: &[(u64, Vec<u8>)], count: u64) -> (Volume, Vec<u8>) {
        const CLUSTER: usize = 4096;
        let clusters = (count as usize * 1024).div_ceil(CLUSTER);
        let mut image = vec![0u8; CLUSTER * (1 + clusters)];
        let mut own = build_record(false, 0, None, Some(("$MFT", 1, 5)), None, None);
        let at = 56 + (24 + 66 + 8usize).div_ceil(8) * 8;
        let mut run = vec![0x14];
        run.extend((clusters as u32).to_le_bytes());
        run.push(1);
        own[at..at + 4].copy_from_slice(&ATTR_DATA.to_le_bytes());
        own[at + 4..at + 8].copy_from_slice(&72u32.to_le_bytes());
        own[at + 8] = 1;
        own[at + 32..at + 34].copy_from_slice(&64u16.to_le_bytes());
        own[at + 64..at + 64 + run.len()].copy_from_slice(&run);
        own[at + 72..at + 76].copy_from_slice(&ATTR_END.to_le_bytes());
        for (id, record) in std::iter::once((0, own)).chain(records.iter().cloned()) {
            let mut r = record;
            r[4..6].copy_from_slice(&48u16.to_le_bytes());
            r[6..8].copy_from_slice(&3u16.to_le_bytes());
            r[48..50].copy_from_slice(&[7, 0]);
            for sector in 1..=2 {
                let end = sector * 512 - 2;
                r.copy_within(end..end + 2, 48 + sector * 2);
                r[end..end + 2].copy_from_slice(&[7, 0]);
            }
            let at = CLUSTER + id as usize * 1024;
            image[at..at + 1024].copy_from_slice(&r);
        }
        let volume = Volume {
            sector: 512,
            cluster: CLUSTER as u64,
            record: 1024,
            mft_start: 1,
            mft_len: count * 1024,
        };
        (volume, image)
    }

    fn scan_image(volume: &Volume, image: &[u8]) -> Result<ScanResult, String> {
        scan_volume(r"X:\", volume, &Progress::default(), |offset, buf| {
            let from = image.get(offset as usize..).ok_or("past the end")?;
            let n = buf.len().min(from.len());
            buf[..n].copy_from_slice(&from[..n]);
            Ok(n)
        })
    }

    fn folder(name: &str, parent: u64) -> Vec<u8> {
        build_record(true, 0, None, Some((name, 1, parent)), None, None)
    }

    fn file(name: &str, parent: u64, size: u64) -> Vec<u8> {
        let alloc = size.next_multiple_of(4096);
        build_record(
            false,
            0,
            None,
            Some((name, 1, parent)),
            Some((size, alloc)),
            None,
        )
    }

    /// Every path with its size, sorted.
    fn listing(r: &ScanResult) -> Vec<(String, u64)> {
        let mut all: Vec<_> = (1..r.tree.nodes.len() as u32)
            .map(|i| (r.tree.path(i), r.tree.get(i).size))
            .collect();
        all.sort();
        all
    }

    #[test]
    fn builds_a_tree_from_a_volume() {
        let mut damaged = file("damaged.bin", 5, 7);
        damaged[0] = b'B';
        let (volume, image) = volume(
            &[
                (5, folder(".", 5)),
                (9, file("$Secure", 5, 1 << 30)),
                (11, folder("$Extend", 5)),
                (17, file("reserved.bin", 5, 1 << 20)),
                (24, file("$Quota", 11, 1 << 20)),
                (30, folder("Users", 5)),
                (31, file("inside.txt", 30, 10)),
                // Its folder has a higher number than the file.
                (32, file("early.txt", 40, 100)),
                (40, folder("later", 30)),
                (41, folder("$Recycle.Bin", 5)),
                (42, file("deleted.txt", 41, 1000)),
                // A link to a folder is listed but not followed.
                (
                    43,
                    build_record(
                        true,
                        0,
                        None,
                        Some(("Documents", 1, 30)),
                        None,
                        Some(0xA000_0003),
                    ),
                ),
                (44, file("behind the link.txt", 43, 1 << 20)),
                // Parents that don't exist, and a loop nothing in the root reaches.
                (45, file("orphan.txt", 46, 1 << 20)),
                (47, file("orphan.txt", 1 << 40, 1 << 20)),
                (48, folder("loop a", 49)),
                (49, folder("loop b", 48)),
                (50, damaged),
                // A file whose name and size are in extension records.
                (51, build_record(false, 0, None, None, None, None)),
                (
                    52,
                    build_record(false, 51, None, Some(("split.bin", 1, 40)), None, None),
                ),
                (
                    20,
                    build_record(false, 51, None, None, Some((5000, 8192)), None),
                ),
                (
                    53,
                    build_record(false, 0, None, None, Some((1 << 20, 1 << 20)), None),
                ),
                (299, folder("last", 5)),
            ],
            300,
        );
        let r = scan_image(&volume, &image).unwrap();
        let expected = [
            (r"X:\$Recycle.Bin", 1000),
            (r"X:\$Recycle.Bin\deleted.txt", 1000),
            (r"X:\Users", 5110),
            (r"X:\Users\Documents", 0),
            (r"X:\Users\inside.txt", 10),
            (r"X:\Users\later", 5100),
            (r"X:\Users\later\early.txt", 100),
            (r"X:\Users\later\split.bin", 5000),
            (r"X:\last", 0),
        ];
        assert_eq!(
            listing(&r),
            expected.map(|(path, size)| (path.to_string(), size))
        );
        assert_eq!((r.files, r.dirs), (4, 6));
        assert_eq!(r.tree.root().size, 6110);
        assert_eq!(r.tree.root().files, 4);
        assert_eq!(&*r.tree.root().name, r"X:\");
        assert!(!r.cancelled);
    }

    #[test]
    fn reads_every_record_of_a_large_volume_once() {
        // More 2 MiB reads than the parsers can hold, and a last one that is only partly full.
        let count = 25_000u64;
        let mut records = vec![(5, folder(".", 5))];
        for id in 24..count {
            let parent = if id % 100 == 24 {
                5
            } else {
                id - (id - 24) % 100
            };
            let record = if id % 100 == 24 {
                folder(&format!("folder {id}"), parent)
            } else {
                file(&format!("file {id}"), parent, id)
            };
            records.push((id, record));
        }
        let (volume, image) = volume(&records, count);
        let r = scan_image(&volume, &image).unwrap();
        let mut expected: Vec<_> = (24..count)
            .map(|id| {
                let own = id - (id - 24) % 100;
                if id == own {
                    let size = (id + 1..count.min(id + 100)).sum();
                    (format!(r"X:\folder {id}"), size)
                } else {
                    (format!(r"X:\folder {own}\file {id}"), id)
                }
            })
            .collect();
        expected.sort();
        assert_eq!(listing(&r), expected);
    }

    #[test]
    fn a_gap_in_the_file_table_is_refused() {
        let (volume, mut image) = volume(&[(5, folder(".", 5))], 300);
        assert!(scan_image(&volume, &image).is_ok());
        // Turn the only run into one without a location.
        let run = 4096 + 56 + 104 + 64;
        assert_eq!(image[run], 0x14);
        image[run] = 0x04;
        let error = scan_image(&volume, &image).unwrap_err();
        assert!(error.contains("gap"), "{error}");
    }

    #[test]
    fn an_empty_volume_has_only_its_root() {
        let (volume, image) = volume(&[], 4);
        let r = scan_image(&volume, &image).unwrap();
        assert_eq!((r.tree.nodes.len(), r.files, r.dirs), (1, 0, 1));
        let damaged = vec![0u8; image.len()];
        assert!(scan_image(&volume, &damaged).is_err());
    }
}
