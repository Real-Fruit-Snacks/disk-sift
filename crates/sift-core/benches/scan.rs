//! Scan speed on made-up data: `cargo bench -p sift-core`. No real drive is read.
//!
//! - `walk`: a folder walk over 10,000 small files, created once under `target/tmp`.
//! - `mft`: reading 100,000 NTFS file records from memory into a tree.
//! - `sort by name`: finding the first 500 of 100,000 names, as the file lists do.

use std::fs;
use std::path::{Path, PathBuf};

use criterion::{criterion_group, criterion_main, BatchSize, Criterion, Throughput};
use sift_core::mft::{scan_volume, Volume};
use sift_core::tree::{cmp_ignore_ascii_case, keep_first};
use sift_core::{scan, Progress, ScanOptions};

const FOLDERS: usize = 200;
const FILES_PER_FOLDER: usize = 50;

fn walk_tree() -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("scan-bench-tree");
    let complete = root.join("complete");
    if !complete.exists() {
        for d in 0..FOLDERS {
            let dir = root
                .join(format!("a{}", d % 10))
                .join(format!("folder {d}"));
            fs::create_dir_all(&dir).unwrap();
            for f in 0..FILES_PER_FOLDER {
                fs::write(
                    dir.join(format!("Some file {d} {f}.txt")),
                    vec![b'x'; f * 40],
                )
                .unwrap();
            }
        }
        fs::write(complete, "").unwrap();
    }
    root
}

fn walk(c: &mut Criterion) {
    let root = walk_tree();
    let root = root.to_str().unwrap();
    let options = ScanOptions {
        threads: 0,
        allow_mft: false,
    };
    let files = (FOLDERS * FILES_PER_FOLDER + 1) as u64;
    let mut group = c.benchmark_group("scan");
    group.throughput(Throughput::Elements(files));
    group.bench_function("walk", |b| {
        b.iter(|| {
            let result = scan(root, &options, &Progress::default());
            assert_eq!(result.files, files);
            result
        })
    });
    group.finish();
}

const RECORD: usize = 1024;
const RECORDS: u64 = 100_000;
const FIRST_USER_RECORD: u64 = 24;

fn put(record: &mut [u8], at: usize, bytes: &[u8]) {
    record[at..at + bytes.len()].copy_from_slice(bytes);
}

/// A FILE record with the three attributes nearly every file has, laid out as NTFS does.
fn file_record(folder: bool, parent: u64, name: &str, size: u64) -> Vec<u8> {
    let mut r = vec![0u8; RECORD];
    put(&mut r, 0, b"FILE");
    put(&mut r, 4, &48u16.to_le_bytes()); // update sequence array: offset, count
    put(&mut r, 6, &3u16.to_le_bytes());
    put(&mut r, 20, &56u16.to_le_bytes()); // first attribute
    put(&mut r, 22, &(1 | u16::from(folder) << 1).to_le_bytes());

    let mut at = 56;
    // $STANDARD_INFORMATION
    put(&mut r, at, &0x10u32.to_le_bytes());
    put(&mut r, at + 4, &72u32.to_le_bytes());
    put(&mut r, at + 16, &48u32.to_le_bytes());
    put(&mut r, at + 20, &24u16.to_le_bytes());
    put(
        &mut r,
        at + 24 + 8,
        &133_000_000_000_000_000u64.to_le_bytes(),
    );
    at += 72;
    // $FILE_NAME
    let wide: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let content = 66 + wide.len();
    let len = (24 + content).div_ceil(8) * 8;
    put(&mut r, at, &0x30u32.to_le_bytes());
    put(&mut r, at + 4, &(len as u32).to_le_bytes());
    put(&mut r, at + 16, &(content as u32).to_le_bytes());
    put(&mut r, at + 20, &24u16.to_le_bytes());
    put(&mut r, at + 24, &parent.to_le_bytes());
    r[at + 24 + 64] = (wide.len() / 2) as u8;
    r[at + 24 + 65] = 1;
    put(&mut r, at + 24 + 66, &wide);
    at += len;
    if !folder {
        // $DATA, stored outside the record
        put(&mut r, at, &0x80u32.to_le_bytes());
        put(&mut r, at + 4, &64u32.to_le_bytes());
        r[at + 8] = 1;
        put(&mut r, at + 32, &64u16.to_le_bytes());
        put(&mut r, at + 40, &size.next_multiple_of(4096).to_le_bytes());
        put(&mut r, at + 48, &size.to_le_bytes());
        at += 64;
    }
    put(&mut r, at, &u32::MAX.to_le_bytes());
    seal(&mut r);
    r
}

/// Moves the last two bytes of each sector to the update sequence array, as NTFS does on disk.
fn seal(r: &mut [u8]) {
    put(r, 48, &[7, 0]);
    for sector in 1..=2 {
        let end = sector * 512 - 2;
        r.copy_within(end..end + 2, 48 + sector * 2);
        put(r, end, &[7, 0]);
    }
}

/// `$MFT` of a volume with a folder for every 20 files, up to four folders deep.
fn mft_image() -> Vec<u8> {
    let mut image = vec![0u8; RECORDS as usize * RECORD];
    let mut set = |n: u64, record: &[u8]| put(&mut image, n as usize * RECORD, record);

    // Record 0 describes $MFT itself: one run of every cluster, from the first one on.
    let mut own = file_record(true, 5, "$MFT", 0);
    let at = 56 + 72 + 24 + 74_usize.div_ceil(8) * 8;
    put(&mut own, at, &0x80u32.to_le_bytes());
    put(&mut own, at + 4, &72u32.to_le_bytes());
    own[at + 8] = 1;
    put(&mut own, at + 32, &64u16.to_le_bytes());
    own[at + 64] = 0x14; // a run: 4 bytes of length, 1 byte of offset
    put(&mut own, at + 65, &(RECORDS as u32 / 4).to_le_bytes());
    put(&mut own, at + 72, &u32::MAX.to_le_bytes());
    seal(&mut own);
    set(0, &own);

    set(5, &file_record(true, 5, ".", 0));
    let mut folder = 5;
    for n in FIRST_USER_RECORD..RECORDS {
        if (n - FIRST_USER_RECORD).is_multiple_of(21) {
            let back = 21 * (n % 7 + 1) * 11;
            let parent = if n % 5 == 0 || n < FIRST_USER_RECORD + back {
                5
            } else {
                n - back
            };
            set(n, &file_record(true, parent, &format!("Folder {n}"), 0));
            folder = n;
        } else {
            let name = format!("Some file name {n}.dat");
            set(n, &file_record(false, folder, &name, n * 37 % 1_000_000));
        }
    }
    image
}

fn mft(c: &mut Criterion) {
    let image = mft_image();
    let volume = Volume {
        sector: 512,
        cluster: 4096,
        record: RECORD,
        mft_start: 0,
        mft_len: image.len() as u64,
    };
    let entries = RECORDS - FIRST_USER_RECORD;
    let mut group = c.benchmark_group("scan");
    group.throughput(Throughput::Elements(entries));
    group.bench_function("mft", |b| {
        b.iter(|| {
            let read = |offset: u64, buf: &mut [u8]| {
                let from = &image[offset as usize..];
                let n = buf.len().min(from.len());
                buf[..n].copy_from_slice(&from[..n]);
                Ok(n)
            };
            let result = scan_volume(r"C:\", &volume, &Progress::default(), read).unwrap();
            // The root counts as a folder too.
            assert_eq!(result.files + result.dirs, entries + 1);
            result
        })
    });
    group.finish();
}

fn sort_by_name(c: &mut Criterion) {
    let names: Vec<String> = (0..100_000u64)
        .map(|n| match n.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 40 {
            r if r % 2 == 0 => format!("Some file name {r}.dat"),
            r => format!("some FILE name {r}.dat"),
        })
        .collect();
    let mut group = c.benchmark_group("scan");
    group.throughput(Throughput::Elements(names.len() as u64));
    group.bench_function("sort by name", |b| {
        b.iter_batched(
            || (0..names.len() as u32).collect::<Vec<u32>>(),
            |mut order| {
                keep_first(&mut order, 500, |&a, &b| {
                    cmp_ignore_ascii_case(&names[a as usize], &names[b as usize])
                });
                order
            },
            BatchSize::LargeInput,
        )
    });
    group.finish();
}

criterion_group!(benches, walk, mft, sort_by_name);
criterion_main!(benches);
