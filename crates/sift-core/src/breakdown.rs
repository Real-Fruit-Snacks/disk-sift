//! Single-pass file-type / category breakdown of a scanned tree.

use serde::Serialize;

use crate::ntdir::filetime_to_unix;
use crate::tree::Tree;

const MB: u64 = 1024 * 1024;
const DAY: i64 = 86_400;

struct CatDef {
    id: &'static str,
    label: &'static str,
}

const CATEGORIES: &[CatDef] = &[
    CatDef {
        id: "videos",
        label: "Videos",
    },
    CatDef {
        id: "vm_images",
        label: "Disk images & VMs",
    },
    CatDef {
        id: "models_data",
        label: "Models & data",
    },
    CatDef {
        id: "games_assets",
        label: "Games & assets",
    },
    CatDef {
        id: "archives",
        label: "Archives & installers",
    },
    CatDef {
        id: "media_audio",
        label: "Photos & audio",
    },
    CatDef {
        id: "code_docs",
        label: "Code, docs & logs",
    },
    CatDef {
        id: "other",
        label: "Other",
    },
];

#[derive(Debug, Clone, Serialize)]
pub struct CategoryStat {
    pub id: &'static str,
    pub label: &'static str,
    pub bytes: u64,
    pub files: u64,
    pub share_pct: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BreakdownReport {
    pub total_bytes: u64,
    pub total_files: u64,
    pub stale_large_bytes: u64,
    pub stale_large_files: u64,
    pub categories: Vec<CategoryStat>,
}

/// Maps a lowercase file extension (without leading dot) to one of the 8
/// canonical category IDs.
pub fn classify_ext(ext: &str) -> &'static str {
    match ext {
        "mp4" | "mkv" | "mov" | "avi" | "wmv" | "m4v" | "webm" | "ts" | "flv" | "mpg" | "mpeg" => {
            "videos"
        }
        "vhdx" | "vhd" | "iso" | "img" | "vmdk" | "qcow2" | "wim" | "esd" | "ova" | "vdi" => {
            "vm_images"
        }
        "gguf" | "safetensors" | "pt" | "pth" | "onnx" | "ckpt" | "parquet" | "sqlite"
        | "sqlite3" | "db" | "mdf" | "ldf" | "bak" | "ndjson" | "arrow" | "h5" => "models_data",
        "pak" | "vpk" | "rpf" | "ba2" | "bsa" | "wad" | "forge" | "assets" | "pck" | "cas"
        | "upk" | "uasset" | "ucas" | "utoc" | "bik" | "bk2" => "games_assets",
        "zip" | "7z" | "rar" | "tar" | "gz" | "tgz" | "xz" | "zst" | "bz2" | "cab" | "exe"
        | "msi" | "msix" | "msixbundle" | "appx" | "nupkg" | "whl" | "crate" => "archives",
        "jpg" | "jpeg" | "png" | "webp" | "gif" | "bmp" | "heic" | "avif" | "raw" | "cr2"
        | "nef" | "arw" | "dng" | "psd" | "tif" | "tiff" | "svg" | "mp3" | "flac" | "wav"
        | "ogg" | "aac" | "m4a" | "opus" => "media_audio",
        "rs" | "js" | "mjs" | "cjs" | "jsx" | "tsx" | "py" | "cs" | "c" | "cc" | "cpp" | "h"
        | "hpp" | "java" | "go" | "rb" | "php" | "swift" | "kt" | "html" | "css" | "scss"
        | "json" | "toml" | "yaml" | "yml" | "xml" | "md" | "txt" | "log" | "csv" | "pdf"
        | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "pdb" | "rlib" | "rmeta" => {
            "code_docs"
        }
        _ => "other",
    }
}

fn cat_index(id: &str) -> usize {
    CATEGORIES.iter().position(|c| c.id == id).unwrap_or(7)
}

/// Computes category totals and stale-large-file totals (`>= 100 MB` and
/// untouched for `>= 180` days) in a single linear pass over `tree`.
pub fn compute(tree: &Tree, now_unix: i64) -> BreakdownReport {
    let mut bytes = [0u64; 8];
    let mut files = [0u64; 8];
    let mut total_bytes = 0u64;
    let mut total_files = 0u64;
    let mut stale_large_bytes = 0u64;
    let mut stale_large_files = 0u64;

    for i in 1..tree.nodes.len() as u32 {
        let n = tree.get(i);
        if n.is_dir() || n.is_deleted() || n.alloc == 0 {
            continue;
        }
        let ext = n
            .name
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_default();
        let idx = cat_index(classify_ext(&ext));
        bytes[idx] = bytes[idx].saturating_add(n.alloc);
        files[idx] = files[idx].saturating_add(1);
        total_bytes = total_bytes.saturating_add(n.alloc);
        total_files = total_files.saturating_add(1);

        if n.alloc >= 100 * MB && now_unix > 0 {
            let latest_ft = n.modified.max(n.accessed);
            let ts = filetime_to_unix(latest_ft);
            if ts > 0 && (now_unix - ts) / DAY >= 180 {
                stale_large_bytes = stale_large_bytes.saturating_add(n.alloc);
                stale_large_files = stale_large_files.saturating_add(1);
            }
        }
    }

    let denom = total_bytes.max(1) as f64;
    let mut categories: Vec<CategoryStat> = CATEGORIES
        .iter()
        .enumerate()
        .map(|(i, c)| CategoryStat {
            id: c.id,
            label: c.label,
            bytes: bytes[i],
            files: files[i],
            share_pct: (bytes[i] as f64 * 100.0) / denom,
        })
        .filter(|c| c.bytes > 0)
        .collect();
    categories.sort_by_key(|a| std::cmp::Reverse(a.bytes));

    BreakdownReport {
        total_bytes,
        total_files,
        stale_large_bytes,
        stale_large_files,
        categories,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::{Node, FLAG_DELETED, FLAG_DIR, NO_PARENT};

    #[test]
    fn classifies_extensions_and_counts_stale_files() {
        let now = 1_750_000_000i64;
        let old_ft = ((now - 220 * DAY) as u64 + 11_644_473_600) * 10_000_000;
        let new_ft = ((now - 2 * DAY) as u64 + 11_644_473_600) * 10_000_000;
        let tree = Tree {
            nodes: vec![
                Node {
                    name: r"C:\".into(),
                    parent: NO_PARENT,
                    first_child: 1,
                    child_count: 3,
                    alloc: 400 * MB,
                    size: 400 * MB,
                    files: 3,
                    modified: new_ft,
                    accessed: new_ft,
                    flags: FLAG_DIR,
                },
                Node {
                    name: "model.gguf".into(),
                    parent: 0,
                    first_child: 0,
                    child_count: 0,
                    alloc: 200 * MB,
                    size: 200 * MB,
                    files: 0,
                    modified: old_ft,
                    accessed: old_ft,
                    flags: 0,
                },
                Node {
                    name: "clip.mp4".into(),
                    parent: 0,
                    first_child: 0,
                    child_count: 0,
                    alloc: 100 * MB,
                    size: 100 * MB,
                    files: 0,
                    modified: new_ft,
                    accessed: new_ft,
                    flags: 0,
                },
                Node {
                    name: "gone.iso".into(),
                    parent: 0,
                    first_child: 0,
                    child_count: 0,
                    alloc: 100 * MB,
                    size: 100 * MB,
                    files: 0,
                    modified: old_ft,
                    accessed: old_ft,
                    flags: FLAG_DELETED,
                },
            ],
        };
        let report = compute(&tree, now);
        assert_eq!(report.total_bytes, 300 * MB);
        assert_eq!(report.total_files, 2);
        assert_eq!(report.stale_large_bytes, 200 * MB);
        assert_eq!(report.stale_large_files, 1);
        assert_eq!(report.categories[0].id, "models_data");
        assert_eq!(report.categories[1].id, "videos");
    }
}
