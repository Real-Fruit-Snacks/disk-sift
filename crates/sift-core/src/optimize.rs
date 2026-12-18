//! Non-destructive space reclamation estimators and longitudinal storage health:
//! - NTFS LZX / XPRESS16K transparent compression savings estimator
//! - WSL2 / Docker / Hyper-V `.vhdx` sparse bloat inspector
//! - Multi-snapshot growth velocity, leak/spike anomaly detection, and free-space runway
//! - Composite `DiskHealthReport` briefing

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::windows::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_COMPRESSED;

use crate::actions::{measure_path_allocated, normalize_local_path, protected_reason};
use crate::apps::App;
use crate::breakdown::{self, BreakdownReport};
use crate::cache;
use crate::diff;
use crate::drives::{self, Drive};
use crate::forensics::{self, OrphanCandidate};
use crate::ntdir::{ATTR_OFFLINE, ATTR_RECALL_ON_DATA_ACCESS, ATTR_RECALL_ON_OPEN};
use crate::plans::{self, PlanStatus};
use crate::policy::Policy;
use crate::rules::{self, Env, Risk, Suggestion};
use crate::tree::{Tree, FLAG_CLOUD, FLAG_DELETED, FLAG_LINK};

const FILE_OPEN_NO_RECALL: u32 = 0x0040_0000;
const MAX_WALK_FILES: usize = 5_000;
const MAX_SAMPLE_FILES: usize = 48;
const SAMPLE_WINDOW: usize = 64 * 1024;
const MB: u64 = 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct CompactEstimate {
    pub path: String,
    pub total_files_scanned: usize,
    pub truncated: bool,
    pub total_allocated_bytes: u64,
    pub already_compressed_bytes: u64,
    pub incompressible_bytes: u64,
    pub candidate_bytes: u64,
    pub sampled_files: usize,
    pub estimated_savings_bytes: u64,
    pub estimated_savings_pct: f64,
    pub recommended_algorithm: &'static str,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VhdxItem {
    pub path: String,
    pub distro: Option<String>,
    pub kind: &'static str,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub compact_powershell: String,
    pub compact_diskpart: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VhdxReport {
    pub total_allocated_bytes: u64,
    pub items: Vec<VhdxItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GrowthAnomaly {
    pub path: String,
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub total_delta_bytes: i64,
    pub bytes_per_day: f64,
    pub recent_bytes_per_day: f64,
    pub severity: &'static str,
    pub category_hint: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct GrowthAnomalyReport {
    pub root: String,
    pub snapshot_count: usize,
    pub oldest_saved_at: i64,
    pub newest_saved_at: i64,
    pub span_days: f64,
    pub net_delta_bytes: i64,
    pub bytes_per_day: f64,
    pub bytes_per_week: f64,
    pub drive_free_bytes: Option<u64>,
    pub estimated_days_until_full: Option<f64>,
    pub anomalies: Vec<GrowthAnomaly>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DriveHealth {
    pub root: String,
    pub label: String,
    pub fs: String,
    pub kind: crate::drives::DriveKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_path: Option<String>,
    pub supports_recycle_bin: bool,
    pub unavailable: bool,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub free_pct: f64,
    pub low_space_warning: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiskHealthReport {
    pub generated_at: i64,
    pub drives: Vec<DriveHealth>,
    pub scan_root: Option<String>,
    pub safe_reclaimable_bytes: u64,
    pub review_reclaimable_bytes: u64,
    pub top_safe_suggestions: Vec<Suggestion>,
    pub breakdown: Option<BreakdownReport>,
    pub orphan_count: usize,
    pub orphan_total_bytes: u64,
    pub top_orphans: Vec<OrphanCandidate>,
    pub vhdx_count: usize,
    pub vhdx_total_bytes: u64,
    pub growth: Option<GrowthAnomalyReport>,
    pub pending_plans_count: usize,
    pub policy: Policy,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn is_link_or_cloud(meta: &fs::Metadata) -> bool {
    let ft = meta.file_type();
    let attrs = meta.file_attributes();
    ft.is_symlink_dir()
        || ft.is_symlink_file()
        || attrs & (ATTR_OFFLINE | ATTR_RECALL_ON_DATA_ACCESS | ATTR_RECALL_ON_OPEN) != 0
}

fn is_incompressible_ext(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "zip"
            | "7z"
            | "rar"
            | "gz"
            | "tgz"
            | "bz2"
            | "xz"
            | "zst"
            | "lz4"
            | "br"
            | "cab"
            | "mp4"
            | "mkv"
            | "webm"
            | "mov"
            | "avi"
            | "m4v"
            | "jpg"
            | "jpeg"
            | "png"
            | "webp"
            | "avif"
            | "heic"
            | "mp3"
            | "aac"
            | "m4a"
            | "flac"
            | "ogg"
            | "opus"
            | "pdf"
            | "woff"
            | "woff2"
            | "whl"
            | "nupkg"
            | "jar"
            | "apk"
            | "dmg"
            | "bik"
            | "bk2"
    )
}

/// Fast pure-Rust LZ77 + Shannon-entropy compressibility estimator calibrated
/// conservatively to Windows NTFS LZX (`CompactOS`).
/// Returns estimated compressed ratio in `(0.15..=1.0]` (`1.0` = incompressible).
pub(crate) fn estimate_buffer_compressed_ratio(data: &[u8]) -> f64 {
    if data.len() < 64 {
        return 1.0;
    }
    // 1. Shannon entropy (bytes/byte normalized to 0..1).
    let mut freq = [0u32; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let len_f = data.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &freq {
        if c > 0 {
            let p = c as f64 / len_f;
            entropy -= p * p.log2();
        }
    }
    let entropy_ratio = (entropy / 8.0).clamp(0.12, 1.0);

    // 2. Fast 3-byte hash-table LZ77 match ratio.
    let mut table = [usize::MAX; 4096];
    let mut i = 0usize;
    let mut matched_bytes = 0usize;
    let mut tokens = 0usize;
    while i + 3 <= data.len() {
        let h =
            (((data[i] as usize) << 8) ^ ((data[i + 1] as usize) << 4) ^ (data[i + 2] as usize))
                & 4095;
        let prev = table[h];
        table[h] = i;
        if prev != usize::MAX
            && i - prev <= 32_768
            && data[prev] == data[i]
            && data[prev + 1] == data[i + 1]
            && data[prev + 2] == data[i + 2]
        {
            let mut mlen = 3usize;
            let max_m = (data.len() - i).min(258);
            while mlen < max_m && data[prev + mlen] == data[i + mlen] {
                mlen += 1;
            }
            matched_bytes += mlen;
            tokens += 1;
            i += mlen;
        } else {
            i += 1;
        }
    }
    let literals = data.len().saturating_sub(matched_bytes);
    // Conservative cost: ~1.0 byte per literal + ~2.5 bytes per LZ match token.
    let lz_est_bytes = (literals as f64) * entropy_ratio.max(0.55) + (tokens as f64) * 2.5;
    let lz_ratio = (lz_est_bytes / len_f).clamp(0.12, 1.0);

    // Blend conservatively and add a small NTFS block-overhead margin.
    let blended = (lz_ratio * 0.72 + entropy_ratio * 0.28 + 0.04).clamp(0.15, 1.0);
    if blended >= 0.90 {
        1.0
    } else {
        blended
    }
}

fn sample_file_ratio(path: &Path) -> Option<f64> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_OPEN_NO_RECALL)
        .open(path)
        .ok()?;
    let mut buf = vec![0u8; SAMPLE_WINDOW];
    let n = f.read(&mut buf).ok()?;
    if n < 64 {
        return None;
    }
    Some(estimate_buffer_compressed_ratio(&buf[..n]))
}

/// Estimates how many bytes Windows NTFS transparent compression (`compact.exe /exe:lzx`)
/// can reclaim on a local non-protected file or folder without deleting anything.
pub fn estimate_compact_savings(raw_path: &str) -> Result<CompactEstimate, String> {
    let lex = normalize_local_path(raw_path)?;
    if let Some(why) = protected_reason(&lex) {
        return Err(format!("refused to inspect protected path {lex}: {why}"));
    }
    let drive_prefix = format!("{}\\", &lex[..2]);
    let is_ntfs = drives::fixed_drives().iter().any(|d| {
        d.root.eq_ignore_ascii_case(&drive_prefix) && d.filesystem.eq_ignore_ascii_case("NTFS")
    });
    if !is_ntfs {
        return Err(format!("{lex} is not on a fixed NTFS volume"));
    }
    let ext_root = PathBuf::from(format!(r"\\?\{lex}"));
    let root_meta =
        fs::symlink_metadata(&ext_root).map_err(|_| format!("path does not exist: {lex}"))?;
    if is_link_or_cloud(&root_meta) {
        return Err(format!(
            "{lex} is a link, junction, or online-only cloud placeholder"
        ));
    }

    let mut total_files_scanned = 0usize;
    let mut truncated = false;
    let mut total_allocated_bytes = 0u64;
    let mut already_compressed_bytes = 0u64;
    let mut incompressible_bytes = 0u64;
    let mut candidate_bytes = 0u64;
    let mut candidates: Vec<(u64, i64, PathBuf)> = Vec::new();

    let mut consider_file = |p: PathBuf, meta: &fs::Metadata| {
        let logical = meta.len();
        let alloc = measure_path_allocated(&p);
        total_allocated_bytes = total_allocated_bytes.saturating_add(alloc);
        if alloc < 8192 {
            incompressible_bytes = incompressible_bytes.saturating_add(alloc);
            return;
        }
        let attrs = meta.file_attributes();
        let already =
            (attrs & FILE_ATTRIBUTE_COMPRESSED) != 0 || (logical > 8192 && alloc + 4096 < logical);
        if already {
            already_compressed_bytes = already_compressed_bytes.saturating_add(alloc);
            return;
        }
        if is_incompressible_ext(&p) {
            incompressible_bytes = incompressible_bytes.saturating_add(alloc);
            return;
        }
        candidate_bytes = candidate_bytes.saturating_add(alloc);
        let mod_ts = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        candidates.push((alloc, mod_ts, p));
    };

    if root_meta.is_file() {
        total_files_scanned += 1;
        consider_file(ext_root, &root_meta);
    } else if root_meta.is_dir() {
        let mut stack = vec![ext_root];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                if total_files_scanned >= MAX_WALK_FILES {
                    truncated = true;
                    break;
                }
                let ep = entry.path();
                let Ok(em) = fs::symlink_metadata(&ep) else {
                    continue;
                };
                if is_link_or_cloud(&em) {
                    continue;
                }
                if em.is_dir() {
                    stack.push(ep);
                } else if em.is_file() {
                    total_files_scanned += 1;
                    consider_file(ep, &em);
                }
            }
            if truncated {
                break;
            }
        }
    }

    candidates.sort_unstable_by_key(|(sz, _, _)| std::cmp::Reverse(*sz));
    let mut sampled_files = 0usize;
    let mut sampled_alloc = 0u64;
    let mut sampled_compressed_est = 0f64;
    let mut newest_candidate_ts = 0i64;
    for (alloc, mod_ts, p) in candidates.into_iter().take(MAX_SAMPLE_FILES) {
        if let Some(ratio) = sample_file_ratio(&p) {
            sampled_files += 1;
            sampled_alloc = sampled_alloc.saturating_add(alloc);
            sampled_compressed_est += (alloc as f64) * ratio;
            if mod_ts > newest_candidate_ts {
                newest_candidate_ts = mod_ts;
            }
        }
    }

    let (estimated_savings_bytes, estimated_savings_pct) =
        if sampled_alloc > 0 && candidate_bytes > 0 {
            let weighted_ratio = (sampled_compressed_est / sampled_alloc as f64).clamp(0.15, 1.0);
            let save_frac = (1.0 - weighted_ratio).clamp(0.0, 0.85);
            let saved = ((candidate_bytes as f64) * save_frac) as u64;
            let pct = if total_allocated_bytes > 0 {
                ((saved as f64 / total_allocated_bytes as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };
            (saved, pct)
        } else {
            (0, 0.0)
        };

    let now = now_unix();
    let age_days = if newest_candidate_ts > 0 {
        (now - newest_candidate_ts).max(0) / 86_400
    } else {
        30
    };
    let recommended_algorithm = if estimated_savings_pct < 12.0 || estimated_savings_bytes < 4096 {
        "None"
    } else if age_days >= 14 {
        "LZX"
    } else {
        "XPRESS16K"
    };

    let notes = match recommended_algorithm {
        "LZX" => "Strong transparent compression candidate; files are mostly static so LZX gives maximum space savings with zero app changes.".into(),
        "XPRESS16K" => "Good compression candidate with recent writes; XPRESS16K (or LZX for archive storage) balances CPU overhead and savings.".into(),
        _ => "Files are already compressed, too small, or largely incompressible media/archives; compressing would save little space.".into(),
    };

    Ok(CompactEstimate {
        path: lex,
        total_files_scanned,
        truncated,
        total_allocated_bytes,
        already_compressed_bytes,
        incompressible_bytes,
        candidate_bytes,
        sampled_files,
        estimated_savings_bytes,
        estimated_savings_pct,
        recommended_algorithm,
        notes,
    })
}

fn escape_ps_single_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '\r' | '\n' | '\0' => {}
            // Windows PowerShell 5.1 treats ASCII `'` and Unicode curly single quotes
            // (U+2018, U+2019, U+201A, U+201B) as single-quoted string delimiters.
            '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' => {
                out.push(ch);
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

fn sanitize_diskpart_path(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !matches!(c, '"' | '\r' | '\n' | '\0'))
        .collect()
}

fn match_wsl_distro(path: &str, wsl: &[(String, String)]) -> Option<String> {
    let lower_path = path.trim_end_matches('\\').to_lowercase();
    wsl.iter()
        .find(|(base, _)| {
            let b = base.trim_end_matches('\\').to_lowercase();
            !b.is_empty()
                && (lower_path == b
                    || lower_path
                        .strip_prefix(&b)
                        .is_some_and(|rest| rest.starts_with('\\')))
        })
        .map(|(_, name)| name.clone())
}

/// Inspects WSL2, Docker Desktop, and Hyper-V `.vhdx` virtual disks in `tree`
/// and produces safe compaction commands.
pub fn inspect_vhdx_bloat(tree: &Tree, min_bytes: u64) -> VhdxReport {
    let wsl = rules::wsl_distros();
    let mut items = Vec::new();
    for i in 1..tree.nodes.len() as u32 {
        let n = tree.get(i);
        if n.is_dir()
            || n.alloc < min_bytes
            || n.flags & (FLAG_CLOUD | FLAG_LINK | FLAG_DELETED) != 0
        {
            continue;
        }
        let lower_name = n.name.to_ascii_lowercase();
        if !lower_name.ends_with(".vhdx") {
            continue;
        }
        let path = tree.path(i);
        let lower_path = path.to_lowercase();
        let distro = match_wsl_distro(&path, &wsl);
        let kind =
            if lower_path.contains(r"\docker\wsl\") || lower_path.contains("docker_data.vhdx") {
                "docker_wsl"
            } else if distro.is_some() || lower_name == "ext4.vhdx" {
                "wsl2"
            } else {
                "hyperv_or_vm"
            };
        let escaped_ps = escape_ps_single_quoted(&path);
        let compact_powershell = if kind == "hyperv_or_vm" {
            format!("Optimize-VHD -Path '{escaped_ps}' -Mode Full")
        } else {
            format!("wsl --shutdown; Optimize-VHD -Path '{escaped_ps}' -Mode Full")
        };
        let escaped_dp = sanitize_diskpart_path(&path);
        let compact_diskpart = format!(
            "diskpart> select vdisk file=\"{escaped_dp}\" | attach vdisk readonly | compact vdisk | detach vdisk"
        );
        items.push(VhdxItem {
            path,
            distro,
            kind,
            allocated_bytes: n.alloc,
            logical_bytes: n.size,
            compact_powershell,
            compact_diskpart,
        });
    }
    items.sort_by_key(|v| std::cmp::Reverse(v.allocated_bytes));
    let total_allocated_bytes = items.iter().map(|v| v.allocated_bytes).sum();
    VhdxReport {
        total_allocated_bytes,
        items,
    }
}

fn classify_growth_category(path: &str) -> &'static str {
    let l = path.to_ascii_lowercase();
    if l.contains(r"\logs") || l.contains(r"\log\") || l.ends_with(".log") {
        "logs"
    } else if l.contains("crashdump") || l.contains("minidump") || l.contains(r"\wer\") {
        "crash_dumps"
    } else if l.contains("docker") || l.contains("wsl") || l.ends_with(".vhdx") {
        "docker_wsl"
    } else if l.contains("cache") || l.contains(r"\temp") {
        "caches"
    } else if l.contains(r"\downloads") {
        "downloads"
    } else {
        "general"
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_growth_anomalies(
    norm: String,
    snapshot_count: usize,
    oldest_tree: &Tree,
    oldest_ts: i64,
    prev_tree: &Tree,
    prev_ts: i64,
    newest_tree: &Tree,
    newest_ts: i64,
    min_delta_bytes: u64,
    limit: usize,
    drive_free_bytes: Option<u64>,
) -> GrowthAnomalyReport {
    const MIN_EXTRAPOLATION_SPAN_DAYS: f64 = 1.0 / 24.0; // 1 hour minimum span
    let span_secs = (newest_ts - oldest_ts).max(60) as f64;
    let span_days = span_secs / 86_400.0;
    let recent_secs = (newest_ts - prev_ts).max(60) as f64;
    let recent_days = recent_secs / 86_400.0;

    let full_diff = diff::diff_trees(
        &norm,
        oldest_tree,
        oldest_ts,
        newest_tree,
        newest_ts,
        min_delta_bytes,
        limit.clamp(1, 200),
    );
    let recent_diff = diff::diff_trees(
        &norm,
        prev_tree,
        prev_ts,
        newest_tree,
        newest_ts,
        min_delta_bytes / 2,
        200,
    );
    let recent_map: HashMap<String, i64> = recent_diff
        .grown
        .into_iter()
        .map(|e| (e.path.to_lowercase(), e.delta_bytes))
        .collect();

    let net_delta_bytes = full_diff.net_bytes;
    let bytes_per_day = net_delta_bytes as f64 / span_days;
    let bytes_per_week = bytes_per_day * 7.0;

    let estimated_days_until_full = if span_days >= MIN_EXTRAPOLATION_SPAN_DAYS {
        match (drive_free_bytes, bytes_per_day) {
            (Some(free), rate) if rate > (1.0 * MB as f64) => {
                Some(((free as f64 / rate) * 10.0).round() / 10.0)
            }
            _ => None,
        }
    } else {
        None
    };

    let anomalies: Vec<GrowthAnomaly> = full_diff
        .grown
        .into_iter()
        .map(|e| {
            let overall_rate = e.delta_bytes as f64 / span_days;
            let recent_delta = recent_map.get(&e.path.to_lowercase()).copied().unwrap_or(0);
            let recent_rate = recent_delta as f64 / recent_days;
            let severity = if (recent_days >= MIN_EXTRAPOLATION_SPAN_DAYS
                && recent_rate >= (500 * MB) as f64
                && recent_delta >= (25 * MB) as i64)
                || recent_delta >= (500 * MB) as i64
                || (snapshot_count >= 3
                    && recent_days >= MIN_EXTRAPOLATION_SPAN_DAYS
                    && recent_rate > overall_rate * 2.0
                    && recent_delta > (50 * MB) as i64)
            {
                "spike"
            } else if snapshot_count >= 3
                && span_days >= MIN_EXTRAPOLATION_SPAN_DAYS
                && recent_delta > 0
                && overall_rate >= (50 * MB) as f64
            {
                "steady_leak"
            } else {
                "normal"
            };
            GrowthAnomaly {
                category_hint: classify_growth_category(&e.path),
                path: e.path,
                before_bytes: e.before_bytes,
                after_bytes: e.after_bytes,
                total_delta_bytes: e.delta_bytes,
                bytes_per_day: overall_rate.round(),
                recent_bytes_per_day: recent_rate.round(),
                severity,
            }
        })
        .collect();

    GrowthAnomalyReport {
        root: norm,
        snapshot_count,
        oldest_saved_at: oldest_ts,
        newest_saved_at: newest_ts,
        span_days: (span_days * 100.0).round() / 100.0,
        net_delta_bytes,
        bytes_per_day: bytes_per_day.round(),
        bytes_per_week: bytes_per_week.round(),
        drive_free_bytes,
        estimated_days_until_full,
        anomalies,
    }
}

/// Analyzes rolling scan snapshots for `root` to compute growth velocity,
/// estimated free-space runway, and anomalous/runaway growing folders.
pub fn detect_growth_anomalies(
    root: &str,
    min_delta_bytes: u64,
    limit: usize,
) -> Result<GrowthAnomalyReport, String> {
    let norm = crate::scan::normalize_root(root);
    let snaps = cache::list_snapshots(Some(&norm));
    if snaps.len() < 2 {
        return Err(format!(
            "need at least 2 saved snapshots for {norm} to analyze growth anomalies (found {})",
            snaps.len()
        ));
    }
    // `list_snapshots` is sorted newest-first.
    let newest_meta = &snaps[0];
    let prev_meta = &snaps[1];
    let oldest_meta = &snaps[snaps.len() - 1];

    let (newest, newest_ts) =
        cache::load_snapshot(&newest_meta.id).ok_or("failed to load newest snapshot")?;
    let (oldest, oldest_ts) =
        cache::load_snapshot(&oldest_meta.id).ok_or("failed to load oldest snapshot")?;
    let prev_loaded = if prev_meta.id == oldest_meta.id {
        None
    } else {
        Some(cache::load_snapshot(&prev_meta.id).ok_or("failed to load previous snapshot")?)
    };
    let (prev_tree, prev_ts) = match &prev_loaded {
        Some((s, ts)) => (&s.tree, *ts),
        None => (&oldest.tree, oldest_ts),
    };

    let drive_prefix = if norm.len() >= 3 && norm.as_bytes()[1] == b':' {
        Some(format!("{}\\", &norm[..2]))
    } else {
        None
    };
    let drive_free_bytes = drive_prefix.and_then(|dp| {
        drives::all_drives()
            .into_iter()
            .find(|d| !d.unavailable && d.root.eq_ignore_ascii_case(&dp))
            .map(|d| d.free)
    });

    Ok(compute_growth_anomalies(
        norm,
        snaps.len(),
        &oldest.tree,
        oldest_ts,
        prev_tree,
        prev_ts,
        &newest.tree,
        newest_ts,
        min_delta_bytes,
        limit,
        drive_free_bytes,
    ))
}

/// Builds a single-call composite storage health report combining drives,
/// suggestions, file breakdown, orphans, VHDX bloat, growth runway, plans, and policy.
pub fn disk_health_report(
    tree: Option<&Tree>,
    root: Option<&str>,
    apps: &[App],
    policy: &Policy,
) -> DiskHealthReport {
    let now = now_unix();
    let drives_list: Vec<DriveHealth> = drives::all_drives()
        .into_iter()
        .map(|d: Drive| {
            let free_pct = if d.total > 0 {
                ((d.free as f64 / d.total as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };
            let low_space_warning =
                !d.unavailable && d.total > 0 && (free_pct < 15.0 || d.free < 30 * 1024 * MB);
            DriveHealth {
                root: d.root,
                label: d.label,
                fs: d.filesystem,
                kind: d.kind,
                remote_path: d.remote_path,
                supports_recycle_bin: d.supports_recycle_bin,
                unavailable: d.unavailable,
                total_bytes: d.total,
                free_bytes: d.free,
                free_pct,
                low_space_warning,
            }
        })
        .collect();

    let (bin, _) = crate::actions::recycle_bin_size();
    let ignored = cache::load_ignored();
    let mut suggs = rules::suggest(tree, apps, bin, &Env::from_process());
    suggs.retain(|s| !ignored.contains(&s.id) && !policy.blocks_suggestion(s, tree, apps));

    let safe_reclaimable_bytes: u64 = suggs
        .iter()
        .filter(|s| s.risk == Risk::Safe)
        .map(|s| s.bytes)
        .sum();
    let review_reclaimable_bytes: u64 = suggs
        .iter()
        .filter(|s| s.risk == Risk::Review)
        .map(|s| s.bytes)
        .sum();
    let top_safe_suggestions: Vec<Suggestion> = suggs
        .into_iter()
        .filter(|s| s.risk == Risk::Safe)
        .take(5)
        .collect();

    let bd = tree.map(|t| breakdown::compute(t, now));
    let orphans = forensics::find_orphaned_appdata(tree, apps, policy, 25 * MB, 20);
    let orphan_count = orphans.candidates.len();
    let orphan_total_bytes = orphans.total_bytes;
    let top_orphans: Vec<OrphanCandidate> = orphans.candidates.into_iter().take(5).collect();

    let vhdx = tree.map(|t| inspect_vhdx_bloat(t, 256 * MB));
    let vhdx_count = vhdx.as_ref().map(|v| v.items.len()).unwrap_or(0);
    let vhdx_total_bytes = vhdx.as_ref().map(|v| v.total_allocated_bytes).unwrap_or(0);

    let growth = root.and_then(|r| detect_growth_anomalies(r, 10 * MB, 10).ok());
    let pending_plans_count = plans::list_plans()
        .into_iter()
        .filter(|p| p.status == PlanStatus::Pending)
        .count();

    DiskHealthReport {
        generated_at: now,
        drives: drives_list,
        scan_root: root.map(|r| r.to_string()),
        safe_reclaimable_bytes,
        review_reclaimable_bytes,
        top_safe_suggestions,
        breakdown: bd,
        orphan_count,
        orphan_total_bytes,
        top_orphans,
        vhdx_count,
        vhdx_total_bytes,
        growth,
        pending_plans_count,
        policy: policy.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::{Node, FLAG_DIR, NO_PARENT};

    #[test]
    fn buffer_ratio_distinguishes_compressible_text_from_high_entropy() {
        let text = "INFO 2026-12-12 disk-sift worker completed scan cleanly\n".repeat(400);
        let text_ratio = estimate_buffer_compressed_ratio(text.as_bytes());
        assert!(
            text_ratio < 0.45,
            "expected high compressibility, got {text_ratio}"
        );

        // Pseudo-random incompressible bytes (LCG).
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut rand_buf = vec![0u8; 32 * 1024];
        for b in &mut rand_buf {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (x >> 33) as u8;
        }
        let rand_ratio = estimate_buffer_compressed_ratio(&rand_buf);
        assert!(
            rand_ratio >= 0.90,
            "expected incompressible ratio, got {rand_ratio}"
        );
    }

    #[test]
    fn estimate_compact_savings_works_on_real_temp_folder() {
        let base = std::env::temp_dir().join(format!("sift-opt-est-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let payload = "compressible log line repeated many times for NTFS LZX test\n".repeat(4096);
        fs::write(base.join("app.log"), payload.as_bytes()).unwrap();

        let est = estimate_compact_savings(base.to_str().unwrap()).unwrap();
        let _ = fs::remove_dir_all(&base);
        assert_eq!(est.total_files_scanned, 1);
        assert!(est.estimated_savings_bytes > 0);
        assert!(est.estimated_savings_pct > 25.0);
        assert_ne!(est.recommended_algorithm, "None");
    }

    #[test]
    fn inspect_vhdx_bloat_reports_virtual_disks_and_commands() {
        let tree = Tree {
            nodes: vec![
                Node {
                    name: r"C:\".into(),
                    parent: NO_PARENT,
                    first_child: 1,
                    child_count: 1,
                    size: 5 * 1024 * MB,
                    alloc: 5 * 1024 * MB,
                    files: 1,
                    modified: 0,
                    accessed: 0,
                    flags: FLAG_DIR,
                },
                Node {
                    name: "ext4.vhdx".into(),
                    parent: 0,
                    first_child: 0,
                    child_count: 0,
                    size: 5 * 1024 * MB,
                    alloc: 5 * 1024 * MB,
                    files: 0,
                    modified: 0,
                    accessed: 0,
                    flags: 0,
                },
            ],
        };
        let rep = inspect_vhdx_bloat(&tree, 256 * MB);
        assert_eq!(rep.items.len(), 1);
        assert_eq!(rep.items[0].kind, "wsl2");
        assert!(rep.items[0].compact_powershell.contains("Optimize-VHD"));
        assert!(rep.items[0].compact_diskpart.contains("compact vdisk"));
    }

    #[test]
    fn vhdx_escaping_blocks_powershell_unicode_quote_breakout_and_enforces_wsl_boundary() {
        let evil = "C:\\VMs\\foo\u{2019};calc;\u{2018}bar'baz\r\n.vhdx";
        let escaped = escape_ps_single_quoted(evil);
        assert!(!escaped.contains('\r') && !escaped.contains('\n'));
        assert!(escaped.contains("\u{2019}\u{2019}"));
        assert!(escaped.contains("\u{2018}\u{2018}"));
        assert!(escaped.contains("''"));

        // Verify Windows PowerShell 5.1 AST parses the resulting command as exactly 1 statement.
        let cmd = format!("Optimize-VHD -Path '{escaped}' -Mode Full");
        let ps_check = r#"
$src = $env:SIFT_TEST_CMD
$tokens = $null; $errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$tokens, [ref]$errs)
if ($errs.Count -ne 0) { exit 2 }
if ($ast.EndBlock.Statements.Count -ne 1) { exit 3 }
exit 0
"#;
        let status = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", ps_check])
            .env("SIFT_TEST_CMD", &cmd)
            .status()
            .unwrap();
        assert!(
            status.success(),
            "PowerShell AST check failed (code {:?}) for: {cmd}",
            status.code()
        );

        // WSL BasePath boundary: `C:\wsl\ubuntu` must not match `C:\wsl\ubuntu-old\ext4.vhdx`.
        let wsl = vec![(r"C:\wsl\ubuntu".to_string(), "Ubuntu".to_string())];
        assert_eq!(
            match_wsl_distro(r"C:\wsl\ubuntu\ext4.vhdx", &wsl).as_deref(),
            Some("Ubuntu")
        );
        assert_eq!(match_wsl_distro(r"C:\wsl\ubuntu-old\ext4.vhdx", &wsl), None);
    }

    #[test]
    fn growth_anomalies_guards_short_span_and_classifies_spikes_and_leaks() {
        let make_tree = |logs_alloc: u64, cache_alloc: u64| Tree {
            nodes: vec![
                Node {
                    name: r"C:\".into(),
                    parent: NO_PARENT,
                    first_child: 1,
                    child_count: 2,
                    size: logs_alloc + cache_alloc,
                    alloc: logs_alloc + cache_alloc,
                    files: 2,
                    modified: 0,
                    accessed: 0,
                    flags: FLAG_DIR,
                },
                Node {
                    name: "Logs".into(),
                    parent: 0,
                    first_child: 0,
                    child_count: 0,
                    size: logs_alloc,
                    alloc: logs_alloc,
                    files: 1,
                    modified: 0,
                    accessed: 0,
                    flags: FLAG_DIR,
                },
                Node {
                    name: "Cache".into(),
                    parent: 0,
                    first_child: 0,
                    child_count: 0,
                    size: cache_alloc,
                    alloc: cache_alloc,
                    files: 1,
                    modified: 0,
                    accessed: 0,
                    flags: FLAG_DIR,
                },
            ],
        };

        // 1. Short 2-minute span with small 30 MB bump must NOT extrapolate runway or false spike.
        let t0 = make_tree(100 * MB, 100 * MB);
        let t1 = make_tree(130 * MB, 100 * MB);
        let short_rep = compute_growth_anomalies(
            r"C:\".into(),
            2,
            &t0,
            1_700_000_000,
            &t0,
            1_700_000_000,
            &t1,
            1_700_000_120,
            10 * MB,
            20,
            Some(50 * 1024 * MB),
        );
        assert!(short_rep.estimated_days_until_full.is_none());
        assert_eq!(short_rep.anomalies[0].severity, "normal");

        // 2. Multi-day 3-snapshot history: Logs steady leak (100 MB/day), Cache sudden 800 MB spike.
        let d0 = make_tree(100 * MB, 100 * MB);
        let d5 = make_tree(600 * MB, 120 * MB);
        let d6 = make_tree(700 * MB, 920 * MB);
        let rep = compute_growth_anomalies(
            r"C:\".into(),
            3,
            &d0,
            1_700_000_000,
            &d5,
            1_700_000_000 + 5 * 86_400,
            &d6,
            1_700_000_000 + 6 * 86_400,
            10 * MB,
            20,
            Some(10 * 1024 * MB),
        );
        assert!(rep.estimated_days_until_full.is_some());
        let cache = rep
            .anomalies
            .iter()
            .find(|a| a.path.ends_with("Cache"))
            .unwrap();
        let logs = rep
            .anomalies
            .iter()
            .find(|a| a.path.ends_with("Logs"))
            .unwrap();
        assert_eq!(cache.severity, "spike");
        assert_eq!(logs.severity, "steady_leak");
    }
}
