//! Extracts installed-app icons as 32x32 PNG data URLs.
//!
//! Uses `PrivateExtractIconsW` so `.exe`, `.dll` (with index or negative
//! resource ID) and `.ico` files all go through one path, then renders into a
//! 32-bpp top-down DIB and encodes to PNG in memory.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr;

use base64::Engine;
use sift_core::apps::App;
use windows_sys::Win32::Graphics::Gdi::{
    CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GdiFlush, SelectObject,
    BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC,
};
use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DestroyIcon, DrawIconEx, PrivateExtractIconsW, DI_MASK, DI_NORMAL, HICON,
};

const ICON_PX: i32 = 32;
const MAX_PNG_BYTES: u64 = 256 * 1024;
const MAX_PNG_DIM: u32 = 1024;
const DRIVE_FIXED: u32 = 3;
const ATTR_OFFLINE: u32 = 0x0000_1000;
const ATTR_RECALL_ON_OPEN: u32 = 0x0004_0000;
const ATTR_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
const CLOUD_ATTRS: u32 = ATTR_OFFLINE | ATTR_RECALL_ON_OPEN | ATTR_RECALL_ON_DATA_ACCESS;

const HELPER_EXE: &[&str] = &[
    "unins", "uninst", "update", "setup", "install", "crash", "helper", "elevat", "notif",
    "report", "service",
];

#[link(name = "kernel32")]
extern "system" {
    fn ExpandEnvironmentStringsW(src: *const u16, dst: *mut u16, size: u32) -> u32;
}

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn expand_env(raw: &str) -> String {
    if !raw.contains('%') {
        return raw.to_string();
    }
    let src = wide(raw);
    // SAFETY: `src` is NUL-terminated, and with no buffer the call only returns the size it needs.
    let need = unsafe { ExpandEnvironmentStringsW(src.as_ptr(), ptr::null_mut(), 0) };
    if need == 0 || need > 4096 {
        return raw.to_string();
    }
    let mut dst = vec![0u16; need as usize];
    // SAFETY: `src` is NUL-terminated and `dst` holds `need` units.
    let written = unsafe { ExpandEnvironmentStringsW(src.as_ptr(), dst.as_mut_ptr(), need) };
    if written == 0 || written > need {
        return raw.to_string();
    }
    let end = dst.iter().position(|&c| c == 0).unwrap_or(dst.len());
    String::from_utf16_lossy(&dst[..end])
}

struct IconGuard(HICON);
impl Drop for IconGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the guard owns this icon and destroys it once.
            unsafe { DestroyIcon(self.0) };
        }
    }
}

struct DcGuard(HDC);
impl Drop for DcGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the guard owns this device context and deletes it once.
            unsafe { DeleteDC(self.0) };
        }
    }
}

struct Dib {
    bmp: HBITMAP,
    bits: *mut u8,
    len: usize,
}

impl Dib {
    fn new(size: i32) -> Option<Self> {
        // SAFETY: a plain C struct of numbers and pointers, for which all zeroes is a valid value.
        let mut bmi: BITMAPINFO = unsafe { std::mem::zeroed() };
        bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = size;
        bmi.bmiHeader.biHeight = -size; // top-down
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        let mut bits: *mut std::ffi::c_void = ptr::null_mut();
        // SAFETY: `bmi` is filled in above, and `bits` is live for Windows to write the pixel
        // address to.
        let bmp = unsafe {
            CreateDIBSection(
                ptr::null_mut(),
                &bmi,
                DIB_RGB_COLORS,
                &mut bits,
                ptr::null_mut(),
                0,
            )
        };
        if bmp.is_null() || bits.is_null() {
            return None;
        }
        let len = (size as usize) * (size as usize) * 4;
        // SAFETY: a 32-bit bitmap of `size` by `size` pixels has exactly `len` bytes at `bits`.
        unsafe { ptr::write_bytes(bits as *mut u8, 0, len) };
        Some(Self {
            bmp,
            bits: bits as *mut u8,
            len,
        })
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: `bits` points at `len` bytes that live as long as the bitmap `self` owns. Callers
        // flush GDI before they read them.
        unsafe { std::slice::from_raw_parts(self.bits, self.len) }
    }
}

impl Drop for Dib {
    fn drop(&mut self) {
        if !self.bmp.is_null() {
            // SAFETY: `self` owns the bitmap, and it is no longer selected into a device context.
            unsafe { DeleteObject(self.bmp) };
        }
    }
}

fn draw_icon_rgba(hicon: HICON, size: i32) -> Option<Vec<u8>> {
    // SAFETY: null asks for a device context like the screen's.
    let dc = DcGuard(unsafe { CreateCompatibleDC(ptr::null_mut()) });
    if dc.0.is_null() {
        return None;
    }
    let color = Dib::new(size)?;
    // SAFETY: both handles were just created and checked.
    let prev = unsafe { SelectObject(dc.0, color.bmp) };
    // SAFETY: the device context and the caller's icon are live, and no brush is used.
    let ok = unsafe { DrawIconEx(dc.0, 0, 0, hicon, size, size, 0, ptr::null_mut(), DI_NORMAL) };
    // SAFETY: puts back the bitmap that was selected before, so `color` can be read and freed.
    unsafe {
        GdiFlush();
        SelectObject(dc.0, prev);
    }
    if ok == 0 {
        return None;
    }

    let bgra = color.bytes();
    let has_alpha = bgra.chunks_exact(4).any(|p| p[3] != 0);
    let mut rgba = vec![0u8; bgra.len()];

    if has_alpha {
        // DrawIconEx blended a 32-bit alpha icon onto transparent black, so
        // channels are premultiplied. Undo premultiplication for PNG.
        for (src, dst) in bgra.chunks_exact(4).zip(rgba.chunks_exact_mut(4)) {
            let a = src[3] as u32;
            if a == 0 {
                continue;
            }
            if a == 255 {
                dst[0] = src[2];
                dst[1] = src[1];
                dst[2] = src[0];
                dst[3] = 255;
            } else {
                dst[0] = ((src[2] as u32 * 255 + a / 2) / a).min(255) as u8;
                dst[1] = ((src[1] as u32 * 255 + a / 2) / a).min(255) as u8;
                dst[2] = ((src[0] as u32 * 255 + a / 2) / a).min(255) as u8;
                dst[3] = a as u8;
            }
        }
    } else {
        // Legacy RGB + 1-bit mask icon: draw the mask (0 = opaque, 255 = transparent).
        let mask = Dib::new(size)?;
        // SAFETY: `mask` owns `len` writable bytes at `bits`.
        unsafe { ptr::write_bytes(mask.bits, 0xFF, mask.len) };
        // SAFETY: both handles were created and checked above.
        let prev = unsafe { SelectObject(dc.0, mask.bmp) };
        // SAFETY: as for the colour bitmap above.
        let mok = unsafe { DrawIconEx(dc.0, 0, 0, hicon, size, size, 0, ptr::null_mut(), DI_MASK) };
        // SAFETY: puts back the bitmap that was selected before, so `mask` can be read and freed.
        unsafe {
            GdiFlush();
            SelectObject(dc.0, prev);
        }
        if mok == 0 {
            return None;
        }
        for ((src, m), dst) in bgra
            .chunks_exact(4)
            .zip(mask.bytes().chunks_exact(4))
            .zip(rgba.chunks_exact_mut(4))
        {
            if m[0] == 0 && m[1] == 0 && m[2] == 0 {
                dst[0] = src[2];
                dst[1] = src[1];
                dst[2] = src[0];
                dst[3] = 255;
            }
        }
    }

    // Reject completely invisible icons so the UI falls back to its package glyph.
    if !rgba.chunks_exact(4).any(|p| p[3] != 0) {
        return None;
    }
    Some(rgba)
}

fn encode_png_data_url(rgba: &[u8], size: u32) -> Option<String> {
    let mut out = Vec::with_capacity(2048);
    {
        let mut enc = png::Encoder::new(&mut out, size, size);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().ok()?;
        writer.write_image_data(rgba).ok()?;
    }
    let b64 = base64::engine::general_purpose::STANDARD.encode(&out);
    Some(format!("data:image/png;base64,{b64}"))
}

fn normalize_fixed_local_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let norm = trimmed.replace('/', "\\");
    let b = norm.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return None;
    }
    let root = format!("{}:\\", (b[0] as char).to_ascii_uppercase());
    let root_w = wide(&root);
    // SAFETY: `root_w` is NUL-terminated.
    if unsafe { GetDriveTypeW(root_w.as_ptr()) } != DRIVE_FIXED {
        return None;
    }
    Some(norm)
}

fn is_local_non_cloud_file(raw: &str) -> bool {
    let Some(norm) = normalize_fixed_local_path(raw) else {
        return false;
    };
    let path = Path::new(&norm);
    let Ok(sym) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if sym.file_type().is_symlink() || sym.file_attributes() & CLOUD_ATTRS != 0 {
        return false;
    }
    sym.is_file()
}

fn valid_png_dimensions(bytes: &[u8]) -> bool {
    if bytes.len() < 24 || !bytes.starts_with(b"\x89PNG\r\n\x1a\n") || &bytes[12..16] != b"IHDR" {
        return false;
    }
    let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    (1..=MAX_PNG_DIM).contains(&w) && (1..=MAX_PNG_DIM).contains(&h)
}

/// Extracts an icon from `.exe`, `.dll`, `.ico`, or `.png` into a PNG data URL.
pub fn extract_from_path(raw_path: &str, index: i32) -> Option<String> {
    let expanded = expand_env(raw_path);
    if !is_local_non_cloud_file(&expanded) {
        return None;
    }
    let path = Path::new(&expanded);
    if path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("png"))
    {
        let meta = std::fs::metadata(path).ok()?;
        if meta.len() == 0 || meta.len() > MAX_PNG_BYTES {
            return None;
        }
        let bytes = std::fs::read(path).ok()?;
        if valid_png_dimensions(&bytes) {
            let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
            return Some(format!("data:image/png;base64,{b64}"));
        }
        return None;
    }

    let w = wide(&expanded);
    let mut hicon: HICON = ptr::null_mut();
    let mut id = 0u32;
    // SAFETY: `w` is NUL-terminated, and `hicon` and `id` have room for the one icon asked for.
    let n = unsafe {
        PrivateExtractIconsW(
            w.as_ptr(),
            index,
            ICON_PX,
            ICON_PX,
            &mut hicon,
            &mut id,
            1,
            0,
        )
    };
    if n == 0 || n == u32::MAX || hicon.is_null() {
        return None;
    }
    let guard = IconGuard(hicon);
    let rgba = draw_icon_rgba(guard.0, ICON_PX)?;
    encode_png_data_url(&rgba, ICON_PX as u32)
}

/// Fallback when `DisplayIcon` is absent: look in the top level of
/// `install_location` for a non-helper `.exe` or `.ico`.
fn fallback_candidate(dir: &str) -> Option<PathBuf> {
    let norm_dir = normalize_fixed_local_path(dir)?;
    let rd = std::fs::read_dir(&norm_dir).ok()?;
    let mut ico: Option<PathBuf> = None;
    let mut helper: Option<PathBuf> = None;
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.to_str().is_some_and(is_local_non_cloud_file) {
            continue;
        }
        let Some(ext) = p.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if ext.eq_ignore_ascii_case("exe") {
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !HELPER_EXE.iter().any(|h| name.contains(h)) {
                return Some(p);
            }
            if helper.is_none() {
                helper = Some(p);
            }
        } else if ext.eq_ignore_ascii_case("ico") && ico.is_none() {
            ico = Some(p);
        }
    }
    ico.or(helper)
}

/// Resolves the best `(path, index)` to extract for `app`.
pub fn resolve_source(app: &App) -> Option<(String, i32)> {
    if let Some(p) = &app.icon {
        let expanded = expand_env(p);
        if is_local_non_cloud_file(&expanded) {
            return Some((expanded, app.icon_index));
        }
    }
    if let Some(loc) = &app.install_location {
        if let Some(p) = fallback_candidate(loc) {
            return Some((p.to_string_lossy().into_owned(), 0));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_own_icon_and_system_exe() {
        let own = Path::new(env!("CARGO_MANIFEST_DIR")).join("icons/icon.ico");
        let url = extract_from_path(own.to_str().unwrap(), 0).expect("extract own icon.ico");
        assert!(url.starts_with("data:image/png;base64,"));
        assert!(url.len() > 100);

        let windir = std::env::var("windir").unwrap_or_else(|_| r"C:\Windows".into());
        let notepad = format!(r"{windir}\notepad.exe");
        if Path::new(&notepad).is_file() {
            let url = extract_from_path(&notepad, 0).expect("extract notepad.exe icon");
            assert!(url.starts_with("data:image/png;base64,"));
        }
    }

    #[test]
    fn rejects_unc_and_oversized_png_headers() {
        assert!(!is_local_non_cloud_file(r"\\attacker\share\icon.png"));
        assert!(!is_local_non_cloud_file(r"\/attacker\share\icon.ico"));
        assert!(!is_local_non_cloud_file(r"/\attacker/share/icon.ico"));
        assert!(extract_from_path(r"\\attacker\share\icon.ico", 0).is_none());
        assert!(extract_from_path(r"\/attacker\share\icon.ico", 0).is_none());

        let mut ok_png = Vec::new();
        ok_png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        ok_png.extend_from_slice(&13u32.to_be_bytes());
        ok_png.extend_from_slice(b"IHDR");
        ok_png.extend_from_slice(&64u32.to_be_bytes());
        ok_png.extend_from_slice(&64u32.to_be_bytes());
        assert!(valid_png_dimensions(&ok_png));

        let mut bomb_png = Vec::new();
        bomb_png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        bomb_png.extend_from_slice(&13u32.to_be_bytes());
        bomb_png.extend_from_slice(b"IHDR");
        bomb_png.extend_from_slice(&32768u32.to_be_bytes());
        bomb_png.extend_from_slice(&32768u32.to_be_bytes());
        assert!(!valid_png_dimensions(&bomb_png));
    }
}
