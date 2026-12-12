# Development

## Requirements

- Windows 10 or 11, x64
- Rust 1.85 or newer with the MSVC toolchain
- WebView2 runtime (ships with Windows 11)
- Python 3.11+ with Pillow and `resvg_py` only for regenerating icons

No Node.js or frontend build step: `ui/` is served as-is and embedded into the exe at compile time.

## Build and run

```powershell
cargo build --release                 # disk-sift.exe and disk-sift-cli.exe
.\target\release\disk-sift.exe
.\target\release\disk-sift-cli.exe suggest C:
```

`cargo run -p disk-sift` gives a debug build with a console window for logs. Dependencies are optimized even in debug (`[profile.dev.package."*"]`), so debug scans stay usable. Release builds link the MSVC CRT statically via `.cargo/config.toml`.

## Tests and checks

```powershell
cargo fmt --all --check
cargo clippy --workspace --all-targets --release -- -D warnings
cargo test --workspace --release
```

Tests build throwaway folder trees under `%TEMP%` and read the real registry; they never modify anything outside `%TEMP%`.

## Icons and brand assets

```powershell
python tools\make-icon.py
```

`tools/make-icon.py` regenerates the disk-sift logo across `ui/assets/mark.svg`, `docs/assets/icon.svg`, `docs/favicon.ico`, `docs/apple-touch-icon.png`, `docs/assets/icon-{192,512}.png`, and `app/icons/*`. `tools/make-winget.py` generates Winget 1.6 manifests from a published release version and SHA-256 hash.

With `rfs-brand` cloned next to this repository:

```powershell
python ..\rfs-brand\tools\verify-brand.py --repo .
python ..\rfs-brand\tools\make-cover.py docs\assets\cover.toml
```

Brand stylesheets and fonts in `ui/assets/` and `docs/assets/` (`rfs.css`, `rfs-components.css`, `rfs-icons.svg`, `fonts/`) are vendored verbatim from `rfs-brand`.

## Safety invariants

- Disk-changing code lives only in `crates/sift-core/src/actions.rs`, and every entry point calls `protected_reason` first.
- `disk-sift-cli mcp` exposes zero destructive tools (`destructiveHint: false` on every tool). Staged cleanup plans validate every item against `protected_reason`, user `Policy`, active cache rules, and Git dirty-tree safety at both staging time (`plans.rs`) and execution time (`app/src/main.rs`).
- Every destructive UI action and staged cleanup plan confirms through `<dialog class="rfs-dialog is-destructive">` with `autofocus` on Cancel (no native `alert`, `confirm`, or `prompt`).
- Strings from disk, the registry, or staged plans reach the DOM only through `esc()` or `textContent`.
