# Building Disk Sift

Use Windows 10 or 11 x64, current stable Rust with the MSVC toolchain, the Visual Studio C++ build tools, the Windows SDK and WebView2. The desktop app needs Rust 1.92 or newer, the core and the CLI 1.88. CI checks both.

## Build and run

```powershell
cargo build --release --locked
.\target\release\disk-sift.exe
.\target\release\disk-sift-cli.exe --help
```

Keep both executables in the same folder. Use `cargo run -p disk-sift` for a debug build. The workspace links the MSVC runtime statically. A plain Cargo build stages and embeds the frontend without a Node.js toolchain.

For repeated optimized builds, use `cargo build --profile fast` and run the programs from `target\fast\`. It rebuilds in seconds where the release build takes minutes, because it skips the slow final optimization. Release downloads and speed measurements use the release profile.

The UI lives in `ui/`. The shared icon, styles, fonts, sprite and landscape come from `docs/`. When adding a desktop asset, include it in `app/build.rs`. The build checks `app/gen/desktop/` for unexpected files. That directory is generated locally and stays out of Git.

## Test the change

```powershell
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --workspace --locked
```

`cargo bench -p sift-core` times a folder walk, reading an NTFS file table and sorting names, all on made-up data. Run it before and after a scanner change. Criterion prints the difference.

The CLI integration tests run against their own source folder. Core tests create temporary fixtures. One test reads the installed apps of the PC, so it only runs with `cargo test --workspace --locked -- --include-ignored`, as CI does. For UI checks, use a small sample folder and verify a fresh scan, saved results, search, stopping a scan and the cleanup confirmation. Cancel any action that would remove data. Check both themes at the minimum window size and at 200% display scale.

## Stable layouts

At the same window size and text scale, switch between all seven views. Check every dropdown value, short and long scan dates, selection counts and copy feedback. Measure control coordinates, widths and heights before and after each change. The next action should stay under the pointer. Test at 760 × 520, 1200 × 800 and 1320 × 860 with regular and enlarged text.

On the website, compare every map tile, access level, cleanup page and command example. Keep the same space for the longest state at each width. Check the next heading as well as the active panel. All text needs to remain available at 320 px and when zoomed.

## App icon and artwork

Use the [RFS brand kit](https://github.com/Real-Fruit-Snacks/rfs-brand) v3.3.2 in a sibling `rfs-brand` checkout. The generators use Python 3.11 or newer and the rendering dependencies listed in the kit.

```powershell
python ..\rfs-brand\tools\make-app-icon.py --svg docs\icon.svg --out docs --favicon-pngs --desktop-ico app\icons\icon.ico
python tools\cover.py
python ..\rfs-brand\tools\make-cover.py docs\assets\cover.toml
python ..\rfs-brand\tools\verify-brand.py --repo .
```

The product drawing lives in `docs/icon.svg`. The public site and both covers reuse `docs/assets/lift.svg`. The cover helper combines it with both landscapes. Ship both README SVGs, both still PNGs for reduced motion and the dark social preview. The site and the desktop app share the Stillwater and Alpine Day images. Check the five geese on the README covers and social card separately, including at 400 px wide.

## Release checks

Keep the workspace, lockfile, Tauri configuration, page and README download links on the same version. The release workflow builds a portable ZIP and `SHA256SUMS.txt`. It leaves publication to the repository owner. `tools/third-party-licences.ps1` adds `THIRD-PARTY-LICENSES.txt` to the ZIP and stops the build when a new dependency has a licence that `about.toml` doesn’t accept.

A build from a tag also gets a signed attestation of the commit and workflow it came from. Publish the ZIP from that run unchanged, and check it with `gh attestation verify <file> --repo Real-Fruit-Snacks/disk-sift`.

Test the extracted archive on Windows. Compare `Get-FileHash` against the checksum and verify both programs show the expected version and icon. To generate local WinGet manifests for a published archive, supply the version and ZIP hash to `tools/make-winget.py`. The generated manifests stay outside the source tree.

## Review requirements

- Keep disk-changing actions behind the checks in `crates/sift-core/src/actions.rs`.
- Validate staged changes against the active policy and scan rules at review and execution. The MCP client cannot approve a cleanup.
- Confirm destructive actions in a native `<dialog>` with Cancel focused by default.
- Escape names and paths when rendering them. Prefer `textContent` to HTML interpolation.
