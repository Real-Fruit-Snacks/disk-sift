# Architecture

```text
disk-sift/
  crates/sift-core   scanner, MFT reader, cache, search, breakdown, diff, dupes, apps, usage, rules, actions, mcp
  crates/sift-cli    disk-sift-cli, read-only CLI and stdio MCP server over sift-core
  app/               Tauri 2 shell: commands, events, app icon extraction, Explorer context menu, window chrome
  ui/                static HTML/CSS/JS, Cyclorama Dawn tokens and self-hosted fonts
```

## Scanner

`sift-core/src/scan.rs`, `ntdir.rs`, and `mft.rs`.

- **Standard user (parallel folder walk):** Each folder is listed with `NtQueryDirectoryFile` (`FileFullDirectoryInformation`) into a 64 KiB buffer. One entry carries name, logical size, allocated size, last-write time, attributes and reparse tag, so no file is ever opened or stat'ed. Subfolders are opened with `NtOpenFile` relative to the parent's handle and scanned on a rayon pool (one thread per logical CPU, 8 MiB stacks).
- **Administrator (direct `$MFT` reader):** When elevated on a fixed NTFS drive root, `mft.rs` reads `$MFT` sequentially in 2 MiB chunks directly from the volume handle, applies NTFS Update Sequence Array fixups, decodes runlists, and deduplicates hard links by MFT record number. If direct volume access fails, it falls back automatically to the folder walk with `SeBackupPrivilege`.
- **Reparse points:** Cloud placeholders (`IO_REPARSE_TAG_CLOUD_*`) are walked without hydrating file data; junctions, symlinks and mount points are recorded with `FLAG_LINK` and never followed.
- **Progress:** Relaxed atomics plus a `try_lock`'d current-folder string polled by the UI every 100 ms.

### Measured

953 GB NTFS SSD, 2.14M files, 630K folders, standard user, 28 logical CPUs:

| Configuration | Wall time |
|---|---|
| 1 thread, warm cache | 49 s |
| 4 threads, warm cache | 24 s |
| 28 threads, warm cache | 19 s |
| 28 threads, cold cache | 55 s |

### Tree & Cache

`tree.rs` stores every file and folder in one flat `Vec<Node>`. A folder's children are contiguous (`first_child`, `child_count`) and parents always precede children, so sizes, file counts and newest-modified roll up in one reverse pass. The primary size everywhere is **allocated** size (bytes on disk), so compressed, sparse and cloud-only files show what removing them would actually free.

`cache.rs` saves completed scans to compact v2 binary snapshots under `%LOCALAPPDATA%\tools.rfs.disk-sift\scans\` (retaining up to 8 snapshots per root for instant reopen and `diff.rs` growth comparisons), alongside `ignored.json` for dismissed suggestions. `search.rs` and `breakdown.rs` query the in-memory tree directly without re-reading disk.

## Duplicates

`dupes.rs` runs on demand in two parallel stages (opening files with `FILE_OPEN_NO_RECALL` and deduplicating NTFS hard links): grouping non-system, non-cloud files above the chosen size threshold by exact logical size, hashing the first and last 64 KiB with SHA-256, and full-hashing only partial-hash collisions.

## Apps, last use and leftovers

`apps.rs` and `usage.rs` inventory desktop apps (`Uninstall` keys in HKLM 64/32-bit views and HKCU), Microsoft Store (MSIX) apps (`AppModel\Repository\Packages` + `AppxManifest.xml` + `SHLoadIndirectString`), and game libraries (Steam, Epic Games, GOG, Xbox, Battle.net).

Last use comes from execution records only (NTFS last-access times are ignored because antivirus passes, search indexers and icon reads bump them on untouched apps):

- **Running processes** (no admin): `CreateToolhelp32Snapshot` + `QueryFullProcessImageNameW`.
- **Windows PCA** (no admin): `%windir%\appcompat\pca\PcaAppLaunchDic.txt` and `PcaGeneralDb*.txt`, parsed as UTC launch timestamps.
- **Steam** (no admin): `appmanifest_*.acf` across every library in `libraryfolders.vdf`, plus `userdata\*\config\localconfig.vdf`, matched by Steam App ID.
- **UserAssist** (HKCU, no admin): ROT13 value names, run count at byte 4, last-run FILETIME at byte 60.
- **Prefetch** (admin): `NAME.EXE-HASH.pf` modified time matched against `.exe` names under the install folder.

After an uninstaller exits and the app disappears from the installed list, `apps::find_leftovers` inspects `AppData\Roaming`, `AppData\Local`, `ProgramData`, `%USERPROFILE%\.<app>`, Store `Packages\<PFN>`, and remaining install files so the UI can prompt the user to keep them or recycle selected folders.

## Rules & Actions

`rules.rs` produces `Suggestion { category, title, path, bytes, reason, risk, action }`, drops nested suggestions, and ranks safe → review → info, largest first.

`actions.rs` is the only code that changes the disk. Every entry point calls `protected_reason(path)` first (lexical normalization, ADS `:` rejection, and fail-closed `\\?\` canonical verification via `GetFinalPathNameByHandleW`). Recycle uses COM `IFileOperation` (`FOFX_ADDUNDORECORD | FOFX_RECYCLEONDELETE`); Explorer reveal uses `ILCreateFromPathW` + `SHOpenFolderAndSelectItems`; uninstallers run through `ShellExecuteExW` (`SEE_MASK_NOCLOSEPROCESS`) so their own manifests can request elevation and disk-sift can wait for completion.

## Desktop shell & MCP

`app/src/main.rs` exposes allowlisted Tauri commands and emits `scan-progress`, `scan-phase`, and `scan-done`. `app/src/icons.rs` extracts installed-app icons in parallel via `PrivateExtractIconsW` into 32×32 PNG data URLs, and `app/src/shell_menu.rs` manages the optional per-user HKCU Explorer context menu (`--scan <PATH>`). The window sets an immersive dark or light caption bar (`#050507` / `#F5F7F9`) via `DwmSetWindowAttribute`, with a same-origin CSP (`default-src 'self'`). `crates/sift-core/src/mcp.rs` serves 11 strictly read-only JSON-RPC 2.0 MCP tools over stdio via `disk-sift-cli mcp`.
