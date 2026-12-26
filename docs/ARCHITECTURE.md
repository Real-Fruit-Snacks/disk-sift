# Architecture

```text
disk-sift/
  crates/sift-core   scanner, MFT reader, cache, search, breakdown, diff, dupes, apps, usage, rules, forensics, optimize, policy, plans, actions, mcp
  crates/sift-cli    disk-sift-cli, local scan reports, snapshots and stdio MCP server
  app/               Tauri 2 shell: commands, plan watcher, execution guards, app icons, Explorer menu, window chrome
  ui/                desktop HTML, CSS and JavaScript
  docs/              product site, shared assets and technical guides
```

## Desktop assets and events

`app/build.rs` stages the three `ui/` files plus an explicit list of shared files from `docs/` in `app/gen/desktop/`. Tauri embeds that directory at compile time. The desktop window runs offline and loads local fonts. Both executables use `app/icons/icon.ico` for Windows resources.

Each `start_scan` call returns an ID. The window polls `scan_update` for the current phase, counts and result summary. The job retains its final state, so the UI can catch up even if a small folder finishes before the first poll. Stop requests carry the same ID and cannot cancel a newer scan. The UI discards replies from older scans and redraws maps from their CSS dimensions at the current device scale. Tables expose the same file actions to keyboard users.

The scanner publishes an immutable result before writing the cache. Readers keep a reference to that result instead of holding a lock during cleanup plan checks. A background writer stages the latest scan, checks for cancellation every 2,048 records and links the same file into the history. Later saves replace files instead of changing them, so the history entry stays as it was. A drive without hard links gets a copy. A final checkpoint switches the job to commit mode before any file is replaced. A failed history write leaves the latest scan available. A cancelled save discards the temporary files.

## Scanner

`sift-core/src/scan.rs`, `ntdir.rs`, and `mft.rs`.

- **Standard user (parallel folder walk):** Each folder is listed with `NtQueryDirectoryFile` (`FileFullDirectoryInformation`) into a 64 KiB buffer. One entry carries name, logical size, allocated size, last-write time, attributes and reparse tag, so no file is ever opened or stat'ed. Subfolders are opened with `NtOpenFile` relative to the parent's handle (falling back to full-path opens on SMB/VDI shares that reject handle-relative opens) and scanned on a rayon pool (one thread per logical CPU on local volumes, capped at 6 threads on network/UNC shares to avoid saturating SMB redirectors, 8 MiB stacks). Non-fixed volumes fall back to logical file size when an SMB server reports zero allocated bytes for a non-sparse file.
- **Drive discovery (`drives.rs`):** Enumerates local fixed, mapped network (including offline/disconnected mappings via `WNetGetConnectionW`), removable, and RAM drives using bounded parallel probes (1.5 s deadline with singleflight deduplication) so unreachable corporate or VDI shares never stall the UI.
- **Administrator (direct `$MFT` reader):** When elevated on a fixed NTFS drive root, `mft.rs` reads `$MFT` sequentially in 2 MiB chunks directly from the volume handle, applies NTFS Update Sequence Array fixups, decodes runlists, and deduplicates hard links by MFT record number. Up to four threads parse the chunks already read while the next one is read, and a list indexed by record number links files to their folders. If direct volume access fails, it falls back automatically to the folder walk with `SeBackupPrivilege`.
- **Reparse points:** Cloud placeholders (`IO_REPARSE_TAG_CLOUD_*`) are walked without hydrating file data; junctions, symlinks and mount points are recorded with `FLAG_LINK` and never followed. A file compressed with `compact /exe` also has a reparse point in `$MFT`, which Windows hides from programs; `mft.rs` lists it as an ordinary file with its compressed size.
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

`dupes.rs` runs on demand in two parallel stages (opening files with `FILE_OPEN_NO_RECALL` and deduplicating NTFS hard links): grouping non-system, non-cloud files above the chosen size threshold by exact logical size, hashing the first and last 64 KiB with SHA-256, full-hashing only partial-hash collisions, and scoring each copy by location, path depth, copy suffix, and age so the recommended canonical copy ranks first.

## Forensics, optimization, policy & staged plans

- `forensics.rs` provides read-only Windows inspection: active file locks via Windows Restart Manager (`rstrtmgr.dll`), PE owner metadata via `version.dll`, NTFS hard-link and compression checks, Git dirty/untracked/unpushed safety checks (`git --no-optional-locks status` with a 5 s timeout, for the repository around a folder and every repository, worktree, submodule and bare repository inside it, and for the history that Git keeps of a removed submodule at any depth; a repository Git cannot read, a search that runs out of budget or a project folder that no repository tracks counts as unsafe, a release tag that no branch has counts as fetched only while `packed-refs` is still the one that the clone wrote, a commit counts as saved only in a ref that the fetch settings of a remote on another machine write, after `insteadOf` and only if it was not cloned from a folder, and Git may not fetch missing objects, because the repository's own settings choose the command for that) plus build-manifest rebuild commands, and an orphaned AppData/ProgramData/Store/dotfile hunter cross-referenced against installed apps, running processes, and a hardened OS/vendor allowlist.
- `optimize.rs` estimates non-destructive NTFS LZX/XPRESS16K compression savings via bounded sampling and a pure-Rust LZ77 + Shannon-entropy model, inspects WSL2/Docker/Hyper-V `.vhdx` virtual disks with safe compaction commands, computes multi-snapshot growth velocity/runway anomalies, and assembles composite `DiskHealthReport` briefings.
- `policy.rs` persists the user's Never-Touch Policy (`%LOCALAPPDATA%\tools.rfs.disk-sift\policy.json`) covering pinned paths (blocking exact, descendant, ancestor, and resolved-link targets), protected file extensions, dirty-Git protection, and optional minimum age.
- `plans.rs` manages two-key staged cleanup plans (`%LOCALAPPDATA%\tools.rfs.disk-sift\plans\<id>.json`) and human-approved execution receipts. Risk levels are clamped and bytes are measured in Rust; `ClearContents` is restricted to active verified cache rules.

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

`rules.rs` produces `Suggestion { category, title, path, bytes, reason, risk, action }`, drops nested suggestions, and orders the groups by lower risk, review and information, largest first.

`actions.rs` is the only code that changes the disk. Every entry point calls `protected_reason(path)` first (lexical normalization, ADS `:` rejection, UNC share-root and Windows admin-share blocking, and fail-closed canonical verification via `GetFinalPathNameByHandleW` with `VOLUME_NAME_NT` + `FILE_NAME_OPENED` fallback and unexpanded 8.3 rejection for mapped VDI/DFS network drives). Recycle uses COM `IFileOperation` (`FOFX_ADDUNDORECORD | FOFX_RECYCLEONDELETE`) on local fixed drives; explicit `delete_permanent` is strictly confined to non-fixed volumes (network, UNC, removable, RAM) and never follows reparse points or junctions; non-destructive LZX compression (`compress_lzx`) verifies fixed NTFS drives and avoids reparse/cloud traversal before running `%SystemRoot%\System32\compact.exe /exe:lzx`; Explorer reveal uses `ILCreateFromPathW` + `SHOpenFolderAndSelectItems`; uninstallers run through `ShellExecuteExW` (`SEE_MASK_NOCLOSEPROCESS`) so their own manifests can request elevation and disk-sift can wait for completion.

## Desktop shell & MCP

`app/src/main.rs` exposes allowlisted Tauri commands, emits `cache-loaded` and `plan-staged` (via `--plan <ID>` and a live wake-trigger watcher), and re-validates every item in a staged cleanup plan against `protected_reason`, `Policy`, and active `ClearContents` rules right before execution. `app/src/icons.rs` extracts installed-app icons in parallel via `PrivateExtractIconsW` into 32×32 PNG data URLs, and `app/src/shell_menu.rs` manages the optional per-user HKCU Explorer context menu (`--scan <PATH>`). The window sets an immersive dark or light caption bar (`#050507` / `#F5F7F9`) via `DwmSetWindowAttribute`, with a same-origin CSP (`default-src 'self'`). `crates/sift-core/src/mcp.rs` serves 22 non-destructive JSON-RPC 2.0 MCP tools, 5 prompts, and 5 `sift://` resources over stdio via `disk-sift-cli mcp`.
