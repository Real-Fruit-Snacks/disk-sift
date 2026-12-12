# Usage

## Desktop app

Start `disk-sift.exe`. It opens on the **Overview** tab with one card per fixed drive.

1. Pick a drive and press **Scan**, or press **Folder** to scan a single folder. Your last completed scan is cached under `%LOCALAPPDATA%\tools.rfs.disk-sift\` so reopening shows results immediately.
2. When the scan ends, the overview shows how much is safe to clear, how much is worth a look, a clickable **By file type** breakdown bar (plus stale large files `>= 100 MB` untouched `180+` days), the top five suggestions and a treemap of the drive. Right-click any treemap tile to open, copy path, show in Explorer, or move to the Recycle Bin with confirmation.
3. **Suggestions** lists everything the rules found, grouped by risk. Use **Select all safe**, per-group select, or individual checkboxes, then press **Clean selected**. Dismiss items you want to keep; restore them anytime from the **Dismissed suggestions** drawer.
4. **Folders** is a drill-down browser with a treemap, folder filter (`Ctrl+F`), sortable columns, and **Export CSV**. Click a folder row or treemap tile to enter, or press `Backspace` / `Alt+Left` to go up.
5. **Large files** lists the largest files across the entire scan with backend filtering, sortable columns, jump-to-folder, copy-path, and **Export CSV**.
6. **Duplicates** runs an on-demand 2-stage SHA-256 pass (size bucket, first/last 64 KiB, then full hash), groups extra copies by wasted space, and tags the recommended canonical copy (`[keep]`) first in each group.
7. **Changes** compares the active scan against any earlier saved snapshot (up to 8 retained per drive/folder) to pinpoint which folders grew or shrank.
8. **Apps** lists desktop, Microsoft Store (MSIX), and game library (Steam, Epic Games, GOG, Xbox, Battle.net) apps with extracted icons, measured sizes, install date, real last-used time, **Reload**, **Export CSV**, associated-folder inspection, and **Uninstall**. When an uninstaller finishes and removes the app, disk-sift checks for leftover folders (`AppData`, `ProgramData`, profile dotfiles, Store package data, and remaining install files) and prompts you to keep them or move selected ones to the Recycle Bin—nothing is removed automatically.
9. **Search (`Ctrl+K`)** searches the entire in-memory scan tree in milliseconds by substring or glob (`*.vhdx`, `*.iso`, `node_modules`), category, minimum size, and age.
10. The **gear button** in the header opens **System, MCP & safety policy** to toggle the optional per-user Windows Explorer right-click menu (`Scan with disk-sift`, no admin needed), copy the full-path `disk-sift-cli.exe mcp` command or ready-to-paste `mcpServers` JSON snippet, review staged cleanup plans and past execution receipts, and configure your **Never-Touch safety policy** (pinned folders, protected extensions such as `.kdbx`/`.key`/`.pem`/`.env`, dirty Git repo protection, and minimum age).
11. **Staged cleanup plans (`--plan <ID>`)**: when an MCP client proposes a cleanup via `stage_cleanup_plan`, a pending banner appears in the desktop app (and `open_cleanup_plan` opens or focuses the **Review cleanup plan** modal directly). All items start unchecked with **Cancel** focused; you choose what to approve, click **Execute approved**, and disk-sift writes a structured receipt back to `%LOCALAPPDATA%\tools.rfs.disk-sift\plans\`.

Keyboard shortcuts: `Ctrl+K` drive-wide search, `F5` rescan, `Ctrl+F` focus current filter, `Esc` clear filter or close dialog, `Backspace` / `Alt+Left` up one folder.

The theme button in the header switches between `LX 263 Dark` (default) and `LX 512 Light`.

### What each action does

| Action | Used for | Effect |
|---|---|---|
| Empty folder | Temp, caches, crash dumps, Windows Update downloads | Deletes the folder's contents permanently and keeps the folder. Files in use are skipped and counted. |
| Recycle | Build output, large files, items in Folders and Large files | Moves the item to the Recycle Bin. Windows warns first if it is too large for the bin. |
| Empty Recycle Bin | Recycle Bin | Empties the bin on every drive. |
| Compress (LZX) | Staged cleanup plans | Non-destructive Windows NTFS transparent compression (`compact.exe /exe:lzx`), skipping links/junctions and cloud placeholders. |
| Uninstall | Apps | Runs the app's registered uninstaller through the shell, so it can show its own UAC prompt. `MsiExec /I` entries are run as `/X`. |
| Show in Explorer | Anything with a path | Opens Explorer with the item selected. |

Whatever the UI sends, the Rust side refuses to remove a drive root, anything under `C:\Windows` (except `Temp`, `SoftwareDistribution\Download` and `Minidump`), `Program Files`, `ProgramData\Microsoft`, `$Recycle.Bin`, `System Volume Information`, `Recovery`, and top-level user folders (`Users`, your profile, `AppData`, `Documents`, `Desktop`, `Downloads`, `Pictures`, `Music`, `Videos`, `OneDrive`).

### Admin mode

disk-sift never needs admin rights. **Admin mode** on the right side of the tab bar restarts it through the normal Windows prompt. Elevated, it:

- reads the NTFS Master File Table (`$MFT`) directly on fixed NTFS drives for multi-second scans with accurate hard-link accounting (falling back to the folder walk with `SeBackupPrivilege` if needed);
- reads `C:\Windows\Prefetch`, so apps launched outside Explorer still get a "last used" date;
- can empty `C:\Windows\Temp` and `C:\Windows\SoftwareDistribution\Download`.

## Suggestion rules

Thresholds keep the list short. A suggestion inside another suggestion's folder is dropped.

| Category | Looks at | Risk | Minimum |
|---|---|---|---|
| Temporary files | `%TEMP%`, `C:\Windows\Temp` | safe | 50 MB |
| Windows Update | `SoftwareDistribution\Download` | safe | 100 MB |
| Crash dumps | `Minidump`, `%LOCALAPPDATA%\CrashDumps`, `...\Microsoft\Windows\WER` | safe | 10–50 MB |
| Shader caches | `D3DSCache`, NVIDIA `DXCache` / `GLCache`, AMD `DxCache` | safe | 200 MB |
| Package caches | npm, pip, Yarn, Go, Cargo (cache + unpacked src), uv, Gradle, NuGet (safe); pnpm store, Conda/Mamba (review) | safe / review | 200 MB – 1 GB |
| Model caches | Hugging Face, Ollama, LM Studio, PyTorch | review | 500 MB – 1 GB |
| Developer toolchains & IDEs | Rustup toolchains, JetBrains IDE caches | review | 1 GB |
| Browser caches | `Cache`, `Code Cache`, `GPUCache`, `CacheStorage` in Chrome, Edge, Brave, Brave Origin, Vivaldi; Playwright binaries | safe | 200–300 MB |
| Developer build output | `node_modules` (next to `package.json`), `target` (with `CACHEDIR.TAG`), `.next`, `obj`, Gradle `build` (safe when untouched 14+ days, review when active); `.venv` / `venv` (review) | safe / review | 100 MB |
| Emulator images | Android SDK system images and AVDs | review | 1 GB |
| Virtual disks | `.vhdx` files (WSL2 distro-labeled via Lxss / Hyper-V) and Docker Desktop WSL data | info / review | 2–4 GB |
| Disk images | `.iso .img .vhd .vhdx .vmdk .qcow2 .wim .esd` unchanged for 30 days | review | 500 MB |
| Old downloads | installers (100 MB) and archives (500 MB) in Downloads unchanged for 30 days | review | see left |
| Large videos | video files unchanged for 180 days | review | 1 GB |
| Large files | anything else unchanged for 180 days | review | 2 GB |
| Unused apps | last launch 120+ days ago, or no launch on record and installed 180+ days ago (1 GB+) | review | 300 MB |
| Recycle Bin | all drives | safe | 100 MB |
| System files | `hiberfil.sys`, `Windows.old` | info | — |

Build-output and large-file rules skip `Windows`, `Program Files`, `ProgramData` and anything under `AppData`, where those folders belong to installed programs.

## CLI

`disk-sift-cli` uses the same core. It never changes anything on disk.

```text
disk-sift-cli scan <root> [--top N] [--threads N] [--save] [--json]
disk-sift-cli search <query> [root] [--ext EXT] [--category CAT] [--min-mb N] [--older-than-days N] [--files-only | --dirs-only] [--top N] [--fresh] [--json]
disk-sift-cli breakdown [root] [--fresh] [--json]
disk-sift-cli history [root] [--json]
disk-sift-cli diff [root] [--since ID] [--min-mb N] [--top N] [--json]
disk-sift-cli suggest <root> [--json]
disk-sift-cli dupes <root> [--min-mb N] [--json]
disk-sift-cli apps [--json]
disk-sift-cli drives [--json]
disk-sift-cli orphans [--min-mb N] [--top N] [--json]
disk-sift-cli inspect <path> [--json]
disk-sift-cli compact-estimate <path> [--json]
disk-sift-cli health [root] [--json]
disk-sift-cli anomalies [root] [--min-mb N] [--top N] [--json]
disk-sift-cli plans [--json]
disk-sift-cli mcp
disk-sift-cli --version | --help
```

### Non-destructive MCP server (`disk-sift-cli mcp`)

`disk-sift-cli mcp` starts a Model Context Protocol (JSON-RPC 2.0) server over stdio exposing **22 non-destructive tools**, **5 guided prompts** (`recover_space_safely`, `hunt_orphaned_appdata`, `why_did_my_drive_fill_up`, `audit_dev_environment`, `reclaim_without_deleting`), and **5 live JSON resources** (`sift://health`, `sift://drives`, `sift://suggestions`, `sift://policy`, `sift://plans/pending`).

- **Inspection & forensics (20 read-only tools):** `list_drives`, `scan_status`, `scan_path`, `list_folder`, `search_files`, `file_breakdown`, `get_suggestions`, `find_duplicates`, `list_apps`, `app_leftovers`, `diff_snapshots`, `check_path_safety`, `inspect_path_forensics`, `inspect_repo_safety`, `find_orphaned_appdata`, `estimate_compact_savings`, `inspect_vhdx_bloat`, `detect_growth_anomalies`, `disk_health_report`, `list_cleanup_plans`.
- **Two-key cleanup handoff (2 non-destructive tools):** `stage_cleanup_plan` validates every item against OS guards, your Never-Touch Policy, active cache rules, and Git dirty-tree checks (clamping risk and measuring real sizes in Rust) before saving a pending proposal; `open_cleanup_plan` opens or focuses the desktop app on the human Review & Approve modal. Zero destructive tools are registered or executed by the MCP server.

```text
$ disk-sift-cli scan C:
[ok] scanned C:\ in 19.06 s: 2139646 files, 629463 folders, 562.4 GB on disk (28 threads)
[!] 132 folders could not be read without admin rights
```

Output uses `[ok]`, `[!]`, `[x]` and `[i]` prefixes. Color is dropped when `NO_COLOR` is set, `TERM=dumb`, or stdout is not a terminal. Exit codes: `0` success, `1` runtime error, `2` usage error.

## Known limits

- Without admin (folder-walk mode), hard links are counted once per link, so `C:\Windows` (WinSxS) reads larger than it is. Running as administrator uses the direct NTFS `$MFT` scanner and counts each file record once.
- NTFS directory entries can lag for files that are open and growing; sizes catch up after the file is closed.
- CLI tools, runtimes and SDKs that are invoked in the background or never show a window may still report "no record" without admin; admin mode adds Prefetch.
- Network, removable and optical drives are not offered in the drive picker (use **Folder** to scan a specific path).
