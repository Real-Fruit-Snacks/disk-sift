# Changelog

Disk Sift releases use `vX.Y.Z` tags.

## Unreleased

- Keep a project from being called safe to delete when commits are left only in a removed submodule.
- Find more work that `git status` doesn't show, and hold the folder back for it: files in the place of a submodule that isn't checked out, files and submodules marked `skip-worktree` or `assume-unchanged`, an unfinished rebase or merge, worktrees inside `.git`, files below very long paths and folders inside a bare repository.
- Count commits as saved only when a remote on another machine has them. A remote that is a folder, a mapped drive or an address on this PC no longer counts, and the message names it. The same goes for a clone made from a folder whose remote was given the address of a server later, as long as Git's log still says so. A share such as `\\server\share` still does.
- Stop holding back a clone, or a submodule, because it is at a release tag that no branch on the remote has. The tag counts while Git still has it as the clone wrote it. After `git gc`, `git remote rename`, a fetch of new tags, a fetch that prunes branches or a tag of your own, such a clone is held back again.
- Count files that Windows or Disk Sift compressed in duplicates and savings estimates again after a scan as administrator. The scan took them for links.
- Building the core and the CLI from source needs Rust 1.88. The desktop app needs 1.92 as before.

## 0.5.2

- Check every Git repository inside a folder before removing it, even when another repository encloses it. Unpushed branches, stashes, worktrees, submodules, bare repositories and projects that no repository tracks are now protected too.
- When the Git check blocks a folder, say why and which repository to look at.
- Stop a hostile repository's settings from running a command while Disk Sift checks its folder.
- Keep the window responsive while large folders and suggestions load.
- Read NTFS drives with less work per file, and use several threads for the file table when Disk Sift runs as administrator.
- Save each scan once. The latest scan and its entry in the history now share one file.
- Open a staged plan as soon as an assistant asks for it, without checking for one every 1.5 seconds.
- Update the JSON library past three security advisories.
- Include the licences of the bundled crates in the ZIP. Downloads also carry a signed build attestation. Check one with `gh attestation verify <file> --repo Real-Fruit-Snacks/disk-sift`.

## 0.5.1

- Keep tab controls, command examples and review buttons in place as their contents change.
- Show each action and its path. Report deleted bytes separately from files moved to the Recycle Bin.
- When you approve both actions, empty the Recycle Bin first so the same cleanup cannot purge newly recycled files.
- Update the desktop and website with local Steel and Day artwork, clearer selections and motion settings.

## 0.5.0

- Scan and inspect mapped network drives (such as VDI `U:\` shares), direct UNC shares (`\\server\share`), removable drives (USB/SD), and RAM disks alongside local fixed drives.
- Add bounded parallel drive discovery with offline/disconnected share detection (`WNetGetConnectionW`) and a **Network path…** dialog on the Welcome screen and **New scan** chooser (stripping Explorer quotes and rejecting drive-relative or Windows admin-share paths).
- Fix canonical path verification on VDI and DFS network redirectors where `GetFinalPathNameByHandleW` cannot produce a `VOLUME_NAME_DOS` path by verifying `VOLUME_NAME_NT` + `FILE_NAME_OPENED` against the mapped UNC root while failing closed on unexpanded 8.3 short names, symlinks, UNC share roots, and Windows administrative shares (`C$`–`Z$`, `ADMIN$`, `IPC$`, `PRINT$`).
- Add explicit permanent deletion (`DeletePermanent`) for network, UNC, removable, and RAM targets that do not have a Windows Recycle Bin, with permanent-delete warnings, confirmation prompts, symlink/junction-safe removal, and partial-deletion skip reporting across Suggestions, Folders, Large files, Duplicates, Search, App leftovers, and Staged cleanup plans. Local fixed drives remain strictly Recycle-Bin-only.
- Cap network directory scan concurrency to avoid saturating SMB redirectors, fall back cleanly when shares reject handle-relative `NtOpenFile` opens or report zero allocated size on non-sparse files, and keep direct `$MFT` reads restricted to local fixed NTFS volumes.
- Keep the MCP server strictly non-destructive and refuse raw unmapped UNC paths across all 22 MCP tools while supporting mapped network drives.
- Show drive kind, UNC remote targets, offline status, and Recycle Bin notes in `disk-sift-cli drives`, `inspect`, and `health`.

## 0.4.3

- Keep deep folder paths inside the window and column headings visible as you scroll through long lists.
- Align file and app actions across rows. Use the filters in Installed apps without the controls shifting when you change the sort order.
- Scroll long searches, settings and cleanup reviews in one place. Keep the search filters and review buttons visible, even in a small window.

## 0.4.2

- Remove the stray scrollbar beside the drive name during a scan. Long folder paths now use up to two lines so **Stop scan** stays in view. Hover over the heading to read the full path.

## 0.4.1

- Open results while Disk Sift saves the scan and its history in the background. A percentage shows how much has been written.
- Choose **Stop saving** to keep browsing the current results and leave the previous saved scan and history in place.
- Use **Stop scan** to see partial totals. Disk Sift skips queued folders and checks for a stop request between directory reads.
- Pending cleanup plans no longer delay scan results. Disk Sift checks the targets when you open a plan and again before it applies changes.

## 0.4.0

- Start from a drive list with used and free space, or choose a folder. Open **New scan** to change locations.
- Move through the seven views with the arrow keys. The storage map now accounts for display scaling and redraws after a resize.
- Review the exact locations and actions in a cleanup plan before applying changes. Cancel is selected by default.
- Keep the selected comparison when switching views. Fast scans and late responses no longer replace newer results.
- Use the new Disk Sift icon on both Windows programs. CLI help now includes examples and scan output distinguishes history saves.
- Explore a fictional drive on the project page and filter cleanup examples by risk.

## 0.3.0

### New Features
- **Two-Key Staged Cleanup Plans & Receipts (`stage_cleanup_plan`, `open_cleanup_plan`, `list_cleanup_plans`, `disk-sift-cli plans`):** MCP clients can stage validated, non-destructive cleanup proposals under `%LOCALAPPDATA%\tools.rfs.disk-sift\plans\` and wake the desktop app (`--plan <id>` or live trigger) straight onto a **Review Cleanup Plan** modal. Every item's risk level is clamped in Rust, sizes are live-measured, overlapping ancestor/descendant targets and malformed/tampered plans are rejected, and nothing changes on disk until the user ticks individual items and confirms. Executed plans persist full per-item JSON receipts.
- **User Never-Touch Safety Policy (`policy.json`, Tools modal, `check_path_safety`, `sift://policy`):** Layered above hard-coded OS and user-profile guards to protect user-pinned folders/files (exact, descendant, ancestor, and canonical symlink targets), protected file extensions (checked live on disk), uncommitted/unpushed Git repositories, and minimum file age (`min_age_days`). Enforced consistently across desktop actions, suggestion filtering, MCP tools, staging, and plan execution; corrupt or unreadable `policy.json` fails closed until fixed or re-saved.
- **Windows Forensics & Orphaned AppData Hunter (`inspect_path_forensics`, `inspect_repo_safety`, `find_orphaned_appdata`, `disk-sift-cli inspect` / `orphans`):**
  - Active file-lock detection via Windows Restart Manager (`rstrtmgr.dll`), prioritizing lock files alongside large files.
  - PE version-info owner attribution (`version.dll`), NTFS hard-link counting, WOF/NTFS compression status, and cloud placeholder detection.
  - Git dirty/untracked/unpushed commit and nested-repository safety inspection with manifest-matched rebuildable artifact detection (`git ls-files -z` case-insensitive tracking, canonical path resolution, isolated submodule vetting, and untrusted local filter/diff/fsmonitor hook blocking).
  - Abandoned `AppData`, `ProgramData`, Microsoft Store `Packages` (cross-checked against registered `AppModel\Repository\Packages`), and profile dotfile hunter.
- **Non-Destructive Space Reclamation & Longitudinal Health (`estimate_compact_savings`, `inspect_vhdx_bloat`, `detect_growth_anomalies`, `disk_health_report`, `disk-sift-cli compact-estimate` / `anomalies` / `health`):**
  - Pure-Rust LZ77 + Shannon entropy estimator calibrated for Windows NTFS LZX / XPRESS16K transparent compression, paired with a desktop `CompressLzx` plan action (`compact.exe /c /q /exe:lzx` with nested reparse/cloud guards, per-file locked fallback, and in-memory tree allocation sync).
  - WSL2 / Docker Desktop / Hyper-V `.vhdx` sparse bloat inspector with PowerShell 5.1 Unicode-safe quoting and `diskpart` compaction commands.
  - Multi-snapshot growth velocity, free-space runway, and spike/steady-leak anomaly detection, plus a composite `DiskHealthReport` briefing.
- **Expanded Non-Destructive MCP Server (`disk-sift-cli mcp`):** Expanded from 11 to **22 non-destructive tools** (`destructiveHint: false` on every tool), **5 guided prompts** (`recover_space_safely`, `hunt_orphaned_appdata`, `why_did_my_drive_fill_up`, `audit_dev_environment`, `reclaim_without_deleting`), and **5 live JSON resources** (`sift://health`, `sift://drives`, `sift://suggestions`, `sift://policy`, `sift://plans/pending`), with one-click MCP command & JSON config copy in the desktop Tools modal.
- **Canonical Duplicate Ranking (`[keep]`):** Duplicate groups now score and highlight the recommended canonical copy (`Documents`/`Pictures`/`Projects` over `Downloads`/copy suffixes like `(1)`..`(99)` or `- Copy`) in the desktop UI, CLI, and MCP output, promoting the next copy if the canonical one is recycled.

## 0.2.1

- Redesigned the desktop header into a balanced 2-tier layout with a joined Drive + **Scan** control, quiet **Folder** action, recessed **Search scan… (`Ctrl K`)** command trigger, gear **Tools** button, unified control height, and mode/admin controls docked on the right side of the navigation rail.
- Prevented header buttons from shrinking below their label width when resizing the window.

## 0.2.0

### New Features
- **Snapshot History & Growth Diffs (`Changes` tab, `disk-sift-cli history` / `diff`):** Keeps a rolling history of up to 8 saved scan snapshots per drive/folder and compares any earlier snapshot against the active scan, attributing growth and shrinkage to the actual folders and root files that changed.
- **Instant Drive-Wide Search (`Ctrl+K`, `disk-sift-cli search`):** Searches the full in-memory scan tree in milliseconds by substring, Unicode-safe glob (`*` / `?`), file extension, category, minimum size, age, and file/folder kind.
- **File-Type Category Breakdown (`Overview`, `disk-sift-cli breakdown`):** Single-pass breakdown bar across 8 file categories (`Videos`, `Disk images & VMs`, `Models & data`, `Games & assets`, `Archives & installers`, `Photos & audio`, `Code, docs & logs`, `Other`) plus a stale large-file (`>= 100 MB`, `>= 180 days`) quick filter.
- **Read-Only MCP Server (`disk-sift-cli mcp`):** Zero-dependency JSON-RPC 2.0 Model Context Protocol server over stdio exposing 11 strictly read-only inspection tools (`list_drives`, `scan_status`, `scan_path`, `list_folder`, `search_files`, `file_breakdown`, `get_suggestions`, `find_duplicates`, `list_apps`, `app_leftovers`, `diff_snapshots`) with zero destructive tools.
- **Modern Space-Hog Rules & Game Libraries:** Added review-only detection for Hugging Face, Ollama, LM Studio, PyTorch, Conda/Mamba, Rustup toolchains, Docker Desktop WSL, and JetBrains caches; WSL2 `Lxss` registry distro naming for `ext4.vhdx` files; and Steam, Epic Games, GOG, Xbox, and Battle.net game library categorization (`Games` filter on Apps).
- **Treemap Context Menu, Report Exports & Explorer Integration:** Added a right-click context menu on treemap tiles (Open, Copy, Show in Explorer, Recycle with confirmation), CSV/JSON report export with spreadsheet formula-injection neutralization, an optional per-user Windows Explorer right-click menu toggle (`Scan with disk-sift` via `--scan`), and a Winget 1.6 manifest generator (`tools/make-winget.py`).

## 0.1.1

### Security & Safety
- Hardened the protected-path guard (`actions::protected_reason`) with lexical normalization, NTFS Alternate Data Stream (`:`) rejection, `\\?\` extended-length resolution via `GetFinalPathNameByHandleW`, fail-closed canonical verification, and full protection across all user profiles, boot/system directories, and shared AppData vendor roots.
- Migrated Recycle Bin actions to COM `IFileOperation` (`FOFX_ADDUNDORECORD | FOFX_RECYCLEONDELETE`) so paths over 260 characters work reliably without 8.3 short names or cross-process foreground window parenting.
- Restricted desktop IPC `ClearContents` and `Recycle` commands to active server-generated suggestions, non-root scan targets, and backend-verified app leftovers, and tightened CSP `default-src` to `'self'`.
- Replaced raw `explorer.exe /select` invocation in `reveal` with Win32 COM `ILCreateFromPathW` + `SHOpenFolderAndSelectItems`.
- Hardened `clear_contents` and `remove_dir_best_effort` to distinguish name-surrogate links/junctions from hydrated cloud and WOF-compressed entries via `FileTypeExt`, and added `GetCompressedFileSizeW` allocated-byte measurement.
- Hardened app icon extraction to require local `DRIVE_FIXED` non-symlink, non-cloud files, validate PNG `IHDR` dimensions (`<= 1024x1024`), and call `GdiFlush()` before reading DIB pixels.
- Hardened app leftover matching and uninstaller launching with generic vendor blocklists (`Microsoft`, `Windows`, `Python`, etc.), token-boundary executable parsing, full-argument MSI `/I` rewriting, Store `~` package-name support, and hidden-window `%SystemRoot%` PowerShell invocation.

### Scanning, NTFS & Correctness
- Fixed NTFS `$MFT` parsing: removed false-positive `[cloud] online only` tagging caused by raw `FILE_ATTRIBUTE_EA` (`0x40000`), merged long `$FILE_NAME` values from extension records (`DOWNLO~1` -> `Downloads`), fixed 512-byte USA fixup stride on 4Kn drives, guarded 8-byte runlist deltas and `$ATTRIBUTE_LIST` fallback, read `WofCompressedData` and `LastAccessTime`, and validated volume geometry.
- Replaced unsafe raw-pointer parsing in `ntdir::list` with bounded slice parsing and fixed `filetime_to_unix` sentinel clamping.
- Bumped `.sift` cache format to v2 (`accessed` timestamp, PID+counter atomic temp rename, full header and DAG integrity validation on load).
- Fixed duplicate detection to open with `FILE_OPEN_NO_RECALL`, deduplicate NTFS hard links while preserving ReFS/virtual-FS duplicates, verify live file sizes against cached scans, and run hashing without holding the scan read lock.
- Fixed relative CLI scan roots (`scan .`, `scan ..`), `pnpm\store` review-only handling, 100-499 MB old Downloads installer suggestions, quota-aware free-space reporting, and console mode restoration.

### Desktop UI & Accessibility
- Propagated `FLAG_DELETED` across recycled and cleared subtrees, refreshed `Suggestions`, `Large files`, `Folders`, and `.sift` cache after changes, and added explicit confirmation and dialog queueing for post-uninstall leftovers.
- Moved `Folders` and `Large files` filtering and sorting to the Rust backend so large directories and drives search across all items before slicing.
- Fixed `"Least recently used"` app sorting, cancelled duplicate-run notifications and race guards, light-theme caption bar BGR color (`#F5F7F9`), `1023.95` unit rounding, roving-tabindex keyboard tab navigation, `aria-sort` table headers, treemap hover cursor, and toast popover cleanup.

## 0.1.0

- Parallel drive scanner on `NtQueryDirectoryFile` with handle-relative opens (~19 s warm / 55 s cold on 2.14M files as a standard user), plus direct NTFS `$MFT` sequential reading when elevated for multi-second scans with accurate hard-link accounting.
- Persistent scan snapshot cache (`%LOCALAPPDATA%\tools.rfs.disk-sift\scans\`) for instant reopen and persistent dismissed-suggestion storage.
- Junctions and symbolic links are recorded but never followed; OneDrive cloud placeholders are walked without downloading file data.
- Installed desktop (HKLM 64/32 + HKCU) and Microsoft Store (MSIX) app inventory with extracted icons, measured install sizes, and real last-used dates from running processes, Windows PCA launch logs, Steam manifests and `localconfig.vdf`, UserAssist, and Prefetch when elevated.
- Post-uninstall associated-folder inspection (`AppData`, `ProgramData`, profile dotfiles, Store package data, remaining install files) that prompts the user before moving anything to the Recycle Bin.
- Ranked suggestion rules covering temporary files, Windows Update downloads, crash dumps, shader/package/browser caches, stale vs. active developer build output, Android emulators, WSL/Hyper-V `.vhdx` compaction hints, old downloads, large media, unused apps, Recycle Bin, `hiberfil.sys`, and `Windows.old`.
- On-demand 2-stage parallel SHA-256 duplicate finder in both the desktop UI and `disk-sift-cli dupes`.
- Hard protected-path guard in Rust covering drive roots, Windows, Program Files, and top-level user folders.
- Desktop UI (Tauri 2, WebView2) and read-only `disk-sift-cli` (`scan`, `suggest`, `dupes`, `apps`, `drives`, `--json`, `NO_COLOR`, exit codes `0/1/2`).
