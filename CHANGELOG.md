# Changelog

All notable changes to disk-sift. Versions follow SemVer; tags are `vX.Y.Z`.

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
