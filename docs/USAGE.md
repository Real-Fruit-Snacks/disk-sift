# Using Disk Sift

Extract the portable ZIP before you run it. Keep `disk-sift.exe` and `disk-sift-cli.exe` together. Windows 10 or 11 x64 and WebView2 are required for the desktop app.

## Desktop app

Start `disk-sift.exe`. If a saved scan appears, its sizes reflect the last time you scanned. Choose **Rescan** or press `F5` to update them. Select **New scan** to change locations.

1. Under **Overview**, choose a local, mapped network (for example a VDI `U:\` drive), or removable drive, select **Choose a folder**, or select **Network path…** to enter a direct UNC share (`\\server\share`). Standard access is enough to get started. Choose **Stop scan** to inspect partial totals without replacing the last saved scan.
2. Check the location and file count. Disk Sift reports folders it couldn’t read. Select a file type to search for it. Larger tiles on the storage map represent more space on disk.
3. Open **Suggestions** to review the possible changes. Check individual items, a group or **Select lower risk**. **Review selection** lists the action beside each path. **Apply permanent changes** means at least one action removes data permanently. Cancel leaves all items in place. Files moved to the Recycle Bin still use disk space until the bin is emptied.
4. Dismiss suggestions you want to hide. Expand **Dismissed suggestions** to restore them later.

### Saving a scan

You can browse the results while Disk Sift saves them. The saved scan also becomes an entry in the comparison history. Choose **Stop saving** to discard the unfinished save. The results stay open until you start another scan or close Disk Sift. Your previous saved scan and history stay in place.

Once **Finishing save** appears, Disk Sift is replacing the files and you can no longer stop the save. If saving fails, you can still use the results. Check free space and folder permissions before scanning again.

### Explore your files

- **Folders** shows a map and a sortable table. Select a folder to enter it. Use `Backspace` or `Alt` + `Left` to go up. Right-click a map tile for a path, Explorer or file actions.
- **Large files** sorts by size, name, folder or modification date. Use `Ctrl` + `F` to filter the view. **Export CSV** saves a report that can include full file paths.
- **Duplicates** compares sizes and file samples, then verifies matching contents with SHA-256. The `[keep]` label suggests one copy to keep. Review the locations before removing any copy.
- **Changes** compares the current scan with a previous scan of the same location. Choose a saved scan and the smallest change to show.
- **Apps** works before you scan. Some sizes come from installers and carry the `[est]` label. Last use depends on local launch records. **Reload** refreshes this list. If an uninstall leaves data behind, Disk Sift asks separately whether to remove selected folders.
- **Search** opens with `Ctrl` + `K`. Enter a name or pattern such as `*.iso` and filter by category, size or age. `Esc` clears a search field or closes a dialog.

### Tools and settings

Choose **Tools** in the header. You can add **Scan with Disk Sift** to your Windows Explorer menu for the current user. Remove the menu entry here before moving the executable.

The optional MCP connection lets a compatible client read scan results and propose changes. Review what your client shares before connecting it. The command and JSON in **Tools** point to the CLI beside the desktop app.

**Cleanup exclusions** limit the proposals an assistant can make. Add protected paths and extensions, set a minimum age or keep folders with unsaved Git changes off limits. A pending plan opens with no items selected. Pick the changes to review, select **Review selected**, then check the actions and paths. Choose **Cancel** to keep everything unchanged or **Apply changes** to proceed.

The Git check looks for changed and untracked files, including those Git was told not to report, an unfinished rebase or merge, commits and stashes that are on no remote, including those of a submodule you removed, and projects that no repository tracks. A commit counts as saved when a remote on another machine has it, as of the last fetch or push. A remote that is a folder, a mapped drive or an address on this PC doesn't count, and neither do branches from `git svn`. A share such as `\\server\share` does. The check goes by the address a remote has now and by the one in Git's log that the clone was made from. A clone made from a folder is therefore held back even after its remote points to a server. The check can't know about that folder without the log entry. Git writes none when it can't check out a branch while cloning ("remote HEAD refers to nonexistent ref"), and removes one that is older than 90 days when it cleans up (`git gc`, also on its own). It doesn't notice either when branches came from a folder that was set as the remote in between, or that `insteadOf` pointed to at the time. Branches that Git only fetched in the background (`git maintenance`) hold a clone back until the next `git fetch`. A clone at a release tag that is on no branch counts until something rewrites its list of tags, such as `git gc`, `git remote rename` or a fetch that prunes branches. A clone at such a tag that stores its refs as `reftable` is always held back, and so is one made with `--mirror` or `--bare`. When it blocks a folder, the message gives the reason and the repository to look at. It can't see everything. Check for these yourself before you remove a folder:

- Files that Git ignores, such as `.env`, data or a work folder with projects further down.
- Commits that only a tag or the reflog still holds.
- Repositories and worktrees elsewhere that use this one, such as a clone made with `git clone --shared`.
- Loose files that somebody keeps inside a `.git` folder, such as a worktree there whose own `.git` file is gone, and changes that are only staged in a worktree elsewhere.

When you approve both emptying the Recycle Bin and moving files to it, the review lists the bin first. Disk Sift empties it on all drives before recycling the selected files. This applies to both Suggestions and staged plans. Leave the bin unchecked to keep its existing contents.

### Local history

Disk Sift saves completed, nonempty desktop scans under `%LOCALAPPDATA%\tools.rfs.disk-sift\`. It keeps up to eight snapshots per location. These include filenames and paths. Plan receipts live in the `plans` subfolder. Keep this directory and exported reports private.

### What each action does

| Action | Used for | Effect |
|---|---|---|
| Empty folder | Temp, caches, crash dumps, Windows Update downloads | Deletes the folder's contents permanently and keeps the folder. Files in use are skipped and counted. |
| Recycle | Local fixed-drive build output, large files, items in Folders and Large files | Moves the item to the Recycle Bin. Windows warns first if it is too large for the bin. |
| Delete permanently | Network drives, UNC shares, removable drives, and RAM disks (no Windows Recycle Bin) | Permanently deletes the item without using the Recycle Bin after explicit permanent-delete confirmation. Symlinks and junctions are unlinked without following their targets. |
| Empty Recycle Bin | Recycle Bin | Empties the bin on every drive. |
| Compress (LZX) | Staged cleanup plans | Non-destructive Windows NTFS transparent compression (`compact.exe /exe:lzx`), skipping links/junctions and cloud placeholders. |
| Uninstall | Apps | Runs the app's registered uninstaller through the shell, so it can show its own UAC prompt. `MsiExec /I` entries are run as `/X`. |
| Show in Explorer | Anything with a path | Opens Explorer with the item selected. |

Whatever the UI sends, the Rust side refuses to remove a drive root, a UNC share root or Windows administrative share (`C$`–`Z$`, `ADMIN$`, `IPC$`, `PRINT$`), anything under `C:\Windows` (except `Temp`, `SoftwareDistribution\Download` and `Minidump`), `Program Files`, `ProgramData\Microsoft`, `$Recycle.Bin`, `System Volume Information`, `Recovery`, and top-level user folders (`Users`, your profile, `AppData`, `Documents`, `Desktop`, `Downloads`, `Pictures`, `Music`, `Videos`, `OneDrive`). Local fixed-drive items always use the Recycle Bin and cannot use permanent file deletion; network and removable targets use explicit permanent deletion with fail-closed canonical and symlink verification.

### Admin mode

Use **Run as admin** near the bottom of the sidebar for additional access. Windows asks for permission before restarting the app.

On a supported NTFS drive, Disk Sift can read the master file table (`$MFT`) and count a hard-linked file only once. It falls back to a directory scan when necessary. Administrator access also makes more launch records and some Windows caches available.

## Suggestion rules

The list omits nested suggestions. Lower risk means Disk Sift expects the contents to be replaceable or already discarded. Always check the action, especially when it empties a folder or the Recycle Bin.

| Category | Looks at | Risk | Minimum |
|---|---|---|---|
| Temporary files | `%TEMP%`, `C:\Windows\Temp` | lower risk | 50 MB |
| Windows Update | `SoftwareDistribution\Download` | lower risk | 100 MB |
| Crash dumps | `Minidump`, `%LOCALAPPDATA%\CrashDumps`, `...\Microsoft\Windows\WER` | lower risk | 10–50 MB |
| Shader caches | `D3DSCache`, NVIDIA `DXCache` / `GLCache`, AMD `DxCache` | lower risk | 200 MB |
| Package caches | npm, pip, Yarn, Go, Cargo (cache + unpacked src), uv, Gradle, NuGet (lower risk), pnpm store, Conda/Mamba (review) | lower risk / review | 200 MB – 1 GB |
| Model caches | Hugging Face, Ollama, LM Studio, PyTorch | review | 500 MB – 1 GB |
| Developer toolchains & IDEs | Rustup toolchains, JetBrains IDE caches | review | 1 GB |
| Browser caches | `Cache`, `Code Cache`, `GPUCache`, `CacheStorage` in Chrome, Edge, Brave, Brave Origin, Vivaldi, plus Playwright binaries | lower risk | 200–300 MB |
| Developer build output | `node_modules` (next to `package.json`), `target` (with `CACHEDIR.TAG`), `.next`, `obj`, Gradle `build` (lower risk when untouched 14+ days, review when active), plus `.venv` / `venv` (review) | lower risk / review | 100 MB |
| Emulator images | Android SDK system images and AVDs | review | 1 GB |
| Virtual disks | `.vhdx` files (WSL2 distro-labeled via Lxss / Hyper-V) and Docker Desktop WSL data | info / review | 2–4 GB |
| Disk images | `.iso .img .vhd .vhdx .vmdk .qcow2 .wim .esd` unchanged for 30 days | review | 500 MB |
| Old downloads | installers (100 MB) and archives (500 MB) in Downloads unchanged for 30 days | review | see left |
| Large videos | video files unchanged for 180 days | review | 1 GB |
| Large files | anything else unchanged for 180 days | review | 2 GB |
| Unused apps | last launch 120+ days ago, or no launch on record and installed 180+ days ago (1 GB+) | review | 300 MB |
| Recycle Bin | all drives | lower risk | 100 MB |
| System files | `hiberfil.sys`, `Windows.old` | info | — |

Build-output and large-file rules skip `Windows`, `Program Files`, `ProgramData` and anything under `AppData`, where those folders belong to installed programs.

## CLI

Run `disk-sift-cli.exe` from the extracted folder, or add that folder to `PATH`. Commands inspect files without removing them. `scan --save` writes a local snapshot. An MCP client may save a proposed cleanup plan.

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

### Output and exit codes

Text output uses `[ok]` for success, `[i]` for information, `[!]` for warnings and `[x]` for errors. The CLI suppresses color when `NO_COLOR` is nonempty, `TERM=dumb` or output goes to a pipe or file. Exit codes are `0` for success, `1` for a runtime failure and `2` for invalid arguments.

In PowerShell, use `.\disk-sift-cli.exe scan "C:\Projects" --save` to save a snapshot. Run it again later and compare both scans with `.\disk-sift-cli.exe diff "C:\Projects"`. Replace the example folder with your own.

### Non-destructive MCP server (`disk-sift-cli mcp`)

Disk Sift supports the Model Context Protocol over standard input and output. The client can request information and write proposals. It cannot approve or run a cleanup. Use **Tools** in the desktop app to copy the connection settings.

`disk-sift-cli mcp` starts a Model Context Protocol (JSON-RPC 2.0) server over stdio exposing **22 non-destructive tools**, **5 guided prompts** (`recover_space_safely`, `hunt_orphaned_appdata`, `why_did_my_drive_fill_up`, `audit_dev_environment`, `reclaim_without_deleting`), and **5 live JSON resources** (`sift://health`, `sift://drives`, `sift://suggestions`, `sift://policy`, `sift://plans/pending`).

- The 20 inspection tools are `list_drives`, `scan_status`, `scan_path`, `list_folder`, `search_files`, `file_breakdown`, `get_suggestions`, `find_duplicates`, `list_apps`, `app_leftovers`, `diff_snapshots`, `check_path_safety`, `inspect_path_forensics`, `inspect_repo_safety`, `find_orphaned_appdata`, `estimate_compact_savings`, `inspect_vhdx_bloat`, `detect_growth_anomalies`, `disk_health_report`, `list_cleanup_plans`.
- `stage_cleanup_plan` checks proposed items against built-in restrictions, cleanup exclusions and current cache rules before saving a proposal.
- `open_cleanup_plan` opens a proposal in the desktop app for your review.

## Upgrade or remove the portable app

Close Disk Sift and any connected CLI process. If you use the Explorer menu, turn it off in **Tools** before changing the app’s location. Extract the new ZIP into a fresh folder, keep its two executables together and open the new desktop app. Reconnect the Explorer entry or MCP client to the new path. Existing local history and settings use the same location.

To remove Disk Sift, disconnect those integrations, close both programs and remove the extracted folder. The history and settings in `%LOCALAPPDATA%\tools.rfs.disk-sift\` are separate. Review that directory and keep a copy of any policy, snapshot or receipt you still need.

## Known limits

- A directory scan counts hard links by name. Some Windows directories can appear larger than their physical size.
- The size of an open file can lag while another program writes it.
- Tools that run in the background may have no launch record, even if you use them regularly.
- The drive list shows local fixed, mapped network (including offline shares), removable (USB/SD), and RAM drives. Use **Choose a folder** or **Network path…** for a specific folder or direct `\\server\share` UNC path.
- Network and removable drives do not have a Windows Recycle Bin; confirmed deletions on those targets permanently remove files (unless your file server keeps Previous Versions).
- Over MCP (`disk-sift-cli mcp`), raw unmapped UNC paths (`\\server\share`) are refused to prevent unintended outbound SMB connections; map the share to a drive letter first if you want an assistant to inspect it.
