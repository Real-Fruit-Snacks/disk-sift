# Changelog

All notable changes to disk-sift. Versions follow SemVer; tags are `vX.Y.Z`.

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
