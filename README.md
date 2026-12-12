# disk-sift

Find large files and unused apps on Windows drives

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/cover-dark.svg">
  <img alt="disk-sift: a Windows drive goes in, ranked removal suggestions come out" src="docs/assets/cover-light.svg" width="100%">
</picture>

```powershell
git clone https://github.com/Real-Fruit-Snacks/disk-sift.git
cd disk-sift
cargo build --release

# Desktop app
.\target\release\disk-sift.exe

# Same scan and rules from a terminal, read-only
.\target\release\disk-sift-cli.exe suggest C:
```

- **Local-first:** Runs on your machine with zero accounts, telemetry or network calls.
- **Fast scanning, history and anomalies:** Walks a fixed drive in parallel (~19 s warm for 2.1M files without admin), switches to direct NTFS `$MFT` reading when elevated, caches rolling snapshots, and tracks growth velocity, leaks and free-space runway.
- **Forensics, search, duplicates and compression:** Instant `Ctrl+K` drive-wide search, file-type breakdown, smart canonical-ranked SHA-256 duplicates, Windows Restart Manager lock checks, Git dirty-repo guards, orphaned AppData detection, non-destructive NTFS LZX compression estimation, and desktop/Store/game library inventory.
- **Two-key MCP server and safety policy:** `disk-sift-cli mcp` exposes 22 non-destructive tools, 5 guided prompts and 5 live `sift://` resources. Assistants can stage cleanup plans for human review inside `disk-sift`, constrained by hard-coded OS guards and your Never-Touch Policy—zero destructive MCP tools exist.
- **Nothing changes without asking:** Every removal or compression names its exact target in a confirmation dialog. After uninstalling an app, disk-sift prompts before touching any leftover `AppData` folders.
- **Similar to:** WinDirStat, WizTree or TreeSize for seeing what fills a drive, plus duplicate-file, unused-app, forensic and MCP-assisted cleanup workflows.
- **Platforms:** Windows 10 and 11, x64, with the WebView2 runtime (included in Windows 11).

## Documentation

- [Project Page](https://real-fruit-snacks.github.io/disk-sift/)
- [Usage, CLI and suggestion rules](docs/USAGE.md)
- [Architecture and scanner design](docs/ARCHITECTURE.md)
- [Development and testing](docs/DEVELOPMENT.md)
- [Changelog](CHANGELOG.md) · [Security](SECURITY.md)
- [Issues](https://github.com/Real-Fruit-Snacks/disk-sift/issues): questions and bug reports

## License

Free to use, modify, and share under the [MIT License](LICENSE).
