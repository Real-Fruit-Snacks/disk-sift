# disk-sift

Find large files and unused apps on Windows drives

<picture>
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: light)" srcset="docs/assets/cover-light.png">
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/cover-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/cover-light.svg">
  <img src="docs/assets/cover-dark.svg" alt="Disk Sift. An orange folder rises from a storage map beside the silver platter of a hard drive." width="100%">
</picture>

[Download for Windows](https://github.com/Real-Fruit-Snacks/disk-sift/releases/download/v0.5.3/disk-sift-v0.5.3-x86_64-pc-windows-msvc.zip) · [Try the sample drive](https://real-fruit-snacks.github.io/disk-sift/#preview) · [All releases](https://github.com/Real-Fruit-Snacks/disk-sift/releases)

## Start a scan

Use Windows 10 or 11 x64 with WebView2. The ZIP includes the portable desktop app and CLI.

1. Extract the ZIP and keep both programs together.
2. Open `disk-sift.exe` and scan a local, mapped network, or removable drive, choose a folder, or enter a `\\server\share` path.
3. Select a tile to explore a folder, or press <kbd>Ctrl</kbd> + <kbd>K</kbd> to search the scan.

## Review the results

- Sort files by space on disk and check for identical copies.
- Compare saved scans to find the folders that grew.
- Review installed apps by size and last recorded use.
- Check the path and action before confirming cleanup. Recycling sends local files to the Recycle Bin. Clearing caches and deleting files on network drives, removable drives or RAM disks are permanent.

Scans and history stay on your PC. No account or telemetry. An optional MCP client can read scan results and propose a plan for you to review.

## Use PowerShell

Run from the extracted folder. Replace `C:\Projects` with the folder you want to inspect.

```powershell
.\disk-sift-cli.exe scan "C:\Projects" --top 10
.\disk-sift-cli.exe search "*.zip" "C:\Projects" --files-only --json
```

## Documentation

- [Desktop controls, CLI and cleanup rules](docs/USAGE.md)
- [Build and test](docs/DEVELOPMENT.md) · [Architecture](docs/ARCHITECTURE.md)
- [Release notes](CHANGELOG.md) · [Report a security issue](SECURITY.md)
- [Issues](https://github.com/Real-Fruit-Snacks/disk-sift/issues) for bugs and feature requests

## License

[MIT](LICENSE)
