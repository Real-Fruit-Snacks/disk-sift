#!/usr/bin/env python3
"""Generate Winget 1.6 manifest files for a disk-sift portable zip release.

Usage:
    python tools/make-winget.py --version 0.2.0 --sha256 <64-hex-sha256> [--out packaging/winget]
"""

import argparse
import re
from pathlib import Path

PACKAGE_ID = "Real-Fruit-Snacks.disk-sift"
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate Winget 1.6 manifests for disk-sift.")
    parser.add_argument("--version", required=True, help="SemVer release version (e.g. 0.2.0)")
    parser.add_argument("--sha256", required=True, help="SHA-256 hex digest of the release zip")
    parser.add_argument("--out", default="packaging/winget", help="Output directory")
    args = parser.parse_args()

    ver = args.version.strip().removeprefix("v")
    if not SEMVER_RE.fullmatch(ver) or ".." in ver:
        raise SystemExit("error: --version must be a valid SemVer string (e.g. 0.2.0)")
    sha = args.sha256.strip().upper()
    if len(sha) != 64 or any(c not in "0123456789ABCDEF" for c in sha):
        raise SystemExit("error: --sha256 must be a 64-character hex digest")

    url = (
        f"https://github.com/Real-Fruit-Snacks/disk-sift/releases/download/"
        f"v{ver}/disk-sift-v{ver}-x86_64-pc-windows-msvc.zip"
    )
    out = Path(args.out) / ver
    out.mkdir(parents=True, exist_ok=True)

    (out / f"{PACKAGE_ID}.yaml").write_text(
        f"""# yaml-language-server: $schema=https://aka.ms/winget-manifest.version.1.6.0.schema.json
PackageIdentifier: {PACKAGE_ID}
PackageVersion: {ver}
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.6.0
""",
        encoding="utf-8",
    )

    (out / f"{PACKAGE_ID}.installer.yaml").write_text(
        f"""# yaml-language-server: $schema=https://aka.ms/winget-manifest.installer.1.6.0.schema.json
PackageIdentifier: {PACKAGE_ID}
PackageVersion: {ver}
InstallerType: zip
NestedInstallerType: portable
NestedInstallerFiles:
  - RelativeFilePath: disk-sift.exe
    PortableCommandAlias: disk-sift
  - RelativeFilePath: disk-sift-cli.exe
    PortableCommandAlias: disk-sift-cli
Installers:
  - Architecture: x64
    InstallerUrl: {url}
    InstallerSha256: {sha}
ManifestType: installer
ManifestVersion: 1.6.0
""",
        encoding="utf-8",
    )

    (out / f"{PACKAGE_ID}.locale.en-US.yaml").write_text(
        f"""# yaml-language-server: $schema=https://aka.ms/winget-manifest.defaultLocale.1.6.0.schema.json
PackageIdentifier: {PACKAGE_ID}
PackageVersion: {ver}
PackageLocale: en-US
Publisher: Real-Fruit-Snacks
PublisherUrl: https://github.com/Real-Fruit-Snacks
PackageName: disk-sift
PackageUrl: https://real-fruit-snacks.github.io/disk-sift/
License: MIT
LicenseUrl: https://github.com/Real-Fruit-Snacks/disk-sift/blob/main/LICENSE
ShortDescription: Fast local-first Windows disk usage analyzer, duplicate finder, and app uninstaller companion.
Tags:
  - disk-usage
  - storage
  - treemap
  - duplicates
  - windows
ReleaseNotesUrl: https://github.com/Real-Fruit-Snacks/disk-sift/releases/tag/v{ver}
ManifestType: defaultLocale
ManifestVersion: 1.6.0
""",
        encoding="utf-8",
    )

    print(f"Wrote Winget manifests to {out}")


if __name__ == "__main__":
    main()
