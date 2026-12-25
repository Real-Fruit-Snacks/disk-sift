# third-party-licences.ps1 - writes THIRD-PARTY-LICENSES.txt: the licences of the Rust crates
# built into the two programs and of the fonts, which the release ZIP carries. Downloads
# cargo-about into target\tools the first time and checks its SHA-256.
#   ./tools/third-party-licences.ps1 [-Out <file>]
# Needs cargo, and the internet the first time. Fails on a crate whose licence about.toml
# doesn't accept.
param(
    [string]$Out   # default: target\THIRD-PARTY-LICENSES.txt
)

$ErrorActionPreference = 'Stop'
$version = '0.9.3'
$sha256 = '9e2942533ef1c592c4a70bdb384cae1550a3f5fc9ae40379b6662e3d2f16fe02'

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$root = Split-Path -Parent $PSScriptRoot
if (-not $Out) { $Out = Join-Path $root 'target\THIRD-PARTY-LICENSES.txt' }
$Out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out)

$name = "cargo-about-$version-x86_64-pc-windows-msvc"
$tools = Join-Path $root 'target\tools'
$exe = Join-Path $tools "$name\cargo-about.exe"
if (-not (Test-Path -LiteralPath $exe)) {
    New-Item -ItemType Directory -Path $tools -Force | Out-Null
    $archive = Join-Path $tools "$name.tar.gz"
    Invoke-WebRequest -Uri "https://github.com/EmbarkStudios/cargo-about/releases/download/$version/$name.tar.gz" -OutFile $archive -UseBasicParsing
    $hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLower()
    if ($hash -ne $sha256) { Remove-Item -LiteralPath $archive -Force; throw "$name.tar.gz has SHA-256 $hash, not $sha256" }
    & (Join-Path $env:SystemRoot 'System32\tar.exe') -x -f $archive -C $tools
    if ($LASTEXITCODE -ne 0) { throw "tar.exe failed with exit code $LASTEXITCODE" }
    Remove-Item -LiteralPath $archive -Force
}

Push-Location $root
try {
    & $exe generate --workspace --locked --fail about.hbs -o $Out
    if ($LASTEXITCODE -ne 0) { throw "cargo-about failed with exit code $LASTEXITCODE" }
} finally { Pop-Location }
$fonts = [IO.File]::ReadAllText((Join-Path $root 'docs\assets\fonts\OFL.txt'))
[IO.File]::AppendAllText($Out, "`r`n================================================================================`r`nFonts in disk-sift.exe`r`n`r`n$fonts")
Write-Host "wrote $Out ($((Get-Item -LiteralPath $Out).Length) bytes)"
