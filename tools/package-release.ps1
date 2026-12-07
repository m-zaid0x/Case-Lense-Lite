# CaseLens Lite - tools/package-release.ps1
# Builds the self-contained Windows x64 release folder and checksum manifest.
# Usage: powershell -ExecutionPolicy Bypass -File tools\package-release.ps1

param(
    [string]$BuildConfig = "Release"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$version = "0.1.0"
$packageName = "CaseLens-Lite-$version-win64"
$distRoot = Join-Path $root "dist"
$packageRoot = Join-Path $distRoot $packageName
$exe = Join-Path $root "build\$BuildConfig\caselens.exe"
$sqlite = Join-Path $root "build\$BuildConfig\sqlite3.dll"

if (-not (Test-Path -LiteralPath $exe)) {
    throw "caselens.exe not found: $exe"
}
if (-not (Test-Path -LiteralPath $sqlite)) {
    throw "sqlite3.dll not found: $sqlite"
}

if (Test-Path -LiteralPath $packageRoot) {
    Remove-Item -LiteralPath $packageRoot -Recurse -Force
}
New-Item -ItemType Directory -Path $packageRoot | Out-Null

function Copy-Path([string]$Source, [string]$Destination) {
    if (Test-Path -LiteralPath $Source -PathType Container) {
        New-Item -ItemType Directory -Path $Destination -Force | Out-Null
        Get-ChildItem -LiteralPath $Source -Force | ForEach-Object {
            Copy-Item -LiteralPath $_.FullName -Destination $Destination -Recurse -Force
        }
    } else {
        $parent = Split-Path -Parent $Destination
        if (-not (Test-Path -LiteralPath $parent)) {
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }
        Copy-Item -LiteralPath $Source -Destination $Destination -Force
    }
}

Copy-Path $exe (Join-Path $packageRoot "caselens.exe")
Copy-Path $sqlite (Join-Path $packageRoot "sqlite3.dll")

$crtCandidates = @(Get-ChildItem -Path "C:\Program Files\Microsoft Visual Studio\*\*\VC\Redist\MSVC\*\x64\Microsoft.VC*.CRT" -Directory -ErrorAction SilentlyContinue | Sort-Object FullName -Descending)
if ($crtCandidates.Count -eq 0) {
    throw "Microsoft Visual C++ runtime directory was not found"
}
$crtDir = $crtCandidates[0].FullName
foreach ($dll in @("msvcp140.dll", "vcruntime140.dll", "vcruntime140_1.dll")) {
    $source = Join-Path $crtDir $dll
    if (-not (Test-Path -LiteralPath $source)) {
        throw "Missing CRT file: $source"
    }
    Copy-Path $source (Join-Path $packageRoot $dll)
}

Copy-Path (Join-Path $root "config") (Join-Path $packageRoot "config")
Copy-Path (Join-Path $root "samples\demo") (Join-Path $packageRoot "samples\demo")
Copy-Path (Join-Path $root "database\001_initial.sql") (Join-Path $packageRoot "database\001_initial.sql")
Copy-Path (Join-Path $root "docs\schema.md") (Join-Path $packageRoot "docs\schema.md")
Copy-Path (Join-Path $root "docs\user-guide.md") (Join-Path $packageRoot "docs\user-guide.md")
Copy-Path (Join-Path $root "docs\toolchain.md") (Join-Path $packageRoot "docs\toolchain.md")
Copy-Path (Join-Path $root "docs\test-results.md") (Join-Path $packageRoot "docs\test-results.md")
Copy-Path (Join-Path $root "docs\benchmark.md") (Join-Path $packageRoot "docs\benchmark.md")
Copy-Path (Join-Path $root "docs\benchmark_results.json") (Join-Path $packageRoot "docs\benchmark_results.json")

$readme = @"
# CaseLens Lite $version - Windows x64 Release

Offline forensic triage for analyst-prepared Process, Network and Logon CSV/JSON
evidence. This package is self-contained and does not require Visual Studio,
CMake or vcpkg. It includes the executable, SQLite, the Microsoft Visual C++
runtime DLLs, default rules, a synthetic demo package and documentation.

## 1. Verify the package

From PowerShell in this folder:

```powershell
Get-Content .\SHA256SUMS.txt | ForEach-Object {
  `$hash, `$path = `$_ -split '\s+', 2
  `$actual = (Get-FileHash -LiteralPath `$path -Algorithm SHA256).Hash.ToLowerInvariant()
  if (`$actual -ne `$hash) { throw "Checksum mismatch: `$path" }
}
"All checksums verified."
```

## 2. Run the demo

```powershell
`$exe = ".\caselens.exe"
& `$exe create --out .\cases\CASE-001 --id CASE-001 --title "Demo" --analyst "Analyst"
& `$exe import --case .\cases\CASE-001 --package .\samples\demo
& `$exe timeline --case .\cases\CASE-001
& `$exe analyze --case .\cases\CASE-001 --rules .\config\rules.json --iocs .\samples\demo\iocs.json
& `$exe findings --case .\cases\CASE-001
& `$exe report --case .\cases\CASE-001
& `$exe verify --case .\cases\CASE-001
```

Expected demo result: 11 accepted records, 11 events and 6 findings
(2 high, 4 medium, 0 low).

## 3. Use your own evidence

1. Create a case folder with `create`.
2. Prepare a package containing `package.json` and Process, Network or Logon
   CSV/JSON files. Follow `docs/user-guide.md` and `samples/demo`.
3. Run `import`.
4. Review with `timeline`, `evidence` and `findings`.
5. Run `analyze` with `config/rules.json` and optionally `--iocs`.
6. Record analyst decisions with `review`.
7. Generate CSV/JSON/HTML reports with `report`.
8. Check evidence integrity with `verify`.

## Contents

| Path | Purpose |
|------|---------|
| `caselens.exe`, `sqlite3.dll`, `msvcp140.dll`, `vcruntime140*.dll` | Runtime |
| `config/rules.json` | Default Release 0.1 rule pack |
| `samples/demo/` | Synthetic Process/Network/Logon package |
| `docs/user-guide.md` | Step-by-step usage, input format and troubleshooting |
| `docs/schema.md`, `database/001_initial.sql` | Database schema guide |
| `docs/toolchain.md` | Build toolchain and vcpkg baseline |
| `docs/test-results.md` | Release/Debug test and CLI validation summary |
| `docs/benchmark.md`, `docs/benchmark_results.json` | Section 22 benchmark |
| `THIRD_PARTY_NOTICES.txt` | Dependency and runtime notices |
| `SHA256SUMS.txt` | SHA-256 for every packaged file |

## Exit codes

0=success, 2=invalid args/config/manifest/request, 3=data failure or partial
import, 4=operational failure, 5=integrity failure, 6=internal error.

See `docs/user-guide.md` for limitations and safe-use guidance.
"@
Set-Content -LiteralPath (Join-Path $packageRoot "README.md") -Value $readme -Encoding UTF8

$notices = New-Object System.Collections.Generic.List[string]
$notices.Add("CaseLens Lite $version - Third-Party Notices")
$notices.Add("")
$notices.Add("This package includes third-party components. Their copyright and license")
$notices.Add("notices are reproduced below. Microsoft Visual C++ runtime DLLs")
$notices.Add("(msvcp140.dll, vcruntime140.dll, vcruntime140_1.dll) are redistributed")
$notices.Add("under the Microsoft Visual Studio license terms:")
$notices.Add("https://visualstudio.microsoft.com/license-terms/")
$notices.Add("")
foreach ($port in @("cli11", "date", "gtest", "mio", "nlohmann-json", "sqlite3", "vincentlaucsb-classify-scalar", "vincentlaucsb-csv-parser")) {
    $path = Join-Path $root "build\vcpkg_installed\x64-windows\share\$port\copyright"
    if (Test-Path -LiteralPath $path) {
        $notices.Add("================================================================================")
        $notices.Add("Component: $port")
        $notices.Add("================================================================================")
        $notices.Add((Get-Content -LiteralPath $path -Raw))
        $notices.Add("")
    }
}
Set-Content -LiteralPath (Join-Path $packageRoot "THIRD_PARTY_NOTICES.txt") -Value ($notices -join "`r`n") -Encoding UTF8

$hashLines = New-Object System.Collections.Generic.List[string]
$files = Get-ChildItem -LiteralPath $packageRoot -Recurse -File | Sort-Object FullName
foreach ($file in $files) {
    $relative = $file.FullName.Substring($packageRoot.Length + 1).Replace("\", "/")
    $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $hashLines.Add("$hash  $relative")
}
Set-Content -LiteralPath (Join-Path $packageRoot "SHA256SUMS.txt") -Value ($hashLines -join "`r`n") -Encoding ASCII

$zipPath = Join-Path $distRoot "$packageName.zip"
if (Test-Path -LiteralPath $zipPath) {
    Remove-Item -LiteralPath $zipPath -Force
}
Compress-Archive -LiteralPath $packageRoot -DestinationPath $zipPath -CompressionLevel Optimal
$zipHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -LiteralPath ($zipPath + ".sha256") -Value "$zipHash  $packageName.zip`r`n" -Encoding ASCII

$binaryHash = (Get-FileHash -LiteralPath (Join-Path $packageRoot "caselens.exe") -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Output "Package: $packageRoot"
Write-Output "ZIP: $zipPath"
Write-Output "ZIP SHA-256: $zipHash"
Write-Output "caselens.exe SHA-256: $binaryHash"
