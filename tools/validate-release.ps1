# CaseLens Lite - tools/validate-release.ps1
# Extracts the release ZIP to an isolated temporary directory, verifies package
# checksums and runs the demo workflow without using the developer build tree.

param(
    [string]$Package = "",
    [string]$Zip = ""
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($Zip)) {
    $Zip = Join-Path $root "dist\CaseLens-Lite-0.1.0-win64.zip"
}
$useZip = Test-Path -LiteralPath $Zip
if (-not $useZip -and [string]::IsNullOrWhiteSpace($Package)) {
    $Package = Join-Path $root "dist\CaseLens-Lite-0.1.0-win64"
}
if (-not $useZip -and -not (Test-Path -LiteralPath (Join-Path $Package "caselens.exe"))) {
    throw "Release package or ZIP not found: $Package / $Zip"
}

$stamp = [guid]::NewGuid().ToString("N")
$isolated = Join-Path ([System.IO.Path]::GetTempPath()) "caselens-release-$stamp"
New-Item -ItemType Directory -Path $isolated | Out-Null
try {
    if ($useZip) {
        Expand-Archive -LiteralPath $Zip -DestinationPath $isolated -Force
        $packageRoot = Get-ChildItem -LiteralPath $isolated -Directory |
            Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName "caselens.exe") } |
            Select-Object -First 1
        if ($null -eq $packageRoot) {
            if (Test-Path -LiteralPath (Join-Path $isolated "caselens.exe")) {
                $packageRoot = Get-Item -LiteralPath $isolated
            } else {
                throw "caselens.exe was not found after extracting $Zip"
            }
        } else {
            $packageRoot = Get-Item -LiteralPath $packageRoot.FullName
        }
    } else {
        $packageRoot = Join-Path $isolated "package"
        New-Item -ItemType Directory -Path $packageRoot | Out-Null
        Get-ChildItem -LiteralPath $Package -Force | ForEach-Object {
            Copy-Item -LiteralPath $_.FullName -Destination $packageRoot -Recurse -Force
        }
        $packageRoot = Get-Item -LiteralPath $packageRoot
    }

    $sumFile = Join-Path $packageRoot.FullName "SHA256SUMS.txt"
    if (-not (Test-Path -LiteralPath $sumFile)) {
        throw "SHA256SUMS.txt not found in package"
    }
    $checksumCount = 0
    foreach ($line in Get-Content -LiteralPath $sumFile) {
        $parts = $line -split '\s+', 2
        if ($parts.Count -ne 2) {
            throw "Malformed checksum line: $line"
        }
        $actual = (Get-FileHash -LiteralPath (Join-Path $packageRoot.FullName $parts[1]) `
            -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $parts[0]) {
            throw "Checksum mismatch: $($parts[1])"
        }
        $checksumCount++
    }
    Write-Output "Package checksums verified: $checksumCount files"

    $exe = Join-Path $packageRoot.FullName "caselens.exe"
    $caseDir = Join-Path $isolated "case"
    $demo = Join-Path $packageRoot.FullName "samples\demo"

    function Invoke-CaseLens {
        param([string[]]$Arguments)
        $text = & $exe @Arguments 2>&1 | Out-String
        return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $text }
    }

    function Assert-Exit($Result, [int]$Expected, [string]$Label) {
        if ($Result.ExitCode -ne $Expected) {
            throw "$Label returned $($Result.ExitCode), expected $Expected. Output: $($Result.Output)"
        }
    }

    function Assert-Contains($Result, [string]$Needle, [string]$Label) {
        if ($Result.Output.IndexOf($Needle, [System.StringComparison]::Ordinal) -lt 0) {
            throw "$Label output did not contain '$Needle'. Output: $($Result.Output)"
        }
    }

    $r = Invoke-CaseLens @("create", "--out", $caseDir, "--id", "CASE-RELEASE",
        "--title", "Release validation", "--analyst", "Tester")
    Assert-Exit $r 0 "create"

    $r = Invoke-CaseLens @("import", "--case", $caseDir, "--package", $demo)
    Assert-Exit $r 0 "import"
    Assert-Contains $r "Accepted records: 11" "import"
    Assert-Contains $r "Imported files: 3" "import"

    $r = Invoke-CaseLens @("import", "--case", $caseDir, "--package", $demo)
    Assert-Exit $r 0 "duplicate import"
    Assert-Contains $r "Skipped duplicate files: 3" "duplicate import"

    $r = Invoke-CaseLens @("timeline", "--case", $caseDir)
    Assert-Exit $r 0 "timeline"
    Assert-Contains $r "Showing 11 of 11 matching events" "timeline"

    $r = Invoke-CaseLens @("analyze", "--case", $caseDir,
        "--rules", (Join-Path $packageRoot.FullName "config\rules.json"),
        "--iocs", (Join-Path $demo "iocs.json"))
    Assert-Exit $r 0 "analyze"
    Assert-Contains $r "Findings: 6 (2 high, 4 medium, 0 low)" "analyze"

    $r = Invoke-CaseLens @("findings", "--case", $caseDir)
    Assert-Exit $r 0 "findings"
    Assert-Contains $r "6 findings" "findings"

    $r = Invoke-CaseLens @("finding", "--case", $caseDir, "--id", "1")
    Assert-Exit $r 0 "finding"
    Assert-Contains $r "Finding #1" "finding"

    $r = Invoke-CaseLens @("evidence", "--case", $caseDir, "--record", "1")
    Assert-Exit $r 0 "evidence"
    Assert-Contains $r "Raw record JSON" "evidence"

    $r = Invoke-CaseLens @("review", "--case", $caseDir, "--finding", "1",
        "--status", "benign", "--actor", "Tester", "--note", "release validation")
    Assert-Exit $r 0 "review"

    $r = Invoke-CaseLens @("report", "--case", $caseDir)
    Assert-Exit $r 0 "report"
    Assert-Contains $r "Integrity: verified" "report"

    $r = Invoke-CaseLens @("verify", "--case", $caseDir)
    Assert-Exit $r 0 "verify"
    Assert-Contains $r "Integrity verified." "verify"

    $r = Invoke-CaseLens @("case-info", "--case", $caseDir)
    Assert-Exit $r 0 "case-info"
    Assert-Contains $r "Records: 11" "case-info"
    Assert-Contains $r "Artifacts: 3" "case-info"

    $snapshot = Get-ChildItem -LiteralPath (Join-Path $caseDir "evidence") -Recurse -File |
        Where-Object { $_.FullName -notmatch "\\manifests\\" } |
        Select-Object -First 1
    if ($null -eq $snapshot) {
        throw "No evidence snapshot found"
    }
    Add-Content -LiteralPath $snapshot.FullName -Value "x" -NoNewline

    $r = Invoke-CaseLens @("verify", "--case", $caseDir)
    Assert-Exit $r 5 "tampered verify"
    Assert-Contains $r "Integrity failure." "tampered verify"

    $r = Invoke-CaseLens @("report", "--case", $caseDir)
    Assert-Exit $r 5 "tampered report"
    Assert-Contains $r "INTEGRITY FAILURE" "tampered report"

    Write-Output "Release validation passed: $isolated"
}
finally {
    Remove-Item -LiteralPath $isolated -Recurse -Force -ErrorAction SilentlyContinue
}
