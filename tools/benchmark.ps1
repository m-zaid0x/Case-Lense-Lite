# CaseLens Lite - tools/benchmark.ps1
# Generates a bounded 50,000-record synthetic package and measures import+analyze.
# Usage: powershell -ExecutionPolicy Bypass -File tools\benchmark.ps1 [-Records 50000]

param(
    [int]$Records = 50000,
    [string]$BuildConfig = "Release",
    [int]$RunCount = 3
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root "build\$BuildConfig\caselens.exe"
$rules = Join-Path $root "config\rules.json"
$work = Join-Path $root "build\benchmark"
$resultsPath = Join-Path $root "docs\benchmark_results.json"

if (-not (Test-Path -LiteralPath $exe)) {
    throw "caselens.exe not found: $exe"
}
if (-not (Test-Path -LiteralPath $rules)) {
    throw "rules.json not found: $rules"
}

if (Test-Path -LiteralPath $work) {
    Remove-Item -LiteralPath $work -Recurse -Force
}
New-Item -ItemType Directory -Path $work | Out-Null
$package = Join-Path $work "package"
New-Item -ItemType Directory -Path $package | Out-Null

$processCount = [int][Math]::Floor($Records * 0.60)
$networkCount = [int][Math]::Floor($Records * 0.30)
$logonCount = $Records - $processCount - $networkCount
if ($logonCount -lt 0) { $logonCount = 0 }

function New-Timestamp([int]$index, [int]$stepSeconds) {
    return ([datetimeoffset]::new(2026, 1, 1, 0, 0, 0, [TimeSpan]::Zero)).
        AddSeconds([double]($index * $stepSeconds)).
        ToString("yyyy-MM-ddTHH:mm:ssZ")
}

$utf8 = [System.Text.UTF8Encoding]::new($false)

$processPath = Join-Path $package "processes.csv"
$writer = [System.IO.StreamWriter]::new($processPath, $false, $utf8)
try {
    $writer.WriteLine("timestamp,host,user,process_id,parent_process_id,image,parent_image,command_line,process_guid")
    for ($i = 0; $i -lt $processCount; $i++) {
        $hostName = "LAB-PC-{0:D2}" -f (($i % 5) + 1)
        $user = "LAB\student{0:D2}" -f (($i % 20) + 1)
        $image = if (($i % 2) -eq 0) { "C:\Windows\System32\cmd.exe" } else { "C:\Windows\System32\notepad.exe" }
        $writer.WriteLine(("{0},{1},{2},{3},{4},{5},C:\Windows\explorer.exe,cmd /c echo {6},proc-{6:D10}" -f `
            (New-Timestamp $i 3), $hostName, $user, (1000 + $i), (900 + $i), $image, $i))
    }
}
finally {
    $writer.Dispose()
}

$networkPath = Join-Path $package "network.csv"
$writer = [System.IO.StreamWriter]::new($networkPath, $false, $utf8)
try {
    $writer.WriteLine("timestamp,host,user,destination_ip,destination_port,destination_domain,protocol,process_id,image,process_guid")
    for ($i = 0; $i -lt $networkCount; $i++) {
        $hostName = "LAB-PC-{0:D2}" -f (($i % 5) + 1)
        $user = "LAB\student{0:D2}" -f (($i % 20) + 1)
        $ip = "192.0.2.{0}" -f (($i % 250) + 1)
        $domain = "example{0:D2}.com" -f ($i % 100)
        $port = if (($i % 2) -eq 0) { 443 } else { 80 }
        $writer.WriteLine(("{0},{1},{2},{3},{4},{5},tcp,{6},C:\Windows\System32\cmd.exe,proc-{6:D10}" -f `
            (New-Timestamp $i 2), $hostName, $user, $ip, $port, $domain, (2000 + $i)))
    }
}
finally {
    $writer.Dispose()
}

$logonPath = Join-Path $package "logons.csv"
$writer = [System.IO.StreamWriter]::new($logonPath, $false, $utf8)
try {
    $writer.WriteLine("timestamp,host,user,outcome,source_ip,logon_type")
    for ($i = 0; $i -lt $logonCount; $i++) {
        $hostName = "LAB-PC-{0:D2}" -f (($i % 5) + 1)
        $user = "LAB\student{0:D2}" -f (($i % 20) + 1)
        $ip = "198.51.100.{0}" -f (($i % 250) + 1)
        $writer.WriteLine(("{0},{1},{2},success,{3},3" -f `
            (New-Timestamp $i 10), $hostName, $user, $ip))
    }
}
finally {
    $writer.Dispose()
}

$manifest = [ordered]@{
    schema_version = 1
    package_id = "SYNTHETIC-BENCHMARK-$Records"
    data_classification = "synthetic"
    artifacts = @(
        [ordered]@{ path = "processes.csv"; category = "process"; format = "csv"; source_tool = "CaseLens benchmark generator" },
        [ordered]@{ path = "network.csv"; category = "network"; format = "csv"; source_tool = "CaseLens benchmark generator" },
        [ordered]@{ path = "logons.csv"; category = "logon"; format = "csv"; source_tool = "CaseLens benchmark generator" }
    )
}
$manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $package "package.json") -Encoding UTF8

$processBytes = (Get-Item -LiteralPath $processPath).Length
$networkBytes = (Get-Item -LiteralPath $networkPath).Length
$logonBytes = (Get-Item -LiteralPath $logonPath).Length
$totalBytes = $processBytes + $networkBytes + $logonBytes

function Invoke-CaseLens {
    param([string[]]$Arguments)

    $stamp = [guid]::NewGuid().ToString("N")
    $stdout = Join-Path $work "stdout-$stamp.txt"
    $stderr = Join-Path $work "stderr-$stamp.txt"
    $exitFile = Join-Path $work "exit-$stamp.txt"
    $scriptPath = Join-Path $work "run-$stamp.cmd"
    $argumentLine = ($Arguments | ForEach-Object { '"' + ($_ -replace '"', '\"') + '"' }) -join ' '

    $scriptLines = @(
        "@echo off",
        ('"' + $exe + '" ' + $argumentLine + ' > "' + $stdout + '" 2> "' + $stderr + '"'),
        ('echo %ERRORLEVEL% > "' + $exitFile + '"')
    )
    Set-Content -LiteralPath $scriptPath -Value $scriptLines -Encoding ASCII

    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $wrapper = Start-Process -FilePath $env:ComSpec `
        -ArgumentList ('/d /c "' + $scriptPath + '"') -PassThru -NoNewWindow

    $peak = 0
    while (-not $wrapper.HasExited) {
        $samples = Get-Process -Name "caselens" -ErrorAction SilentlyContinue
        foreach ($sample in $samples) {
            if ($sample.PeakWorkingSet64 -gt $peak) {
                $peak = $sample.PeakWorkingSet64
            }
            $sample.Dispose()
        }
        Start-Sleep -Milliseconds 20
    }
    $wrapper.WaitForExit()
    $watch.Stop()

    $output = if (Test-Path -LiteralPath $stdout) { Get-Content -LiteralPath $stdout -Raw } else { "" }
    $errorText = if (Test-Path -LiteralPath $stderr) { Get-Content -LiteralPath $stderr -Raw } else { "" }
    $exitCode = -1
    if (Test-Path -LiteralPath $exitFile) {
        $exitCode = [int]((Get-Content -LiteralPath $exitFile -Raw).Trim())
    }
    Remove-Item -LiteralPath $stdout, $stderr, $exitFile, $scriptPath -Force -ErrorAction SilentlyContinue

    return [pscustomobject]@{
        ExitCode = $exitCode
        Seconds = [Math]::Round($watch.Elapsed.TotalSeconds, 4)
        PeakWorkingSetBytes = [int64]$peak
        Output = $output
        Error = $errorText
    }
}

$runResults = @()
for ($i = 1; $i -le $RunCount; $i++) {
    $caseDir = Join-Path $work ("case-{0}" -f $i)
    if (Test-Path -LiteralPath $caseDir) { Remove-Item -LiteralPath $caseDir -Recurse -Force }

    $create = Invoke-CaseLens @("create", "--out", $caseDir, "--id", ("BENCH-{0}" -f $i), "--title", "Benchmark", "--analyst", "Benchmark")
    if ($create.ExitCode -ne 0) { throw "create failed: $($create.Error)" }

    $import = Invoke-CaseLens @("import", "--case", $caseDir, "--package", $package)
    if ($import.ExitCode -ne 0) { throw "import failed: $($import.Error) $($import.Output)" }

    $analyze = Invoke-CaseLens @("analyze", "--case", $caseDir, "--rules", $rules)
    if ($analyze.ExitCode -ne 0) { throw "analyze failed: $($analyze.Error) $($analyze.Output)" }

    $total = [Math]::Round($import.Seconds + $analyze.Seconds, 4)
    $peak = [Math]::Max($import.PeakWorkingSetBytes, $analyze.PeakWorkingSetBytes)
    $runResults += [pscustomobject][ordered]@{
        run = $i
        temperature = if ($i -eq 1) { "cold" } else { "warm" }
        import_seconds = $import.Seconds
        analyze_seconds = $analyze.Seconds
        total_seconds = $total
        import_peak_bytes = $import.PeakWorkingSetBytes
        analyze_peak_bytes = $analyze.PeakWorkingSetBytes
        peak_bytes = $peak
    }
}

function Get-Median([double[]]$values) {
    $sorted = $values | Sort-Object
    $count = $sorted.Count
    if (($count % 2) -eq 1) {
        return [Math]::Round($sorted[[int][Math]::Floor($count / 2)], 4)
    }
    return [Math]::Round(($sorted[$count / 2 - 1] + $sorted[$count / 2]) / 2.0, 4)
}

$totals = @($runResults | ForEach-Object { [double]$_.total_seconds })
$peaks = @($runResults | ForEach-Object { [double]$_.peak_bytes })
$median = Get-Median $totals
$slowest = ($totals | Measure-Object -Maximum).Maximum
$peakMax = ($peaks | Measure-Object -Maximum).Maximum

$cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name
$computer = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
$machine = [ordered]@{
    cpu = $cpu
    physical_memory_bytes = [int64]$computer.TotalPhysicalMemory
    os = ("{0} {1}" -f $os.Caption, $os.Version)
    powershell = $PSVersionTable.PSVersion.ToString()
    build_configuration = $BuildConfig
}

$dataset = [ordered]@{
    records = $Records
    process_records = $processCount
    network_records = $networkCount
    logon_records = $logonCount
    process_file_bytes = $processBytes
    network_file_bytes = $networkBytes
    logon_file_bytes = $logonBytes
    total_source_bytes = $totalBytes
    package = $package
}

$summary = [ordered]@{
    generated_utc = [datetime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
    machine = $machine
    dataset = $dataset
    runs = $runResults
    median_total_seconds = $median
    slowest_total_seconds = $slowest
    peak_bytes = $peakMax
    threshold_seconds = 60
    threshold_bytes = 536870912
    within_time = ($slowest -lt 60)
    within_memory = ($peakMax -lt 536870912)
}

$summary | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $resultsPath -Encoding UTF8

$summary | ConvertTo-Json -Depth 8

