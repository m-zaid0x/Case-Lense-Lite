# CaseLens Lite - Performance Benchmark

The manual requires a 50,000-record bounded synthetic import-and-analyze run
under 60 seconds and 512 MiB. This page records the method and result.

## Prerequisites

Build the Release executable first:

```powershell
cmake --build build --config Release
```

Start from the repository root in PowerShell.

## Step 1 - Run the benchmark

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\benchmark.ps1 `
  -Records 50000 -RunCount 3
```

The script generates a fresh package with 30,000 Process, 15,000 Network and
5,000 Logon records (50,000 total, 6,631,806 source bytes). For each run it
creates a fresh case, imports the package, runs the default rule pack and records
elapsed time and peak working set. Run 1 is cold; runs 2 and 3 are warm.

## Step 2 - Read the results

Machine-readable output is written to `docs/benchmark_results.json`. The
documented host produced:

| Run | Temperature | Import (s) | Analyze (s) | Total (s) | Peak (MiB) |
|-----|-------------|------------|-------------|-----------|------------|
| 1 | cold | 11.0988 | 1.2230 | 12.3218 | 222.5 |
| 2 | warm | 12.1338 | 1.1732 | 13.3070 | 222.5 |
| 3 | warm | 12.2168 | 1.2281 | 13.4449 | 222.4 |

- Median total: 13.3070 s.
- Slowest total: 13.4449 s.
- Peak working set: 233,283,584 bytes (222.5 MiB).
- Reconciliation: 50,000 records, 50,000 events, 3 artifacts, 0 rejected.

## Environment

| Item | Value |
|------|-------|
| CPU | AMD Ryzen 5 PRO 7530U with Radeon Graphics |
| RAM | 16,442,781,696 bytes (15.3 GiB) |
| OS | Windows 11 Pro 10.0.26300 |
| Compiler | MSVC 14.52.37025, Release |
| PowerShell | 5.1.26100.9818 |

## Conclusion

The measured workload is within both manual thresholds:

- Time: 13.4449 s slowest vs. 60 s limit.
- Memory: 233,283,584 bytes peak vs. 536,870,912-byte limit.

These values describe this synthetic workload on this host only. They do not
guarantee performance for arbitrary evidence sizes or content.
