# CaseLens Lite - Test Results

Date: 2026-12-07
Host: Windows 11 Pro 10.0.26300, AMD Ryzen 5 PRO 7530U, 16 GiB RAM
Compiler: MSVC 14.52.37025 (Visual Studio 18 Community)
CMake: 4.4.4
vcpkg triplet: `x64-windows` (dynamic CRT)
vcpkg baseline: `277978ad2eddc3b05ecf288dcd33071968cd2f79`

## Automated suite

The GoogleTest/CTest suite contains 63 tests. All tests passed in both
configurations after the final cleanup and rebuild.

| Configuration | Command | Result |
|---------------|---------|--------|
| Release | `ctest --test-dir build -C Release --output-on-failure` | 63/63 passed, 5.13 s |
| Debug | `ctest --test-dir build -C Debug --output-on-failure` | 63/63 passed, 5.75 s |

Coverage includes:

- SHA-256 known-answer vectors.
- Timestamp parsing, UTC offset handling and edge/range checks.
- Host/account/path/domain/IP normalization and UTF-8 validation.
- CSV/JSON readers: BOM, quoted/multiline fields, duplicate headers and keys,
  row-width failures, record-size and record-count limits.
- Process/Network/Logon adapters: required/optional fields, numeric ranges,
  hashes, IP literals, protocol/outcome validation and invalid-text rejection.
- Rule pack and IOC configuration validation, including oversized integers and
  unknown fields.
- R01, R02, R03, R06, R07, R08 and typed IOC positive/negative/window-edge tests.
- Demo fixture counts, findings, severity distribution, report output and
  snapshot-integrity failure.
- Report import history across complete, partial and failed attempts, including
  latest-completed/partial/failed selection, per-import counts and diagnostics,
  while previously imported events remain intact.
- Duplicate import, stable finding IDs on reanalysis and interrupted-run
  recovery.
- Review status persistence, history append and no-op/oversized-note rejection.
- CSV/HTML/terminal escaping, including spreadsheet-formula neutralization.
- End-to-end CLI help/parse errors, create validation, full workflow, duplicate
  import, review, report, verify, tampered-snapshot exit code 5 and partial
  import exit code 3.

## CLI and release validation

- Demo workflow: create/import/timeline/analyze/findings/finding/evidence/
  review/report/verify/case-info all returned 0 on the untampered case.
- Tampered evidence snapshot: `verify` returned 5 and `report` returned 5 with
  an integrity-failure banner.
- Invalid review status and invalid timeline limit returned 2.
- A package containing a malformed CSV returned 3 with the failed-file count.
- The packaged executable was exercised from an isolated directory containing
  only the release files via `tools/validate-release.ps1`; all workflow,
  duplicate-import, analysis, review, report, verify and tampered-evidence checks
  passed.
- All 23 entries in the package `SHA256SUMS.txt` were re-hashed successfully.
- The ZIP checksum file matched the ZIP.

## Release artifacts

- Release folder: `dist\CaseLens-Lite-0.1.0-win64`
- ZIP: `dist\CaseLens-Lite-0.1.0-win64.zip`
- Release `caselens.exe` SHA-256:
  `62f72f2e6e6f8d553173a4aa2d37bc7c08b184320d2f60f5907f8ec4061b5132`
- The adjacent `.zip.sha256` file records the ZIP checksum; it is generated
  after the ZIP is finalized so it is not embedded inside the package.

## Benchmark

`tools/benchmark.ps1 -Records 50000 -RunCount 3` generated 50,000 synthetic
records (30,000 process, 15,000 network, 5,000 logon; 6,631,806 source bytes)
and measured create plus import and analyze in the Release build.

| Run | Temperature | Import (s) | Analyze (s) | Total (s) | Peak (MiB) |
|-----|-------------|------------|-------------|-----------|------------|
| 1 | cold | 11.0988 | 1.2230 | 12.3218 | 222.5 |
| 2 | warm | 12.1338 | 1.1732 | 13.3070 | 222.5 |
| 3 | warm | 12.2168 | 1.2281 | 13.4449 | 222.4 |

Median total: 13.3070 s. Slowest total: 13.4449 s. Peak working set:
233,283,584 bytes (222.5 MiB). This is within the manual's 60-second and
512 MiB limits. Full machine-readable data is in `docs/benchmark_results.json`.

## Limitations of this validation

- The benchmark is a synthetic bounded workload, not a claim about arbitrary
  real-world packages.
- Clean-machine validation was approximated by running the packaged files from
  an isolated directory on the build host; a separate physical machine was not
  available in this environment.
