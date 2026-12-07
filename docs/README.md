# CaseLens Lite - Documentation

Supporting documentation for CaseLens Lite Release 0.1. Start with the root
`README.md` for prerequisites and build steps, then use the guide below for
day-to-day operation.

## Reading order

1. `../README.md` - project overview, build from source, quick demo, release
   package and limitations.
2. `user-guide.md` - step-by-step install, case workflow, package format,
   exit codes, troubleshooting and safe-use guidance.
3. `toolchain.md` - exact compiler, CMake, vcpkg baseline and reproducible
   build/test commands.
4. `schema.md` - case database tables, constraints and integrity model.
5. `test-results.md` - recorded Release/Debug tests, CLI checks and packaging
   validation.
6. `benchmark.md` and `benchmark_results.json` - Section 22 performance evidence.

## Files

| File | Purpose |
|------|---------|
| `user-guide.md` | End-user workflow and input reference; packaged with releases |
| `toolchain.md` | Build environment and dependency versions; packaged with releases |
| `schema.md` | SQLite schema guide; packaged with releases |
| `test-results.md` | Latest automated and release validation evidence |
| `benchmark.md` | Benchmark method, environment and results |
| `benchmark_results.json` | Machine-readable benchmark output |

## Source of truth

`CaseLens_Lite_Development_Manual_v1.1_Revised.md` is the authoritative Release
0.1 specification. If code, tests and documentation disagree, treat the manual
as the requirement and raise the discrepancy for review.

## Validation commands

From the repository root after building:

```powershell
ctest --test-dir build -C Release --output-on-failure
ctest --test-dir build -C Debug --output-on-failure
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\package-release.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\validate-release.ps1
```
