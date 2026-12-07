# CaseLens Lite - Toolchain

This page records the exact build environment and reproducible commands for
CaseLens Lite Release 0.1.

## Versions

| Component | Version | Notes |
|-----------|---------|-------|
| OS | Windows 10/11 x64 | Build and runtime target |
| Compiler | MSVC 14.52.37025 | Visual Studio 18 Community, Desktop C++ workload |
| CMake | 4.4.4 | Minimum required: 3.24 |
| vcpkg | 2026-10-29 | Local vcpkg checkout; set `VCPKG_ROOT` to its folder |
| vcpkg baseline | `277978ad2eddc3b05ecf288dcd33071968cd2f79` | Pinned in `vcpkg.json` |
| vcpkg triplet | `x64-windows` | Dynamic CRT |
| C++ standard | C++17 | Required by the manual |

## Dependencies

| Port | Purpose |
|------|---------|
| nlohmann-json | Manifest, config, JSON inputs, serialized raw fields and exports |
| sqlite3 | Case persistence and indexed queries (`unofficial-sqlite3`) |
| cli11 | Commands, flags, help and validation |
| vincentlaucsb-csv-parser | Quoted CSV parsing and header handling |
| date | ISO timestamps to chrono UTC microseconds |
| gtest | Unit and integration tests |

## Step 1 - Open a developer shell

Open an x64 Developer PowerShell for Visual Studio 2022 or later and confirm:

```powershell
cmake --version
cl
```

`cl` must report an x64 MSVC compiler.

## Step 2 - Set vcpkg

Set `VCPKG_ROOT` once in your environment or current PowerShell session to your
vcpkg checkout, then verify it:

```powershell
Test-Path "$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake"
```

The last command must print `True`. The repository does not need a second local
vcpkg checkout. CMake manifest mode installs the pinned dependencies into the
build tree.

## Step 3 - Configure

Preset build (Visual Studio 18 generator):

```powershell
cmake --preset windows-msvc
```

Explicit build (Visual Studio 2022):

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64 `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-windows `
  -DBUILD_TESTING=ON
```

Use one generator, triplet and CRT linkage consistently. If an existing
`build/` directory was configured differently, remove it and configure again.

## Step 4 - Build and test

```powershell
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure

cmake --build build --config Debug
ctest --test-dir build -C Debug --output-on-failure
```

With presets:

```powershell
cmake --build --preset release
ctest --preset release
cmake --build --preset debug
ctest --preset debug
```

The build produces `build\Release\caselens.exe` and
`build\Release\caselens_tests.exe`. vcpkg copies runtime DLLs such as
`sqlite3.dll` beside the executables.

## CRT linkage

The project uses the `x64-windows` triplet, which links the dynamic MSVC
runtime. Keep `msvcp140.dll`, `vcruntime140.dll` and `vcruntime140_1.dll` beside
the executable when packaging. Do not mix static and dynamic CRT linkage in one
deployment.

## Reproducibility notes

- `vcpkg.json` pins the baseline commit.
- `CMakePresets.json` records the tested generator, x64 architecture, build
  directory, triplet and test presets.
- `tools/package-release.ps1` selects the newest Visual C++ runtime redist
  directory on the build host.
- `tools/validate-release.ps1` tests the packaged files outside the developer
  build tree.

## Status

The toolchain is installed on the documented host. The project configures,
builds and passes all 63 GoogleTest cases in Release and Debug. See
`test-results.md` for the latest run.
