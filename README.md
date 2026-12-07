# CaseLens Lite

**Release 0.1 | Windows 10/11 x64 | C++17 / MSVC**

CaseLens Lite is an offline command-line digital-forensics triage tool. It
imports analyst-prepared CSV/JSON evidence packages, preserves evidence
snapshots with SHA-256 hashes, creates a UTC event timeline, runs configured
detection rules, supports analyst review, generates reports and verifies stored
evidence integrity.

> **Scope warning:** CaseLens Lite does not acquire logs directly from Windows,
> parse native EVTX files, monitor endpoints, collect memory or prove that
> activity is malicious. Release 0.1 supports Process, Network and Logon
> records only. Task and Autorun support are deferred. Findings are triage
> leads for human review.

The Release 0.1 specification is
`CaseLens_Lite_Development_Manual_v1.1_Revised.md`. It is the authoritative
requirement document for behavior, limits and validation.

## Contents

- [Capabilities and release scope](#capabilities-and-release-scope)
- [Requirements](#requirements)
- [Paths used in examples](#paths-used-in-examples)
- [Quick start from a release package](#quick-start-from-a-release-package)
- [Build from source](#build-from-source)
- [Command reference](#command-reference)
- [Standard investigation workflow](#standard-investigation-workflow)
- [Evidence package format](#evidence-package-format)
- [Supported record fields](#supported-record-fields)
- [Analysis rules and findings](#analysis-rules-and-findings)
- [Reports](#reports)
- [Integrity verification](#integrity-verification)
- [Repository layout](#repository-layout)
- [Architecture](#architecture)
- [Troubleshooting](#troubleshooting)
- [Forensic handling notes](#forensic-handling-notes)
- [Limitations](#limitations)
- [Documentation](#documentation)
- [Exit codes](#exit-codes)
- [Release validation](#release-validation)
- [License](#license)

## Capabilities and release scope

| Feature | Release 0.1 |
|---------|-------------|
| Case creation and local SQLite case storage | Supported |
| CSV/JSON package import | Supported |
| SHA-256 evidence snapshots | Supported |
| Process, Network and Logon event records | Supported |
| UTC timeline | Supported |
| Rule-based triage and typed IOC matching | Supported |
| Finding inspection and analyst review | Supported |
| CSV/JSON/HTML reporting and evidence manifest | Supported |
| Evidence snapshot verification | Supported |
| Native EVTX parsing or direct Windows collection | Not supported |
| Task Scheduler or Autorun analysis | Phase 2 |
| Memory forensics, live monitoring, GUI, remote agents, AI or cloud services | Not supported |

The tool analyzes prepared data; it does not collect it. Renaming an `.evtx`
file to `.csv` or `.json` does not convert it into a supported evidence format.

## Requirements

### To run a release package

- Windows 10 or Windows 11 x64.
- PowerShell 5.1 or later for the documented examples.
- No installer, Visual Studio, CMake or vcpkg is required.

### To build from source

- Windows 10 or Windows 11 x64.
- Visual Studio 2022 or later with the Desktop development with C++ workload.
- Windows SDK and an x64 developer PowerShell prompt.
- CMake 3.24 or later.
- Git.
- vcpkg with the manifest-mode dependencies in `vcpkg.json`.

The recorded validation host used Visual Studio 18 Community (MSVC
14.52.37025), CMake 4.4.4 and the `x64-windows` vcpkg triplet with the dynamic
MSVC runtime.

## Paths used in examples

Replace `DIRECTORY_PATH` before running the commands. It is the folder where you
cloned or extracted CaseLens Lite.

```powershell
$DIRECTORY_PATH = "DIRECTORY_PATH"

$CASE_PATH = "$DIRECTORY_PATH\cases\case001"
$PACKAGE_PATH = "$DIRECTORY_PATH\samples\demo"
$RULES_PATH = "$DIRECTORY_PATH\config\rules.json"
$IOCS_PATH = "$DIRECTORY_PATH\samples\demo\iocs.json"
$exe = "$DIRECTORY_PATH\build\Release\caselens.exe"
```

When using an extracted release package, set `$DIRECTORY_PATH` to the extracted
release folder and set `$exe` as follows:

```powershell
$exe = "$DIRECTORY_PATH\caselens.exe"
```

Case folders must be on a local drive. Network shares are not supported for
case operations.

## Quick start from a release package

1. Extract `CaseLens-Lite-0.1.0-win64.zip` to `$DIRECTORY_PATH`.
2. Open PowerShell in that folder.
3. Verify the packaged files:

```powershell
Get-Content .\SHA256SUMS.txt | ForEach-Object {
  $hash, $path = $_ -split '\s+', 2
  $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actual -ne $hash) { throw "Checksum mismatch: $path" }
}
"All checksums verified."
```

4. Run the complete synthetic demo workflow:

```powershell
& $exe create --out $CASE_PATH --id CASE-DEMO-001 `
  --title "Demo case" --analyst "Analyst" --description "Synthetic demo"
& $exe import --case $CASE_PATH --package $PACKAGE_PATH
& $exe timeline --case $CASE_PATH --limit 5
& $exe analyze --case $CASE_PATH --rules $RULES_PATH --iocs $IOCS_PATH
& $exe findings --case $CASE_PATH
& $exe finding --case $CASE_PATH --id 1
& $exe evidence --case $CASE_PATH --record 1
& $exe review --case $CASE_PATH --finding 1 `
  --status needs-investigation --actor "Analyst" `
  --note "Validate related process and network records."
& $exe report --case $CASE_PATH
& $exe verify --case $CASE_PATH
& $exe case-info --case $CASE_PATH
```

The demo produces 11 accepted records, 11 events, 3 artifacts and 6 findings
(2 high, 4 medium, 0 low). Reports are written under the case `reports`
folder. Open the exact `report.html` path printed by the command.

## Build from source

### Step 1 - Get the source

```powershell
$DIRECTORY_PATH = "DIRECTORY_PATH"
Set-Location $DIRECTORY_PATH
```

### Step 2 - Prepare vcpkg

Set `VCPKG_ROOT` once in your environment or current PowerShell session to your
vcpkg checkout, then verify it:

```powershell
Test-Path "$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake"
```

The last command must print `True`. The project pins its dependency baseline in
`vcpkg.json` at `277978ad2eddc3b05ecf288dcd33071968cd2f79`. Do not mix vcpkg
triplets or static and dynamic CRT linkage.

### Step 3 - Configure

If your Visual Studio installation provides the `Visual Studio 18 2026`
generator used by `CMakePresets.json`:

```powershell
cmake --preset windows-msvc
```

For Visual Studio 2022, configure explicitly:

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64 `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET=x64-windows `
  -DBUILD_TESTING=ON
```

If `build/` was previously configured with a different generator, triplet or
CRT linkage, delete `build/` and configure again.

### Step 4 - Build

With presets:

```powershell
cmake --build --preset release
```

Without presets:

```powershell
cmake --build build --config Release
```

For Debug use `cmake --build --preset debug` or
`cmake --build build --config Debug`. The executable is
`build\Release\caselens.exe`; vcpkg places runtime files such as `sqlite3.dll`
beside it.

### Step 5 - Test

```powershell
ctest --test-dir build -C Release --output-on-failure
ctest --test-dir build -C Debug --output-on-failure
```

With presets:

```powershell
ctest --preset release
ctest --preset debug
```

The suite contains 63 GoogleTest cases covering readers, adapters,
normalization, path safety, hashing, timestamps, rules, report safety, import
history, integrity failures, review persistence and the compiled CLI workflow.

### Step 6 - Build and validate a release package

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\package-release.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\validate-release.ps1
```

The package is written to `dist\CaseLens-Lite-0.1.0-win64` with a ZIP and
SHA-256 files. Validation extracts the ZIP into an isolated temporary directory,
verifies the package checksums and runs the full demo workflow, duplicate import
and tampered-evidence checks.

## Command reference

General form: `$exe <command> [options]`. Every command except `create`
requires `--case <case-folder>`. Quote paths containing spaces. Use one case
folder per investigation and do not run multiple CaseLens Lite processes
against the same case at once. Run `<command> --help` for the exact options
accepted by the compiled build; the executable help is authoritative if it
differs from this summary.

| Command | Syntax | Purpose |
|---------|--------|---------|
| `create` | `create --out DIR --id ID --title TITLE --analyst NAME [--description TEXT]` | Create a case folder and database; refuses a non-empty destination |
| `import` | `import --case DIR --package DIR` | Validate, snapshot, hash, parse and store an evidence package |
| `timeline` | `timeline --case DIR [--category C] [--host H] [--user U] [--image I] [--from T] [--to T] [--limit N] [--offset N]` | Query events in UTC order; limit is 1-1000, default 100 |
| `analyze` | `analyze --case DIR --rules FILE [--iocs FILE]` | Run the enabled rule pack and persist a completed analysis |
| `findings` | `findings --case DIR [--severity low\|medium\|high] [--analysis ID]` | List findings from the latest completed analysis by default |
| `finding` | `finding --case DIR --id ID [--analysis ID]` | Show one finding with evidence locators and review history |
| `evidence` | `evidence --case DIR --record ID` | Inspect a raw source record and its artifact snapshot |
| `review` | `review --case DIR --finding ID --status STATUS --actor NAME [--note TEXT]` | Change review status and append local review history |
| `report` | `report --case DIR [--analysis ID]` | Write timeline CSV, findings JSON, static HTML and evidence manifest |
| `verify` | `verify --case DIR` | Re-hash evidence snapshots and report integrity failures |
| `case-info` | `case-info --case DIR` | Show case metadata and row/artifact counts |

Important behavior:

- `import` reports accepted/rejected counts, duplicate skips, file failures and
  diagnostics. Re-importing the same unchanged artifact is skipped as a
  duplicate. Invalid rows are not treated as events.
- `timeline` normalizes event time to UTC and sorts chronologically. Time
  boundaries are inclusive.
- Omitting `analyze --iocs` uses an empty IOC set; it does not reuse a previous
  file. Record the returned analysis ID.
- `findings`, `finding` and `report` use the latest completed analysis by
  default. Use `--analysis ID` to select a completed historical run.
- `review` statuses are `unreviewed`, `needs-investigation`, `benign` and
  `confirmed-suspicious`. A review requires a non-empty actor and must change
  the status or provide a note.
- `report` prints a status/path message; stdout is not the HTML body. Open the
  generated `report.html` path. There is no native PDF generator.
- `verify` checks snapshots against recorded hashes. It does not prove original
  acquisition authenticity or protect the database from a privileged editor.

## Standard investigation workflow

1. **Prepare evidence:** obtain it only with authorization, preserve original
   exports, normalize working copies into supported schemas and document
   collection and conversion.
2. **Create a case:** use `create` with a new destination.
3. **Import:** use `import`; reconcile accepted/rejected counts and diagnostics
   against the source export.
4. **Review timeline:** use `timeline`; narrow by host and UTC window where
   needed.
5. **Analyze:** use `analyze` with the configured rules and record the analysis
   ID.
6. **List findings:** use `findings`; prioritize high-severity leads without
   assuming they prove compromise.
7. **Inspect:** use `finding` and then `evidence` for source context.
8. **Document disposition:** use `review` with a meaningful note.
9. **Generate report:** use `report`; open the path printed by the program.
10. **Verify:** use `verify`; preserve and investigate any integrity failure.
11. **Confirm case state:** use `case-info`; retain the case, source exports and
    conversion notes under policy.

The end-to-end demo sequence in
[Quick start from a release package](#quick-start-from-a-release-package)
follows this workflow.

## Evidence package format

```text
EvidencePackage/
  package.json
  processes.csv
  network.csv
  logons.csv
  iocs.json
```

Example `package.json`:

```json
{
  "schema_version": 1,
  "package_id": "SYNTHETIC-DEMO-001",
  "data_classification": "synthetic",
  "artifacts": [
    {"path":"processes.csv","category":"process","format":"csv","source_tool":"Synthetic lab fixture"},
    {"path":"network.csv","category":"network","format":"csv","source_tool":"Synthetic lab fixture"},
    {"path":"logons.csv","category":"logon","format":"csv","source_tool":"Synthetic lab fixture"}
  ]
}
```

Manifest requirements:

- `schema_version`: integer `1`.
- `package_id`: non-empty string.
- `data_classification`: `synthetic` or `authorized`.
- `artifacts`: non-empty array.
- Each artifact has a unique relative `path`, supported `category`, `format`
  (`csv` or `json`) and non-empty `source_tool`.
- Release 0.1 categories are `process`, `network` and `logon`.

Use `authorized` only for real evidence you are permitted to process. Paths
must remain within the package. Absolute/UNC/drive-relative paths, `..`,
duplicate paths and symlinks/junctions are not valid. Do not place the case
folder inside the input package.

Record-level input limits:

- 100,000 records per package.
- 50 MiB per input file; 200 MiB per package.
- 256 KiB per logical record; up to 1,000 persisted diagnostics per import.

## Supported record fields

Files are UTF-8. CSV has one header row; JSON is an array of objects. Required
values must be present and valid. Never invent missing data.

| Category | Required fields | Optional fields |
|----------|-----------------|-----------------|
| Process | `timestamp`, `host`, `process_id`, `image` | `user`, `process_guid`, `parent_process_guid`, `parent_process_id`, `parent_image`, `command_line`, `sha256` |
| Network | `timestamp`, `host`, `destination_ip`, `destination_port` | `user`, `process_guid`, `process_id`, `image`, `protocol`, `destination_domain` |
| Logon | `timestamp`, `host`, `user`, `outcome` | `source_ip`, `logon_type` |

Example CSV headers:

```csv
timestamp,host,process_id,image,parent_process_id,parent_image,command_line,user,process_guid,parent_process_guid,sha256
timestamp,host,destination_ip,destination_port,process_guid,process_id,image,protocol,destination_domain,user
timestamp,host,user,outcome,source_ip,logon_type
```

CSV requirements: UTF-8 with optional BOM, comma delimiter, one header row,
standard quoting and consistent row width. Empty optional cells mean absent;
empty required values are invalid. Missing or duplicate headers and row-width
errors reject the whole file.

JSON requirements: UTF-8 array of objects with unique keys. Malformed JSON or
duplicate keys reject the whole file; scalar rows are rejected individually.
Required fields cannot be null.

Timestamps should include a known numeric timezone offset, for example
`2026-01-15T10:30:00Z` or `2026-01-15T15:30:00+05:00`. Do not guess timezone or
daylight-saving offsets. The accepted range is 1970-01-01 through 2100-12-31.

## Analysis rules and findings

| Rule | Purpose |
|------|---------|
| R01 | Office application spawning a shell/script host |
| R02 | Encoded PowerShell command argument |
| R03 | Script path in a configured writable location |
| R06 | Repeated logon failures (5 in 300 seconds) |
| R07 | Successful logon after a failure cluster (600 seconds) |
| R08 | Process followed by network activity (120 seconds) |
| IOC | Typed exact match for SHA-256, IPv4, IPv6, domain or executable |

R04 and R05 are Phase 2 and must not be enabled or counted in Release 0.1.
Task and Autorun analysis is deferred.

A finding should be assessed using its rule ID/version, severity, explanation,
host/process/account/network context, evidence records and review history.
Severity prioritizes investigation; it is not a probability score or proof of
compromise. PowerShell, Office child processes, unfamiliar IPs and failed
logons can have legitimate explanations.

IOC input uses:

```json
{ "schema_version": 1, "indicators": [ { "type": "ipv4", "value": "192.0.2.10", "label": "demo" } ] }
```

Supported types are `sha256`, `ipv4`, `ipv6`, `domain` and `executable`. Values
are normalized and duplicate typed values are merged while labels are retained.

## Reports

Reports are written under the case `reports` directory:

```text
case001/
  reports/
    <generated-report-folder>/
      timeline.csv
      findings.json
      report.html
      evidence_manifest.json
```

| File | Use |
|------|-----|
| `timeline.csv` | Tabular event timeline with spreadsheet-formula neutralization |
| `findings.json` | Structured findings, evidence references and import history |
| `report.html` | Static, escaped human-readable report with restrictive CSP |
| `evidence_manifest.json` | Artifact metadata and integrity references |

Reports retain every import attempt: latest attempt, latest completed, latest
partial and latest failed/interrupted import, with per-import counts,
classification, manifest hash and diagnostics. Earlier successfully imported
events remain visible after a later failed attempt.

Open the exact `report.html` path printed by the program. Redirecting stdout to
an `.html` file only saves the status text, not the HTML document.

## Integrity verification

A passing `verify` means each checked snapshot matches its recorded hash. It
does not independently prove source authenticity, collection completeness,
correct source clock, correct conversion or a tamper-proof chain of custody. If
verification fails, preserve the case, record the output and investigate. Do not
silently replace evidence or overwrite a snapshot to obtain a passing result.

## Repository layout

```text
CaseLens Lite/
  CMakeLists.txt              CMake build for the core library, CLI and tests
  CMakePresets.json           Optional Windows MSVC/vcpkg presets
  vcpkg.json                  Pinned dependencies and baseline
  config/rules.json           Release 0.1 rule pack (no R04/R05)
  database/001_initial.sql    Readable SQLite schema reference
  include/caselens/           Public C++ headers
  src/                        CLI, core, import, storage, analysis, review, report
  samples/demo/               Synthetic Process/Network/Logon example package
  tests/                      GoogleTest unit, integration and CLI tests
  tools/                      Benchmark, packaging and release validation scripts
  docs/                       User guide, schema, toolchain, tests and benchmark
  dist/                       Generated release folder and ZIP (not required to build)
```

`CaseLens_Lite_Development_Manual_v1.1_Revised.md` is retained at the root
because it is the authoritative specification.

## Architecture

```text
wmain
  -> Commands (CLI11)
       -> CaseService / Database (SQLite)
       -> Import: PackageValidator -> Readers -> Adapters -> Importer
       -> Analysis: Correlation -> RuleEngine
       -> ReviewService
       -> ReportService (generate / verify)
```

The CLI depends on services; services depend on repositories and utilities.
Readers do not call report code, and rules do not modify imported facts.

## Troubleshooting

| Symptom | Action |
|---------|--------|
| Case path not found | Check `--case` and quote paths containing spaces |
| Manifest error | Validate `package.json`, required keys, categories, formats and relative paths |
| Invalid timestamp | Supply a supported timestamp with an explicit numeric offset |
| Invalid IP | Validate the literal IP; do not put a hostname in an IP field |
| Missing required field | Correct the working copy only from source evidence; do not fabricate values |
| Malformed JSON | Validate syntax and duplicate keys before import |
| `UNSUPPORTED_VERSION` | Use a supported Release 0.1 schema/category |
| `PATH_ESCAPE` | Correct the relative package path; do not bypass path checks |
| Duplicate files skipped | Expected when the same artifact identity already exists |
| Case is busy | Close the process holding the case lock; do not delete a live lock |
| No findings | Check accepted records, field mapping, enabled rules and selected analysis |
| No R08 | Check host, process identifiers, timestamps, the 120-second window and related process activity |
| HTML contains "Report written to..." | Stdout was saved; open the generated `report.html` path instead |
| Integrity failure | Preserve the case and investigate; do not overwrite evidence snapshots |
| Unexpected internal error (6) | Keep the case folder and command output for review; rerun on a copy if needed |

For exact options and error details, run the compiled executable's `--help` and
read the actual diagnostic output.

## Forensic handling notes

- Only process evidence you are authorized to handle.
- Preserve original exports and normalize working copies.
- Record source host, collection time, export method, analyst and conversion
  steps.
- Never fabricate timestamps, users, IPs, process IDs or missing fields.
- Keep real evidence out of public repositories and synthetic classroom
  packages.
- A rule match is an investigative lead, not proof of malicious intent.
- A successful hash check does not prove original acquisition authenticity.
- Local review history is not a tamper-proof audit log.
- CaseLens Lite is not a complete forensic acquisition suite.
- Always work on a copy of evidence and follow your organization's
  evidence-handling policy.

## Limitations

- Windows 10/11 x64 with MSVC only; no cross-platform support claim.
- Offline analyst-exported CSV/JSON only; no native EVTX parsing or acquisition.
- Correlation is conservative. Tentative PID joins and source-reported parent
  images are review indicators, not independently verified proof.
- Local review history is append-only in normal use but is not tamper-proof
  against someone with database access.
- The benchmark describes the documented synthetic workload on the validation
  host; it is not a guarantee for arbitrary evidence.
- Clean-machine validation used an isolated directory on the build host, not a
  separate physical machine.

## Documentation

- `docs/user-guide.md` - step-by-step workflow, package format, exit codes,
  troubleshooting and safety notes.
- `docs/toolchain.md` - tool versions, vcpkg baseline and build commands.
- `docs/schema.md` - case database tables and constraints.
- `docs/test-results.md` - latest Release/Debug tests and release validation.
- `docs/benchmark.md` - benchmark method and results.
- Module READMEs under `src/`, `include/caselens/`, `tests/`, `config/`,
  `database/` and `samples/demo/`.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 2 | Invalid arguments, configuration, manifest, schema or request |
| 3 | Data failure or partial import |
| 4 | Filesystem, lock, database or output failure |
| 5 | Evidence integrity failure |
| 6 | Internal error |

## Release validation

Latest recorded results are in `docs/test-results.md`. The release package
contains `SHA256SUMS.txt`; `tools/validate-release.ps1` extracts the ZIP,
verifies every package checksum and runs the validation workflow from an
isolated directory.

Final Release 0.1 artifacts:

- Folder: `dist\CaseLens-Lite-0.1.0-win64`
- ZIP: `dist\CaseLens-Lite-0.1.0-win64.zip`
- `caselens.exe` SHA-256:
  `62f72f2e6e6f8d553173a4aa2d37bc7c08b184320d2f60f5907f8ec4061b5132`
- ZIP SHA-256:
  `4e9b4f0834b02134304683ef879386a180f09287041be132aa1fe00410d87376`

The `dist/` output is generated and ignored by Git. Attach the ZIP and checksum
file to a GitHub Release instead of committing build artifacts.

## License

No project license has been selected in this repository. Add a `LICENSE` file
before public distribution and review all dependency licenses. Third-party
notices for packaged builds are generated in `THIRD_PARTY_NOTICES.txt` by
`tools/package-release.ps1`; do not imply redistribution rights until those
licenses have been reviewed.
