# CaseLens Lite - User Guide

CaseLens Lite release 0.1 is a Windows x64 command-line tool for offline triage
of analyst-prepared Process, Network and Logon CSV/JSON evidence. It is not an
acquisition tool, does not run live monitoring and does not parse native EVTX
files.

## 1. Install the release package

1. Extract `CaseLens-Lite-0.1.0-win64.zip` to a local folder.
2. Open PowerShell in that folder.
3. Verify the packaged files before use:

```powershell
Get-Content .\SHA256SUMS.txt | ForEach-Object {
  $hash, $path = $_ -split '\s+', 2
  $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actual -ne $hash) { throw "Checksum mismatch: $path" }
}
"All checksums verified."
```

The package is self-contained. It includes `caselens.exe`, `sqlite3.dll` and
the Microsoft Visual C++ runtime DLLs. No installer or administrator access is
required. Work with case folders on a local drive.

## 2. Run the demo

```powershell
$exe = ".\caselens.exe"
& $exe create --out .\cases\CASE-001 --id CASE-001 `
  --title "Triage case" --analyst "Analyst" --description "Synthetic demo"
& $exe import --case .\cases\CASE-001 --package .\samples\demo
& $exe timeline --case .\cases\CASE-001
& $exe analyze --case .\cases\CASE-001 --rules .\config\rules.json `
  --iocs .\samples\demo\iocs.json
& $exe findings --case .\cases\CASE-001
& $exe report --case .\cases\CASE-001
& $exe verify --case .\cases\CASE-001
```

Expected demo result: 11 accepted records, 11 events, 3 artifact files and 6
findings (2 high, 4 medium, 0 low).

## 3. Create a case

```powershell
& $exe create --out .\cases\CASE-002 --id CASE-002 `
  --title "Suspicious workstation" --analyst "Analyst" `
  --description "Analyst-prepared export"
```

`create` requires a non-empty destination folder, case ID, title and analyst.
It refuses a non-empty destination. The folder contains the SQLite database,
evidence snapshots, manifests and reports.

## 4. Prepare an evidence package

A package is a folder containing `package.json` and referenced CSV or JSON
files. Start from `samples/demo` for a working example.

`package.json` requires:

- `schema_version`: `1`.
- `package_id`: non-empty string.
- `data_classification`: `synthetic` or `authorized`.
- `artifacts`: non-empty array. Each entry has a relative `path`, a `category`
  (`process`, `network` or `logon`), a `format` (`csv` or `json`) and a
  `source_tool`.
- Optional `default_utc_offset`: used only for timestamps without a suffix.

CSV files use UTF-8 with an optional BOM, a header row and RFC-style quoting.
JSON files are arrays of objects with unique keys.

Required fields:

| Category | Required fields |
|----------|-----------------|
| Process | `timestamp`, `host`, `process_id`, `image` |
| Network | `timestamp`, `host`, `destination_ip`, `destination_port` |
| Logon | `timestamp`, `host`, `user`, `outcome` (`success` or `failure`) |

Common optional fields include `user`, `process_guid`, `parent_process_guid`,
`parent_process_id`, `parent_image`, `command_line`, `sha256`,
`destination_domain`, `protocol`, `source_ip` and `logon_type`. Empty optional
CSV cells are treated as absent.

Records are validated individually. Malformed JSON, duplicate JSON keys,
missing or duplicate CSV headers and inconsistent CSV row widths reject the
whole file. Other invalid records are rejected with diagnostics while valid
records may still be imported.

## 5. Import evidence

```powershell
& $exe import --case .\cases\CASE-002 --package .\evidence\package-01
```

Import can return:

- `complete` when all accepted records were imported.
- `partial` when some records failed or only some files were usable.
- `failed` when no usable data was imported.

Importing the same artifact again is detected by SHA-256, category and format;
the file is skipped rather than duplicated.

## 6. Inspect the timeline and evidence

```powershell
& $exe timeline --case .\cases\CASE-002
& $exe timeline --case .\cases\CASE-002 --category process `
  --host WS-01 --limit 50 --offset 0
& $exe evidence --case .\cases\CASE-002 --record 1
& $exe case-info --case .\cases\CASE-002
```

`timeline` shows events in UTC order. `--limit` accepts 1-1000; the default is
100. `evidence` shows the raw record and its artifact snapshot reference.

## 7. Analyze

```powershell
& $exe analyze --case .\cases\CASE-002 --rules .\config\rules.json
& $exe analyze --case .\cases\CASE-002 --rules .\config\rules.json `
  --iocs .\evidence\iocs.json
```

The default rule pack contains R01, R02, R03, R06, R07 and R08. IOC matching is
enabled only when `--iocs` is supplied. Omitting `--iocs` uses an empty
indicator set rather than reusing a previous file.

An IOC file uses:

```json
{ "schema_version": 1, "indicators": [ { "type": "ipv4", "value": "192.0.2.10", "label": "demo" } ] }
```

Supported types are `sha256`, `ipv4`, `ipv6`, `domain` and `executable`.

## 8. Review findings

```powershell
& $exe findings --case .\cases\CASE-002
& $exe findings --case .\cases\CASE-002 --severity high
& $exe finding --case .\cases\CASE-002 --id 1
& $exe review --case .\cases\CASE-002 --finding 1 `
  --status needs-investigation --actor "Analyst" --note "Check parent process"
```

Review statuses are `unreviewed`, `needs-investigation`, `benign` and
`confirmed-suspicious`. A review must change the status or provide a note.
`findings`, `finding` and `report` use the latest completed analysis by default;
use `--analysis ID` to select a completed historical run.

## 9. Generate and verify reports

```powershell
& $exe report --case .\cases\CASE-002
& $exe verify --case .\cases\CASE-002
```

Reports are written under the case `reports` folder:

- `timeline.csv`
- `findings.json`
- `report.html`
- `evidence_manifest.json`

Reports retain every import attempt, including complete, partial, failed and
interrupted runs, with per-import counts, classification and diagnostics.
`verify` re-hashes stored evidence snapshots. A mismatch returns exit code 5.

## Commands

| Command | Purpose |
|---------|---------|
| `create --out DIR --id ID --title TITLE --analyst NAME [--description TEXT]` | Create a case folder and database |
| `import --case DIR --package DIR` | Validate, snapshot, parse and store a package |
| `timeline --case DIR [--category C] [--host H] [--user U] [--image I] [--from T] [--to T] [--limit N] [--offset N]` | Query events in UTC order |
| `analyze --case DIR --rules FILE [--iocs FILE]` | Run the rule pack and persist a completed analysis |
| `findings --case DIR [--severity low\|medium\|high] [--analysis ID]` | List findings |
| `finding --case DIR --id ID [--analysis ID]` | Show one finding with evidence and review history |
| `evidence --case DIR --record ID` | Inspect a raw source record and snapshot |
| `review --case DIR --finding ID --status STATUS --actor NAME [--note TEXT]` | Change review status and append history |
| `report --case DIR [--analysis ID]` | Write CSV, JSON, HTML and evidence manifest |
| `verify --case DIR` | Re-hash evidence snapshots and report integrity failures |
| `case-info --case DIR` | Show metadata and row/artifact counts |

Every command except `create` requires `--case`. Quote paths containing spaces.
`--help` returns 0.

## Limits

- 100,000 records per package.
- 50 MiB per input file; 200 MiB per package.
- 256 KiB per record; up to 1,000 persisted diagnostics per import.
- Case folder must be local; network shares are not supported.
- Event time range is 1970-01-01 through 2100-12-31 in UTC.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 2 | Invalid arguments, configuration, manifest, schema or request |
| 3 | Data failure or partial import |
| 4 | Filesystem, lock, database or output failure |
| 5 | Evidence integrity failure |
| 6 | Internal error |

## Troubleshooting

| Symptom | Action |
|---------|--------|
| `--help` works but a command fails with 2 | Check required flags, quote paths and confirm the case folder and IDs |
| Import exits 3 | Inspect the printed diagnostics and `report`; fix malformed files or invalid records and import the corrected package |
| Import says duplicate files were skipped | The same artifact SHA-256, category and format was already imported; use a new case if you need a separate import history |
| Verify or report exits 5 | A snapshot changed or is missing. Do not continue analysis on untrusted evidence; preserve the case and investigate the mismatch |
| Case cannot be opened | Confirm it is a local folder, not in use by another process, and has a compatible schema version |
| Report path cannot be written | Check permissions and free disk space, then rerun `report` |
| Unexpected internal error (6) | Keep the case folder and command output for review; rerun with a copy if needed |

## Safety notes

- Evidence commands are never executed. Source files are only read and copied.
- No network lookup, DNS resolution or reputation service is used.
- No sample upload, live monitoring or native EVTX parsing is performed.
- Local review history is append-only in normal operation but is not
  tamper-proof against someone with database access.
- Correlation results are conservative indicators, not proof of compromise.
- Always work on a copy of evidence and follow your organization's
  evidence-handling policy.
