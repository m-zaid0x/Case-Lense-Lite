# src/import

Import pipeline: package validation, CSV/JSON reading, category adapters,
snapshot/hashing, per-file transactions, duplicate detection and diagnostics.

## Files

| File | Purpose |
|------|---------|
| `PackageValidator.cpp` | Parses `package.json`; validates schema version, package ID, classification, artifact paths/categories/formats, sizes and UTF-8; rejects path escapes and reparse points |
| `Readers.cpp` | CSV: UTF-8/BOM, quoted/multiline fields, strict headers and row widths. JSON: array of objects, optional BOM, duplicate-key rejection, scalar-row diagnostics |
| `Adapters.cpp` | Process, Network and Logon required/optional field validation and canonical normalization |
| `Importer.cpp` | Lock, manifest validation, stable snapshot/hash, duplicate check, per-artifact transaction, record/event persistence, diagnostics and final import classification |

## Step-by-step import check

```powershell
$exe = ".\build\Release\caselens.exe"
& $exe create --out .\build\import-case --id CASE-IMPORT --title "Import check" --analyst "Analyst"
& $exe import --case .\build\import-case --package .\samples\demo
& $exe import --case .\build\import-case --package .\samples\demo
```

The first import should report 11 accepted records, 3 imported files and 0
rejected records. The second should report 3 skipped duplicate files and add no
duplicate events.

## Import algorithm

1. Acquire the case lock, open the database and validate the case/version.
2. Mark abandoned running import/analysis runs interrupted.
3. Parse the manifest and validate entries and package size before copying.
4. Create an `import_runs` row in a committed transaction; snapshot the manifest.
5. For each artifact: read stably, copy/hash, and check `(sha256, category,
   format)`. Duplicates are linked and skipped.
6. For a new artifact: start a transaction, insert the artifact and stream
   logical records.
7. Persist valid rows as raw record plus exactly one event; record invalid rows
   as diagnostics and continue.
8. On whole-file parse/limit/I/O failure, roll back that file and remove
   snapshots created by the failed transaction.
9. Limit persisted diagnostics to 1,000 per import with an omitted-count marker.
10. Commit a valid file even when some rows were rejected; warn when a committed
    file yields no valid records.
11. Finalize as `complete`, `partial` or `failed`.

## Limits

100,000 records per package, 50 MiB per input file, 200 MiB per package,
256 KiB per record and 1,000 persisted diagnostics. Source input is UTF-8;
invalid text is rejected rather than silently repaired.

See `../../docs/user-guide.md` for package examples.
