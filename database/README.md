# database

SQLite schema reference for CaseLens Lite cases.

## File

- `001_initial.sql` - complete initial schema and indexes.

The runtime schema is embedded in `src/core/CaseService.cpp`; case creation does
not depend on an external SQL file. Keep this reference copy and the embedded
schema in sync when changing the database.

## Tables

14 tables: `case_meta`, `artifacts`, `import_runs`, `import_artifacts`,
`records`, `diagnostics`, `events`, `observations`, `analysis_runs`, `findings`,
`finding_occurrences`, `finding_evidence`, `review_history` and `reports`.

`observations` is reserved for Phase 2 task/autorun data and is not populated in
Release 0.1. `events.category` permits the Release 0.1 process/network/logon
values plus reserved task/autorun values.

## Constraints

- `PRAGMA user_version=1`; newer versions are refused without auto-migration.
- Foreign keys are enabled and verified per connection.
- Connection PRAGMAs: `foreign_keys=ON`, `busy_timeout=5000`,
  `journal_mode=WAL`, `synchronous=FULL`.
- Evidence snapshots are linked to artifacts and checked by SHA-256.

## Step-by-step check

```powershell
$exe = ".\build\Release\caselens.exe"
& $exe create --out .\build\schema-case --id CASE-SCHEMA --title "Schema check" --analyst "Analyst"
& $exe case-info --case .\build\schema-case
```

The command should create a valid case and print the schema/app version. After
the demo import, `case-info` should report 11 records, 11 events and 3
artifacts.

Full guide: `../docs/schema.md`.
