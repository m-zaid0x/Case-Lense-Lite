# CaseLens Lite - Case Database Schema

CaseLens Lite stores one SQLite database per case. The schema is created when a
case is created and is embedded in `caselens.exe`; `database/001_initial.sql`
is the readable reference copy and is also shipped in the release package.

## Initialization

Every connection applies and verifies:

```sql
PRAGMA foreign_keys=ON;
PRAGMA busy_timeout=5000;
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;
```

The database records `PRAGMA user_version=1`. CaseLens Lite refuses to open a
case with a newer schema version and does not auto-migrate future schemas.

## Tables

The schema contains 14 tables:

| Table | Purpose |
|-------|---------|
| `case_meta` | One row per case: case ID, title, analyst, description, timestamps, application and schema versions |
| `artifacts` | Imported evidence files, SHA-256, size, original path, snapshot path and source tool; unique by `(sha256, category, format)` |
| `import_runs` | Every import attempt with status (`running`, `complete`, `partial`, `failed`, `interrupted`), manifest JSON/hash and per-run counts |
| `import_artifacts` | Links each import attempt to imported or duplicate artifacts |
| `records` | Raw source records as JSON, with artifact ID and 1-based source ordinal |
| `diagnostics` | Bounded per-import diagnostics for rejected records and coverage warnings |
| `events` | Normalized indexed events linked one-to-one with records |
| `observations` | Reserved for Phase 2 task/autorun observations; not populated in Release 0.1 |
| `analysis_runs` | Analysis attempts with rule/IOC snapshots, engine version, corpus hash and event/observation counts |
| `findings` | Stable finding identity, rule ID/version, subject record and current review status |
| `finding_occurrences` | Per-analysis finding severity, title, explanation, association and details |
| `finding_evidence` | Evidence record links for each finding occurrence |
| `review_history` | Append-only analyst status changes and notes in normal operation |
| `reports` | Generated report metadata and integrity result |

## Release 0.1 constraints

- `events.category` permits `process`, `network` and `logon`; `task` and
  `autorun` values are reserved for Phase 2.
- `observations` is present only to preserve the documented schema boundary; no
  Release 0.1 code populates it.
- Findings are tied to completed analysis runs. Reanalysis reuses stable finding
  identities and records a new occurrence rather than duplicating the finding.
- Evidence snapshots are verified by SHA-256 during `verify` and `report`.
- Review history is append-only in normal operation but is not tamper-proof
  against someone with direct database access.

## Foreign keys and indexes

Foreign keys are enabled per connection and enforced before any transaction.
Indexes cover event time, process GUID, PID, logon grouping and artifact record
ordering.

## Files

- `database/001_initial.sql` - readable schema copy and packaged reference.
- `src/core/CaseService.cpp` - embedded schema used at runtime.

Keep both schema copies in sync when changing the database.
