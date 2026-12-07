# src/storage

SQLite storage layer for one database per case, with RAII wrappers for the
database, statements and transactions.

## Files

| File | Purpose |
|------|---------|
| `Database.cpp` | Opens the database, configures and verifies PRAGMAs, provides scoped statement execution |
| `Repositories.cpp` | All SQL with bound parameters: case metadata, artifacts, imports, records, events, diagnostics, analyses, findings, evidence, reviews, reports and indexed queries |

## Connection initialization

Every connection applies and reads back:

```sql
PRAGMA foreign_keys=ON;
PRAGMA busy_timeout=5000;
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;
```

The schema uses `PRAGMA user_version=1`. Newer versions are refused without
automatic migration. Transactions commit explicitly; unfinished transactions
roll back in the destructor. Statements are finalized before close and no
exception escapes a destructor.

## Step-by-step database check

```powershell
$exe = ".\build\Release\caselens.exe"
& $exe create --out .\build\db-case --id CASE-DB --title "Database check" --analyst "Analyst"
& $exe case-info --case .\build\db-case
```

`case-info` should show an empty but valid case. After importing the demo it
should show 11 records, 11 events and 3 artifacts.

## Data integrity

- User input is never concatenated into SQL text.
- Evidence snapshots and manifests are stored with SHA-256 values.
- Import runs and analysis runs retain attempt history.
- Findings and finding occurrences are separate so reanalysis preserves stable
  identities.

See `../../docs/schema.md` and `../../database/001_initial.sql`.
