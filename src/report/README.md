# src/report

Report generation, evidence verification and output escaping.

## Files

| File | Purpose |
|------|---------|
| `ReportService.cpp` | Re-hashes snapshots and manifests; retains every import attempt with counts, classification and diagnostics; writes `timeline.csv`, `findings.json`, `report.html` and `evidence_manifest.json`; inserts the report row only after successful output |
| `Escaping.cpp` | CSV formula neutralization, HTML escaping, terminal control-character sanitization and restrictive CSP support |

## Step-by-step report check

```powershell
$exe = ".\build\Release\caselens.exe"
& $exe report --case .\build\demo-case
& $exe verify --case .\build\demo-case
Get-ChildItem .\build\demo-case\reports
```

The report should state `Integrity: verified`; `verify` should print
`Integrity verified.` and return 0. The reports folder should contain the four
files listed above.

## Report sections

- Case metadata and synthetic/authorized designation.
- Integrity banner, including a prominent failure banner when required.
- Scope and data coverage: latest import attempt, latest completed import,
  latest partial import and latest failed/interrupted import, plus full history.
- Per-import accepted/rejected/skipped counts, classification, manifest hash and
  diagnostics.
- Summary counts and top findings.
- UTC timeline excerpt (first 500 rows, total and CSV reference).
- Finding details, review notes and source manifest.
- Parsing diagnostics, assumptions, limitations and generation metadata.

Reports retain failed attempts rather than hiding earlier successful evidence.

## Safety

- Escape `&`, `<`, `>`, double quote and single quote in every untrusted value.
- No raw HTML from evidence, inline event handlers, external scripts, fonts or
  images.
- No clickable evidence URLs.
- Use a restrictive Content-Security-Policy meta tag.
- No JavaScript is required to read the report.

See `../../docs/user-guide.md` for the reporting workflow.
