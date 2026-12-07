# src/review

Analyst review service for finding status changes and append-only review
history.

## File

- `ReviewService.cpp` - validates a finding from a completed analysis, applies a
  status transition and appends review history in one transaction.

## Step-by-step review check

```powershell
$exe = ".\build\Release\caselens.exe"
& $exe review --case .\build\demo-case --finding 1 `
  --status needs-investigation --actor "Analyst" --note "Check parent process"
& $exe finding --case .\build\demo-case --id 1
```

The second command should show the new status and the review note. A no-op
update with no note, an empty actor or a note over 4,096 UTF-8 characters is
rejected.

## Review rules

- Allowed statuses: `unreviewed`, `needs-investigation`, `benign`,
  `confirmed-suspicious`.
- Any transition is allowed with an explanation, including reopening.
- Note length is measured in UTF-8 characters, not bytes.
- Note-only updates repeat the current status and add a history entry.
- The service does not automatically classify malware or incidents.
- Local history is not a secure audit trail; someone with database access can
  edit it.

See `../../docs/user-guide.md` for the review workflow.
