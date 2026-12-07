# src/analysis

Correlation and deterministic rule evaluation. Rules read normalized facts and
return finding drafts; they never execute evidence or modify imported facts.

## Files

| File | Purpose |
|------|---------|
| `Correlation.cpp` | Conservative parent lookup (GUID precedence, unique PID fallback within 120 seconds) and network-to-process lookup; no cross-host joins and no fallback from conflicting GUIDs |
| `RuleEngine.cpp` | R01, R02, R03, R06, R07, R08 and typed IOC matching; deterministic ordering; inclusive 120/300/600-second windows; stable finding keys; rule version `1.0.0` |

## Step-by-step analysis check

```powershell
$exe = ".\build\Release\caselens.exe"
& $exe analyze --case .\build\demo-case --rules .\config\rules.json `
  --iocs .\samples\demo\iocs.json
& $exe findings --case .\build\demo-case
& $exe findings --case .\build\demo-case --severity high
```

The demo analysis produces 6 findings: R01, R02, R06, R07, R08 and one IOC
match. Severity counts are 2 high, 4 medium and 0 low.

## Release 0.1 rules

| Rule | Scope | Severity | Association | Status |
|------|-------|----------|-------------|--------|
| R01 | Office parent -> shell/script host | Medium | strong/tentative/direct | Implemented |
| R02 | Encoded PowerShell switch | Medium | direct | Implemented |
| R03 | Script path in writable location | Low | direct | Implemented |
| R04 | Scheduled-task persistence | - | - | Phase 2 |
| R05 | Autorun persistence | - | - | Phase 2 |
| R06 | Repeated logon failures (5 in 300 s) | Medium | direct | Implemented |
| R07 | Success after failure cluster (600 s) | High | direct | Implemented |
| R08 | Flagged process followed by network (120 s) | High/medium | strong/tentative | Implemented |
| IOC | Typed exact match | high/medium/low | - | Implemented |

`R04` and `R05` must not be enabled or counted in Release 0.1. See
`../../src/core/README.md` for configuration validation and
`../../docs/test-results.md` for rule test evidence.
