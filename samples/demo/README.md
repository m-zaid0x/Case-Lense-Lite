# samples/demo

Synthetic Release 0.1 demonstration package.

## Contents

| File | Purpose |
|------|---------|
| `package.json` | Manifest: schema version 1, synthetic classification, 3 artifacts |
| `processes.csv` | 3 process records |
| `network.csv` | 2 network records |
| `logons.csv` | 6 logon records (5 failures and 1 success) |
| `iocs.json` | 1 IPv4 indicator (`192.0.2.10`) |
| `expected.json` | Machine-readable fixture expectations |

All evidence strings are synthetic teaching data. Nothing is executed.

## Step-by-step demo

From the repository root after building:

```powershell
$exe = ".\build\Release\caselens.exe"
& $exe create --out .\build\demo-case --id CASE-DEMO-001 `
  --title "Demo case" --analyst "Analyst" --description "Synthetic demo"
& $exe import --case .\build\demo-case --package .\samples\demo
& $exe analyze --case .\build\demo-case --rules .\config\rules.json `
  --iocs .\samples\demo\iocs.json
& $exe findings --case .\build\demo-case --severity high
& $exe report --case .\build\demo-case
& $exe verify --case .\build\demo-case
```

Expected import result: 3 imported files, 11 accepted records, 0 rejected
records and 11 events. Expected analysis: 6 findings.

| Metric | Value |
|--------|-------|
| accepted records | 11 |
| events | 11 |
| observations | 0 |
| rejected records | 0 |
| R01/R02/R03/R06/R07/R08/IOC | 1/1/0/1/1/1/1 |
| total findings | 6 |
| severity low/medium/high | 0/4/2 |

## Not included

Task and Autorun packages and rules R04/R05 are Phase 2 and intentionally absent
from Release 0.1.

The GoogleTest `DemoEndToEnd.ExpectedFixtureCountsAndIntegrity` case verifies
these values, report generation and snapshot-integrity failure handling.
