# config

Release 0.1 rule configuration.

## File

- `rules.json` - rule pack version `1.0.0`.

## Use

```powershell
.\build\Release\caselens.exe analyze --case .\build\demo-case `
  --rules .\config\rules.json --iocs .\samples\demo\iocs.json
```

The file is untrusted input. Unknown keys, unsupported rule IDs, invalid types,
zero/negative windows, thresholds below 2 and out-of-range limits are rejected
before analysis.

## Enabled rules

R01, R02, R03, R06, R07 and R08.

R04 and R05 are Phase 2 and intentionally absent. Manual Release 0.1 requires
that they are not enabled or counted.

## Limits

Default limits are 100,000 records, 50 MiB per file, 200 MiB per package,
256 KiB per record and 1,000 diagnostics per import. Changing rule semantics
requires a rule-pack version increment.

## IOC input

`analyze --iocs` accepts:

```json
{ "schema_version": 1, "indicators": [ { "type": "ipv4", "value": "192.0.2.10", "label": "demo" } ] }
```

Supported types are `sha256`, `ipv4`, `ipv6`, `domain` and `executable`.
Values are normalized and duplicate typed values are merged.

See `../src/core/README.md` and `../docs/user-guide.md`.
