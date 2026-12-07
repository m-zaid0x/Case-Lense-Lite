# src/cli

Command-line interface implementation using CLI11, including command definitions,
wide-character argument handling and exit-code mapping.

## Files

- `Commands.cpp` - CLI11 subcommands, dispatch and result formatting.
- `../main.cpp` - `wmain` entry point calling `caselens::runCli`.

## Step-by-step CLI check

```powershell
$exe = ".\build\Release\caselens.exe"
& $exe --help
& $exe create --out .\build\cli-case --id CASE-CLI --title "CLI check" --analyst "Analyst"
& $exe import --case .\build\cli-case --package .\samples\demo
& $exe timeline --case .\build\cli-case --limit 5
& $exe analyze --case .\build\cli-case --rules .\config\rules.json --iocs .\samples\demo\iocs.json
& $exe findings --case .\build\cli-case
& $exe report --case .\build\cli-case
& $exe verify --case .\build\cli-case
& $exe case-info --case .\build\cli-case
```

All commands in that sequence should return 0. Invalid arguments return 2,
partial/data failures 3, operational failures 4, integrity failures 5 and
unexpected internal failures 6.

## CLI contract

Every command except `create` requires `--case <case-folder>`. Paths with spaces
must be quoted. `--help` returns 0. `wmain` passes UTF-16 arguments to CLI11's
wide `parse` overload so filesystem paths remain native wide paths internally.
Results go to stdout; errors go to stderr.

`timeline` defaults to limit 100 (maximum 1,000) and offset 0. Omitting
`analyze --iocs` uses an empty indicator set rather than reusing a previous
file. `findings`, `finding` and `report` default to the latest completed
analysis; `--analysis` selects a completed historical run. A review update with
no status change and no note is rejected.

See `../../docs/user-guide.md` for command details and package format.
