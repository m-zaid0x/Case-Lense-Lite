# include/caselens

Public C++17 headers for CaseLens Lite. The headers define the service
interfaces, core data types, SQLite wrappers and error contract.

Include them from application and test code with angle brackets:

```cpp
#include <caselens/Models.hpp>
#include <caselens/ReportService.hpp>
```

## Headers

| Header | Purpose |
|--------|---------|
| `Models.hpp` | IDs, event/finding types, import/analysis summaries, integrity and export results |
| `Errors.hpp` | Diagnostic error codes and `CaseLensError` |
| `Database.hpp` | RAII SQLite database, statement and transaction wrappers |
| `Repositories.hpp` | Parameter-bound SQL query surface |
| `CaseService.hpp` | Case creation/opening, locking and interrupted-run recovery |
| `PackageValidator.hpp` | Manifest/package schema and path validation |
| `Readers.hpp` | CSV/JSON lexical readers |
| `Adapters.hpp` | Process/Network/Logon normalization |
| `Importer.hpp` | Snapshot, deduplication, persistence and import diagnostics |
| `Normalize.hpp` | Host/account/path/domain/IP/hash normalization |
| `Time.hpp` | Strict timestamp parsing and UTC formatting |
| `Hash.hpp` | Windows CNG SHA-256 helpers |
| `Paths.hpp` | Containment, prefix templates, image basename and tokenization |
| `Correlation.hpp` | Conservative parent/network correlation |
| `RuleEngine.hpp` | Rule evaluation interface |
| `Config.hpp` | Rule-pack and IOC loading/validation |
| `ReviewService.hpp` | Analyst review transitions and history |
| `ReportService.hpp` | Report generation and evidence verification |
| `Escaping.hpp` | CSV/HTML/terminal escaping |
| `Commands.hpp` | CLI entry point called by `wmain` |

## Build boundary

- C++17 and MSVC on Windows 10/11 x64.
- CLI -> services -> repositories/utilities.
- Readers do not call report code; rules do not modify imported facts.
- See `../../docs/schema.md` for the database contract and `../../README.md` for
  build instructions.
