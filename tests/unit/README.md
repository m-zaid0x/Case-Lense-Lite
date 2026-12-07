# tests/unit

Unit tests that call core functions directly without CLI parsing.

## Run

```powershell
cmake --build build --config Release
ctest --test-dir build -C Release -R "Hash|Time|Normalize|Paths|Rules|Readers|Adapters|Config|Escaping" --output-on-failure
```

Or run the test executable with a filter:

```powershell
.\build\Release\caselens_tests.exe --gtest_filter=HashTest.*
```

## Files

| File | Coverage |
|------|----------|
| `hash_test.cpp` | SHA-256 empty, `abc` and file known-answer vectors |
| `time_test.cpp` | `Z` vs offset equivalence, leap day, invalid Feb 30, leap second, default offset, range and grammar |
| `normalize_test.cpp` | Host/account keys, path/image, domain, IP literal, UTF-8 and hash validation |
| `paths_test.cpp` | `Downloads` vs `Downloads2`, path safety, `%TEMP%` expansion, `..` collapse, tokenization and containment |
| `rules_test.cpp` | R01-R03, R06-R08 and IOC positives, nearest negatives and window edges |
| `readers_test.cpp` | CSV/JSON BOM, quoting, multiline fields, duplicate headers/keys, scalar rows, UTF-8 and limits |
| `adapters_test.cpp` | Process/Network/Logon required and optional fields, ranges, hashes, IP/port/protocol/outcome |
| `config_test.cpp` | Rule-pack/IOC validation, unknown keys, oversized integers, typed normalization and labels |
| `escaping_test.cpp` | CSV quoting/formula prefixes, HTML escaping and terminal control handling |

## Principles

- Each test records input, expected result and assertion.
- Temporary local case directories and deterministic fixture times only.
- Never use production personal data.
- Rule tests exercise pure functions.
