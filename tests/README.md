# tests

GoogleTest unit, integration and CLI tests. The suite is registered with CTest
and contains 63 cases.

## Step 1 - Build

```powershell
cmake --build build --config Release
```

## Step 2 - Run all tests

```powershell
ctest --test-dir build -C Release --output-on-failure
ctest --test-dir build -C Debug --output-on-failure
```

## Step 3 - Run a focused subset

```powershell
ctest --test-dir build -C Release -R "Readers|Adapters|Rules" --output-on-failure
```

You can also run the GoogleTest executable directly:

```powershell
.\build\Release\caselens_tests.exe --gtest_filter=*Report*
```

## Files

| File | Purpose |
|------|---------|
| `test_main.cpp` | Test-suite entry point; `GTest::gtest_main` supplies the runner |
| `unit/hash_test.cpp` | SHA-256 known-answer and file hashing |
| `unit/time_test.cpp` | Zone equivalence, calendar edges, default offsets and grammar |
| `unit/normalize_test.cpp` | Host/account/path/domain/IP/hash normalization and UTF-8 |
| `unit/paths_test.cpp` | Path containment, templates, tokenization and boundary matching |
| `unit/rules_test.cpp` | R01-R03, R06-R08 and IOC positives, negatives and window edges |
| `unit/readers_test.cpp` | CSV/JSON parsing, duplicate keys/headers, UTF-8 and limits |
| `unit/adapters_test.cpp` | Process/Network/Logon fields, ranges, hashes and IPs |
| `unit/config_test.cpp` | Rule-pack/IOC validation, unknown keys and oversized values |
| `unit/escaping_test.cpp` | CSV/HTML/terminal escaping and formula neutralization |
| `integration/demo_test.cpp` | Demo counts, report output and snapshot-integrity failure |
| `integration/import_reanalysis_test.cpp` | Duplicate import, stable finding IDs and interrupted-run recovery |
| `integration/report_history_test.cpp` | Complete/partial/failed import history and diagnostics |
| `integration/review_test.cpp` | Review persistence and validation |
| `integration/cli_test.cpp` | End-to-end CLI, exit codes, tampering and partial imports |

## Test rules

- Use temporary local case directories and deterministic fixture times.
- Never test against production personal data.
- Each test records an input, expected result and assertion.
- Rule tests exercise pure functions; end-to-end tests use the synthetic demo.

Latest recorded results are in `../docs/test-results.md`.
