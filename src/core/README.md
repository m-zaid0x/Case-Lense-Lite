# src/core

Core services and low-level utilities: case lifecycle, configuration loading,
model conversions, SHA-256 hashing, timestamp parsing, normalization and path
safety.

## Files

| File | Purpose |
|------|---------|
| `Models.cpp` | Enum-to-string and string-to-enum conversions for categories, severity, association and review status |
| `Errors.cpp` | Error-code names and exit-code mapping |
| `Config.cpp` | Rule-pack and IOC loading; rejects unknown keys, unsupported rules, invalid types, out-of-range integers and invalid indicators; enforces size/read/UTF-8 checks; normalizes and deduplicates IOC values |
| `CaseService.cpp` | Creates, opens and closes cases; rejects blank IDs/titles/analysts/output folders; uses an exclusive lock; validates schema `user_version=1`; marks interrupted runs on reopen |
| `Hash.cpp` | Streaming SHA-256 through Windows CNG/BCrypt with checked statuses and RAII handles |
| `Time.cpp` | Strict timestamp parser; rejects leap seconds, over-six-digit fractions, invalid dates and offsets beyond +/-14:00; formats negative Unix microseconds correctly |
| `Normalize.cpp` | Host/account key normalization, strict UTF-8 validation, path canonicalization, image basename extraction, domain and IP literal validation |
| `Paths.cpp` | Component-aware path containment, reparse/absolute/UNC/ADS rejection, environment-prefix expansion, writable-prefix matching and a conservative command tokenizer |

## Step-by-step verification

From the repository root:

```powershell
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure -R "Hash|Time|Normalize|Paths|Config"
```

The unit tests exercise SHA-256 known answers, timezone and calendar edges, path
containment, configuration rejection and normalization rules.

## Fixed decisions

- Event time is signed integer microseconds since the Unix epoch, displayed in UTC.
- Missing values are `std::optional`/SQL NULL, never fake zero or empty event times.
- SHA-256 uses Windows CNG; every status is checked.
- No network lookup or outbound sockets. Winsock is used only for IP literal
  validation.

See `../../docs/toolchain.md` for build prerequisites and the root `README.md`
for the full workflow.
