# CaseLens Lite
## Implementation and Development Manual
Version 1.1 | Semester-focused Release 0.1 scope | Windows x64 | C++17

**Purpose:** A developer should be able to implement the agreed initial product from this specification without inventing its scope, data relationships or rule semantics. This is a build specification and reference pack, not a claim that an application already exists or that an untested build will work without debugging.

**Scope lock (Release 0.1):** Offline analysis of analyst-exported CSV/JSON evidence only. Initial implementation supports Process, Network and Logon records; SHA-256 evidence snapshots; UTC timeline; conservative rule-based triage; analyst review; and CSV/JSON/HTML reporting. CaseLens does not acquire evidence from Windows, parse native EVTX files, monitor endpoints, or perform live collection. Task and Autorun analysis are Phase 2. Also excluded: commercial server, agent, remote collection, GUI, memory scanning, process-injection detection, AI, malware removal and live monitoring.

**Deliverable status:** This manual is an implementation specification. A companion PDF, reference ZIP, synthetic package and compiled C++ application are separate artifacts and must be generated, built and tested; their existence or correctness is not implied by this document.

# 1. Product behavior and acceptance baseline

CaseLens Lite reads an analyst-prepared package folder containing supported CSV/JSON files, copies each approved evidence file into a case-controlled snapshot, calculates SHA-256, parses Process, Network and Logon records, and preserves record provenance. Timestamped records become events. Rules create evidence-linked findings. A local analyst can inspect and annotate findings, then export a timeline, findings, an HTML report and a manifest. CaseLens does not collect logs from the source Windows machine; evidence acquisition and preparation happen before import.

The tool is for initial triage, not autonomous incident confirmation. A command-line flag, persistence entry or network connection is an observation, not proof of malicious intent. Unavailable evidence is reported as a coverage gap.

Release 0.1.0 is complete only when:
- The three Release 0.1 categories (Process, Network and Logon) import under the schemas in this manual.
- Accepted/rejected/duplicate counts reconcile with stored records.
- Five Release 0.1 behavioral rules (R01, R02, R03, R06 and R07), process/network correlation (R08), and typed IOC matching satisfy positive and negative fixtures.
- Every finding links to source records and copied artifact hashes.
- Reimport does not duplicate records; reanalysis preserves analyst review history.
- UTC timeline filters, findings inspection, review and report commands work after reopening a case.
- Outputs disclose errors, assumptions, missing fields and integrity problems.
- No source file or evidence command is executed or modified by the application.

# 2. Fixed implementation decisions

| Decision | Required choice |
|---|---|
| Operating system | Windows 10/11 x64; test actual available builds and document them |
| Language | C++17, MSVC; no platform-independent support claim |
| Interface | CLI11 command-line subcommands |
| Storage | One SQLite database per case, one active process per case |
| Imports | Manifest plus UTF-8 CSV or JSON arrays, not arbitrary vendor schemas |
| Evidence location | Verified local snapshots under the case folder |
| Event time | Signed integer microseconds since Unix epoch; UTC display |
| Missing values | SQL NULL / std::optional, never fake zero or empty event time |
| Reports | CSV, JSON, static HTML and JSON manifest; no native PDF report generator |
| Analysis | Single-threaded first implementation; deterministic results |
| Rule settings | Validated and snapshotted JSON, versioned 1.0.0 |
| Review identity | Analyst string, local attribution only; no login or tamper-proof audit claim |
| Limits | 100,000 records/package, 50 MiB/file, 200 MiB/package, 256 KiB/record |

Files and records exceeding the limits fail explicitly. Limits are conservative release guardrails, not benchmark results. A CSV physical line can be part of a quoted multiline record; record size refers to the complete logical record. The JSON reader is bounded by file size before loading its DOM.

# 3. Dependency stack and installation

Install Git, Visual Studio 2022 or equivalent supported MSVC Build Tools with Desktop development with C++, Windows SDK, CMake 3.24 or newer, and vcpkg. Use an x64 developer PowerShell prompt.

| Dependency | Use | Required boundary |
|---|---|---|
| C++ standard library | filesystem, containers, I/O, algorithms, optional, RAII | No manual CSV split-on-comma or hand-built JSON |
| nlohmann/json | Manifest, config, JSON inputs, serialized raw fields, exports | Validate types; catch parse/type errors |
| SQLite C API | Case persistence and indexed queries | Bound parameters and scoped statements |
| CLI11 | Commands, flags, help and validation | Convert errors to defined exit codes |
| vincentlaucsb/csv-parser | Quoted CSV and headers | Configure delimiter/header explicitly; reject inconsistent row lengths |
| Howard Hinnant date | ISO timestamps to chrono UTC microseconds | Only explicit numeric offsets or documented fixed-offset assumption |
| Windows CNG / Bcrypt.lib | Streaming SHA-256 | Check every status; release handles via RAII |
| Winsock address functions / Ws2_32.lib | Validate/canonicalize IP literals | No network lookup or outbound sockets |
| GoogleTest / CTest | Unit and integration tests | Separate test target, run in CI |

Use the supplied vcpkg.json. At repository setup, select a tested vcpkg commit, record it in docs/toolchain.md, and run the supported vcpkg baseline command to add a builtin-baseline. Commit the resulting manifest and baseline. Do not invent a commit hash in documentation or use an unrecorded moving baseline in the final submission.

```powershell
# Example layout: C:\dev\vcpkg and C:\dev\CaseLensLite
cd C:\dev
 git clone https://github.com/microsoft/vcpkg.git
 .\vcpkg\bootstrap-vcpkg.bat
# In the project repository, add the tested baseline using vcpkg.
cd C:\dev\CaseLensLite
C:\dev\vcpkg\vcpkg.exe x-update-baseline --add-initial-baseline
cmake -S . -B build -A x64 `
  -DCMAKE_TOOLCHAIN_FILE=C:/dev/vcpkg/scripts/buildsystems/vcpkg.cmake `
  -DVCPKG_TARGET_TRIPLET=x64-windows-static `
  -DBUILD_TESTING=ON
cmake --build build --config Debug
ctest --test-dir build -C Debug --output-on-failure
```

For x64-windows-static, set CMAKE_MSVC_RUNTIME_LIBRARY to MultiThreaded with the Debug suffix as appropriate before project() or through a preset, consistently for all targets. If using x64-windows instead, package the required runtime DLLs; do not mix CRT linkage. Consult the chosen vcpkg port usage files if a target name differs. The reference CMake file is a wiring template whose source paths must exist before configuration.

Supporting documentation: SQLite requires foreign key enforcement to be enabled per connection before a transaction [S1]. GoogleTest discovery through CMake/CTest uses gtest_discover_tests [S2]. The CSV library supplies quoting-aware parsing rather than a plain delimiter split [S3].

# 4. Repository and module map

```text
CaseLensLite/
  CMakeLists.txt
  vcpkg.json
  README.md
  config/rules.json
  database/001_initial.sql
  include/caselens/
    Models.hpp Errors.hpp Database.hpp Repositories.hpp
    CaseService.hpp PackageValidator.hpp Readers.hpp Adapters.hpp
    Importer.hpp Normalize.hpp Time.hpp Hash.hpp Paths.hpp
    Correlation.hpp RuleEngine.hpp ReviewService.hpp ReportService.hpp
  src/
    main.cpp
    cli/Commands.cpp
    core/CaseService.cpp Normalize.cpp Time.cpp Hash.cpp Paths.cpp
    storage/Database.cpp Repositories.cpp
    import/PackageValidator.cpp Readers.cpp Adapters.cpp Importer.cpp
    analysis/Correlation.cpp RuleEngine.cpp
    review/ReviewService.cpp
    report/ReportService.cpp Escaping.cpp
  tests/test_main.cpp plus unit/integration test sources
  samples/demo/ and samples/negative/
  docs/toolchain.md user_manual.md test_results.md
```

Tests may be added to a list in CMake as files grow. Do not put source evidence in Git unless it is synthetic or explicitly approved. Do not commit output case databases or personal data.

## 4.1 Module responsibilities
- CaseService: create/open/validate case; lock; interrupted-run recovery.
- PackageValidator: manifest/schema/path/size checks; no database writes.
- Readers: CSV/JSON lexical records with a logical ordinal; no detection logic.
- Adapters: five category contracts and typed validation.
- Normalizer: host/account/path/IP/hash/timestamp canonicalization while retaining original values.
- Importer: snapshot, transaction, diagnostics, deduplication and provenance.
- Repositories: all SQL; callers do not concatenate query text with user input.
- Correlation: safe parent/process-network association.
- RuleEngine: pure rule evaluation over normalized inputs, then persist a run atomically.
- ReviewService: status and append-only review events.
- ReportService: consistent database snapshot, evidence verification and safe exports.

Dependencies flow CLI -> services -> repositories/utilities. Parsers do not call report code; rules do not modify imported facts. Unit tests call core functions without CLI parsing.

# 5. Case folder and evidence identity

```text
case001/
  caselens.db
  case.lock
  evidence/
    manifests/<sha256>.json
    <artifact-sha256>/source.csv
  reports/<UTC-run-name>/
    timeline.csv findings.json report.html evidence_manifest.json
  tmp/
```

The database is authoritative for case metadata. Every evidence reference is relative to the case root. Original external paths are historical metadata only; analysis and reports read the local snapshot. A missing original external file does not invalidate the snapshot. A changed local snapshot is an integrity failure.

Case creation refuses an existing nonempty destination. Use an exclusive Windows file handle on case.lock with sharing disabled for the full command; another CaseLens process gets a clear busy error. The lock file may remain after a crash but the OS handle is released. Do not interpret mere file existence as a held lock. This release does not support case folders on network shares.

Snapshot algorithm: open input read-only with sharing rules that deny new writes/deletion during the copy when possible; failure to acquire a stable read is a reported import failure. Stream to a temporary file while hashing. Check limits as bytes arrive. Rehash the completed snapshot, require equality, then rename into evidence storage. Never change source metadata intentionally. A malicious endpoint/OS or preexisting file tampering is outside this integrity guarantee.

# 6. Input contract: package.json

```json
{
  "schema_version": 1,
  "package_id": "SYNTHETIC-DEMO-001",
  "data_classification": "synthetic",
  "artifacts": [
    {"path":"processes.csv","category":"process","format":"csv",
     "source_tool":"CaseLens synthetic fixture"},
    {"path":"network.csv","category":"network","format":"csv",
     "source_tool":"CaseLens synthetic fixture"}
  ]
}
```

Required: schema_version integer 1; nonempty package_id; data_classification one of synthetic, authorized; nonempty artifacts array. Each artifact requires a unique relative path, supported category, csv/json format and nonempty source_tool. Optional manifest default_utc_offset uses +HH:MM or -HH:MM and is applied only to offset-free timestamps. No dynamic schema mapping or unknown top-level fields in version 1; report unsupported fields to help users fix inputs. A source record may contain extra columns, preserved but ignored by rules.

Reject absolute/UNC/drive-relative paths, `..` components, alternate data stream colons, duplicate file entries, reparse points/symlinks/junctions, non-regular files and containment escapes after canonicalization. Use path-component containment, not string starts_with. Reject an input package containing the case folder, or located inside it, to avoid recursive/self imports. No archive extraction is supported.

Optional captured_at is metadata only; it is never an event timestamp. Mixed-host files are allowed; host is always required per record.

# 6.1 Windows evidence acquisition and preparation guide (analyst-controlled)

This section describes how an authorized analyst may obtain source material before importing it. It is not an acquisition feature of CaseLens. Use only systems, accounts and logs for which you have explicit authorization. Preserve the original exported files unchanged; perform any CSV/JSON normalization on working copies and record who prepared them, when, from which host and with which export method. Do not upload private, regulated or third-party data into a classroom demo. Use synthetic fixtures whenever possible.

**Potential Windows sources** (availability depends on audit policy, installed components, configuration and retention):

| Source log / provider | Potentially useful evidence | Release 0.1 mapping | Important limitation |
|---|---|---|---|
| Windows Security log | Account logon success/failure and related authentication context; commonly reviewed Event IDs include 4624 and 4625 | Logon | Events may be absent if auditing was not enabled or logs rolled over; map outcome, account, host, time and source IP only when present. |
| Microsoft-Windows-Sysmon/Operational | Process creation and network connection telemetry when Sysmon is installed and configured; commonly used event types include process creation (Event ID 1) and network connection (Event ID 3) | Process, Network | Sysmon is not guaranteed to be installed; its configuration controls coverage. Event ID alone is not a complete schema. |
| Microsoft-Windows-PowerShell/Operational | PowerShell operational/script activity | Context for analyst review; not a standalone Release 0.1 category | Do not treat every PowerShell event as a process-creation record. |
| Microsoft-Windows-TaskScheduler/Operational | Task registration, execution and scheduler activity | Phase 2 Task | Not imported by Release 0.1. Inventory presence does not prove execution. |
| Microsoft-Windows-Windows Defender/Operational | Defender detections and protection actions | Context for analyst review; not a standalone Release 0.1 category | Detection records are not equivalent to proof of compromise; not imported by Release 0.1. |

**Preparation workflow**

1. Record case authorization, source host identity, collection time (UTC if known), collector/analyst and the exact log names queried.
2. Export the relevant Windows event logs using an approved Windows administration workflow. Native `.evtx` files may be retained as original source material, but CaseLens Release 0.1 cannot parse them. Do not rename an EVTX file to `.csv` or `.json`; that does not convert its contents.
3. Convert selected event properties into the exact normalized CSV/JSON contracts in Section 7 using a separately reviewed script or manual process. Keep a copy of the original export and document the conversion script/version and any field mapping.
4. For each normalized record, populate the required fields for its category. Preserve source event identifiers and original event XML/properties in additional fields or a companion mapping file where practical; the CaseLens schema preserves extra fields in `raw_json`, but does not itself parse arbitrary Windows event XML.
5. Use an explicit numeric UTC offset when the source timestamp is local and the offset is known. Do not guess a timezone or DST offset. If it cannot be established, leave the record out of timestamped analysis or document the limitation; do not manufacture UTC values.
6. Build `package.json` with `data_classification` set to `authorized` only for authorized real evidence, list each normalized artifact and its `source_tool`, then import the package. CaseLens snapshots and hashes the files it receives; it does not validate the truthfulness of the analyst's collection notes.
7. Compare imported/accepted/rejected counts with the source export and retain the original exports, conversion notes and any rejected-row diagnostics alongside the case under the organization's evidence-handling policy.

**Release 0.1 schema mapping**

- Process: `timestamp`, `host`, `process_id`, `image`; populate `process_guid`, `parent_process_guid`, `parent_process_id`, `parent_image`, `command_line`, `user` and `sha256` only when the source actually supplies them.
- Network: `timestamp`, `host`, `destination_ip`, `destination_port`; populate process identifiers, image, protocol and destination domain only when available.
- Logon: `timestamp`, `host`, `user`, `outcome`; populate `source_ip` and `logon_type` only when available.

A source log may contain multiple event types and fields that do not map cleanly to these contracts. Filter and transform deliberately; never silently substitute missing values. If required fields cannot be populated reliably, do not import those rows. This workflow is an analyst-prepared normalization step, not a claim that CaseLens supports native Windows event-log acquisition or parsing.

# 7. Record schemas

CSV: UTF-8 with optional BOM, comma separator, one header row, RFC-style double-quote escapes. Empty optional CSV cells mean absent; empty required values are invalid. Duplicate headers and missing required headers reject the file. Set strict variable-column handling: mismatched row width is a file-level parse failure, not a silent discard. Multiline quoted fields are supported. Index source records from 1 after the header; distinguish a logical record index from physical line number.

JSON: UTF-8 array of objects. Each object is one 1-based source record. Missing or null optional fields are absent. Required fields cannot be null. Reject scalar rows individually; malformed JSON syntax rejects the entire file. Reject duplicate JSON object keys rather than silently taking the last value; implement a parser callback/validation step with an object-key stack and test it.

All numeric values must be validated before conversion. CSV integers are decimal digit strings; JSON numbers for integer fields must be integers. Do not accept truncation such as 443.8 -> 443. No NUL bytes in text fields. UTF-8 validity is checked before text normalization. String lengths are capped at 64 KiB for command text, 4 KiB for paths, 1 KiB for names and 256 bytes for GUID/host/account keys; total record limit still applies. Reject oversize fields instead of silently truncating evidence.

## 7.1 Process category
Required: timestamp, host, process_id, image.
Optional: user, process_guid, parent_process_guid, parent_process_id, parent_image, command_line, sha256.
Process IDs: 0..4294967295; a missing optional PID is null, not zero. GUID here is a source process identity token, not necessarily a Windows GUID representation. Trim it; compare ASCII case-insensitively; token meaning must be consistent across files from the same export source. Strip outer braces only when the token is an actual brace-wrapped UUID. Preserve original fields in raw_json.

## 7.2 Network category
Required: timestamp, host, destination_ip, destination_port.
Optional: user, process_guid, process_id, image, protocol, destination_domain.
Port 0..65535. Validate IP literals with address APIs; DNS resolution is not performed. IPv4 and IPv6 literals are supported, IPv6 zones and IPv4-mapped IPv6 addresses are rejected in schema v1 to avoid ambiguous comparisons. protocol if present is tcp, udp or other. Missing process identifiers are accepted but R08 cannot correlate them.

## 7.3 Logon category
Required: timestamp, host, user, outcome.
Optional: source_ip, logon_type.
Outcome exactly success or failure after ASCII case normalization. source_ip may be absent; malformed supplied values reject the record. logon_type is a descriptive string, not interpreted as a Windows numeric Event ID.

## 7.4 Task category (Phase 2 — not accepted in Release 0.1)
Required: host, task_name, action.
Optional: timestamp, user, task_path.
Phase 2 only. Timestamp present -> timeline event; timestamp absent -> undated observation. Timestamp invalid -> rejected record, not silently an observation. action is an exported command string. This release does not infer creation merely from inventory presence.

## 7.5 Autorun category (Phase 2 — not accepted in Release 0.1)
Required: host, entry_location, entry_name, command.
Optional: timestamp, user.
Phase 2 only. Same event/observation rule as tasks. Preserve the exact registry/startup location. A supplied entry is evidence of inventory presence under the export's collection context, not proof it ran.

## 7.6 Raw record and provenance
Store all original field values as raw_json, artifact_id and record_index. CSV raw_json represents decoded column values; it is not a byte-for-byte reproduction of CSV quoting. The preserved snapshot is the byte-exact source. An event or observation references one record. In Release 0.1, all imported valid records must have exactly one event. The event-or-observation invariant applies only after the Phase 2 Task/Autorun extension.

# 8. Time, strings, paths and command matching

Known-answer SHA-256 test vectors: empty bytes = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855; UTF-8 abc = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad.

## 8.1 Timestamp parser
Accepted grammar: YYYY-MM-DDTHH:MM:SS[.ffffff](Z|+HH:MM|-HH:MM), or the same without suffix only when the manifest has default_utc_offset. Date range 1970-01-01 through 2100-12-31. Reject leap seconds, over-six-digit fractions, invalid calendar dates and offsets beyond 14:00. Fractional seconds right-pad to six digits. Normalize Z to +00:00 and use date::parse with the numeric-offset format. Ensure full input consumption; a parser accepting a prefix is not valid input validation.

Return {unix_microseconds, original_text, assumption_optional}. An assumed offset is recorded on every affected event. No DST inference, local computer timezone, filename timestamp, import time or artifact modification time is substituted. Format output as YYYY-MM-DDTHH:MM:SS.ffffffZ.

## 8.2 Host, account and domain keys
Preserve display strings. For matching, trim surrounding ASCII whitespace and lowercase ASCII A-Z only. Do not merge short hostnames with FQDNs. Do not merge DOMAIN/user with DOMAIN\\user, email aliases or similarly named accounts. No Unicode normalization/casefold promises are made. IOC domains are ASCII DNS labels only, lowercased with an optional trailing dot removed; internationalized names must already be represented as ASCII A-labels. No wildcard or suffix matching.

## 8.3 Windows paths
Path comparisons are lexical, never resolve an evidence path against the analyst machine or access that path. Replace `/` with `\\`, remove a single pair of surrounding double quotes, ASCII lowercase, reject NUL, and preserve originals. For the detection subset accept absolute drive paths and configured %TEMP%/%TMP%/%USERPROFILE% forms only when explicitly recognized. Unknown variables, UNC paths, device paths and relative paths remain searchable evidence but are marked unsupported for writable-prefix inference. Collapse `.` and `..` lexically for supported absolute paths, never above a drive root. Do not use filesystem::canonical on evidence command strings.

Writable prefix templates use a single <user> path component, not arbitrary regex. `c:\users\<user>\downloads\` matches exactly one username component, then downloads, then a descendant. Require component boundaries: downloads2 is not downloads. %TEMP% and %TMP% are treated as configured temporary-directory indicators; %USERPROFILE%\\Downloads\\ is recognized. An unsupported prefix is not a match and can yield a coverage note.

## 8.4 Conservative command tokenizer
The tokenizer is for detection, not Windows execution emulation. Separate on ASCII whitespace outside double quotes; remove grouping quotes while retaining a flag that text was quoted. Backslash-quote escapes, shell expansion, nested shells and malformed quotes are unsupported; do not execute a shell to interpret them. A command can still match an exact encoded switch even if a different argument is unsupported, but path inference requires a successfully parsed path token. Test this explicitly.

For process events, image determines the executable; tokens after the leading executable are arguments. Task/action and autorun command executable extraction accepts a quoted absolute path or a first whitespace-delimited executable basename/path. Unquoted executable paths containing spaces are ambiguous: do not guess that C:\Program is the intended executable; record an ambiguity note.

R02 matches only standalone -enc or -encodedcommand, case-insensitively, followed by a nonempty value token. No substring matches, abbreviated -e, Base64 decoding or command execution. The configured limited vocabulary is intentional and its blind spots must be documented.

# 9. SQLite storage specification

Use the supplied database/001_initial.sql as the reference schema. It defines case metadata, artifacts, import runs, records, events, diagnostics, analysis runs, stable finding identities, run-specific finding occurrences, evidence links, reviews and report records. The observations table is reserved for the Phase 2 Task/Autorun extension and is not populated in Release 0.1. The complete SQL is included in Appendix A.

Connection initialization, before any transaction:
```sql
PRAGMA foreign_keys=ON;
PRAGMA busy_timeout=5000;
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;
```
Read back foreign_keys and require 1. A single CaseLens process has the case lock; database busy still produces a defined error. Use sqlite3_prepare_v2, sqlite3_bind_* and sqlite3_step. Never concatenate hostnames, notes or paths into SQL. SQL syntax/order clauses come only from hard-coded choices. Bind absent fields as SQL NULL.

Use Database, Statement and Transaction RAII wrappers. Transaction commits explicitly; destructor rolls back if unfinished. Finalize statements before close; catch failures at command boundaries. Check every return code. No exception may escape a destructor. Maintain PRAGMA user_version=1; refuse a newer version with a clear message. Do not auto-migrate arbitrary future schemas in this release.

Events hold common indexed columns plus fields_json for normalized category-specific values. Imported facts are immutable after acceptance. Review writes touch only finding review state/history. Rule versions and input snapshots accompany every analysis run. Task/Autorun-specific fields and observations are reserved for Phase 2.

# 10. C++ types and interfaces

Reference signatures describe responsibilities, not a supplied compiled library:
```cpp
using Id = std::int64_t;
using Micros = std::int64_t;
enum class Category { Process, Network, Logon /* Task and Autorun are Phase 2 */ };
enum class Severity { Low, Medium, High };
enum class Association { Direct, Strong, Tentative };
struct SourceRef { Id artifactId; std::int64_t recordIndex; Id recordId; };
struct Timestamp {
    Micros utcUs;
    std::string original;
    std::optional<std::string> assumedOffset;
};
struct Event {
    Id id; SourceRef source; Category category; Timestamp time;
    std::string host, hostKey;
    std::optional<std::string> user, userKey, processGuid, parentProcessGuid;
    std::optional<std::uint32_t> pid, parentPid;
    std::optional<std::string> image, imageKey, parentImage, parentImageKey;
    std::optional<std::string> commandLine;
    nlohmann::json fields;
};
struct Observation {
    Id id; SourceRef source; Category category;
    std::string host, hostKey;
    nlohmann::json fields;
};
struct Diagnostic {
    std::string code, message, file;
    std::optional<std::int64_t> recordIndex;
};
struct FindingDraft {
    std::string key, ruleId, ruleVersion, title, explanation;
    Id subjectRecordId;
    Severity severity; Association association;
    std::vector<std::pair<Id,std::string>> evidence; // record ID, role
    nlohmann::json details;
};
```

For Release 0.1, adapters return a validated Event or a Diagnostic; every accepted source record produces exactly one Event. The Observation type and std::variant alternative are Phase 2 extension points only. Whole-file syntax errors are handled by the reader, not fabricated as source records.

```cpp
class IArtifactAdapter {
public:
    virtual ~IArtifactAdapter() = default;
    virtual NormalizedResult convert(const RawRecord&, const ImportContext&) const = 0;
};
class Importer {
public: ImportSummary run(CaseContext&, const std::filesystem::path& package);
};
class RuleEngine {
public:
    std::vector<FindingDraft> evaluate(
      const AnalysisInput&, const RuleConfig&, const IocSet&) const;
};
class ReviewService {
public:
    void setStatus(CaseContext&, Id finding, ReviewStatus,
                   std::string actor, std::string note);
};
class ReportService {
public: ExportSummary generate(CaseContext&, Id analysisId,
                                const std::filesystem::path& output);
};
```

Implement Result/error conventions consistently: expected invalid user/data conditions return typed errors or domain exceptions carrying ErrorCode; unexpected std::exceptions become internal failures. Do not mix silent bool failures with exceptions. Separate raw row ID, event ID, source event identifier and finding ID; they are not interchangeable.

# 11. Import algorithm and failure recovery

1. Acquire case lock; open database; validate case/version.
2. Mark abandoned running import/analysis runs interrupted from an earlier process. Reconcile referenced snapshots; orphan files are not evidence and can be listed for manual cleanup.
3. Parse manifest, validate every entry and package size before copying. Fatal manifest/path violations stop the package with no artifact imports.
4. Create import_runs row in its own committed transaction; snapshot the manifest and store its hash/JSON.
5. For each artifact: obtain stable read; copy/hash; identify duplicate by (sha256, category, format). Duplicate -> link import_artifacts with outcome duplicate, skip reparse, increase skipped count.
6. For a new file begin an artifact transaction; insert artifact row, link import run, then stream/iterate logical records. Validate required columns before record processing.
7. Valid Release 0.1 record: persist records raw_json and exactly one event. Invalid record: write diagnostic with ordinal and rejection code, not a fake event. Continue on semantic errors while within limits. Task/Autorun observation persistence is Phase 2.
8. Whole-file parse error, row-count limit, per-record limit or I/O failure: roll back all accepted rows for that file. Record a file diagnostic after rollback, delete its temporary snapshot if unreferenced and continue to the next supported file.
9. Semantic rejection counts are retained only for a committed file. A rolled-back file reports file_failed, not a misleading accepted-record total. Limit persisted diagnostics to 1,000 per import; keep total counts and an omitted-diagnostics count in a terminal diagnostic.
10. Commit a valid file even with rejected rows; retain its snapshot. Zero valid rows is allowed with visible coverage warnings.
11. Finalize summary complete if every file succeeded with zero rejected records; partial if any file/record failed but another committed or duplicate artifact exists; failed if nothing usable remains and at least one failure occurred. A valid empty artifact is not an incident finding.
12. Integrity-copy failures do not leave an artifact row. Disk/DB errors are fatal to the command; preserve prior committed artifacts and finalize failure metadata on a best-effort basis.

One file is the transaction boundary, not the entire package, so partial coverage is deliberate and visible. Repeat import after a partial semantic import skips that exact immutable file; corrected evidence bytes or a parser-versioned reimport capability would be needed. Reparse-on-upgrade is out of scope for release 0.1.0, so freeze parser behavior for the submitted release.

# 12. Timeline queries and entity correlation

Sort by timestamp_us ascending then event_id ascending. Date filters are inclusive; --from later than --to is a usage error. Default limit 100, maximum 1,000, offset >=0. Query results must state shown count and total matching count. Task/Autorun observations and their query command are Phase 2 only.

Parent lookup for a child process:
- Same host_key is mandatory.
- If parent_process_guid is present: find one earlier process row with matching process_guid. Conflicting duplicate process GUID records are ambiguous; do not select arbitrarily.
- Otherwise use parent PID only when exactly one earlier candidate within 120 seconds exists and there is no later process creation for that PID before the child. Label tentative.
- If no row resolves but parent_image is supplied, R01 may use that explicit source field as a direct reported parent-name relationship, not a verified entity join.
- Explicit GUID evidence has precedence; do not override a conflicting GUID result with a convenient parent-image guess. Record inconsistency and avoid the join.

Network-to-process lookup:
- Same host required; process creation must not be after network time.
- GUID match is strong only if it resolves to one non-conflicting creation record. A network PID/image conflicting with that process prevents a strong match; keep a diagnostic.
- If no GUID is supplied, match PID to a unique creation within 120 seconds, with no intervening reuse; if both images are supplied their normalized basenames must agree. Label tentative.
- A known mismatching GUID must not fall back to PID. Events without identifiers do not correlate by proximity alone.

The 120-second fallback is a conservative heuristic, not a proof of process lifetime. No exit/boot telemetry exists in v1; report this limitation. Host+PID alone across long windows is never an authoritative join.

# 13. Rule pack: exact behavior

Settings come from config/rules.json. Reject unknown keys, unsupported enabled rule IDs, invalid types, zero/negative windows and threshold <2. Hash the exact configuration bytes and save both bytes-as-text and parsed values per analysis. Rule version 1.0.0 is stored with every finding. Changing semantics requires a version increment.

## R01 - Office parent to shell or script host
Scope: process events. Child basename in shell_images; resolved/reported parent basename in office_images. One finding per child source record. Evidence includes child and resolved parent when present. Severity medium. Association strong for GUID-linked parent, tentative for PID link, direct when using an unverified but explicit parent_image field. Explain that source-reported does not mean independently verified.

## R02 - Encoded PowerShell argument
Scope: process events with basename powershell.exe or pwsh.exe. Tokenizer finds a standalone configured encoded switch plus a nonempty following value. One finding per process. Severity medium; direct association. Keep the original command; no decoding/execution or assumption that Base64 is malicious.

## R03 - Script path in configured writable location
Scope: process events whose executable is in script_hosts. Extract successfully parsed argument tokens whose suffix is a configured script extension. If any matches a writable-prefix template, emit one finding per process, listing matched tokens. Exclude the executable token itself. Low severity, direct. An encoded command without a script path is not R03.

## R04 - Scheduled-task persistence candidate (Phase 2 — disabled in Release 0.1)
Phase 2 only. Scope: task events and observations. Match when action executable is in script_hosts OR an absolute action executable/script path matches writable-prefix templates. One finding per source record. Medium severity, direct. Include whether time exists; never call an inventory-only entry newly created. A normal Program Files backup executable alone is negative. This rule must not be enabled or counted in Release 0.1.

## R05 - Autorun persistence candidate (Phase 2 — disabled in Release 0.1)
Phase 2 only. Same as R04 using autorun command. One finding per source record. Medium severity, direct. Preserve entry location/name and why the command matched. A supplied autorun record is not proof that the command executed. This rule must not be enabled or counted in Release 0.1.

## R06 - Repeated logon failures
Group by (host_key, user_key, canonical source_ip or literal <missing>). Sort by (time,event_id). Within each group maintain deque of failure events and an active cluster. At each failure, evict failures older than 300 seconds from the current failure time. If no cluster is active and deque size reaches threshold 5, open a cluster anchored at that threshold-triggering record, carrying the deque evidence. While active, append each failure only if its time minus the first failure of the cluster is <=300 seconds. When a new failure is later than that bound, close the cluster, clear state, then process that new event as the first item of a new window. A success closes an active cluster and clears the failure deque for future R06 clustering. Emit one finding per closed/open-at-end threshold-reaching cluster, never one per repeated window. Medium severity, direct. Include first and last failure and count. Missing IP grouping is disclosed and must not merge with a real source.

## R07 - Success after a failure cluster
Evaluate each R06 cluster against the first success in the same group at or after the cluster's final failure and no more than 600 seconds after it. Do not reuse a success for multiple clusters; process clusters chronologically and assign the earliest eligible unused success. Emit one finding per cluster-success pair. High severity, direct. Evidence contains all cluster failures and success. A success does not prove brute force succeeded; this is a sequence for investigation.

## R08 - Flagged process followed by network
A process already matched by at least one of R01-R03 has one or more correlated network records between process time and process time+120 seconds inclusive. Emit one finding per flagged process, aggregate its eligible network records and contributing rule IDs. Strong GUID correlations -> high severity; only tentative PID correlations -> medium. If mixed, association is strong but each linked connection keeps its own strength in details. Do not require an IP to be public or suspicious. Normal browser traffic alone is negative. No network record may be linked to a conflicting process identity merely to produce a match.

## IOC - Typed exact matches
Input is {schema_version:1, indicators:[...]}. Types: sha256, ipv4, ipv6, domain, executable. Validate/normalize and deduplicate (type,value), preserving all labels. SHA-256 exactly 64 hex digits -> high severity; IP/domain -> medium; executable basename -> low. Candidate fields: process.sha256; network.destination_ip and destination_domain; logon.source_ip; process.image basename. No IOC inference from arbitrary command-line substring. Task/autorun executable matching is not implemented in v1. Emit one finding per (type,normalized value,source record). Case-sensitive original strings remain in evidence. No DNS lookup, reputation call or sample upload.

# 14. Finding identity, reanalysis and reviews

Stable identity is independent of database insertion IDs. Build canonical JSON identity components and SHA-256 the UTF-8 serialization with sorted keys: rule ID/version + subject source key + context. Source key = artifact SHA-256 + category + format + record ordinal. R01-R03 and R08 subject is the process source record. R04-R05 are reserved for Phase 2 task/autorun records. R06 subject is its threshold-triggering failure. R07 context includes the successful-logon source key and uses the R06 anchor. IOC context includes normalized indicator type/value.

A finding_key is stable across repeat analysis of the same source corpus and rule version. New evidence may extend a cluster/change an anchor, correctly producing a different finding; do not auto-transfer conclusions across different keys. Rule implementation deduplicates identical keys before persistence. Conflicting duplicate drafts are a test failure/internal error rather than silently overwritten.

Analysis transaction:
1. Snapshot ordered corpus identity, config and IOC list; calculate corpus hash from sorted artifact identities and normalized-record counts. No corpus mutation can occur under the case lock.
2. Create running analysis row and commit; compute drafts without mutating facts.
3. In one transaction insert/reuse findings by key, insert finding_occurrences and finding_evidence, then mark analysis complete. Failure rolls back occurrences and marks the run failed separately.
4. Reports/commands default to the latest completed run. Failed/interrupted runs never become current. Old runs are retained.
5. Existing findings keep review_status; run-specific severity/explanation/evidence are immutable occurrence data. Findings absent in a newer run remain historical and do not appear as currently active.

Review requires a finding ID from a completed run, nonempty actor and note <=4,096 characters. Change status and append review_history in one transaction. Allowed statuses: unreviewed, needs-investigation, benign, confirmed-suspicious. Allow any transition with an explanation, including reopening. No confirmed-malware or confirmed-incident automatic classification. Note-only updates repeat current status and add history; reject a no-op with no note. Local history can be edited by someone with database access and is not a secure audit trail.

# 15. CLI contract, outputs and exit codes

Every command except create requires --case <case-folder>. Paths with spaces must be quoted. --help returns 0. Use CLI11 validators for enums/ranges and parse UTF-8 Windows arguments consistently; use wmain with explicit UTF-16-to-UTF-8 conversion or an equivalent tested approach. Filesystem paths remain native wide paths internally.

```powershell
caselens create --out C:\Cases\case001 --id CASE-001 `
  --title "Lab investigation" --analyst "Student Name" `
  --description "Synthetic demonstration"
caselens import --case C:\Cases\case001 --package C:\Lab\demo
caselens timeline --case C:\Cases\case001 --host LAB-PC `
  --from 2026-01-15T10:00:00Z --to 2026-01-15T11:00:00Z --limit 100
caselens analyze --case C:\Cases\case001 --rules config\rules.json `
  --iocs C:\Lab\demo\iocs.json
caselens findings --case C:\Cases\case001 --severity high
caselens finding --case C:\Cases\case001 --id 1
caselens evidence --case C:\Cases\case001 --record 2
caselens review --case C:\Cases\case001 --finding 1 `
  --status needs-investigation --actor "Student Name" --note "Review source document"
caselens report --case C:\Cases\case001
caselens verify --case C:\Cases\case001
caselens case-info --case C:\Cases\case001
```

Optional analyze --iocs omitted means an empty indicator set, not reuse of a previous file. Optional findings/finding/report --analysis <id> selects a completed historical run. Default latest completed. timeline supports category, host, user, image-basename and date filters; equality for normalized keys, not arbitrary regex. The observations command/table is Phase 2 and is not part of the Release 0.1 CLI. finding displays rule/version/severity, explanation, association, current status, evidence locators and review history. evidence displays raw_json, normalized record, artifact hash and ordinal without executing links or commands. Terminal evidence control characters are escaped, including ANSI escape sequences.

| Exit | Meaning |
|---|---|
| 0 | Success; no integrity failure and no rejected import data |
| 2 | Invalid arguments/config/manifest/schema version or invalid user request |
| 3 | Source file/record data failure or partial import; usable data may remain |
| 4 | Filesystem, locked case, permission, crypto or database operational failure |
| 5 | Evidence snapshot integrity mismatch or missing snapshot |
| 6 | Unexpected internal error; diagnostic message, no raw stack trace by default |

If multiple problems occur, operational failure overrides partial-data status and integrity failure takes precedence in verify/report. stdout contains command results, stderr contains errors. Do not suppress errors to make a demo look successful. Unknown finding or absent completed analysis is a request error, not an empty success.

# 16. Reporting and evidence verification

Before report export, hash every referenced local snapshot and the manifest snapshots; compare size/hash to stored values. verify command does the same without producing a report. Missing/changed evidence is recorded. Report generation may still write a diagnostic report, but its header must prominently state INTEGRITY FAILURE and the command returns 5. It must not produce a clean investigation report on corrupted inputs.

Read the database in a consistent transaction; use a new output directory reports/YYYYMMDDTHHMMSSffffffZ, with collision protection. Write outputs to a temporary sibling, close/flush, then atomically rename directory on success. If write fails, mark output incomplete, return an error, and do not record a successful reports row. Release the read transaction before inserting the final reports metadata row.

## 16.1 timeline.csv
Columns: event_id, timestamp_utc, timestamp_original, timestamp_assumption, category, host, user, process_guid, process_id, image, parent_image, command_line, destination_ip, destination_port, source_ip, outcome, artifact_sha256, record_index. Rows follow time/event ID order. Null -> empty export cell, but JSON/DB retain null.

RFC-style quote every field and double embedded quotes. Before quoting analyst-facing text cells, if the first non-space/tab character is =, +, -, or @, prefix a single apostrophe. This changes display exports only and reduces spreadsheet-formula risks; no universal CSV safety claim. raw values remain in JSON/evidence. Numeric/time export columns are generated from validated values. Warn users to treat evidence exports as untrusted data.

## 16.2 findings.json
Top-level keys: schema_version, case, generated_utc, analysis (ID, corpus/config/IOC hashes, engine version), integrity, import_coverage, findings, limitations. An observations summary is Phase 2 only. Each finding includes stable key, IDs, rule/version, severity, association, explanation, review state/history, details and evidence references {record_id, artifact_sha256, category, record_index, role}. Preserve raw evidence through evidence viewer/snapshots, not by embedding every large record in each finding.

## 16.3 report.html
Sections: case metadata and synthetic/authorized designation; integrity banner; scope and data coverage; summary counts; top findings; UTC timeline excerpt (first 500 plus total and CSV pointer); finding details/review notes; source manifest; parsing errors/assumptions; limitations and generated-by metadata. Undated observations are Phase 2 only. No autonomous narrative conclusion. Findings are indicators for analyst review, not a count of confirmed attacks.

Escape &, <, >, double quote and single quote in every untrusted text value. No raw HTML from evidence, inline event handlers, external fonts/images/scripts or clickable evidence URLs. Include a restrictive local Content-Security-Policy meta tag; readable embedded CSS is sufficient. No JavaScript needed.

## 16.4 evidence_manifest.json
Record artifact identities, paths relative to case, original paths, sizes, original/current hashes, per-file verification status and tool/schema versions. Include SHA-256 hashes of timeline.csv, findings.json and report.html after writing. Do not place the manifest's own hash inside itself. Hashes are not digital signatures or a full legal chain of custody.

# 17. Errors, diagnostics and security limits

Diagnostic codes: MANIFEST_INVALID, UNSUPPORTED_VERSION, PATH_ESCAPE, PATH_REPARSE, FILE_TOO_LARGE, PACKAGE_TOO_LARGE, FILE_PARSE_FAILED, CSV_HEADER_INVALID, ROW_WIDTH_INVALID, RECORD_TOO_LARGE, FIELD_MISSING, FIELD_TYPE_INVALID, TEXT_INVALID_UTF8, TIME_INVALID, TIMEZONE_MISSING, IP_INVALID, PORT_INVALID, HASH_INVALID, CORRELATION_AMBIGUOUS, CORRELATION_CONFLICT, SNAPSHOT_CHANGED, SNAPSHOT_MISSING, DB_FAILED, OUTPUT_FAILED, IMPORT_INTERRUPTED and ANALYSIS_INTERRUPTED.

Messages include file, logical ordinal where available, field name and safe reason. Do not print entire command lines containing possible secrets in default error output. Detailed evidence is available through explicit evidence inspection. Sanitize line breaks/control characters in terminal diagnostics. Collect corpus coverage warnings separately from rejected-record counts; a tentative process join is not a failed import.

Security boundary: evidence is untrusted. Never execute child processes or import scripts from a package. Never use shell commands to parse time, hash data or inspect referenced paths. Never fetch URLs. Store cases in a restricted local folder; SQLite and evidence snapshots are not encrypted by the application. No authentication, secure multi-user access, signing or protection against local-admin tampering is promised. Known CSV/HTML escaping limits and volatile-source limitations remain in the user guide.

# 18. Tests: required catalog

Each test records input, expected result and assertion. Use a temporary local case directory and deterministic fixture times. Never write tests against production personal data.

| Test ID | Input | Required outcome |
|---|---|---|
| P01 | BOM CSV, quoted comma, escaped quote, multiline command | Correct values and logical ordinals |
| P02 | Missing/duplicate headers, inconsistent row width | File rejection, no partially committed records |
| P03 | Valid JSON with extra source fields | Fields preserved, supported fields parsed |
| P04 | Malformed JSON or duplicate keys | File-level failure, no silent overwrite |
| P05 | Missing optional fields / null | Accepted and stored as absence |
| P06 | Oversize record/file or row count | Bounded failure, no truncated accepted evidence |
| V01 | Negative PID, 443.8 port, invalid hash/IP | Rejected records, precise diagnostics |
| T01 | Z versus +05:00 equivalent instants | Exact equal microseconds |
| T02 | Leap day, invalid Feb 30, leap second | Valid calendar accepted; invalid values rejected |
| T03 | No zone, with/without default offset | Assumption recorded / record rejected |
| T04 (Phase 2) | Undated task; invalid-date task | Observation / rejected, respectively |
| N01 | Downloads versus Downloads2 path | First matches, second does not |
| N02 | Quoted path, unknown variable, ambiguous command | Conservative documented result, no execution |
| H01 | Empty bytes and abc SHA-256 vectors | Match published expected hex values |
| I01 | Manifest .., absolute, junction, ADS path | Fail before any artifact import |
| I02 | Reimport identical artifact | No new records; duplicate count increments |
| I03 | One bad semantic record | Valid rows persist; exit 3; reconciled counts |
| I04 | Syntax failure late in file | Entire file rolls back; earlier files remain |
| I05 | Crash after snapshot/before commit | Recovery marks run interrupted; no referenced partial record set |
| D01 | Foreign-key violation injection | Database rejects it |
| D02 | SQL-looking note/user string | Stored as text; tables unchanged |
| C01 | Same GUID across different hosts | No cross-host association |
| C02 | PID reused before network event | Old process not linked |
| C03 | Mismatching GUID with matching PID | No fallback to convenient PID |
| C04 | PID-only unique short-window match | Tentative association, R08 medium |
| A01 | Each enabled Release 0.1 rule (R01-R03, R06-R08) positive case | Exact intended finding/evidence |
| A02 | Each enabled Release 0.1 rule nearest negative case | No matching finding |
| A03 | Window edges 120/300/600s and +1us | Inclusive edges match, beyond fails |
| A04 | Repeated failures without many successes | R06 cluster semantics, no window flood |
| A05 | Missing source IP groups | Kept separate from real IP and other users/hosts |
| A06 | IOC substring/IP-prefix collisions | No exact-match false hit |
| A07 | Duplicate IOC labels | One match per normalized typed value/record |
| R01 | Same corpus/config analysis twice | Same stable finding keys; distinct completed runs |
| R02 | Review then reanalyze | Status/history retained; occurrences separate |
| R03 | Failed analysis | Previous complete run remains current |
| E01 | HTML script-like evidence, CSV formulas | Escaped inert HTML and safe display export |
| E02 | Modified/deleted snapshot | Integrity failure banner and exit 5 |
| E03 | Unicode/space case paths | Create, import, open and export succeed |
| E04 | Unwritable output/full disk simulation | Explicit failure; no clean partial report |
| E05 | Demo package end-to-end | Exact expected fixture counts |

SQLite transaction interruption tests can use an injected failpoint in debug/test builds rather than unreliable process timing. Rule tests should exercise pure functions; end-to-end tests invoke the compiled executable and assert exit status plus parsed outputs, not screenshot text alone.

# 19. Synthetic demo and expected results

For the Release 0.1 demo, use only the three supported categories: three process records (Word, PowerShell, browser), two network records and six authentication records. The package is synthetic; none of its evidence strings are executed. Remove Task and Autorun artifacts from the Release 0.1 package.

Expected import: 11 accepted source records, 11 timestamped events, zero observations, zero rejected records. Categories: process 3, network 2, logon 6. Expected findings with the Release 0.1 rule configuration/IOCs: R01=1, R02=1, R03=0, R06=1, R07=1, R08=1, IOC=1; total 6. Severity totals: medium=4 (R01, R02, R06 and IP IOC), high=2 (R07 and R08), low=0. These are fixture expectations and must be verified against the actual regenerated package before being presented as test results. Findings are not six separate incidents. The expected.json file is the machine-readable source of fixture record/rule counts.

Demo sequence: create case; import package; display timeline; analyze; inspect R01 and R08; verify child/parent/network evidence; inspect authentication cluster; add note; report; open report.html; reanalyze and show review retained; import same package and show no duplicate events. Then use a copied case for an intentional integrity-failure demonstration. Never corrupt the main demo evidence.

# 19.1 Release boundary and Phase 2 backlog

**Release 0.1 must be kept small and demonstrable.** Implement only:

- Offline package import from CSV/JSON arrays; no direct Windows log acquisition and no native EVTX parser.
- SHA-256 snapshots, artifact provenance, import diagnostics and integrity verification.
- Process, Network and Logon categories only.
- UTC timeline and evidence inspection.
- R01 Office-to-shell, R02 encoded PowerShell switch, R03 script path in configured writable location, R06 repeated logon failures, R07 success after a failure cluster, R08 process-to-network correlation, and typed exact IOC matching.
- Analyst review through the CLI; evidence-linked findings; CSV, JSON and HTML reports.

**Explicitly deferred to Phase 2 or later:** Task and Autorun adapters/observations; R04 and R05; native EVTX parsing; direct Windows collection; live monitoring; memory forensics; process-injection detection; GUI; remote agents; AI and cloud services. Do not advertise deferred items as implemented.

For the first-semester implementation, prioritize correctness of import, provenance, timestamps, timeline, a small number of deterministic rules and reporting. If time is short, deliver fewer tested rules rather than partially implementing all eight. A proposed order is R02, R06, R07, R01, R08, R03; document any rule omitted from the submitted build.

# 20. Implementation sequence with completion gates

## Milestone 1 - Toolchain and skeleton (week 1)
Create repository, baseline manifest, CMake and modules. Build an empty CLI and GoogleTest executable. Gate: configure/build/CTest on the documented Windows toolchain. Do not start all modules at once.

## Milestone 2 - Storage and case lifecycle (week 2)
Implement RAII database wrappers, apply migration, lock handling and create/case-info. Gate: reopen retains metadata, wrong schema and parallel process fail safely. Check foreign keys through a test.

## Milestone 3 - Utilities and package validation (week 3)
Implement SHA-256, time parser, UTF conversion and path containment. Gate: known-answer hash/time tests and path attacks pass. Settle these before writing rules.

## Milestone 4 - Import pipeline (weeks 4-5)
Implement lexical readers, adapters, snapshots, record provenance, diagnostics and per-file transaction semantics. Gate: Process, Network and Logon fixtures import; duplicate and rollback tests pass; accepted/rejected/event counts reconcile.

## Milestone 5 - Timeline and evidence inspection (week 6)
Implement indexed queries, filters, pagination and evidence inspection. Gate: stable ordering, timezone filters and raw-source navigation work.

## Milestone 6 - Rules and correlations (weeks 7-8)
Implement R01-R03, then authentication clusters (R06-R07), process/network joins (R08) and IOC engine. Gate: positive, nearest-negative and window-edge tests pass; regenerated Release 0.1 demonstration matches its checked-in expected.json. Defer R04/R05.

## Milestone 7 - Run history and review (week 9)
Implement stable identities, run persistence, failed-run recovery, review transitions and notes. Gate: reanalysis preserves review and retains previous complete runs.

## Milestone 8 - Exports and safety (week 10)
Implement verification, CSV/JSON/HTML manifest outputs and escaping. Gate: intentionally unsafe text remains inert; modified evidence produces failure status.

## Milestone 9 - Integration, performance and release (weeks 11-12)
Run full suite, validate release packaging on a clean supported Windows system, benchmark, write user guide/test report and rehearse demo. Gate: acceptance checklist complete, unresolved limitations documented, no claims beyond tested features.

# 21. Performance and implementation notes

Target: import and analyze 50,000 bounded synthetic records within 60 seconds and below 512 MiB peak memory on a documented Windows machine. This is a target to measure, not a promised capability. Keep command lines reasonably sized in the performance fixture and report average/max record lengths. Report machine CPU/RAM/storage, Release build, total source bytes, event mix, cold/warm conditions and three-run median plus slowest run.

Prepare insert statements once and reuse bindings/reset within each artifact transaction. Index host/GUID/PID/time for queries. Load only needed fields for rule analysis; avoid copying raw_json repeatedly. Use sorted vectors and hash indexes rather than all-pairs process/network scans. Timeline output reads a page, not the whole database. JSON is DOM-parsed only under the file cap. If memory exceeds budget, lower documented input limits rather than silently dropping records.

Hash comparison and large exports are streaming operations. Avoid premature threading; deterministic single-threaded analysis is adequate for the semester target. A smaller, correct implementation is preferable to a parallel engine with race-induced missing evidence.

# 22. Troubleshooting and release packaging

| Symptom | Check / correct action |
|---|---|
| CMake target not found | Verify selected vcpkg baseline/port usage and install success; do not randomly rename targets |
| Runtime DLL missing | Use consistent static triplet/CRT or ship required dynamic dependencies legally |
| Time import rejected | Check explicit timezone, exact grammar and full parser consumption |
| No R08 finding | Check same host, GUID consistency, process time, configured window and existing R01-R03 finding |
| Task/Autorun data absent | Expected in Release 0.1; these categories are Phase 2 |
| Reanalysis looks empty | Verify completed run selection, rules enabled, compatible input fields and corpus counts |
| Case busy | Another process holds the OS lock; do not delete files to bypass a live lock |
| Integrity failure | Preserve suspect case; compare snapshot, recorded hash and original source; do not silently replace evidence |
| Unexpected DB schema | Use matching app version or a new case; do not manually edit version flags |

Release package: executable, default rules, README/build guide, license notices, sample synthetic package, schema guide and test-results summary. Store the SHA-256 of the release binary in the final submission notes. A clean machine test must not depend on the developer's local build tree. The development ZIP provided here is not that release package.

# 23. Definition of done and sign-off

Check all boxes before instructor submission:
- [ ] Scope matches initial offline product and no excluded feature is advertised.
- [ ] Toolchain/dependencies are reproducible and versions recorded.
- [ ] Every CLI command has help and defined exit behavior.
- [ ] Three Release 0.1 adapters (Process, Network and Logon) meet the input contract.
- [ ] Release 0.1 rules R01-R03 and R06-R08 plus IOC matching have positive/negative tests; R04/R05 remain deferred.
- [ ] Event, import/reject and finding counts reconcile.
- [ ] Original snapshots and source locators are preserved.
- [ ] No execution/network lookup of evidence occurs.
- [ ] Duplicate import, interrupted runs and reanalysis are tested.
- [ ] Analyst review persists and is not represented as tamper-proof.
- [ ] Safe exports and integrity-failure behavior are tested.
- [ ] Benchmark and supported Windows builds are documented honestly.
- [ ] Full synthetic demo passes on a clean machine.
- [ ] User manual, architecture diagram and limitations are delivered.

# 24. Source notes and implementation limits

[S1] SQLite official documentation: Foreign Key Support and PRAGMA Statements. Foreign keys must be enabled on each connection, outside pending transactions. https://www.sqlite.org/foreignkeys.html and https://www.sqlite.org/pragma.html

[S2] CMake GoogleTest module documentation and GoogleTest CMake quickstart: test discovery via gtest_discover_tests. https://cmake.org/cmake/help/latest/module/GoogleTest.html

[S3] vincentlaucsb/csv-parser README: quoted CSV parsing and CMake integration. https://github.com/vincentlaucsb/csv-parser

[S4] Howard Hinnant date library documentation: parsing and formatting chrono-based date/time types. https://howardhinnant.github.io/date/date.html

All CaseLens data contracts, thresholds, limits, SQL design and workflows above are proposed implementation decisions. External documentation supports the underlying APIs, not proof of CaseLens correctness. Compilation, functional testing and review remain necessary; no document can honestly guarantee a 100% defect-free implementation.

# Appendix A. Complete SQLite migration

The `observations` table and Task/Autorun values in this appendix are reserved for Phase 2. Release 0.1 imports only Process, Network and Logon; the active `events.category` constraint below is intentionally limited to those three categories. Do not expose an observations CLI command in Release 0.1.


```sql
PRAGMA foreign_keys=ON;
BEGIN IMMEDIATE;
CREATE TABLE case_meta (
 id INTEGER PRIMARY KEY CHECK(id=1), case_id TEXT NOT NULL,
 title TEXT NOT NULL, analyst TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
 created_utc TEXT NOT NULL, app_version TEXT NOT NULL, schema_version INTEGER NOT NULL
);
CREATE TABLE artifacts (
 artifact_id INTEGER PRIMARY KEY, category TEXT NOT NULL, format TEXT NOT NULL,
 original_path TEXT NOT NULL, snapshot_relpath TEXT NOT NULL,
 sha256 TEXT NOT NULL, byte_size INTEGER NOT NULL CHECK(byte_size>=0),
 imported_utc TEXT NOT NULL, source_tool TEXT NOT NULL,
 UNIQUE(sha256,category,format)
);
CREATE TABLE import_runs (
 import_id INTEGER PRIMARY KEY, started_utc TEXT NOT NULL, finished_utc TEXT,
 manifest_json TEXT NOT NULL, manifest_sha256 TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('running','complete','partial','failed','interrupted')),
 accepted_count INTEGER NOT NULL DEFAULT 0,
 rejected_count INTEGER NOT NULL DEFAULT 0, skipped_files INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE import_artifacts (
 import_id INTEGER NOT NULL REFERENCES import_runs(import_id),
 artifact_id INTEGER NOT NULL REFERENCES artifacts(artifact_id),
 outcome TEXT NOT NULL CHECK(outcome IN ('imported','duplicate')),
 PRIMARY KEY(import_id,artifact_id)
);
CREATE TABLE records (
 record_id INTEGER PRIMARY KEY,
 artifact_id INTEGER NOT NULL REFERENCES artifacts(artifact_id),
 record_index INTEGER NOT NULL CHECK(record_index>=1),
 raw_json TEXT NOT NULL, UNIQUE(artifact_id,record_index)
);
CREATE TABLE diagnostics (
 diagnostic_id INTEGER PRIMARY KEY, import_id INTEGER NOT NULL REFERENCES import_runs(import_id),
 artifact_id INTEGER REFERENCES artifacts(artifact_id), record_index INTEGER,
 file_path TEXT NOT NULL, level TEXT NOT NULL, code TEXT NOT NULL, message TEXT NOT NULL
);
CREATE TABLE events (
 event_id INTEGER PRIMARY KEY, record_id INTEGER NOT NULL UNIQUE REFERENCES records(record_id),
 category TEXT NOT NULL CHECK(category IN ('process','network','logon')),
 timestamp_us INTEGER NOT NULL, timestamp_original TEXT NOT NULL,
 timestamp_assumption TEXT,
 host TEXT NOT NULL, host_key TEXT NOT NULL, user TEXT, user_key TEXT,
 process_guid TEXT, parent_process_guid TEXT, process_id INTEGER, parent_process_id INTEGER,
 image TEXT, image_key TEXT, parent_image TEXT, parent_image_key TEXT,
 command_line TEXT, sha256 TEXT, destination_ip TEXT, destination_port INTEGER,
 destination_domain TEXT, protocol TEXT, outcome TEXT, source_ip TEXT, logon_type TEXT,
 fields_json TEXT NOT NULL
);
CREATE TABLE observations (
 observation_id INTEGER PRIMARY KEY, record_id INTEGER NOT NULL UNIQUE REFERENCES records(record_id),
 category TEXT NOT NULL CHECK(category IN ('task','autorun')),
 host TEXT NOT NULL, host_key TEXT NOT NULL, user TEXT,
 fields_json TEXT NOT NULL
);
CREATE TABLE analysis_runs (
 analysis_id INTEGER PRIMARY KEY, started_utc TEXT NOT NULL, finished_utc TEXT,
 state TEXT NOT NULL CHECK(state IN ('running','complete','failed','interrupted')),
 rules_json TEXT NOT NULL, rules_sha256 TEXT NOT NULL,
 iocs_json TEXT NOT NULL, iocs_sha256 TEXT NOT NULL,
 engine_version TEXT NOT NULL, corpus_sha256 TEXT NOT NULL,
 event_count INTEGER NOT NULL, observation_count INTEGER NOT NULL
);
CREATE TABLE findings (
 finding_id INTEGER PRIMARY KEY, finding_key TEXT NOT NULL UNIQUE,
 rule_id TEXT NOT NULL, rule_version TEXT NOT NULL,
 subject_record_id INTEGER REFERENCES records(record_id),
 review_status TEXT NOT NULL DEFAULT 'unreviewed'
 CHECK(review_status IN ('unreviewed','needs-investigation','benign','confirmed-suspicious')),
 first_seen_utc TEXT NOT NULL
);
CREATE TABLE finding_occurrences (
 occurrence_id INTEGER PRIMARY KEY, finding_id INTEGER NOT NULL REFERENCES findings(finding_id),
 analysis_id INTEGER NOT NULL REFERENCES analysis_runs(analysis_id),
 severity TEXT NOT NULL CHECK(severity IN ('low','medium','high')),
 title TEXT NOT NULL, explanation TEXT NOT NULL,
 association TEXT NOT NULL CHECK(association IN ('direct','strong','tentative')),
 details_json TEXT NOT NULL, UNIQUE(finding_id,analysis_id)
);
CREATE TABLE finding_evidence (
 occurrence_id INTEGER NOT NULL REFERENCES finding_occurrences(occurrence_id),
 record_id INTEGER NOT NULL REFERENCES records(record_id),
 evidence_role TEXT NOT NULL, PRIMARY KEY(occurrence_id,record_id,evidence_role)
);
CREATE TABLE review_history (
 review_id INTEGER PRIMARY KEY, finding_id INTEGER NOT NULL REFERENCES findings(finding_id),
 changed_utc TEXT NOT NULL, actor TEXT NOT NULL, old_status TEXT NOT NULL,
 new_status TEXT NOT NULL, note TEXT NOT NULL
);
CREATE TABLE reports (
 report_id INTEGER PRIMARY KEY, analysis_id INTEGER NOT NULL REFERENCES analysis_runs(analysis_id),
 generated_utc TEXT NOT NULL, output_relpath TEXT NOT NULL,
 integrity_ok INTEGER NOT NULL CHECK(integrity_ok IN (0,1)), metadata_json TEXT NOT NULL
);
CREATE INDEX idx_event_time ON events(timestamp_us,event_id);
CREATE INDEX idx_event_guid ON events(host_key,process_guid,timestamp_us);
CREATE INDEX idx_event_pid ON events(host_key,process_id,timestamp_us);
CREATE INDEX idx_logon ON events(host_key,user_key,source_ip,timestamp_us);
CREATE INDEX idx_record_artifact ON records(artifact_id,record_index);
PRAGMA user_version=1;
COMMIT;

```

# Appendix B. Default rule configuration

This Release 0.1 configuration enables R01-R03 and R06-R08. R04/R05 are Phase 2 and are intentionally absent.


```json
{
  "schema_version": 1,
  "rule_pack_version": "1.0.0",
  "enabled_rules": [
    "R01",
    "R02",
    "R03",
    "R06",
    "R07",
    "R08"
  ],
  "office_images": [
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe"
  ],
  "shell_images": [
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe"
  ],
  "script_hosts": [
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe"
  ],
  "script_extensions": [
    ".ps1",
    ".vbs",
    ".js",
    ".hta",
    ".bat",
    ".cmd"
  ],
  "encoded_switches": [
    "-enc",
    "-encodedcommand"
  ],
  "writable_prefixes": [
    "c:\\users\\<user>\\appdata\\local\\temp\\",
    "c:\\users\\<user>\\downloads\\",
    "c:\\users\\public\\",
    "c:\\windows\\temp\\"
  ],
  "failed_threshold": 5,
  "failed_window_seconds": 300,
  "success_after_seconds": 600,
  "network_after_seconds": 120,
  "pid_fallback_seconds": 120,
  "max_records": 100000,
  "max_file_bytes": 52428800,
  "max_package_bytes": 209715200,
  "max_record_bytes": 262144,
  "max_diagnostics": 1000
}
```

# Appendix C. Build wiring reference

This CMake reference assumes the source layout in section 4 is implemented. Validate exported dependency target names against the chosen pinned baseline. It is not a prebuilt or compilation-tested program.

```cmake
cmake_minimum_required(VERSION 3.24)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
project(CaseLensLite VERSION 0.1.0 LANGUAGES CXX)
if(NOT WIN32)
  message(FATAL_ERROR "This release targets Windows only")
endif()
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
find_package(nlohmann_json CONFIG REQUIRED)
find_package(unofficial-sqlite3 CONFIG REQUIRED)
find_package(CLI11 CONFIG REQUIRED)
find_package(csv CONFIG REQUIRED)
find_package(date CONFIG REQUIRED)
set(CASELENS_SOURCES
 src/core/CaseService.cpp src/storage/Database.cpp src/storage/Repositories.cpp
 src/import/PackageValidator.cpp src/import/Importer.cpp src/import/Readers.cpp
 src/import/Adapters.cpp src/core/Normalize.cpp src/core/Time.cpp
 src/core/Hash.cpp src/core/Paths.cpp src/analysis/Correlation.cpp
 src/analysis/RuleEngine.cpp src/review/ReviewService.cpp
 src/report/ReportService.cpp src/report/Escaping.cpp)
add_library(caselens_core ${CASELENS_SOURCES})
target_include_directories(caselens_core PUBLIC include)
target_compile_definitions(caselens_core PUBLIC NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE)
target_link_libraries(caselens_core PUBLIC nlohmann_json::nlohmann_json
 unofficial::sqlite3::sqlite3 csv::csv date::date PRIVATE bcrypt ws2_32)
if(MSVC)
 target_compile_options(caselens_core PRIVATE /W4 /permissive- /utf-8)
endif()
add_executable(caselens src/main.cpp src/cli/Commands.cpp)
target_link_libraries(caselens PRIVATE caselens_core CLI11::CLI11)
include(CTest)
if(BUILD_TESTING)
 find_package(GTest CONFIG REQUIRED)
 add_executable(caselens_tests tests/test_main.cpp)
 target_link_libraries(caselens_tests PRIVATE caselens_core GTest::gtest_main)
 include(GoogleTest)
 gtest_discover_tests(caselens_tests)
endif()

```

# Appendix D. Reference demo files

The Release 0.1 synthetic package should contain package.json, processes.csv, network.csv, logons.csv, iocs.json and expected.json. Do not include tasks.json or autoruns.json in the Release 0.1 package; those belong to Phase 2. Use actual generated fixture files instead of retyping CSV from a PDF. All fixture content must be synthetic teaching data.
