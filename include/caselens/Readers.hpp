// CaseLens Lite - include/caselens/Readers.hpp
// CSV and JSON lexical readers.
//
// Manual references:
//   §7  - Record schemas
//   [S3] - vincentlaucsb/csv-parser quoting-aware parsing
//
// Readers produce decoded raw records with logical 1-based ordinals. They do
// not contain detection logic. CSV row-width errors are file-level failures.
// JSON duplicate object keys reject the whole file; scalar array rows are
// rejected individually.

#pragma once

#include <caselens/Models.hpp>

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace caselens {

struct CsvReadResult {
    std::vector<std::string> headers;
    std::vector<RawRecord> records;
    std::vector<Diagnostic> recordDiagnostics;
    std::optional<Diagnostic> fileError;
};

struct JsonReadResult {
    std::vector<RawRecord> records;
    std::vector<Diagnostic> recordDiagnostics;
    std::optional<Diagnostic> fileError;
};

nlohmann::json parseJsonNoDuplicateKeys(const std::string& text);

CsvReadResult readCsv(const std::filesystem::path& path,
                      const std::string& displayName,
                      const std::vector<std::string>& requiredHeaders,
                      std::int64_t maxRecordBytes,
                      std::int64_t maxRecords);

JsonReadResult readJson(const std::filesystem::path& path,
                        const std::string& displayName,
                        std::int64_t maxRecordBytes,
                        std::int64_t maxRecords);

} // namespace caselens
