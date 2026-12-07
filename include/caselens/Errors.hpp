// CaseLens Lite - include/caselens/Errors.hpp
// Error contract for CaseLens Lite.
//
// Manual references:
//   §17 - Errors, diagnostics and security limits
//   §15 - Exit codes
//
// CaseLensError carries an ErrorCode, a safe message, an optional file and an
// optional record ordinal. Unexpected std::exceptions are converted to an
// internal error at command boundaries.

#pragma once

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>

namespace caselens {

enum class ErrorCode {
    ManifestInvalid,
    UnsupportedVersion,
    PathEscape,
    PathReparse,
    FileTooLarge,
    PackageTooLarge,
    FileParseFailed,
    CsvHeaderInvalid,
    RowWidthInvalid,
    RecordTooLarge,
    FieldMissing,
    FieldTypeInvalid,
    TextInvalidUtf8,
    TimeInvalid,
    TimezoneMissing,
    IpInvalid,
    PortInvalid,
    HashInvalid,
    CorrelationAmbiguous,
    CorrelationConflict,
    SnapshotChanged,
    SnapshotMissing,
    DbFailed,
    OutputFailed,
    ImportInterrupted,
    AnalysisInterrupted,
    InvalidRequest,
    Internal
};

std::string toString(ErrorCode code);

class CaseLensError : public std::runtime_error {
public:
    CaseLensError(ErrorCode code,
                  const std::string& message,
                  std::string file = {},
                  std::optional<std::int64_t> recordIndex = std::nullopt)
        : std::runtime_error(message),
          code_(code),
          file_(std::move(file)),
          recordIndex_(recordIndex) {}

    explicit CaseLensError(const std::string& message)
        : CaseLensError(ErrorCode::Internal, message) {}

    ErrorCode code() const noexcept { return code_; }
    const std::string& file() const noexcept { return file_; }
    std::optional<std::int64_t> recordIndex() const noexcept { return recordIndex_; }

private:
    ErrorCode code_;
    std::string file_;
    std::optional<std::int64_t> recordIndex_;
};

// Maps an error to the CLI exit code contract in §15.
int exitCodeFor(ErrorCode code);

} // namespace caselens
