// CaseLens Lite - src/core/Errors.cpp
// Diagnostic code names and CLI exit-code mapping.

#include <caselens/Errors.hpp>

namespace caselens {

std::string toString(ErrorCode code) {
    switch (code) {
    case ErrorCode::ManifestInvalid: return "MANIFEST_INVALID";
    case ErrorCode::UnsupportedVersion: return "UNSUPPORTED_VERSION";
    case ErrorCode::PathEscape: return "PATH_ESCAPE";
    case ErrorCode::PathReparse: return "PATH_REPARSE";
    case ErrorCode::FileTooLarge: return "FILE_TOO_LARGE";
    case ErrorCode::PackageTooLarge: return "PACKAGE_TOO_LARGE";
    case ErrorCode::FileParseFailed: return "FILE_PARSE_FAILED";
    case ErrorCode::CsvHeaderInvalid: return "CSV_HEADER_INVALID";
    case ErrorCode::RowWidthInvalid: return "ROW_WIDTH_INVALID";
    case ErrorCode::RecordTooLarge: return "RECORD_TOO_LARGE";
    case ErrorCode::FieldMissing: return "FIELD_MISSING";
    case ErrorCode::FieldTypeInvalid: return "FIELD_TYPE_INVALID";
    case ErrorCode::TextInvalidUtf8: return "TEXT_INVALID_UTF8";
    case ErrorCode::TimeInvalid: return "TIME_INVALID";
    case ErrorCode::TimezoneMissing: return "TIMEZONE_MISSING";
    case ErrorCode::IpInvalid: return "IP_INVALID";
    case ErrorCode::PortInvalid: return "PORT_INVALID";
    case ErrorCode::HashInvalid: return "HASH_INVALID";
    case ErrorCode::CorrelationAmbiguous: return "CORRELATION_AMBIGUOUS";
    case ErrorCode::CorrelationConflict: return "CORRELATION_CONFLICT";
    case ErrorCode::SnapshotChanged: return "SNAPSHOT_CHANGED";
    case ErrorCode::SnapshotMissing: return "SNAPSHOT_MISSING";
    case ErrorCode::DbFailed: return "DB_FAILED";
    case ErrorCode::OutputFailed: return "OUTPUT_FAILED";
    case ErrorCode::ImportInterrupted: return "IMPORT_INTERRUPTED";
    case ErrorCode::AnalysisInterrupted: return "ANALYSIS_INTERRUPTED";
    case ErrorCode::InvalidRequest: return "INVALID_REQUEST";
    case ErrorCode::Internal: return "INTERNAL_ERROR";
    }
    return "INTERNAL_ERROR";
}

int exitCodeFor(ErrorCode code) {
    switch (code) {
    case ErrorCode::ManifestInvalid:
    case ErrorCode::UnsupportedVersion:
    case ErrorCode::PathEscape:
    case ErrorCode::PathReparse:
    case ErrorCode::InvalidRequest:
        return 2;
    case ErrorCode::FileTooLarge:
    case ErrorCode::PackageTooLarge:
    case ErrorCode::FileParseFailed:
    case ErrorCode::CsvHeaderInvalid:
    case ErrorCode::RowWidthInvalid:
    case ErrorCode::RecordTooLarge:
    case ErrorCode::FieldMissing:
    case ErrorCode::FieldTypeInvalid:
    case ErrorCode::TextInvalidUtf8:
    case ErrorCode::TimeInvalid:
    case ErrorCode::TimezoneMissing:
    case ErrorCode::IpInvalid:
    case ErrorCode::PortInvalid:
    case ErrorCode::HashInvalid:
        return 3;
    case ErrorCode::SnapshotChanged:
    case ErrorCode::SnapshotMissing:
        return 5;
    case ErrorCode::DbFailed:
    case ErrorCode::OutputFailed:
    case ErrorCode::ImportInterrupted:
    case ErrorCode::AnalysisInterrupted:
    case ErrorCode::CorrelationAmbiguous:
    case ErrorCode::CorrelationConflict:
        return 4;
    case ErrorCode::Internal:
        return 6;
    }
    return 6;
}

} // namespace caselens
