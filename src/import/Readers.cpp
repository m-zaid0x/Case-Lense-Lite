// CaseLens Lite - src/import/Readers.cpp
// CSV and JSON lexical readers.

#include <caselens/Errors.hpp>
#include <caselens/Normalize.hpp>
#include <caselens/Readers.hpp>

#include <csv.hpp>

#include <fstream>
#include <set>
#include <sstream>
#include <string>

namespace caselens {
namespace {

std::string readFileBytes(const std::filesystem::path& path,
                          const std::string& displayName) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw CaseLensError(ErrorCode::FileParseFailed,
                            "cannot open input file: " + displayName);
    }
    std::ostringstream buffer;
    buffer << input.rdbuf();
    if (!input.good() && !input.eof()) {
        throw CaseLensError(ErrorCode::FileParseFailed,
                            "read failure: " + displayName);
    }
    return buffer.str();
}

Diagnostic fileDiagnostic(const std::string& file, ErrorCode code, const std::string& message) {
    return Diagnostic{toString(code), message, file, std::nullopt};
}

bool hasDuplicateHeaders(const std::vector<std::string>& headers) {
    std::set<std::string> seen;
    for (const auto& header : headers) {
        if (!seen.insert(header).second) {
            return true;
        }
    }
    return false;
}

} // namespace

nlohmann::json parseJsonNoDuplicateKeys(const std::string& text) {
    std::string normalized = text;
    if (normalized.size() >= 3 &&
        static_cast<unsigned char>(normalized[0]) == 0xEF &&
        static_cast<unsigned char>(normalized[1]) == 0xBB &&
        static_cast<unsigned char>(normalized[2]) == 0xBF) {
        normalized.erase(0, 3);
    }
    std::vector<std::set<std::string>> objectKeys;
    auto callback = [&objectKeys](int, nlohmann::json::parse_event_t event,
                                  nlohmann::json& parsed) -> bool {
        if (event == nlohmann::json::parse_event_t::object_start) {
            objectKeys.emplace_back();
        } else if (event == nlohmann::json::parse_event_t::object_end) {
            if (!objectKeys.empty()) {
                objectKeys.pop_back();
            }
        } else if (event == nlohmann::json::parse_event_t::key) {
            if (!objectKeys.empty()) {
                const std::string key = parsed.get<std::string>();
                if (!objectKeys.back().insert(key).second) {
                    throw CaseLensError(ErrorCode::FileParseFailed,
                                        "duplicate JSON object key: " + key);
                }
            }
        }
        return true;
    };
    return nlohmann::json::parse(normalized, callback);
}

CsvReadResult readCsv(const std::filesystem::path& path,
                      const std::string& displayName,
                      const std::vector<std::string>& requiredHeaders,
                      std::int64_t maxRecordBytes,
                      std::int64_t maxRecords) {
    CsvReadResult result;
    std::string text;
    try {
        text = readFileBytes(path, displayName);
    } catch (const CaseLensError& error) {
        result.fileError = fileDiagnostic(displayName, error.code(), error.what());
        return result;
    }

    if (!isValidUtf8(text)) {
        result.fileError = fileDiagnostic(displayName, ErrorCode::TextInvalidUtf8,
                                          "file is not valid UTF-8");
        return result;
    }

    if (text.size() >= 3 && static_cast<unsigned char>(text[0]) == 0xEF &&
        static_cast<unsigned char>(text[1]) == 0xBB &&
        static_cast<unsigned char>(text[2]) == 0xBF) {
        text.erase(0, 3);
    }

    try {
        csv::CSVFormat format;
        format.delimiter(',').header_row(0).variable_columns(csv::VariableColumnPolicy::THROW);
        std::istringstream stream(text);
        csv::CSVReader reader(stream, format);

        result.headers = reader.get_col_names();
        if (hasDuplicateHeaders(result.headers)) {
            result.fileError = fileDiagnostic(displayName, ErrorCode::CsvHeaderInvalid,
                                              "duplicate CSV header");
            return result;
        }
        for (const auto& required : requiredHeaders) {
            bool found = false;
            for (const auto& header : result.headers) {
                if (header == required) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                result.fileError = fileDiagnostic(
                    displayName, ErrorCode::CsvHeaderInvalid,
                    "missing required CSV header: " + required);
                return result;
            }
        }

        csv::CSVRow row;
        std::int64_t index = 0;
        while (reader.read_row(row)) {
            ++index;
            if (index > maxRecords) {
                result.fileError = fileDiagnostic(
                    displayName, ErrorCode::FileParseFailed,
                    "record count exceeds configured maximum");
                return result;
            }
            nlohmann::json fields = nlohmann::json::object();
            for (std::size_t column = 0; column < result.headers.size(); ++column) {
                fields[result.headers[column]] = static_cast<std::string>(row[column]);
            }
            const std::string raw = fields.dump();
            if (static_cast<std::int64_t>(raw.size()) > maxRecordBytes) {
                result.fileError = fileDiagnostic(displayName, ErrorCode::RecordTooLarge,
                                                  "record exceeds configured maximum size");
                return result;
            }
            result.records.push_back(RawRecord{index, std::move(fields)});
        }
    } catch (const CaseLensError& error) {
        result.fileError = fileDiagnostic(displayName, error.code(), error.what());
    } catch (const std::exception& error) {
        result.fileError = fileDiagnostic(displayName, ErrorCode::RowWidthInvalid,
                                          std::string("CSV parse failure: ") + error.what());
    }
    return result;
}

JsonReadResult readJson(const std::filesystem::path& path,
                        const std::string& displayName,
                        std::int64_t maxRecordBytes,
                        std::int64_t maxRecords) {
    JsonReadResult result;
    std::string text;
    try {
        text = readFileBytes(path, displayName);
    } catch (const CaseLensError& error) {
        result.fileError = fileDiagnostic(displayName, error.code(), error.what());
        return result;
    }

    if (!isValidUtf8(text)) {
        result.fileError = fileDiagnostic(displayName, ErrorCode::TextInvalidUtf8,
                                          "file is not valid UTF-8");
        return result;
    }

    nlohmann::json root;
    try {
        root = parseJsonNoDuplicateKeys(text);
    } catch (const CaseLensError& error) {
        result.fileError = fileDiagnostic(displayName, error.code(), error.what());
        return result;
    } catch (const std::exception& error) {
        result.fileError = fileDiagnostic(displayName, ErrorCode::FileParseFailed,
                                          std::string("JSON parse failure: ") + error.what());
        return result;
    }

    if (!root.is_array()) {
        result.fileError = fileDiagnostic(displayName, ErrorCode::FileParseFailed,
                                          "JSON root must be an array of objects");
        return result;
    }

    std::int64_t index = 0;
    for (const auto& element : root) {
        ++index;
        if (index > maxRecords) {
            result.fileError = fileDiagnostic(displayName, ErrorCode::FileParseFailed,
                                              "record count exceeds configured maximum");
            return result;
        }
        if (!element.is_object()) {
            result.recordDiagnostics.push_back(
                Diagnostic{toString(ErrorCode::FieldTypeInvalid),
                           "JSON record is not an object", displayName, index});
            continue;
        }
        const std::string raw = element.dump();
        if (static_cast<std::int64_t>(raw.size()) > maxRecordBytes) {
            result.fileError = fileDiagnostic(displayName, ErrorCode::RecordTooLarge,
                                              "record exceeds configured maximum size");
            return result;
        }
        result.records.push_back(RawRecord{index, element});
    }
    return result;
}

} // namespace caselens
