// CaseLens Lite - tests/unit/readers_test.cpp
// Unit tests for CSV/JSON lexical readers and duplicate-key detection.

#include <caselens/Errors.hpp>
#include <caselens/Readers.hpp>

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

std::filesystem::path tempFile(const std::string& stem, const std::string& bytes) {
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const std::filesystem::path path =
        std::filesystem::temp_directory_path() /
        ("caselens-reader-" + stem + "-" + std::to_string(stamp) + ".tmp");
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    output.close();
    return path;
}

const std::vector<std::string> kProcessHeaders = {
    "timestamp", "host", "process_id", "image"};

std::string readCode(const caselens::CsvReadResult& result) {
    return result.fileError.has_value() ? result.fileError->code : std::string();
}

std::string readCode(const caselens::JsonReadResult& result) {
    return result.fileError.has_value() ? result.fileError->code : std::string();
}

} // namespace

TEST(ReadersTest, CsvParsesBomQuotesAndMultilineFields) {
    const std::string text =
        "\xEF\xBB\xBFtimestamp,host,process_id,image,command_line\r\n"
        "2026-01-15T10:00:00Z,LAB-PC,123,cmd.exe,\"one, two\"\r\n"
        "2026-01-15T10:01:00Z,LAB-PC,124,cmd.exe,\"line1\nline2\"\r\n";
    const auto path = tempFile("csv", text);
    const auto result = caselens::readCsv(path, "process.csv", kProcessHeaders,
                                          262144, 100000);
    std::filesystem::remove(path);

    ASSERT_FALSE(result.fileError.has_value()) << result.fileError->message;
    ASSERT_EQ(result.records.size(), 2u);
    EXPECT_EQ(result.headers, (std::vector<std::string>{
                                  "timestamp", "host", "process_id", "image",
                                  "command_line"}));
    EXPECT_EQ(result.records[0].index, 1);
    EXPECT_EQ(result.records[1].index, 2);
    EXPECT_EQ(result.records[0].fields["command_line"], "one, two");
    EXPECT_EQ(result.records[1].fields["command_line"], "line1\nline2");
}

TEST(ReadersTest, CsvRejectsDuplicateAndMissingHeaders) {
    const auto duplicate = tempFile("dup",
                                    "host,host,process_id\n"
                                    "LAB-PC,LAB-PC,1\n");
    const auto duplicateResult =
        caselens::readCsv(duplicate, "duplicate.csv", {"host"}, 262144, 100000);
    std::filesystem::remove(duplicate);
    EXPECT_EQ(readCode(duplicateResult), "CSV_HEADER_INVALID");

    const auto missing = tempFile("missing", "host,process_id\nLAB-PC,1\n");
    const auto missingResult = caselens::readCsv(
        missing, "missing.csv", {"host", "timestamp"}, 262144, 100000);
    std::filesystem::remove(missing);
    EXPECT_EQ(readCode(missingResult), "CSV_HEADER_INVALID");
}

TEST(ReadersTest, CsvRejectsRowWidthAndInvalidUtf8) {
    const auto width = tempFile("width", "host,process_id\nLAB-PC,1,extra\n");
    const auto widthResult =
        caselens::readCsv(width, "width.csv", {"host"}, 262144, 100000);
    std::filesystem::remove(width);
    EXPECT_EQ(readCode(widthResult), "ROW_WIDTH_INVALID");

    const auto utf8 = tempFile("utf8", std::string("host\n\xC3\x28\n", 8));
    const auto utf8Result =
        caselens::readCsv(utf8, "utf8.csv", {"host"}, 262144, 100000);
    std::filesystem::remove(utf8);
    EXPECT_EQ(readCode(utf8Result), "TEXT_INVALID_UTF8");
}

TEST(ReadersTest, CsvEnforcesRecordSizeAndCountLimits) {
    const auto bytes = tempFile("limit", "host,value\nLAB-PC,0123456789\n");
    const auto sizeResult =
        caselens::readCsv(bytes, "limit.csv", {"host"}, 8, 100000);
    std::filesystem::remove(bytes);
    EXPECT_EQ(readCode(sizeResult), "RECORD_TOO_LARGE");

    const auto count = tempFile("count", "host\nA\nB\n");
    const auto countResult =
        caselens::readCsv(count, "count.csv", {"host"}, 262144, 1);
    std::filesystem::remove(count);
    EXPECT_EQ(readCode(countResult), "FILE_PARSE_FAILED");
}

TEST(ReadersTest, JsonParsesObjectsAndKeepsOrdinalsForScalarRows) {
    const auto path = tempFile("json", R"([{"host":"A"},42,{"host":"B"}])");
    const auto result = caselens::readJson(path, "in.json", 262144, 100000);
    std::filesystem::remove(path);

    ASSERT_FALSE(result.fileError.has_value()) << result.fileError->message;
    ASSERT_EQ(result.records.size(), 2u);
    ASSERT_EQ(result.recordDiagnostics.size(), 1u);
    EXPECT_EQ(result.records[0].index, 1);
    EXPECT_EQ(result.records[1].index, 3);
    EXPECT_EQ(result.recordDiagnostics[0].recordIndex.value_or(0), 2);
    EXPECT_EQ(result.recordDiagnostics[0].code, "FIELD_TYPE_INVALID");
}

TEST(ReadersTest, JsonAcceptsOptionalUtf8Bom) {
    const auto path = tempFile("bomjson", "\xEF\xBB\xBF[{\"host\":\"A\"}]");
    const auto result = caselens::readJson(path, "bom.json", 262144, 100000);
    std::filesystem::remove(path);
    ASSERT_FALSE(result.fileError.has_value()) << result.fileError->message;
    ASSERT_EQ(result.records.size(), 1u);
    EXPECT_EQ(result.records[0].fields["host"], "A");
}

TEST(ReadersTest, JsonRejectsDuplicateKeysAndNonArrayRoots) {
    const auto duplicate = tempFile("dupjson", R"([{"host":"A","host":"B"}])");
    const auto duplicateResult =
        caselens::readJson(duplicate, "duplicate.json", 262144, 100000);
    std::filesystem::remove(duplicate);
    EXPECT_EQ(readCode(duplicateResult), "FILE_PARSE_FAILED");

    const auto object = tempFile("object", R"({"host":"A"})");
    const auto objectResult =
        caselens::readJson(object, "object.json", 262144, 100000);
    std::filesystem::remove(object);
    EXPECT_EQ(readCode(objectResult), "FILE_PARSE_FAILED");
}

TEST(ReadersTest, JsonRejectsInvalidUtf8AndSizeAndCountLimits) {
    const auto utf8 = tempFile("utf8json", std::string("[{\"a\":\"\xC3\x28\"}]", 12));
    const auto utf8Result =
        caselens::readJson(utf8, "utf8.json", 262144, 100000);
    std::filesystem::remove(utf8);
    EXPECT_EQ(readCode(utf8Result), "TEXT_INVALID_UTF8");

    const auto size = tempFile("sizejson", R"([{"host":"AAAAAAAAAA"}])");
    const auto sizeResult = caselens::readJson(size, "size.json", 4, 100000);
    std::filesystem::remove(size);
    EXPECT_EQ(readCode(sizeResult), "RECORD_TOO_LARGE");

    const auto count = tempFile("countjson", R"([{"host":"A"},{"host":"B"}])");
    const auto countResult = caselens::readJson(count, "count.json", 262144, 1);
    std::filesystem::remove(count);
    EXPECT_EQ(readCode(countResult), "FILE_PARSE_FAILED");
}
