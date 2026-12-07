// CaseLens Lite - tests/unit/adapters_test.cpp
// Unit tests for the Process, Network and Logon record adapters.

#include <caselens/Adapters.hpp>
#include <caselens/Errors.hpp>
#include <caselens/Models.hpp>
#include <caselens/Time.hpp>

#include <gtest/gtest.h>

#include <string>

namespace {

caselens::ImportContext context(caselens::Category category,
                                const std::string& format) {
    caselens::ImportContext value;
    value.artifactId = 7;
    value.artifactSha256 = std::string(64, 'a');
    value.category = category;
    value.format = format;
    value.file = "evidence.csv";
    return value;
}

caselens::RawRecord record(std::int64_t index, const std::string& json) {
    return caselens::RawRecord{index, nlohmann::json::parse(json)};
}

std::string diagnosticCode(const caselens::NormalizedResult& result) {
    if (result.diagnostics.empty()) {
        return {};
    }
    return result.diagnostics.front().code;
}

const char* kProcessJson = R"({
    "timestamp":"2026-01-15T10:00:00+05:00",
    "host":"  LAB-PC  ",
    "user":"LAB\\Student",
    "process_id":123,
    "parent_process_id":4,
    "process_guid":"{0A1B2C3D-0000-0000-0000-000000000001}",
    "parent_process_guid":"parent-token",
    "image":"C:\\Windows\\System32\\cmd.exe",
    "parent_image":"C:/Windows/explorer.exe",
    "command_line":"cmd /c whoami",
    "sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
})";

} // namespace

TEST(AdaptersTest, ProcessNormalizesFieldsAndPreservesOriginals) {
    const auto result = caselens::normalizeRecord(
        record(3, kProcessJson), context(caselens::Category::Process, "json"));
    ASSERT_TRUE(result.event.has_value()) << diagnosticCode(result);
    EXPECT_TRUE(result.diagnostics.empty());

    const caselens::Event& event = *result.event;
    EXPECT_EQ(event.category, caselens::Category::Process);
    EXPECT_EQ(event.source.artifactId, 7);
    EXPECT_EQ(event.source.recordIndex, 3);
    EXPECT_EQ(event.time.utcUs, caselens::parseTimestamp("2026-01-15T10:00:00+05:00").utcUs);
    EXPECT_EQ(event.host, "  LAB-PC  ");
    EXPECT_EQ(event.hostKey, "lab-pc");
    EXPECT_EQ(event.user.value_or(""), "LAB\\Student");
    EXPECT_EQ(event.userKey.value_or(""), "lab\\student");
    EXPECT_EQ(event.pid.value_or(0), 123u);
    EXPECT_EQ(event.parentPid.value_or(0), 4u);
    EXPECT_EQ(event.imageKey.value_or(""), "cmd.exe");
    EXPECT_EQ(event.parentImageKey.value_or(""), "explorer.exe");
    EXPECT_EQ(event.processGuid.value_or(""), "0a1b2c3d-0000-0000-0000-000000000001");
    EXPECT_EQ(event.sha256.value_or(""), std::string(64, 'a'));
    EXPECT_EQ(event.fields["image_key"], "cmd.exe");
    EXPECT_EQ(event.fields["command_line"], "cmd /c whoami");
}

TEST(AdaptersTest, CsvTreatsEmptyOptionalCellsAsAbsentAndParsesDigits) {
    const std::string json = R"({
        "timestamp":"2026-01-15T10:00:00Z",
        "host":"LAB-PC",
        "user":"",
        "process_id":"000123",
        "parent_process_id":"",
        "image":"C:\\Windows\\System32\\cmd.exe",
        "parent_image":"",
        "command_line":""
    })";
    const auto result = caselens::normalizeRecord(
        record(1, json), context(caselens::Category::Process, "csv"));
    ASSERT_TRUE(result.event.has_value()) << diagnosticCode(result);
    const caselens::Event& event = *result.event;
    EXPECT_EQ(event.pid.value_or(0), 123u);
    EXPECT_FALSE(event.parentPid.has_value());
    EXPECT_FALSE(event.user.has_value());
    EXPECT_FALSE(event.parentImage.has_value());
    EXPECT_FALSE(event.commandLine.has_value());
}

TEST(AdaptersTest, RejectsMissingRequiredFieldsAndInvalidTimestamps) {
    const auto missing = caselens::normalizeRecord(
        record(9, R"({"timestamp":"2026-01-15T10:00:00Z","host":"A"})"),
        context(caselens::Category::Process, "json"));
    EXPECT_FALSE(missing.event.has_value());
    ASSERT_EQ(missing.diagnostics.size(), 1u);
    EXPECT_EQ(missing.diagnostics[0].code, "FIELD_MISSING");
    EXPECT_EQ(missing.diagnostics[0].file, "evidence.csv");
    EXPECT_EQ(missing.diagnostics[0].recordIndex.value_or(0), 9);

    const auto time = caselens::normalizeRecord(
        record(2, R"({"timestamp":"not-a-time","host":"A","process_id":1,
                       "image":"cmd.exe"})"),
        context(caselens::Category::Process, "json"));
    EXPECT_FALSE(time.event.has_value());
    EXPECT_EQ(diagnosticCode(time), "TIME_INVALID");
}

TEST(AdaptersTest, RejectsInvalidNumericHashAndTextFields) {
    const auto negative = caselens::normalizeRecord(
        record(1, R"({"timestamp":"2026-01-15T10:00:00Z","host":"A",
                       "process_id":-1,"image":"cmd.exe"})"),
        context(caselens::Category::Process, "json"));
    EXPECT_EQ(diagnosticCode(negative), "FIELD_TYPE_INVALID");

    const auto hash = caselens::normalizeRecord(
        record(1, R"({"timestamp":"2026-01-15T10:00:00Z","host":"A",
                       "process_id":1,"image":"cmd.exe","sha256":"zz"})"),
        context(caselens::Category::Process, "json"));
    EXPECT_EQ(diagnosticCode(hash), "HASH_INVALID");

    const auto nul = caselens::normalizeRecord(
        record(1, R"({"timestamp":"2026-01-15T10:00:00Z","host":"A\u0000B",
                       "process_id":1,"image":"cmd.exe"})"),
        context(caselens::Category::Process, "json"));
    EXPECT_EQ(diagnosticCode(nul), "FIELD_TYPE_INVALID");

    auto invalidUtf8 = record(
        1, R"({"timestamp":"2026-01-15T10:00:00Z","host":"A",
                "process_id":1,"image":"cmd.exe"})");
    invalidUtf8.fields["command_line"] = std::string("\xED\xA0\x80", 3);
    const auto utf8 = caselens::normalizeRecord(
        invalidUtf8, context(caselens::Category::Process, "json"));
    EXPECT_EQ(diagnosticCode(utf8), "TEXT_INVALID_UTF8");
}

TEST(AdaptersTest, NetworkValidatesAddressPortProtocolAndDomain) {
    const auto result = caselens::normalizeRecord(
        record(1, R"({"timestamp":"2026-01-15T10:00:00Z","host":"A",
                       "destination_ip":"2001:DB8::1","destination_port":443,
                       "destination_domain":"Example.COM.","protocol":"TCP",
                       "source_ip":"192.0.2.10","process_id":5,
                       "image":"C:\\Windows\\System32\\curl.exe"})"),
        context(caselens::Category::Network, "json"));
    ASSERT_TRUE(result.event.has_value()) << diagnosticCode(result);
    const caselens::Event& event = *result.event;
    EXPECT_EQ(event.destinationIp.value_or(""), "2001:db8::1");
    EXPECT_EQ(event.destinationPort.value_or(0), 443u);
    EXPECT_EQ(event.destinationDomain.value_or(""), "example.com");
    EXPECT_EQ(event.protocol.value_or(""), "tcp");
    EXPECT_EQ(event.imageKey.value_or(""), "curl.exe");

    const auto badIp = caselens::normalizeRecord(
        record(1, R"({"timestamp":"2026-01-15T10:00:00Z","host":"A",
                       "destination_ip":"999.1.1.1","destination_port":443})"),
        context(caselens::Category::Network, "json"));
    EXPECT_EQ(diagnosticCode(badIp), "IP_INVALID");

    const auto badPort = caselens::normalizeRecord(
        record(1, R"({"timestamp":"2026-01-15T10:00:00Z","host":"A",
                       "destination_ip":"192.0.2.1","destination_port":65536})"),
        context(caselens::Category::Network, "json"));
    EXPECT_EQ(diagnosticCode(badPort), "PORT_INVALID");

    const auto badProtocol = caselens::normalizeRecord(
        record(1, R"({"timestamp":"2026-01-15T10:00:00Z","host":"A",
                       "destination_ip":"192.0.2.1","destination_port":80,
                       "protocol":"icmp"})"),
        context(caselens::Category::Network, "json"));
    EXPECT_EQ(diagnosticCode(badProtocol), "FIELD_TYPE_INVALID");
}

TEST(AdaptersTest, LogonValidatesOutcomeAndSourceIp) {
    const auto result = caselens::normalizeRecord(
        record(1, R"({"timestamp":"2026-01-15T10:00:00Z","host":"A",
                       "user":"LAB\\Student","outcome":"SUCCESS",
                       "source_ip":"192.0.2.10","logon_type":"3"})"),
        context(caselens::Category::Logon, "json"));
    ASSERT_TRUE(result.event.has_value()) << diagnosticCode(result);
    const caselens::Event& event = *result.event;
    EXPECT_EQ(event.category, caselens::Category::Logon);
    EXPECT_EQ(event.userKey.value_or(""), "lab\\student");
    EXPECT_EQ(event.outcome.value_or(""), "success");
    EXPECT_EQ(event.sourceIp.value_or(""), "192.0.2.10");
    EXPECT_EQ(event.logonType.value_or(""), "3");

    const auto badOutcome = caselens::normalizeRecord(
        record(1, R"({"timestamp":"2026-01-15T10:00:00Z","host":"A",
                       "user":"u","outcome":"maybe"})"),
        context(caselens::Category::Logon, "json"));
    EXPECT_EQ(diagnosticCode(badOutcome), "FIELD_TYPE_INVALID");

    const auto badIp = caselens::normalizeRecord(
        record(1, R"({"timestamp":"2026-01-15T10:00:00Z","host":"A",
                       "user":"u","outcome":"failure",
                       "source_ip":"not-an-ip"})"),
        context(caselens::Category::Logon, "json"));
    EXPECT_EQ(diagnosticCode(badIp), "IP_INVALID");
}
