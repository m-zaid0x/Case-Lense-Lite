// CaseLens Lite - tests/unit/config_test.cpp
// Unit tests for rule pack and IOC configuration validation.

#include <caselens/Config.hpp>
#include <caselens/Errors.hpp>

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>

namespace {

std::filesystem::path tempFile(const std::string& stem, const std::string& bytes) {
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const std::filesystem::path path =
        std::filesystem::temp_directory_path() /
        ("caselens-config-" + stem + "-" + std::to_string(stamp) + ".tmp");
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    output.close();
    return path;
}

caselens::ErrorCode loadRulesError(const std::string& json) {
    const auto path = tempFile("rules", json);
    try {
        caselens::loadRuleConfig(path);
    } catch (const caselens::CaseLensError& error) {
        std::filesystem::remove(path);
        return error.code();
    }
    std::filesystem::remove(path);
    return caselens::ErrorCode::Internal;
}

caselens::ErrorCode loadIocError(const std::string& json) {
    const auto path = tempFile("ioc", json);
    try {
        caselens::loadIocSet(path);
    } catch (const caselens::CaseLensError& error) {
        std::filesystem::remove(path);
        return error.code();
    }
    std::filesystem::remove(path);
    return caselens::ErrorCode::Internal;
}

const char* kMinimalRules = R"({
    "schema_version":1,
    "rule_pack_version":"1.0.0",
    "enabled_rules":["R01"],
    "office_images":["winword.exe"],
    "shell_images":["cmd.exe"],
    "script_hosts":["powershell.exe"],
    "script_extensions":[".ps1"],
    "encoded_switches":["-enc"],
    "writable_prefixes":["%TEMP%"],
    "failed_threshold":3,
    "failed_window_seconds":120,
    "success_after_seconds":600,
    "network_after_seconds":120,
    "pid_fallback_seconds":120,
    "max_records":10,
    "max_file_bytes":1000,
    "max_package_bytes":2000,
    "max_record_bytes":500,
    "max_diagnostics":10
})";

} // namespace

TEST(ConfigTest, LoadsValidRuleConfigurationWithHash) {
    const auto path = tempFile("valid", kMinimalRules);
    const caselens::RuleConfig config = caselens::loadRuleConfig(path);
    std::filesystem::remove(path);

    EXPECT_EQ(config.schemaVersion, 1);
    EXPECT_EQ(config.rulePackVersion, "1.0.0");
    ASSERT_EQ(config.enabledRules.size(), 1u);
    EXPECT_EQ(config.enabledRules[0], "R01");
    EXPECT_EQ(config.failedThreshold, 3);
    EXPECT_EQ(config.successAfterSeconds, 600);
    EXPECT_EQ(config.maxRecords, 10);
    EXPECT_EQ(config.maxDiagnostics, 10);
    EXPECT_EQ(config.rawJson, kMinimalRules);
    EXPECT_EQ(config.sha256.size(), 64u);
}

TEST(ConfigTest, RejectsUnknownFieldsBadVersionsAndUnsupportedRules) {
    EXPECT_EQ(loadRulesError(R"({"schema_version":1,"unexpected":true})"),
              caselens::ErrorCode::InvalidRequest);
    EXPECT_EQ(loadRulesError(R"({"schema_version":2,"rule_pack_version":"1",
                                 "enabled_rules":[]})"),
              caselens::ErrorCode::InvalidRequest);
    EXPECT_EQ(loadRulesError(R"({"schema_version":1,"rule_pack_version":"1",
                                 "enabled_rules":["R04"]})"),
              caselens::ErrorCode::InvalidRequest);
    EXPECT_EQ(loadRulesError(R"({"schema_version":1,"rule_pack_version":"1",
                                 "enabled_rules":[],
                                 "encoded_switches":["enc"]})"),
              caselens::ErrorCode::InvalidRequest);
    EXPECT_EQ(loadRulesError(R"({"schema_version":1,"rule_pack_version":"1",
                                 "enabled_rules":[],
                                 "script_extensions":["ps1"]})"),
              caselens::ErrorCode::InvalidRequest);
}

TEST(ConfigTest, RejectsOutOfRangeAndOversizedIntegersAsInvalidRequest) {
    EXPECT_EQ(loadRulesError(R"({"schema_version":1,"rule_pack_version":"1",
                                 "enabled_rules":[],"failed_threshold":1})"),
              caselens::ErrorCode::InvalidRequest);
    EXPECT_EQ(loadRulesError(R"({"schema_version":1,"rule_pack_version":"1",
                                 "enabled_rules":[],"max_records":0})"),
              caselens::ErrorCode::InvalidRequest);
    EXPECT_EQ(loadRulesError(R"({"schema_version":1,"rule_pack_version":"1",
                                 "enabled_rules":[],
                                 "max_records":18446744073709551615})"),
              caselens::ErrorCode::InvalidRequest);
    EXPECT_EQ(caselens::exitCodeFor(caselens::ErrorCode::InvalidRequest), 2);
}

TEST(ConfigTest, RejectsInvalidUtf8AndDuplicateKeys) {
    const auto invalidUtf8 =
        tempFile("utf8", std::string("{\"schema_version\":1,\"x\":\"\xC3\x28\"}", 33));
    EXPECT_THROW(caselens::loadRuleConfig(invalidUtf8), caselens::CaseLensError);
    std::filesystem::remove(invalidUtf8);

    EXPECT_EQ(loadRulesError(R"({"schema_version":1,"schema_version":1})"),
              caselens::ErrorCode::InvalidRequest);
}

TEST(ConfigTest, LoadsAndDeduplicatesTypedIndicators) {
    const std::string json = R"({
        "schema_version":1,
        "indicators":[
            {"indicator_type":"sha256","value":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","label":"bad"},
            {"indicator_type":"sha256","value":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","label":"bad2"},
            {"indicator_type":"ipv4","value":"192.0.2.10"},
            {"indicator_type":"ipv6","value":"2001:DB8::1"},
            {"indicator_type":"domain","value":"Example.COM."},
            {"indicator_type":"executable","value":"C:\\Windows\\System32\\CMD.EXE"}
        ]
    })";
    const auto path = tempFile("iocs", json);
    const caselens::IocSet set = caselens::loadIocSet(path);
    std::filesystem::remove(path);

    ASSERT_EQ(set.indicators.size(), 5u);
    for (const auto& indicator : set.indicators) {
        if (indicator.type == "sha256") {
            EXPECT_EQ(indicator.value, std::string(64, 'a'));
            EXPECT_EQ(indicator.label, "bad; bad2");
        }
        if (indicator.type == "ipv4") {
            EXPECT_EQ(indicator.value, "192.0.2.10");
        }
        if (indicator.type == "ipv6") {
            EXPECT_EQ(indicator.value, "2001:db8::1");
        }
        if (indicator.type == "domain") {
            EXPECT_EQ(indicator.value, "example.com");
        }
        if (indicator.type == "executable") {
            EXPECT_EQ(indicator.value, "cmd.exe");
        }
    }
}

TEST(ConfigTest, RejectsInvalidIndicators) {
    EXPECT_EQ(loadIocError(R"({"schema_version":1,"indicators":[
        {"indicator_type":"email","value":"a@b"}]})"),
        caselens::ErrorCode::InvalidRequest);
    EXPECT_EQ(loadIocError(R"({"schema_version":1,"indicators":[
        {"indicator_type":"ipv4","value":"2001:db8::1"}]})"),
        caselens::ErrorCode::InvalidRequest);
    EXPECT_EQ(loadIocError(R"({"schema_version":1,"indicators":[
        {"indicator_type":"domain","value":"a..b"}]})"),
        caselens::ErrorCode::InvalidRequest);
    EXPECT_EQ(loadIocError(R"({"schema_version":1,"indicators":[
        {"indicator_type":"domain","value":"example.com","extra":1}]})"),
        caselens::ErrorCode::InvalidRequest);
    EXPECT_EQ(loadIocError(R"({"schema_version":1,"indicators":[
        {"indicator_type":"domain","value":""}]})"),
        caselens::ErrorCode::InvalidRequest);
}
