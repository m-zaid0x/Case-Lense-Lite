// CaseLens Lite - tests/unit/rules_test.cpp
// Pure rule-engine positive, negative and window-edge tests.

#include <caselens/Models.hpp>
#include <caselens/Normalize.hpp>
#include <caselens/RuleEngine.hpp>
#include <caselens/Time.hpp>

#include <gtest/gtest.h>

#include <cstdint>
#include <initializer_list>
#include <string>
#include <vector>

namespace {

constexpr caselens::Micros kSecond = 1000000LL;

caselens::RuleConfig baseConfig() {
    caselens::RuleConfig config;
    config.officeImages = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"};
    config.shellImages = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe",
                          "cscript.exe", "mshta.exe"};
    config.scriptHosts = {"powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
                          "mshta.exe"};
    config.scriptExtensions = {".ps1", ".vbs", ".js", ".hta", ".bat", ".cmd"};
    config.encodedSwitches = {"-enc", "-encodedcommand"};
    config.writablePrefixes = {"c:\\users\\<user>\\appdata\\local\\temp\\",
                               "c:\\users\\<user>\\downloads\\",
                               "c:\\users\\public\\", "c:\\windows\\temp\\"};
    config.failedThreshold = 5;
    config.failedWindowSeconds = 300;
    config.successAfterSeconds = 600;
    config.networkAfterSeconds = 120;
    config.pidFallbackSeconds = 120;
    return config;
}

caselens::RuleConfig configFor(std::initializer_list<const char*> rules) {
    caselens::RuleConfig config = baseConfig();
    config.enabledRules.clear();
    for (const char* rule : rules) {
        config.enabledRules.emplace_back(rule);
    }
    return config;
}

caselens::AnalysisInput inputWithArtifact() {
    caselens::AnalysisInput input;
    caselens::ArtifactRow artifact;
    artifact.id = 1;
    artifact.category = "process";
    artifact.format = "csv";
    artifact.originalPath = "source.csv";
    artifact.snapshotRelpath = "evidence/source.csv";
    artifact.sha256 = std::string(64, 'a');
    artifact.byteSize = 1;
    input.artifacts[artifact.id] = artifact;
    return input;
}

caselens::Event makeProcess(caselens::Id id, caselens::Id recordId,
                            caselens::Micros timeUs, const std::string& image,
                            const std::string& host = "lab-pc") {
    caselens::Event event;
    event.id = id;
    event.source.artifactId = 1;
    event.source.recordIndex = recordId;
    event.source.recordId = recordId;
    event.category = caselens::Category::Process;
    event.time.utcUs = timeUs;
    event.time.original = caselens::formatUtc(timeUs);
    event.host = host;
    event.hostKey = caselens::normalizeKey(host);
    event.image = image;
    event.imageKey = image;
    event.pid = 100;
    return event;
}

caselens::Event makeNetwork(caselens::Id id, caselens::Id recordId,
                            caselens::Micros timeUs, const std::string& host = "lab-pc") {
    caselens::Event event;
    event.id = id;
    event.source.artifactId = 1;
    event.source.recordIndex = recordId;
    event.source.recordId = recordId;
    event.category = caselens::Category::Network;
    event.time.utcUs = timeUs;
    event.time.original = caselens::formatUtc(timeUs);
    event.host = host;
    event.hostKey = caselens::normalizeKey(host);
    event.destinationIp = "192.0.2.10";
    event.destinationPort = 443;
    event.image = "powershell.exe";
    event.imageKey = "powershell.exe";
    event.processGuid = "pguid";
    event.pid = 100;
    return event;
}

caselens::Event makeFailure(caselens::Id id, caselens::Id recordId,
                            caselens::Micros timeUs) {
    caselens::Event event;
    event.id = id;
    event.source.artifactId = 1;
    event.source.recordIndex = recordId;
    event.source.recordId = recordId;
    event.category = caselens::Category::Logon;
    event.time.utcUs = timeUs;
    event.time.original = caselens::formatUtc(timeUs);
    event.host = "lab-pc";
    event.hostKey = "lab-pc";
    event.user = "LAB\\student";
    event.userKey = "lab\\student";
    event.outcome = "failure";
    event.sourceIp = "10.0.0.5";
    return event;
}

caselens::Event makeSuccess(caselens::Id id, caselens::Id recordId,
                            caselens::Micros timeUs) {
    caselens::Event event = makeFailure(id, recordId, timeUs);
    event.outcome = "success";
    return event;
}

int countRule(const std::vector<caselens::FindingDraft>& drafts,
              const std::string& ruleId) {
    int count = 0;
    for (const auto& draft : drafts) {
        if (draft.ruleId == ruleId) {
            ++count;
        }
    }
    return count;
}

} // namespace

TEST(RulesTest, R01OfficeParentToShell) {
    auto input = inputWithArtifact();
    auto parent = makeProcess(1, 1, 0, "winword.exe");
    parent.processGuid = "pguid";
    auto child = makeProcess(2, 2, kSecond, "powershell.exe");
    child.parentProcessGuid = "pguid";
    input.events = {parent, child};

    const auto drafts =
        caselens::RuleEngine().evaluate(input, configFor({"R01"}), {});
    ASSERT_EQ(countRule(drafts, "R01"), 1);
    const auto& draft = drafts.front();
    EXPECT_EQ(draft.severity, caselens::Severity::Medium);
    EXPECT_EQ(draft.evidence.size(), 2u);

    input.events[1].parentProcessGuid = "other-guid";
    EXPECT_EQ(countRule(caselens::RuleEngine().evaluate(input, configFor({"R01"}), {}),
                        "R01"),
              0);
}

TEST(RulesTest, R02EncodedPowerShell) {
    auto input = inputWithArtifact();
    auto process = makeProcess(1, 1, 0, "powershell.exe");
    process.commandLine = "powershell.exe -enc SQBFAFgA";
    input.events = {process};

    const auto drafts =
        caselens::RuleEngine().evaluate(input, configFor({"R02"}), {});
    ASSERT_EQ(countRule(drafts, "R02"), 1);
    EXPECT_EQ(drafts.front().severity, caselens::Severity::Medium);

    input.events[0].commandLine = "powershell.exe -encoding utf8";
    EXPECT_EQ(countRule(caselens::RuleEngine().evaluate(input, configFor({"R02"}), {}),
                        "R02"),
              0);

    input.events[0].commandLine = "powershell.exe -enc";
    EXPECT_EQ(countRule(caselens::RuleEngine().evaluate(input, configFor({"R02"}), {}),
                        "R02"),
              0);
}

TEST(RulesTest, R03WritableScriptPath) {
    auto input = inputWithArtifact();
    auto process = makeProcess(1, 1, 0, "powershell.exe");
    process.commandLine =
        "powershell.exe -File \"C:\\Users\\Alice\\Downloads\\evil.ps1\"";
    input.events = {process};

    const auto drafts =
        caselens::RuleEngine().evaluate(input, configFor({"R03"}), {});
    ASSERT_EQ(countRule(drafts, "R03"), 1);
    EXPECT_EQ(drafts.front().severity, caselens::Severity::Low);

    input.events[0].commandLine =
        "powershell.exe -File \"C:\\Users\\Alice\\Downloads2\\evil.ps1\"";
    EXPECT_EQ(countRule(caselens::RuleEngine().evaluate(input, configFor({"R03"}), {}),
                        "R03"),
              0);
}

TEST(RulesTest, R06RepeatedFailures) {
    auto input = inputWithArtifact();
    for (int i = 0; i < 5; ++i) {
        input.events.push_back(makeFailure(i + 1, i + 1, i * 60 * kSecond));
    }

    const auto drafts =
        caselens::RuleEngine().evaluate(input, configFor({"R06"}), {});
    ASSERT_EQ(countRule(drafts, "R06"), 1);
    EXPECT_EQ(drafts.front().severity, caselens::Severity::Medium);
    EXPECT_EQ(drafts.front().evidence.size(), 5u);

    input.events.pop_back();
    EXPECT_EQ(countRule(caselens::RuleEngine().evaluate(input, configFor({"R06"}), {}),
                        "R06"),
              0);
}

TEST(RulesTest, R06WindowEdge) {
    auto input = inputWithArtifact();
    const caselens::Micros offsets[] = {0, 75 * kSecond, 150 * kSecond,
                                        225 * kSecond, 300 * kSecond};
    for (int i = 0; i < 5; ++i) {
        input.events.push_back(makeFailure(i + 1, i + 1, offsets[i]));
    }
    EXPECT_EQ(countRule(caselens::RuleEngine().evaluate(input, configFor({"R06"}), {}),
                        "R06"),
              1);

    input.events.back().time.utcUs = 300 * kSecond + 1;
    EXPECT_EQ(countRule(caselens::RuleEngine().evaluate(input, configFor({"R06"}), {}),
                        "R06"),
              0);
}

TEST(RulesTest, R07SuccessAfterClusterAndWindowEdge) {
    auto input = inputWithArtifact();
    for (int i = 0; i < 5; ++i) {
        input.events.push_back(makeFailure(i + 1, i + 1, i * 60 * kSecond));
    }
    const caselens::Micros lastFailure = 4 * 60 * kSecond;
    input.events.push_back(makeSuccess(6, 6, lastFailure + 600 * kSecond));

    auto drafts = caselens::RuleEngine().evaluate(input, configFor({"R06", "R07"}), {});
    ASSERT_EQ(countRule(drafts, "R07"), 1);
    EXPECT_EQ(drafts.back().severity, caselens::Severity::High);

    input.events.back().time.utcUs = lastFailure + 600 * kSecond + 1;
    drafts = caselens::RuleEngine().evaluate(input, configFor({"R06", "R07"}), {});
    EXPECT_EQ(countRule(drafts, "R07"), 0);
}

TEST(RulesTest, R08ProcessNetworkWindow) {
    auto input = inputWithArtifact();
    auto parent = makeProcess(1, 1, 0, "winword.exe");
    parent.processGuid = "parent-guid";
    auto child = makeProcess(2, 2, kSecond, "powershell.exe");
    child.processGuid = "child-guid";
    child.parentProcessGuid = "parent-guid";
    auto network = makeNetwork(3, 3, kSecond + 120 * kSecond);
    network.processGuid = "child-guid";
    input.events = {parent, child, network};

    auto drafts =
        caselens::RuleEngine().evaluate(input, configFor({"R01", "R08"}), {});
    ASSERT_EQ(countRule(drafts, "R08"), 1);
    EXPECT_EQ(drafts.back().severity, caselens::Severity::High);

    input.events[2].time.utcUs = kSecond + 120 * kSecond + 1;
    drafts = caselens::RuleEngine().evaluate(input, configFor({"R01", "R08"}), {});
    EXPECT_EQ(countRule(drafts, "R08"), 0);
}

TEST(RulesTest, IocExactTypedMatch) {
    auto input = inputWithArtifact();
    auto network = makeNetwork(1, 1, 0);
    network.destinationIp = "192.0.2.10";
    input.events = {network};

    caselens::IocSet iocs;
    caselens::Indicator indicator;
    indicator.type = "ipv4";
    indicator.value = "192.0.2.10";
    indicator.label = "test";
    iocs.indicators = {indicator};

    auto drafts = caselens::RuleEngine().evaluate(input, configFor({}), iocs);
    ASSERT_EQ(countRule(drafts, "IOC"), 1);
    EXPECT_EQ(drafts.front().severity, caselens::Severity::Medium);

    input.events[0].destinationIp = "192.0.2.100";
    drafts = caselens::RuleEngine().evaluate(input, configFor({}), iocs);
    EXPECT_EQ(countRule(drafts, "IOC"), 0);
}
