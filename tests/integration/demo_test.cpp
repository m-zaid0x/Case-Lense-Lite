// CaseLens Lite - tests/integration/demo_test.cpp
// E05 demo fixture counts plus report generation and E02 integrity failure.

#include <caselens/CaseService.hpp>
#include <caselens/Config.hpp>
#include <caselens/Database.hpp>
#include <caselens/Hash.hpp>
#include <caselens/Importer.hpp>
#include <caselens/Paths.hpp>
#include <caselens/ReportService.hpp>
#include <caselens/Repositories.hpp>
#include <caselens/RuleEngine.hpp>
#include <caselens/Time.hpp>

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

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

int countSeverity(const std::vector<caselens::FindingDraft>& drafts,
                  caselens::Severity severity) {
    int count = 0;
    for (const auto& draft : drafts) {
        if (draft.severity == severity) {
            ++count;
        }
    }
    return count;
}

} // namespace

TEST(DemoEndToEnd, ExpectedFixtureCountsAndIntegrity) {
    const std::filesystem::path source = std::filesystem::path(CASELENS_SOURCE_DIR);
    const std::filesystem::path demo = source / "samples" / "demo";
    ASSERT_TRUE(std::filesystem::exists(demo / "package.json"));

    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const std::filesystem::path caseRoot =
        std::filesystem::temp_directory_path() /
        ("caselens-demo-test-" + std::to_string(stamp));
    std::error_code ec;
    std::filesystem::remove_all(caseRoot, ec);

    caselens::CaseService service;
    service.createCase(caselens::pathToUtf8(caseRoot), "CASE-DEMO-TEST", "Demo",
                       "Tester", "synthetic");

    caselens::Importer importer;
    const caselens::ImportSummary summary = importer.run(service.context(), demo);
    EXPECT_EQ(summary.status, "complete");
    EXPECT_EQ(summary.acceptedRecords, 11);
    EXPECT_EQ(summary.events, 11);
    EXPECT_EQ(summary.rejectedRecords, 0);
    EXPECT_EQ(summary.importedFiles, 3);
    EXPECT_EQ(summary.skippedFiles, 0);

    const caselens::RuleConfig rules =
        caselens::loadRuleConfig(source / "config" / "rules.json");
    const caselens::IocSet iocs = caselens::loadIocSet(demo / "iocs.json");

    caselens::AnalysisInput input;
    input.events = caselens::repo::loadEvents(service.database());
    for (const auto& artifact : caselens::repo::listArtifacts(service.database())) {
        input.artifacts[artifact.id] = artifact;
    }

    const auto drafts = caselens::RuleEngine().evaluate(input, rules, iocs);
    EXPECT_EQ(drafts.size(), 6u);
    EXPECT_EQ(countRule(drafts, "R01"), 1);
    EXPECT_EQ(countRule(drafts, "R02"), 1);
    EXPECT_EQ(countRule(drafts, "R03"), 0);
    EXPECT_EQ(countRule(drafts, "R06"), 1);
    EXPECT_EQ(countRule(drafts, "R07"), 1);
    EXPECT_EQ(countRule(drafts, "R08"), 1);
    EXPECT_EQ(countRule(drafts, "IOC"), 1);
    EXPECT_EQ(countSeverity(drafts, caselens::Severity::High), 2);
    EXPECT_EQ(countSeverity(drafts, caselens::Severity::Medium), 4);
    EXPECT_EQ(countSeverity(drafts, caselens::Severity::Low), 0);

    caselens::AnalysisRunRow run;
    run.startedUtc = caselens::nowUtc();
    run.state = "running";
    run.rulesJson = rules.rawJson;
    run.rulesSha256 = rules.sha256;
    run.iocsJson = iocs.rawJson;
    run.iocsSha256 = iocs.sha256;
    run.engineVersion = "test";
    run.corpusSha256 = caselens::Hash::sha256String("demo");
    run.eventCount = static_cast<std::int64_t>(input.events.size());
    run.observationCount = 0;

    caselens::Id analysisId = 0;
    {
        caselens::Transaction transaction(service.database());
        analysisId = caselens::repo::beginAnalysisRun(service.database(), run);
        caselens::repo::finishAnalysisRun(service.database(), analysisId,
                                          "complete", caselens::nowUtc());
        transaction.commit();
    }

    caselens::ReportService reports;
    const caselens::ExportSummary exportSummary = reports.generate(
        service.context(), analysisId, caseRoot / "reports");
    EXPECT_TRUE(exportSummary.integrityOk);
    EXPECT_TRUE(std::filesystem::exists(exportSummary.outputDirectory / "timeline.csv"));
    EXPECT_TRUE(std::filesystem::exists(exportSummary.outputDirectory / "findings.json"));
    EXPECT_TRUE(std::filesystem::exists(exportSummary.outputDirectory / "report.html"));
    EXPECT_TRUE(std::filesystem::exists(exportSummary.outputDirectory /
                                        "evidence_manifest.json"));

    const auto artifacts = caselens::repo::listArtifacts(service.database());
    ASSERT_FALSE(artifacts.empty());
    {
        std::ofstream output(caseRoot /
                                 caselens::utf8ToPath(artifacts.front().snapshotRelpath),
                             std::ios::binary | std::ios::app);
        ASSERT_TRUE(output);
        output.write("x", 1);
    }
    const caselens::IntegrityReport integrity = reports.verify(service.context());
    EXPECT_FALSE(integrity.ok);

    service.closeCase();
    std::filesystem::remove_all(caseRoot, ec);
}
