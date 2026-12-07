// CaseLens Lite - tests/integration/import_reanalysis_test.cpp
// Duplicate import, reanalysis stability and interrupted-run recovery.

#include <caselens/CaseService.hpp>
#include <caselens/Config.hpp>
#include <caselens/Database.hpp>
#include <caselens/Hash.hpp>
#include <caselens/Importer.hpp>
#include <caselens/Paths.hpp>
#include <caselens/Repositories.hpp>
#include <caselens/RuleEngine.hpp>
#include <caselens/Time.hpp>

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace {

std::filesystem::path uniqueCaseRoot(const std::string& label) {
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    return std::filesystem::temp_directory_path() /
           ("caselens-" + label + "-" + std::to_string(stamp));
}

caselens::AnalysisInput loadInput(caselens::CaseService& service) {
    caselens::AnalysisInput input;
    input.events = caselens::repo::loadEvents(service.database());
    for (const auto& artifact : caselens::repo::listArtifacts(service.database())) {
        input.artifacts[artifact.id] = artifact;
    }
    return input;
}

caselens::Id persistAnalysis(caselens::CaseService& service,
                             const caselens::RuleConfig& rules,
                             const caselens::IocSet& iocs,
                             const caselens::AnalysisInput& input,
                             const std::vector<caselens::FindingDraft>& drafts) {
    caselens::Database& db = service.database();
    caselens::AnalysisRunRow run;
    run.startedUtc = caselens::nowUtc();
    run.state = "running";
    run.rulesJson = rules.rawJson;
    run.rulesSha256 = rules.sha256;
    run.iocsJson = iocs.rawJson;
    run.iocsSha256 = iocs.sha256;
    run.engineVersion = input.engineVersion;
    run.corpusSha256 = caselens::Hash::sha256String("test-corpus");
    run.eventCount = static_cast<std::int64_t>(input.events.size());
    run.observationCount = 0;

    caselens::Id analysisId = 0;
    {
        caselens::Transaction transaction(db);
        analysisId = caselens::repo::beginAnalysisRun(db, run);
        transaction.commit();
    }

    {
        caselens::Transaction transaction(db);
        for (const caselens::FindingDraft& draft : drafts) {
            const auto existing = caselens::repo::findFindingByKey(db, draft.key);
            const caselens::Id findingId =
                existing.has_value()
                    ? *existing
                    : caselens::repo::insertFinding(
                          db, draft.key, draft.ruleId, draft.ruleVersion,
                          draft.subjectRecordId > 0
                              ? std::optional<caselens::Id>(draft.subjectRecordId)
                              : std::nullopt,
                          caselens::nowUtc());
            const caselens::Id occurrenceId = caselens::repo::insertOccurrence(
                db, findingId, analysisId, draft.severity, draft.title,
                draft.explanation, draft.association, draft.details.dump());
            for (const auto& evidence : draft.evidence) {
                caselens::repo::insertFindingEvidence(db, occurrenceId,
                                                      evidence.first,
                                                      evidence.second);
            }
        }
        caselens::repo::finishAnalysisRun(db, analysisId, "complete",
                                          caselens::nowUtc());
        transaction.commit();
    }
    return analysisId;
}

std::map<std::string, caselens::Id> findingIdsByRule(
    const std::vector<caselens::FindingSummary>& findings) {
    std::map<std::string, caselens::Id> result;
    for (const auto& finding : findings) {
        result[finding.ruleId] = finding.findingId;
    }
    return result;
}

} // namespace

TEST(DuplicateImport, SkipsExistingArtifactsAndKeepsFacts) {
    const std::filesystem::path source =
        std::filesystem::path(CASELENS_SOURCE_DIR);
    const std::filesystem::path demo = source / "samples" / "demo";
    const std::filesystem::path caseRoot = uniqueCaseRoot("duplicate-import");
    std::error_code ec;
    std::filesystem::remove_all(caseRoot, ec);

    caselens::CaseService service;
    service.createCase(caselens::pathToUtf8(caseRoot), "CASE-DUP-TEST",
                       "Duplicate import", "Tester", "synthetic");

    caselens::Importer importer;
    const caselens::ImportSummary first = importer.run(service.context(), demo);
    ASSERT_EQ(first.status, "complete");
    ASSERT_EQ(first.acceptedRecords, 11);
    ASSERT_EQ(first.importedFiles, 3);

    const std::int64_t records = caselens::repo::countRecords(service.database());
    const std::int64_t events = caselens::repo::countEvents(service.database());
    const std::size_t artifacts =
        caselens::repo::listArtifacts(service.database()).size();

    const caselens::ImportSummary second = importer.run(service.context(), demo);
    EXPECT_EQ(second.status, "complete");
    EXPECT_EQ(second.acceptedRecords, 0);
    EXPECT_EQ(second.rejectedRecords, 0);
    EXPECT_EQ(second.importedFiles, 0);
    EXPECT_EQ(second.skippedFiles, 3);
    EXPECT_EQ(second.failedFiles, 0);

    EXPECT_EQ(caselens::repo::countRecords(service.database()), records);
    EXPECT_EQ(caselens::repo::countEvents(service.database()), events);
    EXPECT_EQ(caselens::repo::listArtifacts(service.database()).size(), artifacts);

    const auto latest = caselens::repo::latestImportRun(service.database());
    ASSERT_TRUE(latest.has_value());
    EXPECT_EQ(latest->status, "complete");
    EXPECT_EQ(latest->skippedFiles, 3);

    service.closeCase();
    std::filesystem::remove_all(caseRoot, ec);
}

TEST(Reanalysis, StableFindingIdsAndNewOccurrences) {
    const std::filesystem::path source =
        std::filesystem::path(CASELENS_SOURCE_DIR);
    const std::filesystem::path demo = source / "samples" / "demo";
    const std::filesystem::path caseRoot = uniqueCaseRoot("reanalysis");
    std::error_code ec;
    std::filesystem::remove_all(caseRoot, ec);

    caselens::CaseService service;
    service.createCase(caselens::pathToUtf8(caseRoot), "CASE-REANALYSIS-TEST",
                       "Reanalysis", "Tester", "synthetic");

    caselens::Importer importer;
    ASSERT_EQ(importer.run(service.context(), demo).status, "complete");

    const caselens::RuleConfig rules =
        caselens::loadRuleConfig(source / "config" / "rules.json");
    const caselens::IocSet iocs = caselens::loadIocSet(demo / "iocs.json");
    const caselens::AnalysisInput input = loadInput(service);

    caselens::RuleEngine engine;
    const auto firstDrafts = engine.evaluate(input, rules, iocs);
    const auto secondDrafts = engine.evaluate(input, rules, iocs);
    ASSERT_EQ(firstDrafts.size(), 6u);
    ASSERT_EQ(secondDrafts.size(), 6u);

    const caselens::Id firstAnalysis =
        persistAnalysis(service, rules, iocs, input, firstDrafts);
    const caselens::Id secondAnalysis =
        persistAnalysis(service, rules, iocs, input, secondDrafts);

    const auto firstFindings = caselens::repo::listFindings(
        service.database(), firstAnalysis, std::nullopt);
    const auto secondFindings = caselens::repo::listFindings(
        service.database(), secondAnalysis, std::nullopt);
    ASSERT_EQ(firstFindings.size(), 6u);
    ASSERT_EQ(secondFindings.size(), 6u);
    EXPECT_EQ(findingIdsByRule(firstFindings), findingIdsByRule(secondFindings));

    for (const auto& finding : firstFindings) {
        caselens::Statement count = service.database().prepare(
            "SELECT COUNT(*) FROM finding_occurrences WHERE finding_id=?");
        count.bindInt64(1, finding.findingId);
        ASSERT_TRUE(count.step());
        EXPECT_EQ(count.columnInt64(0), 2);
    }

    const auto latest = caselens::repo::latestCompletedAnalysis(service.database());
    ASSERT_TRUE(latest.has_value());
    EXPECT_EQ(*latest, secondAnalysis);

    service.closeCase();
    std::filesystem::remove_all(caseRoot, ec);
}

TEST(InterruptedRecovery, ReopenMarksRunningRunsInterrupted) {
    const std::filesystem::path caseRoot = uniqueCaseRoot("interrupted");
    std::error_code ec;
    std::filesystem::remove_all(caseRoot, ec);

    caselens::CaseService service;
    service.createCase(caselens::pathToUtf8(caseRoot), "CASE-INTERRUPT-TEST",
                       "Interrupted recovery", "Tester", "synthetic");

    caselens::Database& db = service.database();
    caselens::Id completedImport = 0;
    caselens::Id runningImport = 0;
    caselens::Id completedAnalysis = 0;
    caselens::Id runningAnalysis = 0;

    {
        caselens::Transaction transaction(db);
        completedImport = caselens::repo::beginImportRun(
            db, caselens::nowUtc(), "{}", caselens::Hash::sha256String("{}"));
        caselens::repo::finishImportRun(db, completedImport, "complete",
                                        caselens::nowUtc());
        runningImport = caselens::repo::beginImportRun(
            db, caselens::nowUtc(), "{}", caselens::Hash::sha256String("{}"));
        transaction.commit();
    }

    caselens::AnalysisRunRow run;
    run.startedUtc = caselens::nowUtc();
    run.state = "running";
    run.rulesJson = "{}";
    run.rulesSha256 = caselens::Hash::sha256String("{}");
    run.iocsJson = "{}";
    run.iocsSha256 = caselens::Hash::sha256String("{}");
    run.engineVersion = "test";
    run.corpusSha256 = caselens::Hash::sha256String("empty");
    run.eventCount = 0;
    run.observationCount = 0;

    {
        caselens::Transaction transaction(db);
        completedAnalysis = caselens::repo::beginAnalysisRun(db, run);
        caselens::repo::finishAnalysisRun(db, completedAnalysis, "complete",
                                          caselens::nowUtc());
        runningAnalysis = caselens::repo::beginAnalysisRun(db, run);
        transaction.commit();
    }

    service.closeCase();
    service.openCase(caselens::pathToUtf8(caseRoot));
    caselens::Database& reopened = service.database();

    const auto latest = caselens::repo::latestImportRun(reopened);
    ASSERT_TRUE(latest.has_value());
    EXPECT_EQ(latest->id, runningImport);
    EXPECT_EQ(latest->status, "interrupted");

    EXPECT_EQ(caselens::repo::getAnalysisRun(reopened, runningAnalysis).state,
              "interrupted");
    EXPECT_EQ(caselens::repo::getAnalysisRun(reopened, completedAnalysis).state,
              "complete");

    caselens::Statement completed = reopened.prepare(
        "SELECT status FROM import_runs WHERE import_id=?");
    completed.bindInt64(1, completedImport);
    ASSERT_TRUE(completed.step());
    EXPECT_EQ(completed.columnText(0), "complete");

    service.closeCase();
    std::filesystem::remove_all(caseRoot, ec);
}
