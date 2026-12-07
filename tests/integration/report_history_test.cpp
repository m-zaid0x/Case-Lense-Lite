// CaseLens Lite - tests/integration/report_history_test.cpp
// Reports retain every import attempt, including failed and partial imports.

#include <caselens/CaseService.hpp>
#include <caselens/Database.hpp>
#include <caselens/Hash.hpp>
#include <caselens/Importer.hpp>
#include <caselens/Paths.hpp>
#include <caselens/ReportService.hpp>
#include <caselens/Repositories.hpp>
#include <caselens/Time.hpp>

#include <gtest/gtest.h>

#include <nlohmann/json.hpp>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace {

struct ArtifactSpec {
    std::string path;
    std::string category;
    std::string format;
    std::string contents;
};

std::string readText(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(input),
                       std::istreambuf_iterator<char>());
}

void writeText(const std::filesystem::path& path, const std::string& text) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    ASSERT_TRUE(output);
    output.write(text.data(), static_cast<std::streamsize>(text.size()));
}

std::filesystem::path createPackage(const std::filesystem::path& folder,
                                    const std::string& packageId,
                                    const std::vector<ArtifactSpec>& artifacts) {
    std::error_code ec;
    std::filesystem::create_directories(folder, ec);
    nlohmann::json manifest;
    manifest["schema_version"] = 1;
    manifest["package_id"] = packageId;
    manifest["data_classification"] = "synthetic";
    manifest["artifacts"] = nlohmann::json::array();
    for (const ArtifactSpec& artifact : artifacts) {
        writeText(folder / caselens::utf8ToPath(artifact.path), artifact.contents);
        manifest["artifacts"].push_back(
            {{"path", artifact.path},
             {"category", artifact.category},
             {"format", artifact.format},
             {"source_tool", "history test"}});
    }
    writeText(folder / "package.json", manifest.dump(2));
    return folder;
}

std::filesystem::path uniqueRoot() {
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    return std::filesystem::temp_directory_path() /
           ("caselens-report-history-" + std::to_string(stamp));
}

bool hasDiagnosticCode(const nlohmann::json& run, const std::string& code) {
    for (const auto& diagnostic : run["diagnostics"]) {
        if (diagnostic["code"] == code) {
            return true;
        }
    }
    return false;
}

} // namespace

TEST(ReportImportHistory, RetainsCompletePartialAndFailedAttempts) {
    const std::filesystem::path source =
        std::filesystem::path(CASELENS_SOURCE_DIR);
    const std::filesystem::path demo = source / "samples" / "demo";
    const std::filesystem::path workspace = uniqueRoot();
    std::error_code ec;
    std::filesystem::remove_all(workspace, ec);

    const std::filesystem::path caseRoot = workspace / "case";
    caselens::CaseService service;
    service.createCase(caselens::pathToUtf8(caseRoot), "CASE-HISTORY-TEST",
                       "Import history", "Tester", "synthetic");

    caselens::Importer importer;
    const caselens::ImportSummary complete =
        importer.run(service.context(), demo);
    ASSERT_EQ(complete.status, "complete");
    ASSERT_EQ(complete.acceptedRecords, 11);

    const std::string badCsv =
        "timestamp,host\n2024-01-01T00:00:00Z,host\n";
    const std::string demoProcesses = readText(demo / "processes.csv");
    ASSERT_FALSE(demoProcesses.empty());

    const std::filesystem::path partialPackage = createPackage(
        workspace / "partial-package", "SYNTHETIC-PARTIAL-001",
        {{"processes.csv", "process", "csv", demoProcesses},
         {"bad.csv", "process", "csv", badCsv}});
    const caselens::ImportSummary partial =
        importer.run(service.context(), partialPackage);
    ASSERT_EQ(partial.status, "partial");
    ASSERT_EQ(partial.skippedFiles, 1);
    ASSERT_EQ(partial.failedFiles, 1);

    const std::filesystem::path failedPackage = createPackage(
        workspace / "failed-package", "SYNTHETIC-FAILED-001",
        {{"bad.csv", "process", "csv", badCsv}});
    const caselens::ImportSummary failed =
        importer.run(service.context(), failedPackage);
    ASSERT_EQ(failed.status, "failed");
    ASSERT_EQ(failed.acceptedRecords, 0);
    ASSERT_EQ(failed.failedFiles, 1);

    EXPECT_EQ(caselens::repo::countEvents(service.database()), 11);
    EXPECT_EQ(caselens::repo::countRecords(service.database()), 11);
    EXPECT_EQ(caselens::repo::listArtifacts(service.database()).size(), 3u);

    const auto runs = caselens::repo::listImportRuns(service.database());
    ASSERT_EQ(runs.size(), 3u);
    EXPECT_EQ(runs[0].status, "complete");
    EXPECT_EQ(runs[1].status, "partial");
    EXPECT_EQ(runs[2].status, "failed");

    caselens::AnalysisRunRow analysisRun;
    analysisRun.startedUtc = caselens::nowUtc();
    analysisRun.state = "running";
    analysisRun.rulesJson = "{}";
    analysisRun.rulesSha256 = caselens::Hash::sha256String("{}");
    analysisRun.iocsJson = "{}";
    analysisRun.iocsSha256 = caselens::Hash::sha256String("{}");
    analysisRun.engineVersion = "test";
    analysisRun.corpusSha256 = caselens::Hash::sha256String("history");
    analysisRun.eventCount = 11;
    analysisRun.observationCount = 0;

    caselens::Id analysisId = 0;
    {
        caselens::Transaction transaction(service.database());
        analysisId =
            caselens::repo::beginAnalysisRun(service.database(), analysisRun);
        caselens::repo::finishAnalysisRun(service.database(), analysisId,
                                          "complete", caselens::nowUtc());
        transaction.commit();
    }

    caselens::ReportService reports;
    const caselens::ExportSummary summary =
        reports.generate(service.context(), analysisId, caseRoot / "reports");
    ASSERT_TRUE(summary.wroteReport);
    ASSERT_TRUE(summary.integrityOk);

    const nlohmann::json root = nlohmann::json::parse(
        readText(summary.outputDirectory / "findings.json"));
    const nlohmann::json& coverage = root["import_coverage"];
    ASSERT_TRUE(coverage["history"].is_array());
    ASSERT_EQ(coverage["history"].size(), 3u);

    EXPECT_EQ(coverage["history"][0]["status"], "complete");
    EXPECT_EQ(coverage["history"][0]["accepted_count"], 11);
    EXPECT_EQ(coverage["history"][1]["status"], "partial");
    EXPECT_EQ(coverage["history"][1]["skipped_files"], 1);
    EXPECT_TRUE(hasDiagnosticCode(coverage["history"][1],
                                  "CSV_HEADER_INVALID"));
    EXPECT_EQ(coverage["history"][2]["status"], "failed");
    EXPECT_EQ(coverage["history"][2]["accepted_count"], 0);
    EXPECT_TRUE(hasDiagnosticCode(coverage["history"][2],
                                  "CSV_HEADER_INVALID"));

    ASSERT_FALSE(coverage["latest_attempt"].is_null());
    EXPECT_EQ(coverage["latest_attempt"]["import_id"], runs[2].id);
    EXPECT_EQ(coverage["latest_attempt"]["status"], "failed");

    ASSERT_FALSE(coverage["latest_completed"].is_null());
    EXPECT_EQ(coverage["latest_completed"]["import_id"], runs[0].id);
    EXPECT_EQ(coverage["latest_completed"]["status"], "complete");
    EXPECT_EQ(coverage["latest_completed"]["accepted_count"], 11);

    ASSERT_FALSE(coverage["latest_partial"].is_null());
    EXPECT_EQ(coverage["latest_partial"]["import_id"], runs[1].id);
    EXPECT_EQ(coverage["latest_partial"]["status"], "partial");

    ASSERT_FALSE(coverage["latest_failed"].is_null());
    EXPECT_EQ(coverage["latest_failed"]["import_id"], runs[2].id);
    EXPECT_EQ(coverage["latest_failed"]["status"], "failed");

    EXPECT_EQ(coverage["data_classification"], "synthetic");
    EXPECT_EQ(root["analysis"]["event_count"], 11);

    const std::string html =
        readText(summary.outputDirectory / "report.html");
    EXPECT_NE(html.find("Import history"), std::string::npos);
    EXPECT_NE(html.find("Latest completed import"), std::string::npos);
    EXPECT_NE(html.find("Latest partial import"), std::string::npos);
    EXPECT_NE(html.find("Latest failed/interrupted import"),
              std::string::npos);
    EXPECT_NE(html.find("CSV_HEADER_INVALID"), std::string::npos);

    service.closeCase();
    std::filesystem::remove_all(workspace, ec);
}
