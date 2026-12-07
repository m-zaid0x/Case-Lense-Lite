// CaseLens Lite - tests/integration/review_test.cpp
// Review persistence, validation and report safety integration tests.

#include <caselens/CaseService.hpp>
#include <caselens/Errors.hpp>
#include <caselens/Hash.hpp>
#include <caselens/Paths.hpp>
#include <caselens/Repositories.hpp>
#include <caselens/ReviewService.hpp>
#include <caselens/Time.hpp>

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <string>
#include <vector>

namespace {

struct ReviewFixture {
    caselens::CaseService service;
    std::filesystem::path root;
    caselens::Id analysisId = 0;
    caselens::Id findingId = 0;

    ReviewFixture() {
        const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
        root = std::filesystem::temp_directory_path() /
               ("caselens-review-test-" + std::to_string(stamp));
        std::error_code ec;
        std::filesystem::remove_all(root, ec);
        service.createCase(caselens::pathToUtf8(root), "CASE-REVIEW", "Review",
                           "Tester", "synthetic");

        caselens::Database& db = service.database();
        caselens::AnalysisRunRow run;
        run.startedUtc = caselens::nowUtc();
        run.state = "running";
        run.rulesJson = "{}";
        run.rulesSha256 = caselens::Hash::sha256String("{}");
        run.iocsJson = "{}";
        run.iocsSha256 = caselens::Hash::sha256String("{}");
        run.engineVersion = "test";
        run.corpusSha256 = caselens::Hash::sha256String("corpus");
        analysisId = caselens::repo::beginAnalysisRun(db, run);
        caselens::repo::finishAnalysisRun(db, analysisId, "complete",
                                          caselens::nowUtc());

        findingId = caselens::repo::insertFinding(
            db, caselens::Hash::sha256String("finding-key"), "R01", "1.0.0",
            std::nullopt, caselens::nowUtc());
        caselens::repo::insertOccurrence(
            db, findingId, analysisId, caselens::Severity::High, "Title",
            "Explanation", caselens::Association::Strong, "{}");
    }

    ~ReviewFixture() {
        try {
            service.closeCase();
        } catch (...) {
        }
        std::error_code ec;
        std::filesystem::remove_all(root, ec);
    }
};

} // namespace

TEST(ReviewTest, PersistsStatusAndAppendsHistory) {
    ReviewFixture fixture;
    caselens::ReviewService review;
    caselens::CaseContext context = fixture.service.context();

    review.setStatus(context, fixture.findingId,
                     caselens::ReviewStatus::ConfirmedSuspicious, "analyst",
                     "confirmed by telemetry");

    caselens::Database& db = fixture.service.database();
    EXPECT_EQ(caselens::repo::getFindingReviewStatus(db, fixture.findingId),
              "confirmed-suspicious");
    const auto history = caselens::repo::getReviewHistory(db, fixture.findingId);
    ASSERT_EQ(history.size(), 1u);
    EXPECT_EQ(history[0].actor, "analyst");
    EXPECT_EQ(history[0].oldStatus, "unreviewed");
    EXPECT_EQ(history[0].newStatus, "confirmed-suspicious");
    EXPECT_EQ(history[0].note, "confirmed by telemetry");
}

TEST(ReviewTest, RejectsEmptyActorNoOpAndOversizedNotes) {
    ReviewFixture fixture;
    caselens::ReviewService review;
    caselens::CaseContext context = fixture.service.context();

    EXPECT_THROW(review.setStatus(context, fixture.findingId,
                                  caselens::ReviewStatus::Benign, "  ", "x"),
                 caselens::CaseLensError);
    EXPECT_THROW(review.setStatus(context, fixture.findingId,
                                  caselens::ReviewStatus::Unreviewed, "analyst", ""),
                 caselens::CaseLensError);
    EXPECT_THROW(review.setStatus(context, fixture.findingId,
                                  caselens::ReviewStatus::Benign, "analyst",
                                  std::string(4097, 'x')),
                 caselens::CaseLensError);
    EXPECT_THROW(review.setStatus(context, fixture.findingId + 999,
                                  caselens::ReviewStatus::Benign, "analyst",
                                  "note"),
                 caselens::CaseLensError);
}

TEST(ReviewTest, AllowsSameStatusWithNoteAndUnknownFindingRejected) {
    ReviewFixture fixture;
    caselens::ReviewService review;
    caselens::CaseContext context = fixture.service.context();

    review.setStatus(context, fixture.findingId, caselens::ReviewStatus::Benign,
                     "analyst", "first");
    review.setStatus(context, fixture.findingId, caselens::ReviewStatus::Benign,
                     "analyst", "second");

    caselens::Database& db = fixture.service.database();
    EXPECT_EQ(caselens::repo::getReviewHistory(db, fixture.findingId).size(), 2u);

    EXPECT_THROW(review.setStatus(context, fixture.findingId + 999,
                                  caselens::ReviewStatus::Benign, "analyst", "x"),
                 caselens::CaseLensError);
}
