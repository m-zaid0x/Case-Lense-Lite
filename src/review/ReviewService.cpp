// CaseLens Lite - src/review/ReviewService.cpp
// Analyst review status changes and history.

#include <caselens/Errors.hpp>
#include <caselens/Normalize.hpp>
#include <caselens/Repositories.hpp>
#include <caselens/ReviewService.hpp>
#include <caselens/Time.hpp>

#include <cstddef>

namespace caselens {
namespace {

std::size_t characterCount(const std::string& text) {
    std::size_t count = 0;
    for (const unsigned char ch : text) {
        if ((ch & 0xC0) != 0x80) {
            ++count;
        }
    }
    return count;
}

} // namespace

void ReviewService::setStatus(CaseContext& context, Id findingId, ReviewStatus status,
                              std::string actor, std::string note) {
    Database& db = *context.db;

    if (trimAscii(actor).empty()) {
        throw CaseLensError(ErrorCode::InvalidRequest, "review actor must not be empty");
    }
    if (characterCount(note) > 4096) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "review note exceeds 4,096 characters");
    }
    if (!repo::findingInAnyCompletedAnalysis(db, findingId)) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "finding does not belong to a completed analysis");
    }

    const std::string oldStatus = repo::getFindingReviewStatus(db, findingId);
    const std::string newStatus = toString(status);
    if (oldStatus == newStatus && note.empty()) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "review update is a no-op without a note");
    }

    Transaction transaction(db);
    repo::updateFindingReviewStatus(db, findingId, newStatus);
    repo::insertReview(db, findingId, nowUtc(), actor, oldStatus, newStatus, note);
    transaction.commit();
}

} // namespace caselens
