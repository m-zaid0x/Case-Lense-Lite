// CaseLens Lite - include/caselens/ReviewService.hpp
// Analyst review status changes and history.
//
// Manual references:
//   §14 - Review requirements and allowed transitions
//
// A review requires a finding from a completed analysis, a non-empty actor and
// a note of at most 4,096 characters. Status change and history append happen
// in one transaction.

#pragma once

#include <caselens/CaseService.hpp>
#include <caselens/Models.hpp>

#include <string>

namespace caselens {

class ReviewService {
public:
    void setStatus(CaseContext& context, Id findingId, ReviewStatus status,
                   std::string actor, std::string note);
};

} // namespace caselens
