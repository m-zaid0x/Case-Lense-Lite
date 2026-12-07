// CaseLens Lite - include/caselens/RuleEngine.hpp
// Pure rule evaluation over normalized inputs.
//
// Manual references:
//   §13 - Exact behavior for R01, R02, R03, R06, R07, R08 and IOC matching
//   §14 - Stable finding identity
//
// The engine does not mutate facts or write the database. It returns drafts;
// the analysis transaction persists them atomically.

#pragma once

#include <caselens/Models.hpp>

#include <vector>

namespace caselens {

class RuleEngine {
public:
    std::vector<FindingDraft> evaluate(const AnalysisInput& input,
                                       const RuleConfig& config,
                                       const IocSet& iocs) const;
};

} // namespace caselens
