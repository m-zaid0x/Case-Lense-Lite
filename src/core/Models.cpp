// CaseLens Lite - src/core/Models.cpp
// Enum conversion helpers shared by storage, rules and CLI.

#include <caselens/Models.hpp>

namespace caselens {

std::string toString(Category category) {
    switch (category) {
    case Category::Process: return "process";
    case Category::Network: return "network";
    case Category::Logon: return "logon";
    }
    return "process";
}

std::optional<Category> categoryFromString(const std::string& text) {
    if (text == "process") return Category::Process;
    if (text == "network") return Category::Network;
    if (text == "logon") return Category::Logon;
    return std::nullopt;
}

std::string toString(Severity severity) {
    switch (severity) {
    case Severity::Low: return "low";
    case Severity::Medium: return "medium";
    case Severity::High: return "high";
    }
    return "low";
}

std::optional<Severity> severityFromString(const std::string& text) {
    if (text == "low") return Severity::Low;
    if (text == "medium") return Severity::Medium;
    if (text == "high") return Severity::High;
    return std::nullopt;
}

std::string toString(Association association) {
    switch (association) {
    case Association::Direct: return "direct";
    case Association::Strong: return "strong";
    case Association::Tentative: return "tentative";
    }
    return "direct";
}

std::optional<Association> associationFromString(const std::string& text) {
    if (text == "direct") return Association::Direct;
    if (text == "strong") return Association::Strong;
    if (text == "tentative") return Association::Tentative;
    return std::nullopt;
}

std::string toString(ReviewStatus status) {
    switch (status) {
    case ReviewStatus::Unreviewed: return "unreviewed";
    case ReviewStatus::NeedsInvestigation: return "needs-investigation";
    case ReviewStatus::Benign: return "benign";
    case ReviewStatus::ConfirmedSuspicious: return "confirmed-suspicious";
    }
    return "unreviewed";
}

std::optional<ReviewStatus> reviewStatusFromString(const std::string& text) {
    if (text == "unreviewed") return ReviewStatus::Unreviewed;
    if (text == "needs-investigation") return ReviewStatus::NeedsInvestigation;
    if (text == "benign") return ReviewStatus::Benign;
    if (text == "confirmed-suspicious") return ReviewStatus::ConfirmedSuspicious;
    return std::nullopt;
}

} // namespace caselens
