// CaseLens Lite - include/caselens/Correlation.hpp
// Conservative parent and network-to-process correlation.
//
// Manual references:
//   §12 - Parent and network-process lookup rules
//
// Correlation never guesses across conflicting identities. GUID evidence takes
// precedence; PID fallback is limited to a unique creation within the
// configured 120-second window.

#pragma once

#include <caselens/Models.hpp>

#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace caselens {

struct ParentLink {
    std::optional<Id> parentEventId;
    std::optional<Id> parentRecordId;
    std::string parentImageKey;
    Association association = Association::Direct;
    bool resolved = false;
    std::string resolution;
    std::string diagnosticCode;
    std::string diagnosticMessage;
};

struct NetworkLink {
    std::optional<Id> processEventId;
    std::optional<Id> processRecordId;
    Association association = Association::Direct;
    bool resolved = false;
    std::string resolution;
    std::string diagnosticCode;
    std::string diagnosticMessage;
};

class Correlation {
public:
    explicit Correlation(const AnalysisInput& input);

    ParentLink resolveParent(const Event& child) const;
    NetworkLink resolveNetworkProcess(const Event& network) const;

    const std::vector<Diagnostic>& diagnostics() const { return diagnostics_; }

private:
    const AnalysisInput& input_;
    std::vector<const Event*> processEvents_;
    std::vector<const Event*> networkEvents_;
    std::unordered_map<std::string, std::vector<const Event*>> byGuid_;
    std::unordered_map<std::string, std::vector<const Event*>> byPid_;
    mutable std::vector<Diagnostic> diagnostics_;
};

} // namespace caselens
