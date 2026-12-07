// CaseLens Lite - src/analysis/Correlation.cpp
// Conservative parent and network-to-process correlation.

#include <caselens/Correlation.hpp>

#include <algorithm>
#include <string>

namespace caselens {
namespace {

constexpr Micros kPidWindowUs = 120LL * 1000LL * 1000LL;

std::string guidKey(const std::string& hostKey, const std::string& guid) {
    return hostKey + "\x1f" + guid;
}

std::string pidKey(const std::string& hostKey, std::uint32_t pid) {
    return hostKey + "\x1f" + std::to_string(pid);
}

bool isEarlier(const Event& candidate, const Event& subject) {
    if (candidate.time.utcUs != subject.time.utcUs) {
        return candidate.time.utcUs < subject.time.utcUs;
    }
    return candidate.id < subject.id;
}

bool sameImage(const Event& left, const Event& right) {
    if (!left.imageKey.has_value() || !right.imageKey.has_value()) {
        return true;
    }
    return *left.imageKey == *right.imageKey;
}

bool samePid(const Event& left, const Event& right) {
    if (!left.pid.has_value() || !right.pid.has_value()) {
        return true;
    }
    return *left.pid == *right.pid;
}

} // namespace

Correlation::Correlation(const AnalysisInput& input) : input_(input) {
    for (const Event& event : input_.events) {
        if (event.category == Category::Process) {
            processEvents_.push_back(&event);
            if (event.processGuid.has_value()) {
                byGuid_[guidKey(event.hostKey, *event.processGuid)].push_back(&event);
            }
            if (event.pid.has_value()) {
                byPid_[pidKey(event.hostKey, *event.pid)].push_back(&event);
            }
        } else if (event.category == Category::Network) {
            networkEvents_.push_back(&event);
        }
    }
}

ParentLink Correlation::resolveParent(const Event& child) const {
    ParentLink link;

    if (child.parentProcessGuid.has_value()) {
        const auto it = byGuid_.find(guidKey(child.hostKey, *child.parentProcessGuid));
        std::vector<const Event*> candidates;
        if (it != byGuid_.end()) {
            for (const Event* candidate : it->second) {
                if (candidate->id == child.id) {
                    continue;
                }
                if (isEarlier(*candidate, child)) {
                    candidates.push_back(candidate);
                }
            }
        }

        if (candidates.size() == 1) {
            const Event& parent = *candidates.front();
            link.resolved = true;
            link.parentEventId = parent.id;
            link.parentRecordId = parent.source.recordId;
            link.parentImageKey = parent.imageKey.value_or("");
            link.association = Association::Strong;
            link.resolution = "guid";
            return link;
        }
        if (candidates.size() > 1) {
            link.resolution = "guid-ambiguous";
            link.diagnosticCode = "CORRELATION_AMBIGUOUS";
            link.diagnosticMessage = "multiple earlier process GUID matches";
            diagnostics_.push_back(
                Diagnostic{link.diagnosticCode, link.diagnosticMessage, {}, child.source.recordIndex});
            return link;
        }

        link.resolution = "guid-unresolved";
        if (child.parentImageKey.has_value()) {
            link.parentImageKey = *child.parentImageKey;
            link.association = Association::Direct;
            link.resolution = "reported";
        }
        return link;
    }

    if (child.parentPid.has_value()) {
        const auto it = byPid_.find(pidKey(child.hostKey, *child.parentPid));
        std::vector<const Event*> candidates;
        if (it != byPid_.end()) {
            for (const Event* candidate : it->second) {
                if (candidate->id == child.id) {
                    continue;
                }
                if (!isEarlier(*candidate, child)) {
                    continue;
                }
                if (child.time.utcUs - candidate->time.utcUs <= kPidWindowUs) {
                    candidates.push_back(candidate);
                }
            }
        }

        if (candidates.size() == 1) {
            const Event& parent = *candidates.front();
            link.resolved = true;
            link.parentEventId = parent.id;
            link.parentRecordId = parent.source.recordId;
            link.parentImageKey = parent.imageKey.value_or("");
            link.association = Association::Tentative;
            link.resolution = "pid";
            return link;
        }
        if (candidates.size() > 1) {
            link.resolution = "pid-ambiguous";
            link.diagnosticCode = "CORRELATION_AMBIGUOUS";
            link.diagnosticMessage = "multiple earlier process PID candidates";
            diagnostics_.push_back(
                Diagnostic{link.diagnosticCode, link.diagnosticMessage, {}, child.source.recordIndex});
        } else {
            link.resolution = "pid-unresolved";
        }
        if (child.parentImageKey.has_value()) {
            link.parentImageKey = *child.parentImageKey;
            link.association = Association::Direct;
            link.resolution = "reported";
        }
        return link;
    }

    if (child.parentImageKey.has_value()) {
        link.parentImageKey = *child.parentImageKey;
        link.association = Association::Direct;
        link.resolution = "reported";
        return link;
    }

    link.resolution = "none";
    return link;
}

NetworkLink Correlation::resolveNetworkProcess(const Event& network) const {
    NetworkLink link;

    if (network.processGuid.has_value()) {
        const auto it = byGuid_.find(guidKey(network.hostKey, *network.processGuid));
        std::vector<const Event*> candidates;
        if (it != byGuid_.end()) {
            for (const Event* candidate : it->second) {
                if (candidate->id == network.id) {
                    continue;
                }
                if (isEarlier(*candidate, network)) {
                    candidates.push_back(candidate);
                }
            }
        }

        if (candidates.size() == 1) {
            const Event& process = *candidates.front();
            if (!samePid(process, network) || !sameImage(process, network)) {
                link.resolution = "guid-conflict";
                link.diagnosticCode = "CORRELATION_CONFLICT";
                link.diagnosticMessage =
                    "network PID/image conflicts with the GUID-matched process";
                diagnostics_.push_back(Diagnostic{link.diagnosticCode,
                                                  link.diagnosticMessage, {},
                                                  network.source.recordIndex});
                return link;
            }
            link.resolved = true;
            link.processEventId = process.id;
            link.processRecordId = process.source.recordId;
            link.association = Association::Strong;
            link.resolution = "guid";
            return link;
        }
        if (candidates.size() > 1) {
            link.resolution = "guid-ambiguous";
            link.diagnosticCode = "CORRELATION_AMBIGUOUS";
            link.diagnosticMessage = "multiple process GUID matches for network record";
            diagnostics_.push_back(
                Diagnostic{link.diagnosticCode, link.diagnosticMessage, {},
                           network.source.recordIndex});
            return link;
        }

        link.resolution = "guid-unresolved";
        link.diagnosticCode = "CORRELATION_AMBIGUOUS";
        link.diagnosticMessage = "no process GUID match for network record";
        diagnostics_.push_back(Diagnostic{link.diagnosticCode, link.diagnosticMessage, {},
                                          network.source.recordIndex});
        return link;
    }

    if (network.pid.has_value()) {
        const auto it = byPid_.find(pidKey(network.hostKey, *network.pid));
        std::vector<const Event*> candidates;
        if (it != byPid_.end()) {
            for (const Event* candidate : it->second) {
                if (candidate->id == network.id) {
                    continue;
                }
                if (!isEarlier(*candidate, network)) {
                    continue;
                }
                if (network.time.utcUs - candidate->time.utcUs <= kPidWindowUs) {
                    candidates.push_back(candidate);
                }
            }
        }

        if (candidates.size() == 1) {
            const Event& process = *candidates.front();
            if (!sameImage(process, network)) {
                link.resolution = "pid-conflict";
                link.diagnosticCode = "CORRELATION_CONFLICT";
                link.diagnosticMessage =
                    "network image conflicts with the PID-matched process";
                diagnostics_.push_back(Diagnostic{link.diagnosticCode,
                                                  link.diagnosticMessage, {},
                                                  network.source.recordIndex});
                return link;
            }
            link.resolved = true;
            link.processEventId = process.id;
            link.processRecordId = process.source.recordId;
            link.association = Association::Tentative;
            link.resolution = "pid";
            return link;
        }
        if (candidates.size() > 1) {
            link.resolution = "pid-ambiguous";
            link.diagnosticCode = "CORRELATION_AMBIGUOUS";
            link.diagnosticMessage = "multiple process PID candidates for network record";
            diagnostics_.push_back(
                Diagnostic{link.diagnosticCode, link.diagnosticMessage, {},
                           network.source.recordIndex});
            return link;
        }

        link.resolution = "pid-unresolved";
        return link;
    }

    link.resolution = "none";
    return link;
}

} // namespace caselens
