// CaseLens Lite - src/analysis/RuleEngine.cpp
// Pure rule evaluation over normalized inputs.

#include <caselens/Correlation.hpp>
#include <caselens/Errors.hpp>
#include <caselens/Hash.hpp>
#include <caselens/Normalize.hpp>
#include <caselens/Paths.hpp>
#include <caselens/RuleEngine.hpp>
#include <caselens/Time.hpp>

#include <algorithm>
#include <deque>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace caselens {
namespace {

constexpr const char* kRuleVersion = "1.0.0";
constexpr Micros kSecond = 1000000LL;

bool listContains(const std::vector<std::string>& list, const std::string& value) {
    const std::string key = asciiLower(value);
    for (const std::string& item : list) {
        if (asciiLower(item) == key) {
            return true;
        }
    }
    return false;
}

std::string sourceKey(const AnalysisInput& input, const Event& event) {
    std::string sha;
    std::string format;
    const auto it = input.artifacts.find(event.source.artifactId);
    if (it != input.artifacts.end()) {
        sha = it->second.sha256;
        format = it->second.format;
    }
    nlohmann::json parts = nlohmann::json::array();
    parts.push_back(sha);
    parts.push_back(toString(event.category));
    parts.push_back(format);
    parts.push_back(event.source.recordIndex);
    return parts.dump();
}

std::string makeFindingKey(const std::string& ruleId, const std::string& subject,
                           const nlohmann::json& context) {
    nlohmann::json identity;
    identity["rule_id"] = ruleId;
    identity["rule_version"] = kRuleVersion;
    identity["subject"] = subject;
    identity["context"] = context;
    return Hash::sha256String(identity.dump());
}

nlohmann::json optionalJson(const std::optional<std::string>& value) {
    if (!value.has_value()) {
        return nullptr;
    }
    return *value;
}

std::string eventTime(const Event& event) {
    return formatUtc(event.time.utcUs);
}

void addEvidence(FindingDraft& draft, Id recordId, const std::string& role) {
    for (const auto& item : draft.evidence) {
        if (item.first == recordId && item.second == role) {
            return;
        }
    }
    draft.evidence.emplace_back(recordId, role);
}

class DraftSink {
public:
    void add(FindingDraft draft) {
        if (!keys_.insert(draft.key).second) {
            throw CaseLensError(ErrorCode::Internal,
                                "conflicting duplicate finding draft: " + draft.ruleId);
        }
        drafts_.push_back(std::move(draft));
    }

    std::vector<FindingDraft> take() { return std::move(drafts_); }

private:
    std::vector<FindingDraft> drafts_;
    std::unordered_set<std::string> keys_;
};

struct Cluster {
    std::vector<const Event*> failures;
    const Event* anchor = nullptr;
};

bool hasScriptExtension(const std::string& token,
                        const std::vector<std::string>& extensions) {
    const std::string lower = asciiLower(token);
    for (const std::string& extension : extensions) {
        const std::string ext = asciiLower(extension);
        if (lower.size() > ext.size() &&
            lower.compare(lower.size() - ext.size(), ext.size(), ext) == 0) {
            return true;
        }
    }
    return false;
}

} // namespace

std::vector<FindingDraft> RuleEngine::evaluate(const AnalysisInput& input,
                                               const RuleConfig& config,
                                               const IocSet& iocs) const {
    DraftSink sink;
    Correlation correlation(input);

    std::unordered_map<Id, const Event*> processByRecord;
    std::vector<const Event*> networkEvents;
    std::vector<const Event*> logonEvents;
    for (const Event& event : input.events) {
        if (event.category == Category::Process) {
            processByRecord[event.source.recordId] = &event;
        } else if (event.category == Category::Network) {
            networkEvents.push_back(&event);
        } else if (event.category == Category::Logon) {
            logonEvents.push_back(&event);
        }
    }

    auto byTimeThenId = [](const Event* left, const Event* right) {
        if (left->time.utcUs != right->time.utcUs) {
            return left->time.utcUs < right->time.utcUs;
        }
        return left->id < right->id;
    };
    std::sort(networkEvents.begin(), networkEvents.end(), byTimeThenId);
    std::sort(logonEvents.begin(), logonEvents.end(), byTimeThenId);

    std::map<Id, std::set<std::string>> flagged;

    // R01 - Office parent to shell or script host.
    if (listContains(config.enabledRules, "R01")) {
        for (const Event& child : input.events) {
            if (child.category != Category::Process || !child.imageKey.has_value()) {
                continue;
            }
            if (!listContains(config.shellImages, *child.imageKey)) {
                continue;
            }
            const ParentLink parent = correlation.resolveParent(child);
            if (parent.parentImageKey.empty()) {
                continue;
            }
            if (!listContains(config.officeImages, parent.parentImageKey)) {
                continue;
            }

            FindingDraft draft;
            draft.ruleId = "R01";
            draft.ruleVersion = kRuleVersion;
            draft.title = "Office parent spawned a shell or script host";
            draft.explanation =
                "A shell or script host process was reported with an Office "
                "application as its parent. This is a source-reported relationship "
                "for analyst review, not independent proof of malicious intent.";
            draft.subjectRecordId = child.source.recordId;
            draft.severity = Severity::Medium;
            draft.association = parent.association;
            draft.details = nlohmann::json::object();
            draft.details["child_image"] = *child.imageKey;
            draft.details["parent_image"] = parent.parentImageKey;
            draft.details["parent_resolution"] = parent.resolution;
            draft.details["child_process_guid"] = optionalJson(child.processGuid);
            draft.details["parent_process_guid"] = optionalJson(child.parentProcessGuid);
            draft.key = makeFindingKey("R01", sourceKey(input, child), nlohmann::json::object());

            addEvidence(draft, child.source.recordId, "child");
            if (parent.resolved && parent.parentRecordId.has_value()) {
                addEvidence(draft, *parent.parentRecordId, "parent");
            }
            sink.add(std::move(draft));
            flagged[child.source.recordId].insert("R01");
        }
    }

    // R02 - Encoded PowerShell argument.
    if (listContains(config.enabledRules, "R02")) {
        for (const Event& event : input.events) {
            if (event.category != Category::Process || !event.imageKey.has_value()) {
                continue;
            }
            if (*event.imageKey != "powershell.exe" && *event.imageKey != "pwsh.exe") {
                continue;
            }
            if (!event.commandLine.has_value()) {
                continue;
            }
            const std::vector<std::string> tokens = tokenizeCommand(*event.commandLine);
            std::optional<std::string> matchedSwitch;
            std::size_t matchedIndex = 0;
            for (std::size_t i = 0; i + 1 < tokens.size(); ++i) {
                if (tokens[i].empty()) {
                    continue;
                }
                if (!listContains(config.encodedSwitches, tokens[i])) {
                    continue;
                }
                if (tokens[i + 1].empty()) {
                    continue;
                }
                matchedSwitch = asciiLower(tokens[i]);
                matchedIndex = i;
                break;
            }
            if (!matchedSwitch.has_value()) {
                continue;
            }

            FindingDraft draft;
            draft.ruleId = "R02";
            draft.ruleVersion = kRuleVersion;
            draft.title = "Encoded PowerShell argument";
            draft.explanation =
                "A configured encoded-command switch was supplied to PowerShell "
                "with a value token. The command was not decoded or executed; "
                "encoding alone is not malicious.";
            draft.subjectRecordId = event.source.recordId;
            draft.severity = Severity::Medium;
            draft.association = Association::Direct;
            draft.details = nlohmann::json::object();
            draft.details["matched_switch"] = *matchedSwitch;
            draft.details["token_index"] = matchedIndex;
            draft.details["command_line"] = *event.commandLine;
            draft.key = makeFindingKey("R02", sourceKey(input, event), nlohmann::json::object());

            addEvidence(draft, event.source.recordId, "process");
            sink.add(std::move(draft));
            flagged[event.source.recordId].insert("R02");
        }
    }

    // R03 - Script path in a configured writable location.
    if (listContains(config.enabledRules, "R03")) {
        for (const Event& event : input.events) {
            if (event.category != Category::Process || !event.imageKey.has_value()) {
                continue;
            }
            if (!listContains(config.scriptHosts, *event.imageKey)) {
                continue;
            }
            if (!event.commandLine.has_value()) {
                continue;
            }
            const std::vector<std::string> tokens = tokenizeCommand(*event.commandLine);
            std::vector<std::string> matches;
            for (std::size_t i = 1; i < tokens.size(); ++i) {
                const std::string& token = tokens[i];
                if (token.empty() || !hasScriptExtension(token, config.scriptExtensions)) {
                    continue;
                }
                if (isWritablePrefix(token, config.writablePrefixes)) {
                    matches.push_back(token);
                }
            }
            if (matches.empty()) {
                continue;
            }

            FindingDraft draft;
            draft.ruleId = "R03";
            draft.ruleVersion = kRuleVersion;
            draft.title = "Script path in a writable location";
            draft.explanation =
                "A script host was reported with an argument whose script path "
                "matches a configured writable-prefix template. The path was not "
                "opened or executed.";
            draft.subjectRecordId = event.source.recordId;
            draft.severity = Severity::Low;
            draft.association = Association::Direct;
            draft.details = nlohmann::json::object();
            draft.details["matched_paths"] = matches;
            draft.details["command_line"] = *event.commandLine;
            draft.key = makeFindingKey("R03", sourceKey(input, event), nlohmann::json::object());

            addEvidence(draft, event.source.recordId, "process");
            sink.add(std::move(draft));
            flagged[event.source.recordId].insert("R03");
        }
    }

    // R08 - Flagged process followed by network activity.
    if (listContains(config.enabledRules, "R08") && !flagged.empty()) {
        const Micros window = static_cast<Micros>(config.networkAfterSeconds) * kSecond;
        for (const auto& [recordId, rules] : flagged) {
            const auto processIt = processByRecord.find(recordId);
            if (processIt == processByRecord.end()) {
                continue;
            }
            const Event& process = *processIt->second;

            std::vector<const Event*> connections;
            std::vector<NetworkLink> links;
            for (const Event* network : networkEvents) {
                if (network->hostKey != process.hostKey) {
                    continue;
                }
                if (network->time.utcUs < process.time.utcUs) {
                    continue;
                }
                if (network->time.utcUs > process.time.utcUs + window) {
                    continue;
                }
                NetworkLink link = correlation.resolveNetworkProcess(*network);
                if (!link.resolved || !link.processEventId.has_value() ||
                    *link.processEventId != process.id) {
                    continue;
                }
                connections.push_back(network);
                links.push_back(std::move(link));
            }
            if (connections.empty()) {
                continue;
            }

            bool strong = false;
            for (const NetworkLink& link : links) {
                if (link.association == Association::Strong) {
                    strong = true;
                    break;
                }
            }

            nlohmann::json connectionDetails = nlohmann::json::array();
            std::vector<std::string> networkKeys;
            for (std::size_t i = 0; i < connections.size(); ++i) {
                const Event& network = *connections[i];
                networkKeys.push_back(sourceKey(input, network));
                nlohmann::json item;
                item["event_id"] = network.id;
                item["record_id"] = network.source.recordId;
                item["timestamp_utc"] = eventTime(network);
                item["destination_ip"] = optionalJson(network.destinationIp);
                item["destination_port"] =
                    network.destinationPort.has_value()
                        ? nlohmann::json(*network.destinationPort)
                        : nlohmann::json(nullptr);
                item["destination_domain"] = optionalJson(network.destinationDomain);
                item["association"] = toString(links[i].association);
                connectionDetails.push_back(std::move(item));
            }
            std::sort(networkKeys.begin(), networkKeys.end());
            nlohmann::json context;
            context["network_sources"] = networkKeys;

            FindingDraft draft;
            draft.ruleId = "R08";
            draft.ruleVersion = kRuleVersion;
            draft.title = "Flagged process followed by network activity";
            draft.explanation =
                "A process already matched by a process-behavior rule had one or "
                "more correlated network records inside the configured window. "
                "Correlation strength is shown per connection.";
            draft.subjectRecordId = process.source.recordId;
            draft.severity = strong ? Severity::High : Severity::Medium;
            draft.association = strong ? Association::Strong : Association::Tentative;
            draft.details = nlohmann::json::object();
            draft.details["process_image"] = optionalJson(process.imageKey);
            draft.details["contributing_rules"] = nlohmann::json::array();
            for (const std::string& rule : rules) {
                draft.details["contributing_rules"].push_back(rule);
            }
            draft.details["connections"] = std::move(connectionDetails);
            draft.key = makeFindingKey("R08", sourceKey(input, process), context);

            addEvidence(draft, process.source.recordId, "process");
            for (const Event* network : connections) {
                addEvidence(draft, network->source.recordId, "network");
            }
            sink.add(std::move(draft));
        }
    }

    // R06 - Repeated logon failures, and R07 - success after a cluster.
    const bool r06Enabled = listContains(config.enabledRules, "R06");
    const bool r07Enabled = listContains(config.enabledRules, "R07");
    if (r06Enabled || r07Enabled) {
        const int threshold = config.failedThreshold >= 2 ? config.failedThreshold : 5;
        const Micros failureWindow =
            static_cast<Micros>(config.failedWindowSeconds > 0 ? config.failedWindowSeconds : 300) *
            kSecond;
        const Micros successWindow =
            static_cast<Micros>(config.successAfterSeconds > 0 ? config.successAfterSeconds : 600) *
            kSecond;

        std::map<std::string, std::vector<const Event*>> groups;
        for (const Event* event : logonEvents) {
            if (!event->userKey.has_value() || !event->outcome.has_value()) {
                continue;
            }
            const std::string sourceIp = event->sourceIp.value_or("<missing>");
            const std::string groupKey =
                event->hostKey + "\x1f" + *event->userKey + "\x1f" + sourceIp;
            groups[groupKey].push_back(event);
        }

        std::set<Id> usedSuccesses;
        for (const auto& [groupKey, events] : groups) {
            std::deque<const Event*> failures;
            std::optional<Cluster> active;
            std::vector<Cluster> clusters;
            std::vector<const Event*> successes;

            auto closeCluster = [&](Cluster& cluster) {
                clusters.push_back(cluster);
            };

            for (const Event* event : events) {
                if (*event->outcome == "success") {
                    if (active.has_value()) {
                        closeCluster(*active);
                        active.reset();
                    }
                    failures.clear();
                    successes.push_back(event);
                    continue;
                }

                while (!failures.empty() &&
                       event->time.utcUs - failures.front()->time.utcUs > failureWindow) {
                    failures.pop_front();
                }

                if (!active.has_value()) {
                    failures.push_back(event);
                    if (static_cast<int>(failures.size()) >= threshold) {
                        Cluster cluster;
                        cluster.failures.assign(failures.begin(), failures.end());
                        cluster.anchor = event;
                        active = std::move(cluster);
                        failures.clear();
                    }
                    continue;
                }

                if (event->time.utcUs - active->failures.front()->time.utcUs <=
                    failureWindow) {
                    active->failures.push_back(event);
                } else {
                    closeCluster(*active);
                    active.reset();
                    failures.clear();
                    failures.push_back(event);
                    if (static_cast<int>(failures.size()) >= threshold) {
                        Cluster cluster;
                        cluster.failures.assign(failures.begin(), failures.end());
                        cluster.anchor = event;
                        active = std::move(cluster);
                        failures.clear();
                    }
                }
            }
            if (active.has_value()) {
                closeCluster(*active);
            }

            const Event& sample = *events.front();
            const std::string sourceIp = sample.sourceIp.value_or("<missing>");

            if (r06Enabled) {
                for (const Cluster& cluster : clusters) {
                    if (cluster.anchor == nullptr || cluster.failures.empty()) {
                        continue;
                    }
                    nlohmann::json context;
                    context["host_key"] = sample.hostKey;
                    context["user_key"] = sample.userKey.value_or("");
                    context["source_ip"] = sourceIp;

                    FindingDraft draft;
                    draft.ruleId = "R06";
                    draft.ruleVersion = kRuleVersion;
                    draft.title = "Repeated logon failures";
                    draft.explanation =
                        "The account produced a threshold-reaching cluster of "
                        "logon failures within the configured window. A failure "
                        "cluster does not prove an attack or compromise.";
                    draft.subjectRecordId = cluster.anchor->source.recordId;
                    draft.severity = Severity::Medium;
                    draft.association = Association::Direct;
                    draft.details = nlohmann::json::object();
                    draft.details["host_key"] = sample.hostKey;
                    draft.details["user_key"] = sample.userKey.value_or("");
                    draft.details["source_ip"] = sourceIp;
                    draft.details["missing_source_ip"] = !sample.sourceIp.has_value();
                    draft.details["failure_count"] = cluster.failures.size();
                    draft.details["threshold"] = threshold;
                    draft.details["window_seconds"] =
                        config.failedWindowSeconds > 0 ? config.failedWindowSeconds : 300;
                    draft.details["first_failure_event_id"] =
                        cluster.failures.front()->id;
                    draft.details["last_failure_event_id"] =
                        cluster.failures.back()->id;
                    draft.details["first_failure_utc"] =
                        eventTime(*cluster.failures.front());
                    draft.details["last_failure_utc"] =
                        eventTime(*cluster.failures.back());
                    draft.key = makeFindingKey("R06", sourceKey(input, *cluster.anchor),
                                               context);
                    for (const Event* failure : cluster.failures) {
                        addEvidence(draft, failure->source.recordId, "failure");
                    }
                    sink.add(std::move(draft));
                }
            }

            if (r07Enabled) {
                for (const Cluster& cluster : clusters) {
                    if (cluster.failures.empty()) {
                        continue;
                    }
                    const Event* lastFailure = cluster.failures.back();
                    const Event* success = nullptr;
                    for (const Event* candidate : successes) {
                        if (usedSuccesses.count(candidate->source.recordId) > 0) {
                            continue;
                        }
                        if (candidate->time.utcUs < lastFailure->time.utcUs) {
                            continue;
                        }
                        if (candidate->time.utcUs - lastFailure->time.utcUs >
                            successWindow) {
                            continue;
                        }
                        success = candidate;
                        break;
                    }
                    if (success == nullptr) {
                        continue;
                    }
                    usedSuccesses.insert(success->source.recordId);

                    nlohmann::json context;
                    context["host_key"] = sample.hostKey;
                    context["user_key"] = sample.userKey.value_or("");
                    context["source_ip"] = sourceIp;
                    context["success_source"] = sourceKey(input, *success);

                    FindingDraft draft;
                    draft.ruleId = "R07";
                    draft.ruleVersion = kRuleVersion;
                    draft.title = "Successful logon after repeated failures";
                    draft.explanation =
                        "A successful logon followed a threshold-reaching failure "
                        "cluster within the configured window. This sequence "
                        "warrants review; it does not prove that an attack succeeded.";
                    draft.subjectRecordId = cluster.anchor->source.recordId;
                    draft.severity = Severity::High;
                    draft.association = Association::Direct;
                    draft.details = nlohmann::json::object();
                    draft.details["host_key"] = sample.hostKey;
                    draft.details["user_key"] = sample.userKey.value_or("");
                    draft.details["source_ip"] = sourceIp;
                    draft.details["failure_count"] = cluster.failures.size();
                    draft.details["last_failure_event_id"] = lastFailure->id;
                    draft.details["last_failure_utc"] = eventTime(*lastFailure);
                    draft.details["success_event_id"] = success->id;
                    draft.details["success_utc"] = eventTime(*success);
                    draft.details["seconds_after_failure"] =
                        (success->time.utcUs - lastFailure->time.utcUs) / kSecond;
                    draft.key = makeFindingKey("R07", sourceKey(input, *cluster.anchor),
                                               context);
                    for (const Event* failure : cluster.failures) {
                        addEvidence(draft, failure->source.recordId, "failure");
                    }
                    addEvidence(draft, success->source.recordId, "success");
                    sink.add(std::move(draft));
                }
            }
        }
    }

    // IOC - typed exact matches.
    if (!iocs.indicators.empty()) {
        std::unordered_map<std::string, std::vector<const Event*>> bySha;
        std::unordered_map<std::string, std::vector<const Event*>> byIp;
        std::unordered_map<std::string, std::vector<const Event*>> byDomain;
        std::unordered_map<std::string, std::vector<const Event*>> byImage;

        for (const Event& event : input.events) {
            if (event.category == Category::Process && event.sha256.has_value()) {
                bySha[*event.sha256].push_back(&event);
            }
            if (event.destinationIp.has_value()) {
                byIp[*event.destinationIp].push_back(&event);
            }
            if (event.sourceIp.has_value()) {
                byIp[*event.sourceIp].push_back(&event);
            }
            if (event.destinationDomain.has_value()) {
                byDomain[*event.destinationDomain].push_back(&event);
            }
            if (event.category == Category::Process && event.imageKey.has_value()) {
                byImage[*event.imageKey].push_back(&event);
            }
        }

        std::map<std::pair<std::string, std::string>, Indicator> unique;
        for (const Indicator& indicator : iocs.indicators) {
            unique.emplace(std::make_pair(indicator.type, indicator.value), indicator);
        }

        for (const auto& [typedValue, indicator] : unique) {
            const std::string& type = typedValue.first;
            const std::string& value = typedValue.second;

            std::vector<const Event*> matches;
            std::string matchedField;
            if (type == "sha256") {
                const auto it = bySha.find(value);
                if (it != bySha.end()) {
                    matches = it->second;
                }
                matchedField = "process.sha256";
            } else if (type == "ipv4" || type == "ipv6") {
                const auto it = byIp.find(value);
                if (it != byIp.end()) {
                    matches = it->second;
                }
                matchedField = "destination_ip/source_ip";
            } else if (type == "domain") {
                const auto it = byDomain.find(value);
                if (it != byDomain.end()) {
                    matches = it->second;
                }
                matchedField = "network.destination_domain";
            } else if (type == "executable") {
                const auto it = byImage.find(value);
                if (it != byImage.end()) {
                    matches = it->second;
                }
                matchedField = "process.image";
            }

            Severity severity = Severity::Medium;
            if (type == "sha256") {
                severity = Severity::High;
            } else if (type == "executable") {
                severity = Severity::Low;
            }

            std::set<Id> seen;
            for (const Event* event : matches) {
                if (!seen.insert(event->source.recordId).second) {
                    continue;
                }
                nlohmann::json context;
                context["indicator_type"] = type;
                context["indicator_value"] = value;

                FindingDraft draft;
                draft.ruleId = "IOC";
                draft.ruleVersion = kRuleVersion;
                draft.title = "IOC match: " + type + " " + value;
                draft.explanation =
                    "A typed indicator matched an exact normalized event field. "
                    "No reputation lookup, DNS resolution or sample upload was "
                    "performed.";
                draft.subjectRecordId = event->source.recordId;
                draft.severity = severity;
                draft.association = Association::Direct;
                draft.details = nlohmann::json::object();
                draft.details["indicator_type"] = type;
                draft.details["indicator_value"] = value;
                draft.details["label"] = indicator.label;
                draft.details["matched_field"] = matchedField;
                draft.details["matched_value"] =
                    type == "sha256"   ? nlohmann::json(event->sha256.value_or(""))
                    : type == "domain" ? nlohmann::json(event->destinationDomain.value_or(""))
                    : type == "executable"
                        ? nlohmann::json(event->imageKey.value_or(""))
                        : nlohmann::json(event->destinationIp.value_or(
                              event->sourceIp.value_or("")));
                draft.key = makeFindingKey("IOC", sourceKey(input, *event), context);

                addEvidence(draft, event->source.recordId, "match");
                sink.add(std::move(draft));
            }
        }
    }

    return sink.take();
}

} // namespace caselens
