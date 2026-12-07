// CaseLens Lite - src/core/Config.cpp
// Rule pack and IOC configuration loading and validation.

#include <caselens/Config.hpp>
#include <caselens/Errors.hpp>
#include <caselens/Hash.hpp>
#include <caselens/Normalize.hpp>
#include <caselens/Paths.hpp>
#include <caselens/Readers.hpp>

#include <algorithm>
#include <fstream>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace caselens {
namespace {

constexpr std::int64_t kMaxConfigBytes = 10485760;

std::string readConfigBytes(const std::filesystem::path& path) {
    std::error_code ec;
    const auto size = std::filesystem::file_size(path, ec);
    if (ec) {
        throw CaseLensError(ErrorCode::InvalidRequest, "cannot stat configuration file");
    }
    if (size > static_cast<std::uintmax_t>(kMaxConfigBytes)) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "configuration file exceeds the size limit");
    }
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw CaseLensError(ErrorCode::InvalidRequest, "cannot open configuration file");
    }
    std::ostringstream buffer;
    buffer << input.rdbuf();
    if (!input.good() && !input.eof()) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "cannot read configuration file");
    }
    const std::string bytes = buffer.str();
    if (static_cast<std::int64_t>(bytes.size()) > kMaxConfigBytes) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "configuration file exceeds the size limit");
    }
    if (!isValidUtf8(bytes)) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "configuration file is not valid UTF-8");
    }
    return bytes;
}

nlohmann::json parseConfig(const std::string& bytes) {
    try {
        return parseJsonNoDuplicateKeys(bytes);
    } catch (const CaseLensError& error) {
        throw CaseLensError(ErrorCode::InvalidRequest, error.what());
    } catch (const std::exception& error) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            std::string("configuration is not valid JSON: ") +
                                error.what());
    }
}

void rejectUnknownKeys(const nlohmann::json& object,
                       const std::set<std::string>& allowed,
                       const std::string& context) {
    for (const auto& item : object.items()) {
        if (allowed.find(item.key()) == allowed.end()) {
            throw CaseLensError(ErrorCode::InvalidRequest,
                                context + ": unknown field: " + item.key());
        }
    }
}

std::vector<std::string> stringArray(const nlohmann::json& root, const char* key,
                                     bool requireDot = false,
                                     bool requireDash = false) {
    const auto it = root.find(key);
    if (it == root.end()) {
        return {};
    }
    if (!it->is_array()) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            std::string("configuration field must be an array: ") + key);
    }
    std::vector<std::string> values;
    for (const auto& entry : *it) {
        if (!entry.is_string() || entry.get<std::string>().empty()) {
            throw CaseLensError(ErrorCode::InvalidRequest,
                                std::string("configuration array entries must be "
                                            "non-empty strings: ") + key);
        }
        std::string value = asciiLower(entry.get<std::string>());
        if (requireDot && (value.size() < 2 || value.front() != '.')) {
            throw CaseLensError(ErrorCode::InvalidRequest,
                                std::string("configuration extension must start "
                                            "with a dot: ") + key);
        }
        if (requireDash && value.front() != '-') {
            throw CaseLensError(ErrorCode::InvalidRequest,
                                std::string("configuration switch must start "
                                            "with a dash: ") + key);
        }
        values.push_back(std::move(value));
    }
    return values;
}

std::int64_t checkedInt64(const nlohmann::json& value, const std::string& label,
                          std::int64_t minimum, std::int64_t maximum) {
    if (!value.is_number_integer()) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            label + " must be an integer");
    }
    std::int64_t number = 0;
    try {
        number = value.get<std::int64_t>();
    } catch (const std::exception&) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            label + " is outside the supported integer range");
    }
    if (number < minimum || number > maximum) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            label + " is out of range");
    }
    return number;
}

int positiveInt(const nlohmann::json& root, const char* key, int fallback,
                int minimum) {
    const auto it = root.find(key);
    if (it == root.end()) {
        return fallback;
    }
    return static_cast<int>(
        checkedInt64(*it, std::string("configuration field ") + key, minimum,
                     std::numeric_limits<int>::max()));
}

std::int64_t positiveInt64(const nlohmann::json& root, const char* key,
                           std::int64_t fallback) {
    const auto it = root.find(key);
    if (it == root.end()) {
        return fallback;
    }
    return checkedInt64(*it, std::string("configuration field ") + key, 1,
                        std::numeric_limits<std::int64_t>::max());
}

std::string normalizeIndicatorValue(const std::string& type, const std::string& raw) {
    if (type == "sha256") {
        const std::string value = trimAscii(raw);
        if (!isValidSha256(value)) {
            throw CaseLensError(ErrorCode::InvalidRequest,
                                "IOC sha256 value must be 64 hex digits");
        }
        return asciiLower(value);
    }
    if (type == "ipv4" || type == "ipv6") {
        const auto value = normalizeIpLiteral(raw);
        if (!value.has_value()) {
            throw CaseLensError(ErrorCode::InvalidRequest, "IOC IP value is invalid");
        }
        const bool isV6 = value->find(':') != std::string::npos;
        if (type == "ipv4" && isV6) {
            throw CaseLensError(ErrorCode::InvalidRequest,
                                "IOC ipv4 value is not an IPv4 literal");
        }
        if (type == "ipv6" && !isV6) {
            throw CaseLensError(ErrorCode::InvalidRequest,
                                "IOC ipv6 value is not an IPv6 literal");
        }
        return *value;
    }
    if (type == "domain") {
        const auto value = normalizeDomain(raw);
        if (!value.has_value()) {
            throw CaseLensError(ErrorCode::InvalidRequest, "IOC domain value is invalid");
        }
        return *value;
    }
    if (type == "executable") {
        const std::string basename = extractImageBasename(trimAscii(raw));
        const std::string value = normalizeKey(basename);
        if (value.empty()) {
            throw CaseLensError(ErrorCode::InvalidRequest,
                                "IOC executable value is invalid");
        }
        return value;
    }
    throw CaseLensError(ErrorCode::InvalidRequest,
                        "unsupported IOC indicator type: " + type);
}

} // namespace

RuleConfig loadRuleConfig(const std::filesystem::path& path) {
    const std::string bytes = readConfigBytes(path);
    const nlohmann::json root = parseConfig(bytes);
    if (!root.is_object()) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "rule configuration root must be an object");
    }

    static const std::set<std::string> kAllowed = {
        "schema_version", "rule_pack_version", "enabled_rules", "office_images",
        "shell_images", "script_hosts", "script_extensions", "encoded_switches",
        "writable_prefixes", "failed_threshold", "failed_window_seconds",
        "success_after_seconds", "network_after_seconds", "pid_fallback_seconds",
        "max_records", "max_file_bytes", "max_package_bytes", "max_record_bytes",
        "max_diagnostics"};
    rejectUnknownKeys(root, kAllowed, "rule configuration");

    RuleConfig config;
    config.rawJson = bytes;
    config.sha256 = Hash::sha256String(bytes);

    const auto versionIt = root.find("schema_version");
    if (versionIt == root.end()) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "rule configuration schema_version must be 1");
    }
    if (checkedInt64(*versionIt, "rule configuration schema_version", 1, 1) != 1) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "rule configuration schema_version must be 1");
    }

    const auto packIt = root.find("rule_pack_version");
    if (packIt == root.end() || !packIt->is_string() ||
        packIt->get<std::string>().empty()) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "rule_pack_version must be a non-empty string");
    }
    config.rulePackVersion = packIt->get<std::string>();

    const auto enabledIt = root.find("enabled_rules");
    if (enabledIt == root.end() || !enabledIt->is_array()) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "enabled_rules must be an array");
    }
    static const std::set<std::string> kSupportedRules = {
        "R01", "R02", "R03", "R06", "R07", "R08"};
    for (const auto& entry : *enabledIt) {
        if (!entry.is_string()) {
            throw CaseLensError(ErrorCode::InvalidRequest,
                                "enabled_rules entries must be strings");
        }
        const std::string rule = entry.get<std::string>();
        if (kSupportedRules.find(rule) == kSupportedRules.end()) {
            throw CaseLensError(ErrorCode::InvalidRequest,
                                "unsupported enabled rule: " + rule);
        }
        config.enabledRules.push_back(rule);
    }

    config.officeImages = stringArray(root, "office_images");
    config.shellImages = stringArray(root, "shell_images");
    config.scriptHosts = stringArray(root, "script_hosts");
    config.scriptExtensions = stringArray(root, "script_extensions", true);
    config.encodedSwitches = stringArray(root, "encoded_switches", false, true);
    config.writablePrefixes = stringArray(root, "writable_prefixes");

    config.failedThreshold = positiveInt(root, "failed_threshold",
                                         config.failedThreshold, 2);
    config.failedWindowSeconds = positiveInt(root, "failed_window_seconds",
                                             config.failedWindowSeconds, 1);
    config.successAfterSeconds = positiveInt(root, "success_after_seconds",
                                             config.successAfterSeconds, 1);
    config.networkAfterSeconds = positiveInt(root, "network_after_seconds",
                                             config.networkAfterSeconds, 1);
    config.pidFallbackSeconds = positiveInt(root, "pid_fallback_seconds",
                                            config.pidFallbackSeconds, 1);
    config.maxRecords = positiveInt64(root, "max_records", config.maxRecords);
    config.maxFileBytes = positiveInt64(root, "max_file_bytes", config.maxFileBytes);
    config.maxPackageBytes = positiveInt64(root, "max_package_bytes",
                                           config.maxPackageBytes);
    config.maxRecordBytes = positiveInt64(root, "max_record_bytes",
                                          config.maxRecordBytes);
    config.maxDiagnostics = positiveInt(root, "max_diagnostics",
                                        config.maxDiagnostics, 1);

    return config;
}

IocSet loadIocSet(const std::filesystem::path& path) {
    const std::string bytes = readConfigBytes(path);
    const nlohmann::json root = parseConfig(bytes);
    if (!root.is_object()) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "IOC configuration root must be an object");
    }

    static const std::set<std::string> kAllowed = {"schema_version", "indicators"};
    rejectUnknownKeys(root, kAllowed, "IOC configuration");

    const auto versionIt = root.find("schema_version");
    if (versionIt == root.end()) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "IOC configuration schema_version must be 1");
    }
    if (checkedInt64(*versionIt, "IOC configuration schema_version", 1, 1) != 1) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "IOC configuration schema_version must be 1");
    }

    const auto indicatorsIt = root.find("indicators");
    if (indicatorsIt == root.end() || !indicatorsIt->is_array()) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "IOC indicators must be an array");
    }

    IocSet set;
    set.rawJson = bytes;
    set.sha256 = Hash::sha256String(bytes);

    static const std::set<std::string> kAllowedIndicator = {
        "indicator_type", "value", "label"};
    std::map<std::pair<std::string, std::string>, std::vector<std::string>> labels;

    for (const auto& entry : *indicatorsIt) {
        if (!entry.is_object()) {
            throw CaseLensError(ErrorCode::InvalidRequest,
                                "each IOC indicator must be an object");
        }
        rejectUnknownKeys(entry, kAllowedIndicator, "IOC indicator");

        const auto typeIt = entry.find("indicator_type");
        if (typeIt == entry.end() || !typeIt->is_string()) {
            throw CaseLensError(ErrorCode::InvalidRequest,
                                "indicator_type must be a string");
        }
        const std::string type = typeIt->get<std::string>();

        const auto valueIt = entry.find("value");
        if (valueIt == entry.end() || !valueIt->is_string() ||
            valueIt->get<std::string>().empty()) {
            throw CaseLensError(ErrorCode::InvalidRequest,
                                "indicator value must be a non-empty string");
        }
        const std::string value =
            normalizeIndicatorValue(type, valueIt->get<std::string>());

        std::string label;
        const auto labelIt = entry.find("label");
        if (labelIt != entry.end()) {
            if (!labelIt->is_string()) {
                throw CaseLensError(ErrorCode::InvalidRequest,
                                    "indicator label must be a string");
            }
            label = labelIt->get<std::string>();
        }

        auto& stored = labels[std::make_pair(type, value)];
        if (!label.empty() &&
            std::find(stored.begin(), stored.end(), label) == stored.end()) {
            stored.push_back(label);
        }
    }

    for (const auto& [typedValue, indicatorLabels] : labels) {
        Indicator indicator;
        indicator.type = typedValue.first;
        indicator.value = typedValue.second;
        for (std::size_t i = 0; i < indicatorLabels.size(); ++i) {
            if (i > 0) {
                indicator.label += "; ";
            }
            indicator.label += indicatorLabels[i];
        }
        set.indicators.push_back(std::move(indicator));
    }

    return set;
}

} // namespace caselens
