// CaseLens Lite - src/import/Adapters.cpp
// Process, Network and Logon record adapters.

#include <caselens/Adapters.hpp>
#include <caselens/Errors.hpp>
#include <caselens/Normalize.hpp>
#include <caselens/Time.hpp>

#include <cstdint>
#include <limits>
#include <regex>
#include <string>

namespace caselens {
namespace {

class FieldReader {
public:
    FieldReader(const RawRecord& record, const ImportContext& context,
                const AdapterLimits& limits)
        : record_(record), context_(context), limits_(limits) {}

    bool present(const char* key) const {
        const auto it = record_.fields.find(key);
        if (it == record_.fields.end() || it->is_null()) {
            return false;
        }
        if (context_.format == "csv" && it->is_string() &&
            it->get_ref<const std::string&>().empty()) {
            return false;
        }
        return true;
    }

    std::string requiredString(const char* key, std::size_t cap) const {
        if (!present(key)) {
            fail(ErrorCode::FieldMissing, std::string("missing required field: ") + key);
        }
        const std::string value = stringValue(key);
        if (trimAscii(value).empty()) {
            fail(ErrorCode::FieldMissing, std::string("empty required field: ") + key);
        }
        checkLength(key, value, cap);
        return value;
    }

    std::optional<std::string> optionalString(const char* key, std::size_t cap) const {
        if (!present(key)) {
            return std::nullopt;
        }
        const std::string value = stringValue(key);
        if (trimAscii(value).empty()) {
            return std::nullopt;
        }
        checkLength(key, value, cap);
        return value;
    }

    std::optional<std::string> optionalTrimmed(const char* key, std::size_t cap) const {
        const auto value = optionalString(key, cap);
        if (!value.has_value()) {
            return std::nullopt;
        }
        return trimAscii(*value);
    }

    std::optional<std::uint32_t> optionalUint(const char* key, std::uint32_t max,
                                              ErrorCode code) const {
        if (!present(key)) {
            return std::nullopt;
        }
        return parseUint(key, max, code);
    }

    std::uint32_t requiredUint(const char* key, std::uint32_t max, ErrorCode code) const {
        if (!present(key)) {
            fail(ErrorCode::FieldMissing, std::string("missing required field: ") + key);
        }
        return parseUint(key, max, code);
    }

    std::optional<std::string> optionalSha256(const char* key) const {
        const auto value = optionalString(key, 4096);
        if (!value.has_value()) {
            return std::nullopt;
        }
        const std::string trimmed = trimAscii(*value);
        if (trimmed.empty()) {
            return std::nullopt;
        }
        if (!isValidSha256(trimmed)) {
            fail(ErrorCode::HashInvalid, std::string("invalid SHA-256: ") + key);
        }
        return asciiLower(trimmed);
    }

    std::optional<std::string> optionalGuid(const char* key) const {
        auto value = optionalString(key, limits_.maxKeyText);
        if (!value.has_value()) {
            return std::nullopt;
        }
        std::string token = trimAscii(*value);
        if (token.empty()) {
            return std::nullopt;
        }
        static const std::regex braceUuid(
            "^\\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
            "[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\\}$");
        if (std::regex_match(token, braceUuid)) {
            token = token.substr(1, token.size() - 2);
        }
        if (token.size() > limits_.maxKeyText) {
            fail(ErrorCode::FieldTypeInvalid,
                 std::string("field exceeds maximum key length: ") + key);
        }
        return asciiLower(token);
    }

    [[noreturn]] void fail(ErrorCode code, const std::string& message) const {
        throw CaseLensError(code, message, context_.file, record_.index);
    }

private:
    std::string stringValue(const char* key) const {
        const auto it = record_.fields.find(key);
        if (it == record_.fields.end() || !it->is_string()) {
            fail(ErrorCode::FieldTypeInvalid,
                 std::string("field must be a string: ") + key);
        }
        const std::string& value = it->get_ref<const std::string&>();
        if (containsNul(value)) {
            fail(ErrorCode::FieldTypeInvalid,
                 std::string("field contains a NUL byte: ") + key);
        }
        if (!isValidUtf8(value)) {
            fail(ErrorCode::TextInvalidUtf8,
                 std::string("field is not valid UTF-8: ") + key);
        }
        return value;
    }

    void checkLength(const char* key, const std::string& value, std::size_t cap) const {
        if (value.size() > cap) {
            fail(ErrorCode::FieldTypeInvalid,
                 std::string("field exceeds maximum length: ") + key);
        }
    }

    std::uint32_t parseUint(const char* key, std::uint32_t max, ErrorCode code) const {
        const auto it = record_.fields.find(key);
        std::uint64_t value = 0;
        if (context_.format == "csv") {
            if (it == record_.fields.end() || !it->is_string()) {
                fail(ErrorCode::FieldTypeInvalid,
                     std::string("field must be a decimal digit string: ") + key);
            }
            const std::string& text = it->get_ref<const std::string&>();
            if (text.empty()) {
                fail(code, std::string("invalid numeric value: ") + key);
            }
            for (const char ch : text) {
                if (ch < '0' || ch > '9') {
                    fail(code, std::string("invalid numeric value: ") + key);
                }
                const std::uint64_t digit = static_cast<std::uint64_t>(ch - '0');
                if (value > (std::numeric_limits<std::uint64_t>::max() - digit) / 10) {
                    fail(code, std::string("numeric value overflows: ") + key);
                }
                value = value * 10 + digit;
            }
        } else {
            if (it == record_.fields.end() || !it->is_number_integer()) {
                fail(ErrorCode::FieldTypeInvalid,
                     std::string("field must be a JSON integer: ") + key);
            }
            if (it->is_number_unsigned()) {
                value = it->get<std::uint64_t>();
            } else {
                const auto signedValue = it->get<std::int64_t>();
                if (signedValue < 0) {
                    fail(code, std::string("numeric value must be non-negative: ") + key);
                }
                value = static_cast<std::uint64_t>(signedValue);
            }
        }
        if (value > max) {
            fail(code, std::string("numeric value is out of range: ") + key);
        }
        return static_cast<std::uint32_t>(value);
    }

    const RawRecord& record_;
    const ImportContext& context_;
    const AdapterLimits& limits_;
};

void setOptionalUser(Event& event, const FieldReader& reader) {
    event.user = reader.optionalString("user", 1024);
    if (!event.user.has_value()) {
        return;
    }
    const std::string key = normalizeKey(*event.user);
    if (key.empty()) {
        event.user.reset();
        return;
    }
    if (key.size() > 256) {
        reader.fail(ErrorCode::FieldTypeInvalid, "user key exceeds maximum length");
    }
    event.userKey = key;
}

void setHost(Event& event, const FieldReader& reader) {
    event.host = reader.requiredString("host", 1024);
    const std::string key = normalizeKey(event.host);
    if (key.empty()) {
        reader.fail(ErrorCode::FieldMissing, "host is empty");
    }
    if (key.size() > 256) {
        reader.fail(ErrorCode::FieldTypeInvalid, "host key exceeds maximum length");
    }
    event.hostKey = key;
}

void setTime(Event& event, const FieldReader& reader, const ImportContext& context,
             const RawRecord& record) {
    const std::string original = reader.requiredString("timestamp", 1024);
    try {
        const ParsedTime parsed = parseTimestamp(original, context.defaultUtcOffset);
        event.time.utcUs = parsed.utcUs;
        event.time.original = parsed.original;
        event.time.assumedOffset = parsed.assumedOffset;
    } catch (const CaseLensError& error) {
        throw CaseLensError(error.code(), error.what(), context.file, record.index);
    }
}

std::optional<std::string> normalizeImageOrFail(const std::string& value,
                                                const FieldReader& reader,
                                                const char* key) {
    const auto keyValue = normalizeImage(value);
    if (!keyValue.has_value() || keyValue->empty()) {
        reader.fail(ErrorCode::FieldTypeInvalid,
                    std::string("invalid image path: ") + key);
    }
    if (keyValue->size() > 256) {
        reader.fail(ErrorCode::FieldTypeInvalid,
                    std::string("image key exceeds maximum length: ") + key);
    }
    return keyValue;
}

Event convertProcess(const RawRecord& record, const ImportContext& context,
                     const FieldReader& reader) {
    Event event;
    event.category = Category::Process;
    setTime(event, reader, context, record);
    setHost(event, reader);
    setOptionalUser(event, reader);

    event.pid = reader.requiredUint("process_id", 0xFFFFFFFFu, ErrorCode::FieldTypeInvalid);
    event.parentPid = reader.optionalUint("parent_process_id", 0xFFFFFFFFu,
                                          ErrorCode::FieldTypeInvalid);

    event.processGuid = reader.optionalGuid("process_guid");
    event.parentProcessGuid = reader.optionalGuid("parent_process_guid");

    event.image = reader.requiredString("image", 4096);
    event.imageKey = normalizeImageOrFail(*event.image, reader, "image");

    event.parentImage = reader.optionalString("parent_image", 4096);
    if (event.parentImage.has_value()) {
        event.parentImageKey =
            normalizeImageOrFail(*event.parentImage, reader, "parent_image");
    }

    event.commandLine = reader.optionalString("command_line", 65536);
    event.sha256 = reader.optionalSha256("sha256");

    event.fields = nlohmann::json::object();
    if (event.processGuid.has_value()) {
        event.fields["process_guid"] = *event.processGuid;
    }
    if (event.parentProcessGuid.has_value()) {
        event.fields["parent_process_guid"] = *event.parentProcessGuid;
    }
    if (event.parentPid.has_value()) {
        event.fields["parent_process_id"] = *event.parentPid;
    }
    if (event.parentImageKey.has_value()) {
        event.fields["parent_image_key"] = *event.parentImageKey;
    }
    if (event.imageKey.has_value()) {
        event.fields["image_key"] = *event.imageKey;
    }
    if (event.commandLine.has_value()) {
        event.fields["command_line"] = *event.commandLine;
    }
    if (event.sha256.has_value()) {
        event.fields["sha256"] = *event.sha256;
    }
    if (event.userKey.has_value()) {
        event.fields["user_key"] = *event.userKey;
    }
    return event;
}

Event convertNetwork(const RawRecord& record, const ImportContext& context,
                     const FieldReader& reader) {
    Event event;
    event.category = Category::Network;
    setTime(event, reader, context, record);
    setHost(event, reader);
    setOptionalUser(event, reader);

    const std::string ipText = reader.requiredString("destination_ip", 1024);
    const auto ip = normalizeIpLiteral(ipText);
    if (!ip.has_value()) {
        reader.fail(ErrorCode::IpInvalid, "invalid destination_ip literal");
    }
    event.destinationIp = *ip;
    event.destinationPort =
        reader.requiredUint("destination_port", 65535u, ErrorCode::PortInvalid);

    event.destinationDomain = reader.optionalString("destination_domain", 1024);
    if (event.destinationDomain.has_value()) {
        const auto domain = normalizeDomain(*event.destinationDomain);
        if (!domain.has_value()) {
            reader.fail(ErrorCode::FieldTypeInvalid, "invalid destination_domain");
        }
        event.destinationDomain = *domain;
    }

    event.protocol = reader.optionalTrimmed("protocol", 64);
    if (event.protocol.has_value()) {
        event.protocol = asciiLower(*event.protocol);
        if (*event.protocol != "tcp" && *event.protocol != "udp" &&
            *event.protocol != "other") {
            reader.fail(ErrorCode::FieldTypeInvalid,
                        "protocol must be tcp, udp or other");
        }
    }

    event.processGuid = reader.optionalGuid("process_guid");
    event.pid = reader.optionalUint("process_id", 0xFFFFFFFFu, ErrorCode::FieldTypeInvalid);
    event.image = reader.optionalString("image", 4096);
    if (event.image.has_value()) {
        event.imageKey = normalizeImageOrFail(*event.image, reader, "image");
    }

    event.fields = nlohmann::json::object();
    event.fields["destination_ip"] = *event.destinationIp;
    event.fields["destination_port"] = *event.destinationPort;
    if (event.destinationDomain.has_value()) {
        event.fields["destination_domain"] = *event.destinationDomain;
    }
    if (event.protocol.has_value()) {
        event.fields["protocol"] = *event.protocol;
    }
    if (event.processGuid.has_value()) {
        event.fields["process_guid"] = *event.processGuid;
    }
    if (event.pid.has_value()) {
        event.fields["process_id"] = *event.pid;
    }
    if (event.imageKey.has_value()) {
        event.fields["image_key"] = *event.imageKey;
    }
    if (event.userKey.has_value()) {
        event.fields["user_key"] = *event.userKey;
    }
    return event;
}

Event convertLogon(const RawRecord& record, const ImportContext& context,
                   const FieldReader& reader) {
    Event event;
    event.category = Category::Logon;
    setTime(event, reader, context, record);
    setHost(event, reader);

    event.user = reader.requiredString("user", 1024);
    const std::string userKey = normalizeKey(*event.user);
    if (userKey.empty()) {
        reader.fail(ErrorCode::FieldMissing, "user is empty");
    }
    if (userKey.size() > 256) {
        reader.fail(ErrorCode::FieldTypeInvalid, "user key exceeds maximum length");
    }
    event.userKey = userKey;

    const std::string outcome = asciiLower(trimAscii(reader.requiredString("outcome", 64)));
    if (outcome != "success" && outcome != "failure") {
        reader.fail(ErrorCode::FieldTypeInvalid, "outcome must be success or failure");
    }
    event.outcome = outcome;

    const auto sourceIp = reader.optionalString("source_ip", 1024);
    if (sourceIp.has_value()) {
        const auto normalized = normalizeIpLiteral(*sourceIp);
        if (!normalized.has_value()) {
            reader.fail(ErrorCode::IpInvalid, "invalid source_ip literal");
        }
        event.sourceIp = *normalized;
    }
    event.logonType = reader.optionalTrimmed("logon_type", 1024);

    event.fields = nlohmann::json::object();
    event.fields["outcome"] = *event.outcome;
    event.fields["user_key"] = *event.userKey;
    if (event.sourceIp.has_value()) {
        event.fields["source_ip"] = *event.sourceIp;
    }
    if (event.logonType.has_value()) {
        event.fields["logon_type"] = *event.logonType;
    }
    return event;
}

Event convertOne(const RawRecord& record, const ImportContext& context,
                 const AdapterLimits& limits) {
    const FieldReader reader(record, context, limits);
    Event event;
    switch (context.category) {
    case Category::Process:
        event = convertProcess(record, context, reader);
        break;
    case Category::Network:
        event = convertNetwork(record, context, reader);
        break;
    case Category::Logon:
        event = convertLogon(record, context, reader);
        break;
    }
    event.source.artifactId = context.artifactId;
    event.source.recordIndex = record.index;
    return event;
}

} // namespace

NormalizedResult normalizeRecord(const RawRecord& record,
                                 const ImportContext& context,
                                 const AdapterLimits& limits) {
    NormalizedResult result;
    try {
        result.event = convertOne(record, context, limits);
    } catch (const CaseLensError& error) {
        Diagnostic diagnostic;
        diagnostic.code = toString(error.code());
        diagnostic.message = error.what();
        diagnostic.file = error.file().empty() ? context.file : error.file();
        diagnostic.recordIndex = error.recordIndex().has_value()
                                     ? error.recordIndex()
                                     : std::optional<std::int64_t>(record.index);
        result.diagnostics.push_back(std::move(diagnostic));
    }
    return result;
}

} // namespace caselens
