// CaseLens Lite - src/core/Time.cpp
// Strict timestamp parsing and UTC formatting.

#include <caselens/Errors.hpp>
#include <caselens/Time.hpp>

#include <chrono>
#include <cstdio>
#include <regex>
#include <sstream>
#include <string>

#include <date/date.h>

namespace caselens {
namespace {

bool parseOffset(const std::string& offset, int& seconds) {
    if (offset.size() != 6 || (offset[0] != '+' && offset[0] != '-') || offset[3] != ':') {
        return false;
    }
    if (offset[1] < '0' || offset[1] > '9' || offset[2] < '0' || offset[2] > '9' ||
        offset[4] < '0' || offset[4] > '9' || offset[5] < '0' || offset[5] > '9') {
        return false;
    }
    const int hours = (offset[1] - '0') * 10 + (offset[2] - '0');
    const int minutes = (offset[4] - '0') * 10 + (offset[5] - '0');
    if (hours > 14 || minutes > 59 || (hours == 14 && minutes != 0)) {
        return false;
    }
    seconds = (hours * 60 + minutes) * 60;
    if (offset[0] == '-') {
        seconds = -seconds;
    }
    return true;
}

} // namespace

bool isValidUtcOffset(const std::string& offset) {
    int seconds = 0;
    return parseOffset(offset, seconds);
}

ParsedTime parseTimestamp(const std::string& text,
                          const std::optional<std::string>& defaultOffset) {
    static const std::regex pattern(
        R"(^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?(Z|[+-]\d{2}:\d{2})?$)");

    std::smatch match;
    if (!std::regex_match(text, match, pattern)) {
        throw CaseLensError(ErrorCode::TimeInvalid,
                            "timestamp does not match the accepted grammar");
    }

    const int year = std::stoi(match[1].str());
    const int month = std::stoi(match[2].str());
    const int day = std::stoi(match[3].str());
    const int hour = std::stoi(match[4].str());
    const int minute = std::stoi(match[5].str());
    const int second = std::stoi(match[6].str());

    if (year < 1970 || year > 2100) {
        throw CaseLensError(ErrorCode::TimeInvalid, "timestamp year is outside 1970-2100");
    }
    if (hour > 23 || minute > 59 || second > 59) {
        throw CaseLensError(ErrorCode::TimeInvalid, "timestamp time component is invalid");
    }

    const date::year_month_day ymd{date::year{year}, date::month{static_cast<unsigned>(month)},
                                   date::day{static_cast<unsigned>(day)}};
    if (!ymd.ok()) {
        throw CaseLensError(ErrorCode::TimeInvalid, "timestamp date is not a valid calendar date");
    }

    std::string zone = match[8].str();
    std::optional<std::string> assumedOffset;
    if (zone.empty()) {
        if (!defaultOffset.has_value()) {
            throw CaseLensError(ErrorCode::TimezoneMissing,
                                "timestamp has no UTC offset and the manifest supplies no default");
        }
        if (!isValidUtcOffset(*defaultOffset)) {
            throw CaseLensError(ErrorCode::TimeInvalid, "manifest default_utc_offset is invalid");
        }
        zone = *defaultOffset;
        assumedOffset = *defaultOffset;
    } else if (zone == "Z") {
        zone = "+00:00";
    }

    int offsetSeconds = 0;
    if (!parseOffset(zone, offsetSeconds)) {
        throw CaseLensError(ErrorCode::TimeInvalid, "timestamp UTC offset is invalid");
    }

    std::int64_t fractionMicros = 0;
    if (match[7].matched) {
        std::string fraction = match[7].str();
        while (fraction.size() < 6) {
            fraction.push_back('0');
        }
        fractionMicros = std::stoll(fraction);
    }

    const auto days = date::sys_days{ymd}.time_since_epoch().count();
    std::int64_t seconds = days * 86400 + hour * 3600 + minute * 60 + second;
    seconds -= offsetSeconds;

    ParsedTime result;
    result.utcUs = seconds * 1000000 + fractionMicros;
    result.original = text;
    result.assumedOffset = assumedOffset;
    return result;
}

std::string formatUtc(Micros utcUs) {
    using namespace std::chrono;
    const auto tp = date::sys_time<microseconds>{microseconds{utcUs}};
    const auto secondsPart = date::floor<seconds>(tp);
    Micros fraction = utcUs % 1000000;
    if (fraction < 0) {
        fraction += 1000000;
    }

    std::ostringstream out;
    out << date::format("%Y-%m-%dT%H:%M:%S", secondsPart);
    char buffer[16];
    std::snprintf(buffer, sizeof(buffer), ".%06lldZ", static_cast<long long>(fraction));
    out << buffer;
    return out.str();
}

Micros nowUtcMicros() {
    using namespace std::chrono;
    return duration_cast<microseconds>(system_clock::now().time_since_epoch()).count();
}

std::string nowUtc() {
    return formatUtc(nowUtcMicros());
}

} // namespace caselens
