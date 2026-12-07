// CaseLens Lite - include/caselens/Time.hpp
// Timestamp parser and UTC formatting.
//
// Manual references:
//   §8.1 - Accepted grammar:
//          YYYY-MM-DDTHH:MM:SS[.ffffff](Z|+HH:MM|-HH:MM), or the same
//          without a suffix only when the manifest supplies default_utc_offset.
//
// Rules:
//   - Date range 1970-01-01 through 2100-12-31.
//   - Reject leap seconds, over-six-digit fractions, invalid dates and
//     offsets beyond ±14:00.
//   - Full input consumption is required.
//   - Assumed offsets are recorded on every affected event.

#pragma once

#include <caselens/Models.hpp>

#include <optional>
#include <string>

namespace caselens {

struct ParsedTime {
    Micros utcUs = 0;
    std::string original;
    std::optional<std::string> assumedOffset;
};

ParsedTime parseTimestamp(const std::string& text,
                          const std::optional<std::string>& defaultOffset = std::nullopt);

std::string formatUtc(Micros utcUs);
Micros nowUtcMicros();
std::string nowUtc();

bool isValidUtcOffset(const std::string& offset);

} // namespace caselens
