// CaseLens Lite - tests/unit/time_test.cpp
// Unit tests T01-T03: strict timestamp parser.

#include <caselens/Errors.hpp>
#include <caselens/Time.hpp>

#include <gtest/gtest.h>

#include <optional>
#include <string>

namespace {

caselens::ErrorCode errorCode(const std::string& text,
                              const std::optional<std::string>& offset = std::nullopt) {
    try {
        caselens::parseTimestamp(text, offset);
    } catch (const caselens::CaseLensError& error) {
        return error.code();
    }
    return caselens::ErrorCode::Internal;
}

} // namespace

TEST(TimeTest, T01ZoneEquivalence) {
    const auto utc = caselens::parseTimestamp("2026-01-15T10:00:00Z");
    const auto plusFive = caselens::parseTimestamp("2026-01-15T15:00:00+05:00");
    const auto minusSeven = caselens::parseTimestamp("2026-01-15T03:00:00-07:00");
    EXPECT_EQ(utc.utcUs, plusFive.utcUs);
    EXPECT_EQ(utc.utcUs, minusSeven.utcUs);
    EXPECT_FALSE(utc.assumedOffset.has_value());
}

TEST(TimeTest, T02CalendarValidation) {
    EXPECT_NO_THROW(caselens::parseTimestamp("2024-02-29T00:00:00Z"));
    EXPECT_EQ(errorCode("2023-02-29T00:00:00Z"), caselens::ErrorCode::TimeInvalid);
    EXPECT_EQ(errorCode("2026-02-30T00:00:00Z"), caselens::ErrorCode::TimeInvalid);
    EXPECT_EQ(errorCode("2026-01-15T10:00:60Z"), caselens::ErrorCode::TimeInvalid);
}

TEST(TimeTest, T03DefaultOffsetAssumption) {
    EXPECT_EQ(errorCode("2026-01-15T10:00:00"), caselens::ErrorCode::TimezoneMissing);
    const auto assumed = caselens::parseTimestamp("2026-01-15T10:00:00", "+05:00");
    const auto explicitValue = caselens::parseTimestamp("2026-01-15T10:00:00+05:00");
    EXPECT_EQ(assumed.utcUs, explicitValue.utcUs);
    ASSERT_TRUE(assumed.assumedOffset.has_value());
    EXPECT_EQ(*assumed.assumedOffset, "+05:00");
    EXPECT_FALSE(explicitValue.assumedOffset.has_value());
}

TEST(TimeTest, RejectsOutOfRangeAndMalformedValues) {
    EXPECT_EQ(errorCode("1969-12-31T23:59:59Z"), caselens::ErrorCode::TimeInvalid);
    EXPECT_EQ(errorCode("2101-01-01T00:00:00Z"), caselens::ErrorCode::TimeInvalid);
    EXPECT_EQ(errorCode("2026-01-15T10:00:00.1234567Z"),
              caselens::ErrorCode::TimeInvalid);
    EXPECT_EQ(errorCode("2026-01-15T10:00:00+14:01"),
              caselens::ErrorCode::TimeInvalid);
    EXPECT_EQ(errorCode("2026-01-15T10:00:00Zjunk"),
              caselens::ErrorCode::TimeInvalid);
    EXPECT_EQ(errorCode("2026-01-15 10:00:00Z"), caselens::ErrorCode::TimeInvalid);
}

TEST(TimeTest, FractionAndOffsetHelpers) {
    const auto parsed = caselens::parseTimestamp("2026-01-15T10:00:00.1Z");
    EXPECT_EQ(caselens::formatUtc(parsed.utcUs), "2026-01-15T10:00:00.100000Z");
    EXPECT_EQ(caselens::formatUtc(-1), "1969-12-31T23:59:59.999999Z");
    EXPECT_EQ(caselens::formatUtc(-1000000), "1969-12-31T23:59:59.000000Z");
    EXPECT_TRUE(caselens::isValidUtcOffset("+14:00"));
    EXPECT_TRUE(caselens::isValidUtcOffset("-00:00"));
    EXPECT_FALSE(caselens::isValidUtcOffset("+14:01"));
    EXPECT_FALSE(caselens::isValidUtcOffset("Z"));
}
