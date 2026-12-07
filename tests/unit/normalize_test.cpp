// CaseLens Lite - tests/unit/normalize_test.cpp
// Unit tests for host/account/path/domain/IP canonicalization.

#include <caselens/Normalize.hpp>

#include <gtest/gtest.h>

#include <string>

TEST(NormalizeTest, KeysTrimAndLowercaseAsciiOnly) {
    EXPECT_EQ(caselens::normalizeKey("  LAB-PC  "), "lab-pc");
    EXPECT_EQ(caselens::normalizeKey("LAB\\Student"), "lab\\student");
    EXPECT_EQ(caselens::normalizeKey("LAB/Student"), "lab/student");
    EXPECT_EQ(caselens::normalizeKey("ABC"), "abc");
}

TEST(NormalizeTest, ShortNamesAndDomainsStayDistinct) {
    EXPECT_NE(caselens::normalizeKey("LAB-PC"), caselens::normalizeKey("lab-pc.example.com"));
    EXPECT_NE(caselens::normalizeKey("LAB/user"), caselens::normalizeKey("LAB\\user"));
}

TEST(NormalizeTest, PathsConvertSeparatorsAndQuotes) {
    EXPECT_EQ(caselens::normalizePath("\"C:/Temp/File.TXT\""), "c:\\temp\\file.txt");
    EXPECT_EQ(caselens::normalizeImage("C:\\Windows\\System32\\PowerShell.EXE"),
              "powershell.exe");
    EXPECT_EQ(caselens::normalizeImage("C:/Windows/System32/cmd.exe"), "cmd.exe");
    EXPECT_FALSE(caselens::normalizeImage("").has_value());
}

TEST(NormalizeTest, Domains) {
    EXPECT_EQ(caselens::normalizeDomain("Example.COM.").value_or(""), "example.com");
    EXPECT_FALSE(caselens::normalizeDomain("a..b").has_value());
    EXPECT_FALSE(caselens::normalizeDomain("-a.com").has_value());
    EXPECT_FALSE(caselens::normalizeDomain("a-.com").has_value());
    EXPECT_FALSE(caselens::normalizeDomain(std::string(64, 'a') + ".com").has_value());
}

TEST(NormalizeTest, IpLiterals) {
    EXPECT_EQ(caselens::normalizeIpLiteral("192.0.2.10").value_or(""), "192.0.2.10");
    EXPECT_EQ(caselens::normalizeIpLiteral("2001:DB8::1").value_or(""), "2001:db8::1");
    EXPECT_FALSE(caselens::normalizeIpLiteral("192.0.2.999").has_value());
    EXPECT_FALSE(caselens::normalizeIpLiteral("::ffff:192.0.2.10").has_value());
    EXPECT_FALSE(caselens::normalizeIpLiteral("fe80::1%12").has_value());
}

TEST(NormalizeTest, TextAndHashValidation) {
    EXPECT_TRUE(caselens::containsNul(std::string("a\0b", 3)));
    EXPECT_FALSE(caselens::containsNul("ab"));
    EXPECT_TRUE(caselens::isValidUtf8("plain"));
    EXPECT_FALSE(caselens::isValidUtf8(std::string("\xC3\x28", 2)));
    EXPECT_TRUE(caselens::isValidUtf8(std::string("\xC3\xA9", 2)));
    EXPECT_TRUE(caselens::isValidUtf8(std::string("\xF0\x9F\x98\x80", 4)));
    EXPECT_FALSE(caselens::isValidUtf8(std::string("\xC0\xAF", 2)));
    EXPECT_FALSE(caselens::isValidUtf8(std::string("\xE0\x80\xAF", 3)));
    EXPECT_FALSE(caselens::isValidUtf8(std::string("\xED\xA0\x80", 3)));
    EXPECT_FALSE(caselens::isValidUtf8(std::string("\xF4\x90\x80\x80", 4)));
    EXPECT_FALSE(caselens::isValidUtf8(std::string("\xF5\x80\x80\x80", 4)));
    EXPECT_FALSE(caselens::isValidUtf8(std::string("\xE2\x82", 2)));
    EXPECT_TRUE(caselens::isValidSha256(std::string(64, 'a')));
    EXPECT_TRUE(caselens::isValidSha256(std::string(64, 'A')));
    EXPECT_FALSE(caselens::isValidSha256(std::string(63, 'a')));
    EXPECT_FALSE(caselens::isValidSha256(std::string(64, 'g')));
}
