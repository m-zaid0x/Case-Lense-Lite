// CaseLens Lite - tests/unit/escaping_test.cpp
// Unit tests for CSV, HTML and terminal escaping.

#include <caselens/Escaping.hpp>

#include <gtest/gtest.h>

#include <string>

TEST(EscapingTest, CsvQuotesAndEscapesDoubleQuotes) {
    EXPECT_EQ(caselens::escapeCsvField("plain"), "\"plain\"");
    EXPECT_EQ(caselens::escapeCsvField("a,b"), "\"a,b\"");
    EXPECT_EQ(caselens::escapeCsvField("a\"b"), "\"a\"\"b\"");
    EXPECT_EQ(caselens::escapeCsvField("a\nb"), "\"a\nb\"");
}

TEST(EscapingTest, CsvNeutralizesSpreadsheetFormulas) {
    EXPECT_EQ(caselens::escapeCsvField("=1+1"), "\"'=1+1\"");
    EXPECT_EQ(caselens::escapeCsvField("+1"), "\"'+1\"");
    EXPECT_EQ(caselens::escapeCsvField("-1"), "\"'-1\"");
    EXPECT_EQ(caselens::escapeCsvField("@SUM(A1)"), "\"'@SUM(A1)\"");
    EXPECT_EQ(caselens::escapeCsvField("  =1"), "\"'  =1\"");
    EXPECT_EQ(caselens::escapeCsvField("\t=1"), "\"'\t=1\"");
    EXPECT_EQ(caselens::escapeCsvField("\r=1"), "\"'\r=1\"");
    EXPECT_EQ(caselens::escapeCsvField("\n=1"), "\"'\n=1\"");
    EXPECT_EQ(caselens::escapeCsvField("a=1"), "\"a=1\"");
}

TEST(EscapingTest, HtmlEscapesMarkupAndQuotes) {
    EXPECT_EQ(caselens::escapeHtml("<a href=\"x\">&'</a>"),
              "&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;");
}

TEST(EscapingTest, TerminalEscapesControlCharacters) {
    EXPECT_EQ(caselens::sanitizeTerminal("a\nb\tc"), "a\\nb\\tc");
    EXPECT_EQ(caselens::sanitizeTerminal("\x1b[31m"), "\\x1b[31m");
    EXPECT_EQ(caselens::sanitizeTerminal(std::string("\x01", 1)), "\\x01");
    EXPECT_EQ(caselens::sanitizeTerminal(std::string("\x7F", 1)), "\\x7f");
}

TEST(EscapingTest, DisplayPreservesTabAndNewlineButRemovesOtherControls) {
    EXPECT_EQ(caselens::sanitizeDisplay("a\tb\nc\rd\x01" "e"), "a\tb\nc?d?e");
}
