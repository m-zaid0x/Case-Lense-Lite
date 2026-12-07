// CaseLens Lite - tests/unit/paths_test.cpp
// Unit tests N01-N02: path safety and writable-prefix matching.

#include <caselens/Paths.hpp>

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <vector>

TEST(PathsTest, RelativePathSafety) {
    EXPECT_TRUE(caselens::isRelativePathSafe("evidence/file.csv"));
    EXPECT_TRUE(caselens::isRelativePathSafe("a/b/c.json"));
    EXPECT_FALSE(caselens::isRelativePathSafe(""));
    EXPECT_FALSE(caselens::isRelativePathSafe("../file.csv"));
    EXPECT_FALSE(caselens::isRelativePathSafe("a/../../b"));
    EXPECT_FALSE(caselens::isRelativePathSafe("C:\\Windows\\x.csv"));
    EXPECT_FALSE(caselens::isRelativePathSafe("\\\\server\\share\\x.csv"));
    EXPECT_FALSE(caselens::isRelativePathSafe("file.csv:stream"));
    EXPECT_FALSE(caselens::isRelativePathSafe(std::string("a\0b", 3)));
}

TEST(PathsTest, N01DownloadsComponentBoundary) {
    const std::vector<std::string> prefixes = {
        "c:\\users\\<user>\\downloads\\",
        "c:\\users\\<user>\\appdata\\local\\temp\\",
        "c:\\windows\\temp\\",
    };
    EXPECT_TRUE(caselens::isWritablePrefix(
        "C:\\Users\\Alice\\Downloads\\evil.ps1", prefixes));
    EXPECT_FALSE(caselens::isWritablePrefix(
        "C:\\Users\\Alice\\Downloads2\\evil.ps1", prefixes));
    EXPECT_TRUE(caselens::isWritablePrefix(
        "C:\\Windows\\Temp\\evil.ps1", prefixes));
    EXPECT_TRUE(caselens::isWritablePrefix(
        "C:\\Users\\Alice\\AppData\\Local\\Temp\\evil.ps1", prefixes));
}

TEST(PathsTest, N02TemplatesAndTokenization) {
    const std::vector<std::string> prefixes = {"%TEMP%\\"};
    EXPECT_TRUE(caselens::isWritablePrefix("%TEMP%\\evil.ps1", prefixes));
    EXPECT_FALSE(caselens::isWritablePrefix("%TEMP%\\..\\evil.ps1", prefixes));

    const auto tokens = caselens::tokenizeCommand(
        "\"C:\\Program Files\\x.exe\" -enc \"a b\"");
    ASSERT_EQ(tokens.size(), 3u);
    EXPECT_EQ(tokens[0], "C:\\Program Files\\x.exe");
    EXPECT_EQ(tokens[1], "-enc");
    EXPECT_EQ(tokens[2], "a b");

    EXPECT_EQ(caselens::extractImageBasename("C:/Windows/System32/CMD.EXE"), "cmd.exe");
}

TEST(PathsTest, PathContainment) {
    const std::filesystem::path root = std::filesystem::temp_directory_path();
    EXPECT_TRUE(caselens::isPathInside(root, root / "caselens-inside-test.txt"));
    EXPECT_FALSE(caselens::isPathInside(root, root / ".." / "caselens-outside-test.txt"));
}
