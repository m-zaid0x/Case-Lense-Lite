// CaseLens Lite - tests/unit/hash_test.cpp
// Unit test H01: SHA-256 known-answer vectors.

#include <caselens/Hash.hpp>

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <string>

namespace {

constexpr const char* kEmptySha256 =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
constexpr const char* kAbcSha256 =
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

} // namespace

TEST(HashTest, EmptyBytesKnownAnswer) {
    EXPECT_EQ(caselens::Hash::sha256Bytes("", 0), kEmptySha256);
    EXPECT_EQ(caselens::Hash::sha256String(""), kEmptySha256);
}

TEST(HashTest, AbcKnownAnswer) {
    EXPECT_EQ(caselens::Hash::sha256Bytes("abc", 3), kAbcSha256);
    EXPECT_EQ(caselens::Hash::sha256String("abc"), kAbcSha256);
}

TEST(HashTest, FileHashingMatchesBytes) {
    const std::filesystem::path path =
        std::filesystem::temp_directory_path() / "caselens-hash-test.bin";
    {
        std::ofstream output(path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(output);
        output.write("abc", 3);
    }
    EXPECT_EQ(caselens::Hash::sha256File(path), kAbcSha256);
    std::error_code ec;
    std::filesystem::remove(path, ec);
}
