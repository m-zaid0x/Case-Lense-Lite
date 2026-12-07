// CaseLens Lite - include/caselens/Hash.hpp
// SHA-256 hashing via Windows CNG / Bcrypt.lib.
//
// Manual references:
//   §8 - Known-answer vectors (empty bytes and UTF-8 "abc")
//   §3 - Streaming SHA-256, check every status, release handles via RAII.
//
// Known-answer vectors:
//   empty = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
//   "abc" = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad

#pragma once

#include <cstddef>
#include <filesystem>
#include <string>

namespace caselens {

class Hash {
public:
    static std::string sha256Bytes(const void* data, std::size_t size);
    static std::string sha256String(const std::string& text);
    static std::string sha256File(const std::filesystem::path& path);
};

} // namespace caselens
