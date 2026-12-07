// CaseLens Lite - include/caselens/Paths.hpp
// Path containment, normalization and conservative command tokenization.
//
// Manual references:
//   §8.3 - Windows paths
//   §8.4 - Conservative command tokenizer
//
// Evidence path comparisons are lexical. filesystem::canonical is never used on
// evidence command strings. Writable-prefix templates use a single <user>
// component and component boundaries (Downloads2 is not Downloads).

#pragma once

#include <filesystem>
#include <string>
#include <vector>

namespace caselens {

std::filesystem::path utf8ToPath(const std::string& text);
std::string pathToUtf8(const std::filesystem::path& path);

bool isRelativePathSafe(const std::string& relativePath);
bool isPathInside(const std::filesystem::path& root,
                  const std::filesystem::path& candidate);
bool isReparsePoint(const std::filesystem::path& path);

bool isWritablePrefix(const std::string& path,
                      const std::vector<std::string>& prefixes);

std::string extractImageBasename(const std::string& text);
std::vector<std::string> tokenizeCommand(const std::string& commandLine);

} // namespace caselens
