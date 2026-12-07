// CaseLens Lite - include/caselens/Normalize.hpp
// Host, account, path, IP, domain and hash canonicalization.
//
// Manual references:
//   §8.2 - Host/account/domain keys: trim + lowercase ASCII A-Z only.
//   §8.3 - Windows paths: / -> \, strip surrounding quotes, ASCII lowercase.
//
// Normalizers retain original display values while producing matching keys.

#pragma once

#include <optional>
#include <string>

namespace caselens {

std::string asciiLower(std::string text);
std::string trimAscii(std::string text);
std::string normalizeKey(const std::string& text);
std::string normalizePath(const std::string& text);
std::optional<std::string> normalizeImage(const std::string& text);
std::optional<std::string> normalizeDomain(const std::string& text);
std::optional<std::string> normalizeIpLiteral(const std::string& text);

bool containsNul(const std::string& text);
bool isValidUtf8(const std::string& text);
bool isValidSha256(const std::string& text);

} // namespace caselens
