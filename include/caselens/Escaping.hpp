// CaseLens Lite - include/caselens/Escaping.hpp
// CSV, HTML and terminal escaping helpers.
//
// Manual references:
//   §16.1 - RFC-style CSV quoting and spreadsheet-formula mitigation
//   §16.3 - HTML escaping and restrictive CSP
//   §17   - Terminal control-character sanitization

#pragma once

#include <string>

namespace caselens {

std::string escapeCsvField(const std::string& value);
std::string escapeHtml(const std::string& value);
std::string sanitizeTerminal(const std::string& value);
std::string sanitizeDisplay(const std::string& value);

} // namespace caselens
