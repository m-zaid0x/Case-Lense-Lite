// CaseLens Lite - src/report/Escaping.cpp
// CSV, HTML and terminal escaping helpers.

#include <caselens/Escaping.hpp>

#include <cstdio>

namespace caselens {
namespace {

bool isControl(unsigned char ch) {
    return ch < 0x20 || ch == 0x7F;
}

} // namespace

std::string escapeCsvField(const std::string& value) {
    std::string cell = value;
    std::size_t index = 0;
    while (index < cell.size() &&
           (cell[index] == ' ' || cell[index] == '\t' || cell[index] == '\r' ||
            cell[index] == '\n')) {
        ++index;
    }
    if (index < cell.size()) {
        const char first = cell[index];
        if (first == '=' || first == '+' || first == '-' || first == '@') {
            cell.insert(cell.begin(), '\'');
        }
    }

    std::string output;
    output.reserve(cell.size() + 2);
    output.push_back('"');
    for (const char ch : cell) {
        if (ch == '"') {
            output.push_back('"');
        }
        output.push_back(ch);
    }
    output.push_back('"');
    return output;
}

std::string escapeHtml(const std::string& value) {
    std::string output;
    output.reserve(value.size());
    for (const char ch : value) {
        switch (ch) {
        case '&': output += "&amp;"; break;
        case '<': output += "&lt;"; break;
        case '>': output += "&gt;"; break;
        case '"': output += "&quot;"; break;
        case '\'': output += "&#39;"; break;
        default: output.push_back(ch); break;
        }
    }
    return output;
}

std::string sanitizeTerminal(const std::string& value) {
    std::string output;
    output.reserve(value.size());
    char buffer[8];
    for (const unsigned char ch : value) {
        if (ch == 0x1B) {
            output += "\\x1b";
        } else if (ch == '\n') {
            output += "\\n";
        } else if (ch == '\r') {
            output += "\\r";
        } else if (ch == '\t') {
            output += "\\t";
        } else if (isControl(ch)) {
            std::snprintf(buffer, sizeof(buffer), "\\x%02x", ch);
            output += buffer;
        } else {
            output.push_back(static_cast<char>(ch));
        }
    }
    return output;
}

std::string sanitizeDisplay(const std::string& value) {
    std::string output;
    output.reserve(value.size());
    for (const unsigned char ch : value) {
        if (ch == '\n' || ch == '\t') {
            output.push_back(static_cast<char>(ch));
        } else if (isControl(ch)) {
            output.push_back('?');
        } else {
            output.push_back(static_cast<char>(ch));
        }
    }
    return output;
}

} // namespace caselens
