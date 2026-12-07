// CaseLens Lite - src/core/Normalize.cpp
// Canonicalization helpers for matching keys.

#include <caselens/Normalize.hpp>

#include <array>
#include <cctype>
#include <cstdint>
#include <string>

#include <winsock2.h>
#include <ws2tcpip.h>

namespace caselens {

std::string asciiLower(std::string text) {
    for (char& ch : text) {
        if (ch >= 'A' && ch <= 'Z') {
            ch = static_cast<char>(ch - 'A' + 'a');
        }
    }
    return text;
}

std::string trimAscii(std::string text) {
    auto isSpace = [](unsigned char ch) {
        return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' ||
               ch == '\f' || ch == '\v';
    };
    std::size_t begin = 0;
    while (begin < text.size() && isSpace(static_cast<unsigned char>(text[begin]))) {
        ++begin;
    }
    std::size_t end = text.size();
    while (end > begin && isSpace(static_cast<unsigned char>(text[end - 1]))) {
        --end;
    }
    return text.substr(begin, end - begin);
}

std::string normalizeKey(const std::string& text) {
    return asciiLower(trimAscii(text));
}

std::string normalizePath(const std::string& text) {
    std::string value = text;
    if (value.size() >= 2 && value.front() == '"' && value.back() == '"') {
        value = value.substr(1, value.size() - 2);
    }
    for (char& ch : value) {
        if (ch == '/') {
            ch = '\\';
        }
    }
    return asciiLower(value);
}

std::optional<std::string> normalizeImage(const std::string& text) {
    const std::string path = normalizePath(text);
    const std::size_t pos = path.find_last_of('\\');
    const std::string base = pos == std::string::npos ? path : path.substr(pos + 1);
    if (base.empty()) {
        return std::nullopt;
    }
    return base;
}

std::optional<std::string> normalizeDomain(const std::string& text) {
    std::string value = asciiLower(trimAscii(text));
    if (!value.empty() && value.back() == '.') {
        value.pop_back();
    }
    if (value.empty() || value.size() > 253) {
        return std::nullopt;
    }
    std::size_t labelStart = 0;
    while (labelStart <= value.size()) {
        const std::size_t dot = value.find('.', labelStart);
        const std::size_t end = dot == std::string::npos ? value.size() : dot;
        const std::size_t length = end - labelStart;
        if (length == 0 || length > 63) {
            return std::nullopt;
        }
        if (value[labelStart] == '-' || value[end - 1] == '-') {
            return std::nullopt;
        }
        for (std::size_t i = labelStart; i < end; ++i) {
            const char ch = value[i];
            if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-')) {
                return std::nullopt;
            }
        }
        if (dot == std::string::npos) {
            break;
        }
        labelStart = dot + 1;
    }
    return value;
}

std::optional<std::string> normalizeIpLiteral(const std::string& text) {
    const std::string value = trimAscii(text);
    if (value.empty() || value.find('%') != std::string::npos) {
        return std::nullopt;
    }

    std::array<unsigned char, 16> bytes{};
    if (InetPtonA(AF_INET, value.c_str(), bytes.data()) == 1) {
        std::array<char, INET_ADDRSTRLEN> output{};
        if (InetNtopA(AF_INET, bytes.data(), output.data(),
                      static_cast<DWORD>(output.size())) == nullptr) {
            return std::nullopt;
        }
        return std::string(output.data());
    }

    if (InetPtonA(AF_INET6, value.c_str(), bytes.data()) == 1) {
        const bool mapped = bytes[0] == 0 && bytes[1] == 0 && bytes[2] == 0 &&
                            bytes[3] == 0 && bytes[4] == 0 && bytes[5] == 0 &&
                            bytes[6] == 0 && bytes[7] == 0 && bytes[8] == 0 &&
                            bytes[9] == 0 && bytes[10] == 0xFF && bytes[11] == 0xFF;
        if (mapped) {
            return std::nullopt;
        }
        std::array<char, INET6_ADDRSTRLEN> output{};
        if (InetNtopA(AF_INET6, bytes.data(), output.data(),
                      static_cast<DWORD>(output.size())) == nullptr) {
            return std::nullopt;
        }
        return asciiLower(output.data());
    }

    return std::nullopt;
}

bool containsNul(const std::string& text) {
    return text.find('\0') != std::string::npos;
}

bool isValidUtf8(const std::string& text) {
    std::size_t i = 0;
    while (i < text.size()) {
        const unsigned char ch = static_cast<unsigned char>(text[i]);
        if (ch < 0x80) {
            ++i;
            continue;
        }

        std::uint32_t codePoint = 0;
        int extra = 0;
        if ((ch & 0xE0) == 0xC0) {
            if (ch < 0xC2) {
                return false;
            }
            codePoint = ch & 0x1Fu;
            extra = 1;
        } else if ((ch & 0xF0) == 0xE0) {
            codePoint = ch & 0x0Fu;
            extra = 2;
        } else if ((ch & 0xF8) == 0xF0) {
            if (ch > 0xF4) {
                return false;
            }
            codePoint = ch & 0x07u;
            extra = 3;
        } else {
            return false;
        }

        if (i + static_cast<std::size_t>(extra) >= text.size()) {
            return false;
        }
        for (int j = 1; j <= extra; ++j) {
            const unsigned char next =
                static_cast<unsigned char>(text[i + static_cast<std::size_t>(j)]);
            if ((next & 0xC0) != 0x80) {
                return false;
            }
            codePoint = (codePoint << 6) | (next & 0x3Fu);
        }

        if ((extra == 2 && codePoint < 0x800u) ||
            (extra == 3 && codePoint < 0x10000u) ||
            codePoint > 0x10FFFFu ||
            (codePoint >= 0xD800u && codePoint <= 0xDFFFu)) {
            return false;
        }
        i += static_cast<std::size_t>(extra) + 1;
    }
    return true;
}

bool isValidSha256(const std::string& text) {
    if (text.size() != 64) {
        return false;
    }
    for (const char ch : text) {
        const bool hex = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
                         (ch >= 'A' && ch <= 'F');
        if (!hex) {
            return false;
        }
    }
    return true;
}

} // namespace caselens
