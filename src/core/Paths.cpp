// CaseLens Lite - src/core/Paths.cpp
// Path containment and conservative command tokenization.

#include <caselens/Normalize.hpp>
#include <caselens/Paths.hpp>

#include <algorithm>
#include <cctype>
#include <system_error>

#include <windows.h>

namespace caselens {
namespace {

std::vector<std::string> splitComponents(const std::string& value) {
    std::vector<std::string> parts;
    std::string current;
    for (const char ch : value) {
        if (ch == '\\' || ch == '/') {
            if (!current.empty()) {
                parts.push_back(current);
                current.clear();
            }
        } else {
            current.push_back(ch);
        }
    }
    if (!current.empty()) {
        parts.push_back(current);
    }
    return parts;
}

std::string expandTemplate(std::string templ) {
    templ = asciiLower(templ);
    if (templ.rfind("%temp%", 0) == 0) {
        templ = "c:\\users\\<user>\\appdata\\local\\temp" + templ.substr(6);
    } else if (templ.rfind("%tmp%", 0) == 0) {
        templ = "c:\\users\\<user>\\appdata\\local\\temp" + templ.substr(5);
    } else if (templ.rfind("%userprofile%", 0) == 0) {
        templ = "c:\\users\\<user>" + templ.substr(13);
    }
    return templ;
}

std::vector<std::string> collapseComponents(const std::vector<std::string>& parts) {
    std::vector<std::string> collapsed;
    collapsed.reserve(parts.size());
    for (const std::string& part : parts) {
        if (part == ".") {
            continue;
        }
        if (part == "..") {
            if (collapsed.size() > 1) {
                collapsed.pop_back();
            }
            continue;
        }
        collapsed.push_back(part);
    }
    return collapsed;
}

} // namespace

std::filesystem::path utf8ToPath(const std::string& text) {
    if (text.empty()) {
        return {};
    }
    const int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                           text.data(), static_cast<int>(text.size()),
                                           nullptr, 0);
    if (length <= 0) {
        return std::filesystem::path(text);
    }
    std::wstring wide(static_cast<std::size_t>(length), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                        static_cast<int>(text.size()), wide.data(), length);
    return std::filesystem::path(wide);
}

std::string pathToUtf8(const std::filesystem::path& path) {
    const std::wstring wide = path.wstring();
    if (wide.empty()) {
        return {};
    }
    const int length = WideCharToMultiByte(CP_UTF8, 0, wide.data(),
                                           static_cast<int>(wide.size()),
                                           nullptr, 0, nullptr, nullptr);
    if (length <= 0) {
        return path.string();
    }
    std::string text(static_cast<std::size_t>(length), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()),
                        text.data(), length, nullptr, nullptr);
    return text;
}

bool isRelativePathSafe(const std::string& relativePath) {
    if (relativePath.empty() || containsNul(relativePath)) {
        return false;
    }
    if (relativePath.find(':') != std::string::npos) {
        return false;
    }
    const std::filesystem::path path = utf8ToPath(relativePath);
    if (path.is_absolute() || path.has_root_path() || path.has_root_name()) {
        return false;
    }
    for (const auto& part : path) {
        const std::string component = pathToUtf8(part);
        if (component == "..") {
            return false;
        }
    }
    return true;
}

bool isPathInside(const std::filesystem::path& root,
                  const std::filesystem::path& candidate) {
    std::error_code ec;
    const auto canonicalRoot = std::filesystem::weakly_canonical(root, ec);
    if (ec) {
        return false;
    }
    const auto canonicalCandidate = std::filesystem::weakly_canonical(candidate, ec);
    if (ec) {
        return false;
    }

    const std::string rootText = asciiLower(pathToUtf8(canonicalRoot));
    const std::string candidateText = asciiLower(pathToUtf8(canonicalCandidate));
    const auto rootParts = splitComponents(rootText);
    const auto candidateParts = splitComponents(candidateText);
    if (rootParts.size() > candidateParts.size()) {
        return false;
    }
    return std::equal(rootParts.begin(), rootParts.end(), candidateParts.begin());
}

bool isReparsePoint(const std::filesystem::path& path) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        return false;
    }
    return (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

bool isWritablePrefix(const std::string& path,
                      const std::vector<std::string>& prefixes) {
    const std::string normalized = normalizePath(expandTemplate(path));
    const auto pathParts = collapseComponents(splitComponents(normalized));
    if (pathParts.empty()) {
        return false;
    }

    for (const std::string& rawPrefix : prefixes) {
        const std::string prefix = normalizePath(expandTemplate(rawPrefix));
        const auto prefixParts = collapseComponents(splitComponents(prefix));
        if (prefixParts.empty() || pathParts.size() <= prefixParts.size()) {
            continue;
        }
        bool matched = true;
        for (std::size_t i = 0; i < prefixParts.size(); ++i) {
            if (prefixParts[i] == "<user>") {
                if (pathParts[i].empty()) {
                    matched = false;
                    break;
                }
            } else if (prefixParts[i] != pathParts[i]) {
                matched = false;
                break;
            }
        }
        if (matched) {
            return true;
        }
    }
    return false;
}

std::string extractImageBasename(const std::string& text) {
    const std::string path = normalizePath(text);
    const std::size_t pos = path.find_last_of('\\');
    return pos == std::string::npos ? path : path.substr(pos + 1);
}

std::vector<std::string> tokenizeCommand(const std::string& commandLine) {
    std::vector<std::string> tokens;
    std::string current;
    bool inQuotes = false;
    bool tokenStarted = false;

    for (const char ch : commandLine) {
        if (ch == '"') {
            inQuotes = !inQuotes;
            tokenStarted = true;
            continue;
        }
        const bool space = ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
        if (space && !inQuotes) {
            if (tokenStarted || !current.empty()) {
                tokens.push_back(current);
                current.clear();
                tokenStarted = false;
            }
            continue;
        }
        current.push_back(ch);
        tokenStarted = true;
    }
    if (tokenStarted || !current.empty()) {
        tokens.push_back(current);
    }
    return tokens;
}

} // namespace caselens
