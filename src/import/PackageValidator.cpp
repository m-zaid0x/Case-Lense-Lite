// CaseLens Lite - src/import/PackageValidator.cpp
// Package manifest validation and artifact path safety.

#include <caselens/Errors.hpp>
#include <caselens/Hash.hpp>
#include <caselens/Normalize.hpp>
#include <caselens/PackageValidator.hpp>
#include <caselens/Paths.hpp>
#include <caselens/Readers.hpp>
#include <caselens/Time.hpp>

#include <fstream>
#include <set>
#include <sstream>

namespace caselens {
namespace {

constexpr std::int64_t kMaxManifestBytes = 52428800;

std::string readManifestBytes(const std::filesystem::path& path) {
    std::error_code ec;
    const auto size = std::filesystem::file_size(path, ec);
    if (ec) {
        throw CaseLensError(ErrorCode::ManifestInvalid, "cannot stat package.json");
    }
    if (size > static_cast<std::uintmax_t>(kMaxManifestBytes)) {
        throw CaseLensError(ErrorCode::FileTooLarge, "package.json exceeds the size limit");
    }
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw CaseLensError(ErrorCode::ManifestInvalid, "cannot read package.json");
    }
    std::ostringstream buffer;
    buffer << input.rdbuf();
    if (!input.good() && !input.eof()) {
        throw CaseLensError(ErrorCode::ManifestInvalid, "cannot read package.json");
    }
    const std::string bytes = buffer.str();
    if (!isValidUtf8(bytes)) {
        throw CaseLensError(ErrorCode::TextInvalidUtf8,
                            "package.json is not valid UTF-8");
    }
    return bytes;
}

std::string requireString(const nlohmann::json& object, const char* key,
                          const std::string& file) {
    const auto it = object.find(key);
    if (it == object.end() || !it->is_string() || it->get<std::string>().empty()) {
        throw CaseLensError(ErrorCode::ManifestInvalid,
                            std::string("manifest field must be a non-empty string: ") + key,
                            file);
    }
    return it->get<std::string>();
}

std::optional<std::string> optionalString(const nlohmann::json& object, const char* key) {
    const auto it = object.find(key);
    if (it == object.end() || it->is_null()) {
        return std::nullopt;
    }
    if (!it->is_string()) {
        throw CaseLensError(ErrorCode::ManifestInvalid,
                            std::string("manifest field must be a string: ") + key);
    }
    return it->get<std::string>();
}

Category parseCategory(const std::string& text, const std::string& file) {
    const auto category = categoryFromString(text);
    if (category.has_value()) {
        return *category;
    }
    if (text == "task" || text == "autorun") {
        throw CaseLensError(ErrorCode::UnsupportedVersion,
                            "artifact category is reserved for a later release: " + text,
                            file);
    }
    throw CaseLensError(ErrorCode::ManifestInvalid,
                        "unknown artifact category: " + text, file);
}

void validateFormat(const std::string& format, const std::string& file) {
    if (format != "csv" && format != "json") {
        throw CaseLensError(ErrorCode::ManifestInvalid,
                            "unsupported artifact format: " + format, file);
    }
}

} // namespace

PackageManifest PackageValidator::validate(const std::filesystem::path& packageDir,
                                           const std::filesystem::path& caseRoot) {
    std::error_code ec;
    const auto packageRoot = std::filesystem::absolute(packageDir, ec).lexically_normal();
    if (ec) {
        throw CaseLensError(ErrorCode::ManifestInvalid, "cannot resolve package folder");
    }
    const auto caseFolder = std::filesystem::absolute(caseRoot, ec).lexically_normal();
    if (ec) {
        throw CaseLensError(ErrorCode::ManifestInvalid, "cannot resolve case folder");
    }

    if (!std::filesystem::is_directory(packageRoot, ec) || ec) {
        throw CaseLensError(ErrorCode::ManifestInvalid, "package folder does not exist");
    }
    if (isReparsePoint(packageRoot)) {
        throw CaseLensError(ErrorCode::PathReparse, "package folder is a reparse point");
    }
    if (isPathInside(packageRoot, caseFolder) || isPathInside(caseFolder, packageRoot)) {
        throw CaseLensError(ErrorCode::PathEscape,
                            "package folder must not overlap the case folder");
    }

    const auto manifestPath = packageRoot / "package.json";
    if (!std::filesystem::is_regular_file(manifestPath, ec) || ec) {
        throw CaseLensError(ErrorCode::ManifestInvalid, "package.json is missing");
    }
    const auto manifestSize = std::filesystem::file_size(manifestPath, ec);
    if (ec) {
        throw CaseLensError(ErrorCode::ManifestInvalid, "cannot stat package.json");
    }
    if (manifestSize > static_cast<std::uintmax_t>(kMaxManifestBytes)) {
        throw CaseLensError(ErrorCode::FileTooLarge, "package.json exceeds the size limit");
    }

    PackageManifest manifest;
    manifest.manifestJson = readManifestBytes(manifestPath);
    manifest.manifestSha256 = Hash::sha256String(manifest.manifestJson);

    nlohmann::json root;
    try {
        root = parseJsonNoDuplicateKeys(manifest.manifestJson);
    } catch (const CaseLensError& error) {
        throw CaseLensError(ErrorCode::ManifestInvalid, error.what());
    } catch (const std::exception& error) {
        throw CaseLensError(ErrorCode::ManifestInvalid,
                            std::string("package.json is not valid JSON: ") + error.what());
    }

    if (!root.is_object()) {
        throw CaseLensError(ErrorCode::ManifestInvalid, "package.json root must be an object");
    }

    static const std::set<std::string> kAllowedKeys = {
        "schema_version", "package_id", "data_classification", "artifacts",
        "default_utc_offset", "captured_at"};
    for (const auto& item : root.items()) {
        if (kAllowedKeys.find(item.key()) == kAllowedKeys.end()) {
            throw CaseLensError(ErrorCode::ManifestInvalid,
                                "unknown manifest field: " + item.key());
        }
    }

    const auto versionIt = root.find("schema_version");
    if (versionIt == root.end() || !versionIt->is_number_integer()) {
        throw CaseLensError(ErrorCode::ManifestInvalid,
                            "manifest schema_version must be an integer");
    }
    manifest.schemaVersion = versionIt->get<int>();
    if (manifest.schemaVersion != 1) {
        throw CaseLensError(ErrorCode::UnsupportedVersion,
                            "unsupported manifest schema_version");
    }

    manifest.packageId = requireString(root, "package_id", "package.json");
    manifest.dataClassification = requireString(root, "data_classification", "package.json");
    if (manifest.dataClassification != "synthetic" &&
        manifest.dataClassification != "authorized") {
        throw CaseLensError(ErrorCode::ManifestInvalid,
                            "data_classification must be synthetic or authorized");
    }

    manifest.defaultUtcOffset = optionalString(root, "default_utc_offset");
    if (manifest.defaultUtcOffset.has_value() &&
        !isValidUtcOffset(*manifest.defaultUtcOffset)) {
        throw CaseLensError(ErrorCode::ManifestInvalid,
                            "default_utc_offset is not a valid offset");
    }
    manifest.capturedAt = optionalString(root, "captured_at");

    const auto artifactsIt = root.find("artifacts");
    if (artifactsIt == root.end() || !artifactsIt->is_array() || artifactsIt->empty()) {
        throw CaseLensError(ErrorCode::ManifestInvalid,
                            "manifest artifacts must be a non-empty array");
    }

    std::set<std::string> seenPaths;
    for (const auto& entry : *artifactsIt) {
        if (!entry.is_object()) {
            throw CaseLensError(ErrorCode::ManifestInvalid,
                                "each artifact must be an object");
        }
        PackageArtifact artifact;
        artifact.relativePath = requireString(entry, "path", "package.json");
        const std::string categoryText = requireString(entry, "category", "package.json");
        artifact.category = parseCategory(categoryText, "package.json");
        artifact.format = requireString(entry, "format", "package.json");
        validateFormat(artifact.format, "package.json");
        artifact.sourceTool = requireString(entry, "source_tool", "package.json");

        if (!isRelativePathSafe(artifact.relativePath)) {
            throw CaseLensError(ErrorCode::PathEscape,
                                "artifact path escapes the package: " + artifact.relativePath,
                                "package.json");
        }
        const std::string dedupeKey = asciiLower(artifact.relativePath);
        if (!seenPaths.insert(dedupeKey).second) {
            throw CaseLensError(ErrorCode::ManifestInvalid,
                                "duplicate artifact path: " + artifact.relativePath,
                                "package.json");
        }

        artifact.absolutePath =
            (packageRoot / utf8ToPath(artifact.relativePath)).lexically_normal();
        if (!isPathInside(packageRoot, artifact.absolutePath)) {
            throw CaseLensError(ErrorCode::PathEscape,
                                "artifact path escapes the package: " + artifact.relativePath,
                                "package.json");
        }
        if (isPathInside(caseFolder, artifact.absolutePath) ||
            isPathInside(artifact.absolutePath, caseFolder)) {
            throw CaseLensError(ErrorCode::PathEscape,
                                "artifact path overlaps the case folder: " +
                                    artifact.relativePath,
                                "package.json");
        }

        if (!std::filesystem::is_regular_file(artifact.absolutePath, ec) || ec) {
            throw CaseLensError(ErrorCode::FileParseFailed,
                                "artifact file is missing or not a regular file: " +
                                    artifact.relativePath,
                                "package.json");
        }
        if (isReparsePoint(artifact.absolutePath)) {
            throw CaseLensError(ErrorCode::PathReparse,
                                "artifact is a reparse point: " + artifact.relativePath,
                                "package.json");
        }

        const auto size = std::filesystem::file_size(artifact.absolutePath, ec);
        if (ec) {
            throw CaseLensError(ErrorCode::FileParseFailed,
                                "cannot stat artifact: " + artifact.relativePath,
                                "package.json");
        }
        artifact.byteSize = static_cast<std::int64_t>(size);
        if (artifact.byteSize > 52428800) {
            throw CaseLensError(ErrorCode::FileTooLarge,
                                "artifact exceeds the per-file size limit: " +
                                    artifact.relativePath,
                                "package.json");
        }
        manifest.totalBytes += artifact.byteSize;
        if (manifest.totalBytes > 209715200) {
            throw CaseLensError(ErrorCode::PackageTooLarge,
                                "package exceeds the total size limit");
        }
        manifest.artifacts.push_back(std::move(artifact));
    }

    return manifest;
}

} // namespace caselens
