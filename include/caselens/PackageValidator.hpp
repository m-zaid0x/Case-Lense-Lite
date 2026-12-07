// CaseLens Lite - include/caselens/PackageValidator.hpp
// Package manifest validation and artifact path safety.
//
// Manual references:
//   §5  - Case folder layout and path containment
//   §6  - Package manifest and declared artifact identity
//   §17 - Security limits
//
// Validation is all-or-nothing: any manifest error prevents the import
// transaction from starting. Artifact paths must stay inside the package, the
// package must not overlap the case folder, and reparse points are rejected.

#pragma once

#include <caselens/Models.hpp>

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace caselens {

struct PackageArtifact {
    std::string relativePath;
    Category category = Category::Process;
    std::string format;
    std::string sourceTool;
    std::filesystem::path absolutePath;
    std::int64_t byteSize = 0;
};

struct PackageManifest {
    int schemaVersion = 1;
    std::string packageId;
    std::string dataClassification;
    std::optional<std::string> defaultUtcOffset;
    std::optional<std::string> capturedAt;
    std::vector<PackageArtifact> artifacts;
    std::string manifestJson;
    std::string manifestSha256;
    std::int64_t totalBytes = 0;
};

class PackageValidator {
public:
    static PackageManifest validate(const std::filesystem::path& packageDir,
                                    const std::filesystem::path& caseRoot);
};

} // namespace caselens
