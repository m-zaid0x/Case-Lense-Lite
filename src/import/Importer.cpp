// CaseLens Lite - src/import/Importer.cpp
// Package import: snapshot, provenance, diagnostics and per-file transactions.

#include <caselens/Adapters.hpp>
#include <caselens/Errors.hpp>
#include <caselens/Hash.hpp>
#include <caselens/Importer.hpp>
#include <caselens/Normalize.hpp>
#include <caselens/PackageValidator.hpp>
#include <caselens/Paths.hpp>
#include <caselens/Readers.hpp>
#include <caselens/Repositories.hpp>
#include <caselens/Time.hpp>

#include <algorithm>
#include <fstream>
#include <string>
#include <system_error>
#include <vector>

#include <windows.h>

namespace caselens {
namespace {

constexpr std::int64_t kMaxFileBytes = 52428800;
constexpr std::int64_t kMaxRecordBytes = 262144;
constexpr std::int64_t kMaxRecords = 100000;
constexpr int kMaxDiagnostics = 1000;

std::vector<std::string> requiredHeaders(Category category) {
    switch (category) {
    case Category::Process:
        return {"timestamp", "host", "process_id", "image"};
    case Category::Network:
        return {"timestamp", "host", "destination_ip", "destination_port"};
    case Category::Logon:
        return {"timestamp", "host", "user", "outcome"};
    }
    return {};
}

std::string sourceFilename(const std::string& relativePath) {
    const std::filesystem::path path = utf8ToPath(relativePath);
    const std::string extension = pathToUtf8(path.extension());
    if (extension.size() >= 2 && extension.size() <= 16 && extension.front() == '.') {
        bool safe = true;
        for (std::size_t i = 1; i < extension.size(); ++i) {
            const char ch = extension[i];
            if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                  (ch >= '0' && ch <= '9'))) {
                safe = false;
                break;
            }
        }
        if (safe) {
            return "source" + asciiLower(extension);
        }
    }
    return "source";
}

std::string readStableFile(const std::filesystem::path& path, std::int64_t maxBytes) {
    HANDLE handle = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        throw CaseLensError(ErrorCode::FileParseFailed,
                            "cannot open artifact for a stable read");
    }

    LARGE_INTEGER size{};
    if (!GetFileSizeEx(handle, &size)) {
        CloseHandle(handle);
        throw CaseLensError(ErrorCode::FileParseFailed, "cannot stat artifact");
    }
    if (size.QuadPart > maxBytes) {
        CloseHandle(handle);
        throw CaseLensError(ErrorCode::FileTooLarge, "artifact exceeds the size limit");
    }

    std::string data(static_cast<std::size_t>(size.QuadPart), '\0');
    std::size_t offset = 0;
    while (offset < data.size()) {
        const DWORD chunk = static_cast<DWORD>(
            std::min<std::size_t>(1u << 20, data.size() - offset));
        DWORD read = 0;
        if (!ReadFile(handle, data.data() + offset, chunk, &read, nullptr)) {
            CloseHandle(handle);
            throw CaseLensError(ErrorCode::FileParseFailed, "artifact read failed");
        }
        if (read == 0) {
            break;
        }
        offset += read;
    }
    CloseHandle(handle);
    if (offset != data.size()) {
        throw CaseLensError(ErrorCode::FileParseFailed, "artifact read was incomplete");
    }
    return data;
}

void writeBytes(const std::filesystem::path& path, const std::string& bytes) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) {
        throw CaseLensError(ErrorCode::OutputFailed, "cannot create snapshot file");
    }
    output.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    output.flush();
    if (!output) {
        throw CaseLensError(ErrorCode::OutputFailed, "cannot write snapshot file");
    }
    output.close();
    if (!output) {
        throw CaseLensError(ErrorCode::OutputFailed, "cannot close snapshot file");
    }
}

void removeIfExists(const std::filesystem::path& path) noexcept {
    std::error_code ec;
    std::filesystem::remove(path, ec);
}

void removeSnapshot(const std::filesystem::path& file,
                    const std::filesystem::path& directory) noexcept {
    std::error_code ec;
    std::filesystem::remove(file, ec);
    std::filesystem::remove(directory, ec);
}

void writeManifestSnapshot(const std::filesystem::path& caseRoot,
                           const std::string& sha256,
                           const std::string& manifestJson) {
    const std::filesystem::path directory =
        caseRoot / "evidence" / "manifests";
    std::error_code ec;
    std::filesystem::create_directories(directory, ec);
    if (ec) {
        throw CaseLensError(ErrorCode::OutputFailed,
                            "cannot create manifest snapshot folder");
    }

    const std::filesystem::path target = directory / utf8ToPath(sha256 + ".json");
    const std::filesystem::path temp =
        caseRoot / "tmp" /
        utf8ToPath("manifest-" + std::to_string(GetCurrentProcessId()) + "-" +
                   sha256 + ".part");
    writeBytes(temp, manifestJson);

    if (std::filesystem::exists(target, ec)) {
        bool same = false;
        try {
            same = Hash::sha256File(target) == sha256;
        } catch (...) {
        }
        if (same) {
            removeIfExists(temp);
            return;
        }
        std::filesystem::remove(target, ec);
    }
    std::filesystem::rename(temp, target, ec);
    if (ec) {
        removeIfExists(temp);
        throw CaseLensError(ErrorCode::OutputFailed,
                            "cannot finalize manifest snapshot");
    }
}

} // namespace

ImportSummary Importer::run(CaseContext& context, const std::filesystem::path& package) {
    Database& db = *context.db;
    const PackageManifest manifest = PackageValidator::validate(package, context.root);
    writeManifestSnapshot(context.root, manifest.manifestSha256, manifest.manifestJson);

    Id importId = 0;
    {
        Transaction transaction(db);
        importId = repo::beginImportRun(db, nowUtc(), manifest.manifestJson,
                                       manifest.manifestSha256);
        transaction.commit();
    }

    ImportSummary summary;
    int persistedDiagnostics = 0;
    int omittedDiagnostics = 0;

    auto persistDiagnostic = [&](std::optional<Id> artifactId,
                                 std::optional<std::int64_t> recordIndex,
                                 const std::string& file, const std::string& level,
                                 const std::string& code, const std::string& message) {
        if (persistedDiagnostics < kMaxDiagnostics) {
            repo::insertDiagnostic(db, importId, artifactId, recordIndex, file, level,
                                   code, message);
            ++persistedDiagnostics;
        } else {
            ++omittedDiagnostics;
        }
    };

    try {
        for (std::size_t index = 0; index < manifest.artifacts.size(); ++index) {
            const PackageArtifact& artifact = manifest.artifacts[index];
            const std::string displayName = artifact.relativePath;

            std::string bytes;
            try {
                bytes = readStableFile(artifact.absolutePath, kMaxFileBytes);
            } catch (const CaseLensError& error) {
                persistDiagnostic(std::nullopt, std::nullopt, displayName, "error",
                                  toString(error.code()), error.what());
                ++summary.failedFiles;
                continue;
            }

            const std::string sha256 = Hash::sha256Bytes(bytes.data(), bytes.size());
            const std::string categoryText = toString(artifact.category);

            if (const auto existing =
                    repo::findArtifact(db, sha256, categoryText, artifact.format);
                existing.has_value()) {
                Transaction transaction(db);
                repo::linkImportArtifact(db, importId, existing->id, "duplicate");
                transaction.commit();
                ++summary.skippedFiles;
                continue;
            }

            const std::filesystem::path tmpDirectory = context.root / "tmp";
            const std::filesystem::path tempPath =
                tmpDirectory / utf8ToPath("snapshot-" +
                                          std::to_string(GetCurrentProcessId()) + "-" +
                                          std::to_string(index) + ".part");

            try {
                writeBytes(tempPath, bytes);
                if (Hash::sha256File(tempPath) != sha256) {
                    throw CaseLensError(ErrorCode::SnapshotChanged,
                                        "snapshot hash mismatch after copy");
                }
            } catch (const CaseLensError& error) {
                removeIfExists(tempPath);
                persistDiagnostic(std::nullopt, std::nullopt, displayName, "error",
                                  toString(error.code()), error.what());
                ++summary.failedFiles;
                continue;
            }

            std::vector<RawRecord> rawRecords;
            std::vector<Diagnostic> readerDiagnostics;
            std::optional<Diagnostic> fileError;

            if (artifact.format == "csv") {
                CsvReadResult read =
                    readCsv(tempPath, displayName, requiredHeaders(artifact.category),
                            kMaxRecordBytes, kMaxRecords);
                rawRecords = std::move(read.records);
                readerDiagnostics = std::move(read.recordDiagnostics);
                fileError = std::move(read.fileError);
            } else {
                JsonReadResult read = readJson(tempPath, displayName, kMaxRecordBytes,
                                               kMaxRecords);
                rawRecords = std::move(read.records);
                readerDiagnostics = std::move(read.recordDiagnostics);
                fileError = std::move(read.fileError);
            }

            if (fileError.has_value()) {
                removeIfExists(tempPath);
                persistDiagnostic(std::nullopt, fileError->recordIndex, displayName,
                                  "error", fileError->code, fileError->message);
                ++summary.failedFiles;
                continue;
            }

            const std::string filename = sourceFilename(artifact.relativePath);
            const std::filesystem::path finalDirectory =
                context.root / "evidence" / utf8ToPath(sha256);
            const std::filesystem::path finalPath = finalDirectory / utf8ToPath(filename);

            std::error_code ec;
            std::filesystem::create_directories(finalDirectory, ec);
            if (ec) {
                removeIfExists(tempPath);
                throw CaseLensError(ErrorCode::OutputFailed,
                                    "cannot create evidence snapshot folder");
            }
            bool createdSnapshot = false;
            if (std::filesystem::exists(finalPath, ec)) {
                std::string existingHash;
                try {
                    existingHash = Hash::sha256File(finalPath);
                } catch (...) {
                }
                if (existingHash == sha256) {
                    removeIfExists(tempPath);
                } else {
                    std::filesystem::remove(finalPath, ec);
                    std::filesystem::rename(tempPath, finalPath, ec);
                    createdSnapshot = !ec;
                }
            } else {
                std::filesystem::rename(tempPath, finalPath, ec);
                createdSnapshot = !ec;
            }
            if (ec) {
                removeIfExists(tempPath);
                throw CaseLensError(ErrorCode::OutputFailed,
                                    "cannot finalize evidence snapshot");
            }

            const std::string snapshotRelpath =
                "evidence/" + sha256 + "/" + filename;

            int fileAccepted = 0;
            int fileRejected = 0;
            bool committed = false;
            try {
                Transaction transaction(db);

                ArtifactRow row;
                row.category = categoryText;
                row.format = artifact.format;
                row.originalPath = artifact.relativePath;
                row.snapshotRelpath = snapshotRelpath;
                row.sha256 = sha256;
                row.byteSize = static_cast<std::int64_t>(bytes.size());
                row.importedUtc = nowUtc();
                row.sourceTool = artifact.sourceTool;
                const Id artifactId = repo::insertArtifact(db, row);
                repo::linkImportArtifact(db, importId, artifactId, "imported");

                ImportContext importContext;
                importContext.artifactId = artifactId;
                importContext.artifactSha256 = sha256;
                importContext.category = artifact.category;
                importContext.format = artifact.format;
                importContext.file = displayName;
                importContext.defaultUtcOffset = manifest.defaultUtcOffset;

                for (const Diagnostic& diagnostic : readerDiagnostics) {
                    persistDiagnostic(artifactId, diagnostic.recordIndex,
                                      diagnostic.file.empty() ? displayName
                                                              : diagnostic.file,
                                      "error", diagnostic.code, diagnostic.message);
                    ++fileRejected;
                }

                for (const RawRecord& raw : rawRecords) {
                    NormalizedResult normalized = normalizeRecord(raw, importContext);
                    if (normalized.event.has_value()) {
                        const Id recordId =
                            repo::insertRecord(db, artifactId, raw.index, raw.fields.dump());
                        Event event = *normalized.event;
                        event.source.recordId = recordId;
                        repo::insertEvent(db, recordId, event);
                        ++fileAccepted;
                    } else {
                        for (const Diagnostic& diagnostic : normalized.diagnostics) {
                            persistDiagnostic(artifactId, diagnostic.recordIndex,
                                              diagnostic.file.empty() ? displayName
                                                                      : diagnostic.file,
                                              "error", diagnostic.code,
                                              diagnostic.message);
                        }
                        ++fileRejected;
                    }
                }

                transaction.commit();
                committed = true;

                if (fileAccepted == 0) {
                    persistDiagnostic(
                        artifactId, std::nullopt, displayName, "warning",
                        "NO_VALID_RECORDS",
                        "file was committed with no valid records");
                }
            } catch (...) {
                if (!committed && createdSnapshot) {
                    removeSnapshot(finalPath, finalDirectory);
                }
                throw;
            }

            ++summary.importedFiles;
            summary.acceptedRecords += fileAccepted;
            summary.rejectedRecords += fileRejected;
        }
    } catch (...) {
        try {
            repo::updateImportRunCounts(db, importId, summary.acceptedRecords,
                                        summary.rejectedRecords, summary.skippedFiles);
            repo::finishImportRun(db, importId, "failed", nowUtc());
        } catch (...) {
        }
        throw;
    }

    if (omittedDiagnostics > 0) {
        try {
            repo::insertDiagnostic(db, importId, std::nullopt, std::nullopt, "import",
                                   "warning", "DIAGNOSTICS_OMITTED",
                                   std::to_string(omittedDiagnostics) +
                                       " diagnostics omitted");
        } catch (...) {
        }
    }

    summary.events = summary.acceptedRecords;
    summary.omittedDiagnostics = omittedDiagnostics;

    if (summary.failedFiles == 0 && summary.rejectedRecords == 0) {
        summary.status = "complete";
    } else if (summary.importedFiles + summary.skippedFiles > 0) {
        summary.status = "partial";
    } else {
        summary.status = "failed";
    }

    repo::updateImportRunCounts(db, importId, summary.acceptedRecords,
                                summary.rejectedRecords, summary.skippedFiles);
    repo::finishImportRun(db, importId, summary.status, nowUtc());
    return summary;
}

} // namespace caselens
