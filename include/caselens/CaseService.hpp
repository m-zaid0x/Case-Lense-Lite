// CaseLens Lite - include/caselens/CaseService.hpp
// Case lifecycle management.
//
// Manual references:
//   §5  - Case folder and evidence identity
//   §11 - Import algorithm and failure recovery
//
// A case owns one SQLite database, an exclusive case.lock handle and the
// evidence/reports/tmp folder layout. The lock is an OS handle, not merely the
// existence of the lock file.

#pragma once

#include <caselens/Database.hpp>
#include <caselens/Models.hpp>

#include <filesystem>
#include <string>

namespace caselens {

struct CaseContext {
    std::filesystem::path root;
    Database* db = nullptr;
    CaseMeta meta;
};

class CaseService {
public:
    CaseService() = default;
    ~CaseService();

    CaseService(const CaseService&) = delete;
    CaseService& operator=(const CaseService&) = delete;

    void createCase(const std::string& outFolder,
                    const std::string& caseId,
                    const std::string& title,
                    const std::string& analyst,
                    const std::string& description);
    void openCase(const std::string& caseFolder);
    void closeCase();

    CaseContext context();
    Database& database() { return db_; }
    const CaseMeta& meta() const { return meta_; }
    const std::filesystem::path& root() const { return root_; }

private:
    void acquireLock();
    void applySchema();
    void loadMeta();
    void markInterruptedRuns();

    std::filesystem::path root_;
    Database db_;
    CaseMeta meta_;
    void* lockHandle_ = nullptr;
};

} // namespace caselens
