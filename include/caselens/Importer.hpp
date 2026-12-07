// CaseLens Lite - include/caselens/Importer.hpp
// Package import: snapshot, provenance, diagnostics and per-file transactions.
//
// Manual references:
//   §11 - Import algorithm and failure recovery
//   §5  - Snapshot layout and evidence identity
//
// One file is the transaction boundary. A valid file commits even with rejected
// rows; a file-level failure rolls back that file only. Duplicate artifacts are
// linked and skipped without reparsing.

#pragma once

#include <caselens/CaseService.hpp>
#include <caselens/Models.hpp>

#include <filesystem>

namespace caselens {

class Importer {
public:
    ImportSummary run(CaseContext& context, const std::filesystem::path& package);
};

} // namespace caselens
