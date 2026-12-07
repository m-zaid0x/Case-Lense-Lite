// CaseLens Lite - include/caselens/ReportService.hpp
// Report generation and evidence verification.
//
// Manual references:
//   §16   - Reporting and evidence verification
//   §16.1 - timeline.csv columns and CSV escaping rules
//   §16.2 - findings.json top-level keys
//   §16.3 - report.html sections and CSP
//   §16.4 - evidence_manifest.json
//
// generate() verifies snapshots, writes a temporary sibling directory and
// atomically renames it. An integrity failure still writes a diagnostic report
// with a prominent banner and returns integrityOk=false.
//
// verify() performs the same snapshot and manifest checks without writing.

#pragma once

#include <caselens/CaseService.hpp>
#include <caselens/Models.hpp>

#include <filesystem>

namespace caselens {

class ReportService {
public:
    ExportSummary generate(CaseContext& context, Id analysisId,
                           const std::filesystem::path& outputDirectory);
    IntegrityReport verify(CaseContext& context);
};

} // namespace caselens
