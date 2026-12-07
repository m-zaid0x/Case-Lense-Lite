// CaseLens Lite - src/report/ReportService.cpp
// Report generation and evidence verification.

#include <caselens/Errors.hpp>
#include <caselens/Escaping.hpp>
#include <caselens/Hash.hpp>
#include <caselens/Paths.hpp>
#include <caselens/ReportService.hpp>
#include <caselens/Repositories.hpp>
#include <caselens/Time.hpp>

#include <algorithm>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <system_error>
#include <vector>

#include <windows.h>

namespace caselens {
namespace {

std::string compactUtc(std::string text) {
    std::string output;
    output.reserve(text.size());
    for (const char ch : text) {
        if (ch != '-' && ch != ':' && ch != '.') {
            output.push_back(ch);
        }
    }
    return output;
}

std::string relativeToCase(const std::filesystem::path& root,
                           const std::filesystem::path& target) {
    std::error_code ec;
    const auto relative = std::filesystem::relative(target, root, ec);
    std::string text = ec ? pathToUtf8(target) : pathToUtf8(relative);
    std::replace(text.begin(), text.end(), '\\', '/');
    return text;
}

void writeText(const std::filesystem::path& path, const std::string& text) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) {
        throw CaseLensError(ErrorCode::OutputFailed, "cannot create report file");
    }
    output.write(text.data(), static_cast<std::streamsize>(text.size()));
    output.flush();
    if (!output) {
        throw CaseLensError(ErrorCode::OutputFailed, "cannot write report file");
    }
}

std::string optionalText(const std::optional<std::string>& value) {
    return value.value_or("");
}

std::string manifestClassification(const std::string& manifestJson) {
    try {
        const nlohmann::json manifest = nlohmann::json::parse(manifestJson);
        if (manifest.contains("data_classification") &&
            manifest["data_classification"].is_string()) {
            return manifest["data_classification"].get<std::string>();
        }
    } catch (...) {
    }
    return "unknown";
}

nlohmann::json diagnosticJson(const Diagnostic& diagnostic) {
    nlohmann::json item;
    item["code"] = diagnostic.code;
    item["message"] = diagnostic.message;
    item["file"] = diagnostic.file;
    item["record_index"] = diagnostic.recordIndex.has_value()
                               ? nlohmann::json(*diagnostic.recordIndex)
                               : nlohmann::json(nullptr);
    return item;
}

nlohmann::json importRunJson(const ImportRunRow& run,
                             const std::string& classification,
                             const std::vector<Diagnostic>& diagnostics) {
    nlohmann::json item;
    item["import_id"] = run.id;
    item["status"] = run.status;
    item["started_utc"] = run.startedUtc;
    item["finished_utc"] = run.finishedUtc.has_value()
                               ? nlohmann::json(*run.finishedUtc)
                               : nlohmann::json(nullptr);
    item["accepted_count"] = run.acceptedCount;
    item["rejected_count"] = run.rejectedCount;
    item["skipped_files"] = run.skippedFiles;
    item["manifest_sha256"] = run.manifestSha256;
    item["data_classification"] = classification;
    item["diagnostics"] = nlohmann::json::array();
    for (const Diagnostic& diagnostic : diagnostics) {
        item["diagnostics"].push_back(diagnosticJson(diagnostic));
    }
    return item;
}

std::string countBySeverity(const std::vector<FindingSummary>& findings,
                            Severity severity) {
    int count = 0;
    for (const FindingSummary& finding : findings) {
        if (finding.severity == severity) {
            ++count;
        }
    }
    return std::to_string(count);
}

std::string countByReview(const std::vector<FindingSummary>& findings,
                          ReviewStatus status) {
    int count = 0;
    for (const FindingSummary& finding : findings) {
        if (finding.reviewStatus == status) {
            ++count;
        }
    }
    return std::to_string(count);
}

const IntegrityCheck* findCheck(const IntegrityReport& integrity, Id artifactId) {
    for (const IntegrityCheck& check : integrity.artifacts) {
        if (check.kind == "artifact" && check.artifactId == artifactId) {
            return &check;
        }
    }
    return nullptr;
}

} // namespace

IntegrityReport ReportService::verify(CaseContext& context) {
    Database& db = *context.db;
    IntegrityReport report;
    report.ok = true;

    const std::vector<ArtifactRow> artifacts = repo::listArtifacts(db);
    for (const ArtifactRow& artifact : artifacts) {
        IntegrityCheck check;
        check.kind = "artifact";
        check.artifactId = artifact.id;
        check.sha256 = artifact.sha256;
        check.snapshotRelpath = artifact.snapshotRelpath;

        const std::filesystem::path path =
            context.root / utf8ToPath(artifact.snapshotRelpath);
        std::error_code ec;
        if (!std::filesystem::is_regular_file(path, ec) || ec) {
            check.ok = false;
            check.detail = "snapshot missing";
        } else {
            const auto size = std::filesystem::file_size(path, ec);
            if (ec || static_cast<std::int64_t>(size) != artifact.byteSize) {
                check.ok = false;
                check.detail = "snapshot size mismatch";
            } else {
                try {
                    check.ok = Hash::sha256File(path) == artifact.sha256;
                    check.detail = check.ok ? "ok" : "snapshot hash mismatch";
                } catch (const CaseLensError& error) {
                    check.ok = false;
                    check.detail = error.what();
                }
            }
        }
        if (!check.ok) {
            report.ok = false;
        }
        report.artifacts.push_back(std::move(check));
    }

    const std::vector<ManifestRef> manifests = repo::listManifestRefs(db);
    for (const ManifestRef& manifest : manifests) {
        IntegrityCheck check;
        check.kind = "manifest";
        check.artifactId = manifest.importId;
        check.sha256 = manifest.sha256;
        check.snapshotRelpath = "evidence/manifests/" + manifest.sha256 + ".json";

        const std::filesystem::path path =
            context.root / utf8ToPath(check.snapshotRelpath);
        std::error_code ec;
        if (!std::filesystem::is_regular_file(path, ec) || ec) {
            check.ok = false;
            check.detail = "manifest snapshot missing";
        } else {
            try {
                check.ok = Hash::sha256File(path) == manifest.sha256;
                check.detail = check.ok ? "ok" : "manifest hash mismatch";
            } catch (const CaseLensError& error) {
                check.ok = false;
                check.detail = error.what();
            }
        }
        if (!check.ok) {
            report.ok = false;
        }
        report.artifacts.push_back(std::move(check));
    }

    return report;
}

ExportSummary ReportService::generate(CaseContext& context, Id analysisId,
                                      const std::filesystem::path& outputDirectory) {
    Database& db = *context.db;
    const AnalysisRunRow analysis = repo::getAnalysisRun(db, analysisId);
    if (analysis.state != "complete") {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "report requires a completed analysis run");
    }

    const IntegrityReport integrity = verify(context);
    const std::string generatedUtc = nowUtc();

    const CaseMeta& meta = context.meta;
    const std::vector<ArtifactRow> artifacts = repo::listArtifacts(db);
    const std::vector<Event> events = repo::loadEvents(db);
    const std::vector<FindingSummary> findings =
        repo::listFindings(db, analysisId, std::nullopt);

    struct ImportHistoryEntry {
        ImportRunRow run;
        std::string classification;
        std::vector<Diagnostic> diagnostics;
    };

    std::vector<ImportHistoryEntry> importHistory;
    for (const ImportRunRow& run : repo::listImportRuns(db)) {
        ImportHistoryEntry entry;
        entry.run = run;
        entry.classification = manifestClassification(run.manifestJson);
        entry.diagnostics = repo::listDiagnostics(db, run.id);
        importHistory.push_back(std::move(entry));
    }

    const ImportHistoryEntry* latestAttempt = nullptr;
    const ImportHistoryEntry* latestCompleted = nullptr;
    const ImportHistoryEntry* latestPartial = nullptr;
    const ImportHistoryEntry* latestFailed = nullptr;
    for (const ImportHistoryEntry& entry : importHistory) {
        if (entry.run.status == "complete") {
            latestCompleted = &entry;
        } else if (entry.run.status == "partial") {
            latestPartial = &entry;
        } else if (entry.run.status == "failed" ||
                   entry.run.status == "interrupted") {
            latestFailed = &entry;
        }
    }
    if (!importHistory.empty()) {
        latestAttempt = &importHistory.back();
    }

    std::string classification = "unknown";
    if (latestCompleted != nullptr) {
        classification = latestCompleted->classification;
    } else if (latestAttempt != nullptr) {
        classification = latestAttempt->classification;
    }

    std::map<Id, std::string> shaByArtifact;
    std::map<Id, const ArtifactRow*> artifactById;
    for (const ArtifactRow& artifact : artifacts) {
        shaByArtifact[artifact.id] = artifact.sha256;
        artifactById[artifact.id] = &artifact;
    }

    nlohmann::json analysisJson;
    analysisJson["analysis_id"] = analysis.id;
    analysisJson["started_utc"] = analysis.startedUtc;
    analysisJson["finished_utc"] = analysis.finishedUtc.has_value()
                                       ? nlohmann::json(*analysis.finishedUtc)
                                       : nlohmann::json(nullptr);
    analysisJson["rules_sha256"] = analysis.rulesSha256;
    analysisJson["iocs_sha256"] = analysis.iocsSha256;
    analysisJson["corpus_sha256"] = analysis.corpusSha256;
    analysisJson["engine_version"] = analysis.engineVersion;
    analysisJson["event_count"] = analysis.eventCount;
    analysisJson["observation_count"] = analysis.observationCount;

    nlohmann::json integrityJson;
    integrityJson["ok"] = integrity.ok;
    integrityJson["checks"] = nlohmann::json::array();
    for (const IntegrityCheck& check : integrity.artifacts) {
        nlohmann::json item;
        item["kind"] = check.kind;
        item["artifact_id"] = check.artifactId;
        item["sha256"] = check.sha256;
        item["snapshot_relpath"] = check.snapshotRelpath;
        item["ok"] = check.ok;
        item["detail"] = check.detail;
        integrityJson["checks"].push_back(std::move(item));
    }

    nlohmann::json coverage;
    coverage["data_classification"] = classification;
    coverage["history"] = nlohmann::json::array();
    for (const ImportHistoryEntry& entry : importHistory) {
        coverage["history"].push_back(
            importRunJson(entry.run, entry.classification, entry.diagnostics));
    }
    auto latestCoverage = [](const ImportHistoryEntry* entry) -> nlohmann::json {
        if (entry == nullptr) {
            return nullptr;
        }
        return importRunJson(entry->run, entry->classification, entry->diagnostics);
    };
    coverage["latest_attempt"] = latestCoverage(latestAttempt);
    coverage["latest_completed"] = latestCoverage(latestCompleted);
    coverage["latest_partial"] = latestCoverage(latestPartial);
    coverage["latest_failed"] = latestCoverage(latestFailed);

    if (latestAttempt != nullptr) {
        coverage["import_id"] = latestAttempt->run.id;
        coverage["status"] = latestAttempt->run.status;
        coverage["started_utc"] = latestAttempt->run.startedUtc;
        coverage["finished_utc"] = latestAttempt->run.finishedUtc.has_value()
                                       ? nlohmann::json(*latestAttempt->run.finishedUtc)
                                       : nlohmann::json(nullptr);
        coverage["accepted_count"] = latestAttempt->run.acceptedCount;
        coverage["rejected_count"] = latestAttempt->run.rejectedCount;
        coverage["skipped_files"] = latestAttempt->run.skippedFiles;
        coverage["manifest_sha256"] = latestAttempt->run.manifestSha256;
        coverage["diagnostics"] = latestCoverage(latestAttempt)["diagnostics"];
    } else {
        coverage["status"] = "none";
    }

    nlohmann::json findingsJson = nlohmann::json::array();
    for (const FindingSummary& finding : findings) {
        nlohmann::json item;
        item["finding_id"] = finding.findingId;
        item["finding_key"] = finding.findingKey;
        item["rule_id"] = finding.ruleId;
        item["rule_version"] = finding.ruleVersion;
        item["severity"] = toString(finding.severity);
        item["association"] = toString(finding.association);
        item["title"] = finding.title;
        item["explanation"] = finding.explanation;
        item["subject_record_id"] = finding.subjectRecordId.has_value()
                                        ? nlohmann::json(*finding.subjectRecordId)
                                        : nlohmann::json(nullptr);
        item["review_status"] = toString(finding.reviewStatus);
        item["details"] = finding.details;
        item["evidence"] = nlohmann::json::array();
        for (const EvidenceRef& evidence : finding.evidence) {
            nlohmann::json ref;
            ref["record_id"] = evidence.recordId;
            ref["artifact_sha256"] = evidence.artifactSha256;
            ref["category"] = evidence.category;
            ref["record_index"] = evidence.recordIndex;
            ref["role"] = evidence.role;
            item["evidence"].push_back(std::move(ref));
        }
        item["review_history"] = nlohmann::json::array();
        for (const ReviewEntry& review : repo::getReviewHistory(db, finding.findingId)) {
            nlohmann::json entry;
            entry["review_id"] = review.reviewId;
            entry["changed_utc"] = review.changedUtc;
            entry["actor"] = review.actor;
            entry["old_status"] = review.oldStatus;
            entry["new_status"] = review.newStatus;
            entry["note"] = review.note;
            item["review_history"].push_back(std::move(entry));
        }
        findingsJson.push_back(std::move(item));
    }

    nlohmann::json caseJson;
    caseJson["case_id"] = meta.caseId;
    caseJson["title"] = meta.title;
    caseJson["analyst"] = meta.analyst;
    caseJson["description"] = meta.description;
    caseJson["created_utc"] = meta.createdUtc;
    caseJson["app_version"] = meta.appVersion;
    caseJson["schema_version"] = meta.schemaVersion;

    nlohmann::json limitations = nlohmann::json::array();
    limitations.push_back("CaseLens Lite performs offline triage of analyst-prepared CSV/JSON evidence only.");
    limitations.push_back("Correlation uses conservative GUID/PID heuristics; PID fallback is not proof of process lifetime.");
    limitations.push_back("Findings are indicators for analyst review, not confirmed attacks.");
    limitations.push_back("No live collection, EVTX parsing, memory scanning or malware execution is performed.");
    limitations.push_back("Review history is local and can be edited by anyone with database access.");
    limitations.push_back("Evidence exports are untrusted; treat exported files as potentially unsafe.");
    limitations.push_back("Task and Autorun analysis are Phase 2 and are not implemented in this release.");

    nlohmann::json root;
    root["schema_version"] = 1;
    root["case"] = caseJson;
    root["generated_utc"] = generatedUtc;
    root["analysis"] = analysisJson;
    root["integrity"] = integrityJson;
    root["import_coverage"] = coverage;
    root["findings"] = findingsJson;
    root["limitations"] = limitations;

    std::ostringstream csv;
    auto csvRow = [&](const std::vector<std::string>& cells) {
        for (std::size_t i = 0; i < cells.size(); ++i) {
            if (i > 0) {
                csv << ',';
            }
            csv << escapeCsvField(cells[i]);
        }
        csv << "\r\n";
    };
    csvRow({"event_id", "timestamp_utc", "timestamp_original", "timestamp_assumption",
            "category", "host", "user", "process_guid", "process_id", "image",
            "parent_image", "command_line", "destination_ip", "destination_port",
            "source_ip", "outcome", "artifact_sha256", "record_index"});
    for (const Event& event : events) {
        const auto shaIt = shaByArtifact.find(event.source.artifactId);
        csvRow({std::to_string(event.id),
                formatUtc(event.time.utcUs),
                event.time.original,
                optionalText(event.time.assumedOffset),
                toString(event.category),
                event.host,
                optionalText(event.user),
                optionalText(event.processGuid),
                event.pid.has_value() ? std::to_string(*event.pid) : std::string(),
                optionalText(event.image),
                optionalText(event.parentImage),
                optionalText(event.commandLine),
                optionalText(event.destinationIp),
                event.destinationPort.has_value()
                    ? std::to_string(*event.destinationPort)
                    : std::string(),
                optionalText(event.sourceIp),
                optionalText(event.outcome),
                shaIt == shaByArtifact.end() ? std::string() : shaIt->second,
                std::to_string(event.source.recordIndex)});
    }

    auto h = [](const std::string& value) {
        return escapeHtml(sanitizeDisplay(value));
    };
    auto hv = [&](const std::optional<std::string>& value) {
        return value.has_value() ? h(*value) : std::string();
    };

    std::ostringstream html;
    html << "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
         << "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; "
            "style-src 'unsafe-inline'; img-src 'none'; script-src 'none'; "
            "base-uri 'none'; form-action 'none'\">\n"
         << "<title>CaseLens Lite Report</title>\n<style>\n"
         << "body{font-family:Segoe UI,Arial,sans-serif;margin:2rem;color:#1b1b1b;}"
         << "h1,h2,h3{color:#123c69;}table{border-collapse:collapse;width:100%;margin:1rem 0;}"
         << "th,td{border:1px solid #b8b8b8;padding:.35rem .5rem;text-align:left;"
            "vertical-align:top;}th{background:#eef2f7;}"
         << "pre{white-space:pre-wrap;background:#f6f6f6;padding:.75rem;border:1px solid #ddd;}"
         << ".integrity-ok{background:#e6f4ea;border:1px solid #2e7d32;padding:.75rem;"
            "font-weight:bold;color:#1b5e20;}"
         << ".integrity-fail{background:#fdecea;border:2px solid #b71c1c;padding:.75rem;"
            "font-weight:bold;color:#8e0000;}"
         << ".muted{color:#555;}"
         << "</style>\n</head>\n<body>\n";

    html << "<h1>CaseLens Lite Investigation Report</h1>\n";
    if (integrity.ok) {
        html << "<div class=\"integrity-ok\">Integrity verified: all referenced "
                "snapshots and manifest snapshots match their stored hashes.</div>\n";
    } else {
        html << "<div class=\"integrity-fail\">INTEGRITY FAILURE: one or more evidence "
                "snapshots or manifest snapshots are missing or changed. Do not treat "
                "this report as a clean investigation report.</div>\n";
        html << "<ul>\n";
        for (const IntegrityCheck& check : integrity.artifacts) {
            if (!check.ok) {
                html << "<li>" << h(check.kind) << " " << check.artifactId << " ("
                     << h(check.snapshotRelpath) << "): " << h(check.detail) << "</li>\n";
            }
        }
        html << "</ul>\n";
    }

    html << "<h2>Case metadata</h2>\n<table>\n"
         << "<tr><th>Case ID</th><td>" << h(meta.caseId) << "</td></tr>\n"
         << "<tr><th>Title</th><td>" << h(meta.title) << "</td></tr>\n"
         << "<tr><th>Analyst</th><td>" << h(meta.analyst) << "</td></tr>\n"
         << "<tr><th>Description</th><td>" << h(meta.description) << "</td></tr>\n"
         << "<tr><th>Created (UTC)</th><td>" << h(meta.createdUtc) << "</td></tr>\n"
         << "<tr><th>Data classification</th><td>" << h(classification) << "</td></tr>\n"
         << "<tr><th>Application version</th><td>" << h(meta.appVersion) << "</td></tr>\n"
         << "<tr><th>Schema version</th><td>" << meta.schemaVersion << "</td></tr>\n"
         << "</table>\n";

    html << "<h2>Scope and data coverage</h2>\n";
    if (importHistory.empty()) {
        html << "<p>No import run is recorded in this case.</p>\n";
    } else {
        html << "<p>Data classification: <strong>" << h(classification)
             << "</strong>. This section retains every import attempt, including "
                "failed and interrupted attempts, so a later unsuccessful import "
                "does not hide earlier evidence.</p>\n";

        auto appendRunSummary = [&](const std::string& label,
                                    const ImportHistoryEntry* entry) {
            html << "<tr><th>" << h(label) << "</th><td>";
            if (entry == nullptr) {
                html << "none";
            } else {
                html << "Import #" << entry->run.id << " - <strong>"
                     << h(entry->run.status) << "</strong>; accepted "
                     << entry->run.acceptedCount << ", rejected "
                     << entry->run.rejectedCount << ", skipped duplicate files "
                     << entry->run.skippedFiles << "; started "
                     << h(entry->run.startedUtc) << "; finished "
                     << h(optionalText(entry->run.finishedUtc)) << "; classification "
                     << h(entry->classification);
            }
            html << "</td></tr>\n";
        };

        html << "<h3>Import status summary</h3>\n<table>\n";
        appendRunSummary("Latest import attempt", latestAttempt);
        appendRunSummary("Latest completed import", latestCompleted);
        appendRunSummary("Latest partial import", latestPartial);
        appendRunSummary("Latest failed/interrupted import", latestFailed);
        html << "</table>\n";

        html << "<h3>Import history</h3>\n"
             << "<table>\n<tr><th>Import</th><th>Started (UTC)</th>"
                "<th>Finished (UTC)</th><th>Status</th><th>Accepted</th>"
                "<th>Rejected</th><th>Skipped duplicates</th>"
                "<th>Classification</th><th>Manifest SHA-256</th></tr>\n";
        for (const ImportHistoryEntry& entry : importHistory) {
            html << "<tr><td>" << entry.run.id << "</td><td>"
                 << h(entry.run.startedUtc) << "</td><td>"
                 << h(optionalText(entry.run.finishedUtc)) << "</td><td>"
                 << h(entry.run.status) << "</td><td>" << entry.run.acceptedCount
                 << "</td><td>" << entry.run.rejectedCount << "</td><td>"
                 << entry.run.skippedFiles << "</td><td>"
                 << h(entry.classification) << "</td><td>"
                 << h(entry.run.manifestSha256) << "</td></tr>\n";
        }
        html << "</table>\n";
    }

    int processCount = 0;
    int networkCount = 0;
    int logonCount = 0;
    int assumedCount = 0;
    for (const Event& event : events) {
        if (event.category == Category::Process) {
            ++processCount;
        } else if (event.category == Category::Network) {
            ++networkCount;
        } else {
            ++logonCount;
        }
        if (event.time.assumedOffset.has_value()) {
            ++assumedCount;
        }
    }
    html << "<p>Events: " << events.size() << " total (" << processCount
         << " process, " << networkCount << " network, " << logonCount
         << " logon). Timestamp assumptions applied: " << assumedCount << ".</p>\n";

    html << "<h2>Summary counts</h2>\n<table>\n"
         << "<tr><th>Total findings</th><td>" << findings.size() << "</td></tr>\n"
         << "<tr><th>High severity</th><td>" << countBySeverity(findings, Severity::High)
         << "</td></tr>\n"
         << "<tr><th>Medium severity</th><td>"
         << countBySeverity(findings, Severity::Medium) << "</td></tr>\n"
         << "<tr><th>Low severity</th><td>" << countBySeverity(findings, Severity::Low)
         << "</td></tr>\n"
         << "<tr><th>Unreviewed</th><td>"
         << countByReview(findings, ReviewStatus::Unreviewed) << "</td></tr>\n"
         << "<tr><th>Needs investigation</th><td>"
         << countByReview(findings, ReviewStatus::NeedsInvestigation) << "</td></tr>\n"
         << "<tr><th>Benign</th><td>" << countByReview(findings, ReviewStatus::Benign)
         << "</td></tr>\n"
         << "<tr><th>Confirmed suspicious</th><td>"
         << countByReview(findings, ReviewStatus::ConfirmedSuspicious) << "</td></tr>\n"
         << "</table>\n";

    html << "<h2>Top findings</h2>\n";
    if (findings.empty()) {
        html << "<p>No findings were produced for this analysis.</p>\n";
    } else {
        html << "<table>\n<tr><th>ID</th><th>Rule</th><th>Severity</th><th>Title</th>"
                "<th>Status</th></tr>\n";
        const std::size_t top = std::min<std::size_t>(20, findings.size());
        for (std::size_t i = 0; i < top; ++i) {
            const FindingSummary& finding = findings[i];
            html << "<tr><td>" << finding.findingId << "</td><td>"
                 << h(finding.ruleId) << "</td><td>" << h(toString(finding.severity))
                 << "</td><td>" << h(finding.title) << "</td><td>"
                 << h(toString(finding.reviewStatus)) << "</td></tr>\n";
        }
        html << "</table>\n";
    }

    html << "<h2>UTC timeline excerpt</h2>\n";
    html << "<p class=\"muted\">Showing " << std::min<std::size_t>(500, events.size())
         << " of " << events.size()
         << " events. The complete timeline is in timeline.csv.</p>\n";
    if (!events.empty()) {
        html << "<table>\n<tr><th>Event</th><th>UTC</th><th>Category</th><th>Host</th>"
                "<th>User</th><th>Image</th><th>Destination</th><th>Outcome</th></tr>\n";
        const std::size_t shown = std::min<std::size_t>(500, events.size());
        for (std::size_t i = 0; i < shown; ++i) {
            const Event& event = events[i];
            std::string destination = optionalText(event.destinationIp);
            if (event.destinationPort.has_value()) {
                destination += ":" + std::to_string(*event.destinationPort);
            }
            html << "<tr><td>" << event.id << "</td><td>"
                 << h(formatUtc(event.time.utcUs)) << "</td><td>"
                 << h(toString(event.category)) << "</td><td>" << h(event.host)
                 << "</td><td>" << hv(event.user) << "</td><td>" << hv(event.image)
                 << "</td><td>" << h(destination) << "</td><td>" << hv(event.outcome)
                 << "</td></tr>\n";
        }
        html << "</table>\n";
    }

    html << "<h2>Finding details</h2>\n";
    if (findings.empty()) {
        html << "<p>No findings to display.</p>\n";
    }
    for (const FindingSummary& finding : findings) {
        html << "<h3>#" << finding.findingId << " " << h(finding.ruleId) << " "
             << h(toString(finding.severity)) << " - " << h(finding.title)
             << "</h3>\n";
        html << "<p>" << h(finding.explanation) << "</p>\n";
        html << "<table>\n"
             << "<tr><th>Rule version</th><td>" << h(finding.ruleVersion)
             << "</td></tr>\n"
             << "<tr><th>Association</th><td>" << h(toString(finding.association))
             << "</td></tr>\n"
             << "<tr><th>Review status</th><td>" << h(toString(finding.reviewStatus))
             << "</td></tr>\n"
             << "<tr><th>Stable key</th><td>" << h(finding.findingKey)
             << "</td></tr>\n"
             << "<tr><th>Subject record</th><td>"
             << (finding.subjectRecordId.has_value()
                     ? std::to_string(*finding.subjectRecordId)
                     : std::string())
             << "</td></tr>\n</table>\n";
        html << "<h4>Details</h4>\n<pre>" << h(finding.details.dump(2)) << "</pre>\n";
        html << "<h4>Evidence locators</h4>\n";
        if (finding.evidence.empty()) {
            html << "<p>No evidence locators recorded.</p>\n";
        } else {
            html << "<table>\n<tr><th>Record</th><th>Artifact SHA-256</th>"
                    "<th>Category</th><th>Record index</th><th>Role</th></tr>\n";
            for (const EvidenceRef& evidence : finding.evidence) {
                html << "<tr><td>" << evidence.recordId << "</td><td>"
                     << h(evidence.artifactSha256) << "</td><td>"
                     << h(evidence.category) << "</td><td>" << evidence.recordIndex
                     << "</td><td>" << h(evidence.role) << "</td></tr>\n";
            }
            html << "</table>\n";
        }
        html << "<h4>Review history</h4>\n";
        const std::vector<ReviewEntry> history =
            repo::getReviewHistory(db, finding.findingId);
        if (history.empty()) {
            html << "<p>No review history.</p>\n";
        } else {
            html << "<table>\n<tr><th>Changed (UTC)</th><th>Actor</th><th>From</th>"
                    "<th>To</th><th>Note</th></tr>\n";
            for (const ReviewEntry& entry : history) {
                html << "<tr><td>" << h(entry.changedUtc) << "</td><td>"
                     << h(entry.actor) << "</td><td>" << h(entry.oldStatus)
                     << "</td><td>" << h(entry.newStatus) << "</td><td>"
                     << h(entry.note) << "</td></tr>\n";
            }
            html << "</table>\n";
        }
    }

    html << "<h2>Source manifest</h2>\n";
    if (artifacts.empty()) {
        html << "<p>No artifacts imported.</p>\n";
    } else {
        html << "<table>\n<tr><th>ID</th><th>Category</th><th>Format</th>"
                "<th>Original path</th><th>Snapshot</th><th>Size</th><th>SHA-256</th>"
                "<th>Integrity</th></tr>\n";
        for (const ArtifactRow& artifact : artifacts) {
            const IntegrityCheck* check = findCheck(integrity, artifact.id);
            html << "<tr><td>" << artifact.id << "</td><td>" << h(artifact.category)
                 << "</td><td>" << h(artifact.format) << "</td><td>"
                 << h(artifact.originalPath) << "</td><td>"
                 << h(artifact.snapshotRelpath) << "</td><td>" << artifact.byteSize
                 << "</td><td>" << h(artifact.sha256) << "</td><td>"
                 << h(check != nullptr ? check->detail : std::string("not checked"))
                 << "</td></tr>\n";
        }
        html << "</table>\n";
    }

    html << "<h2>Import diagnostics and assumptions</h2>\n";
    bool anyDiagnostics = false;
    for (const ImportHistoryEntry& entry : importHistory) {
        if (!entry.diagnostics.empty()) {
            anyDiagnostics = true;
            break;
        }
    }
    if (!anyDiagnostics) {
        html << "<p>No import diagnostics recorded.</p>\n";
    } else {
        html << "<p>Diagnostics are grouped by import attempt. Failed attempts "
                "remain visible in this audit trail. Each table shows up to 200 "
                "diagnostics; findings.json contains the complete list.</p>\n";
        for (const ImportHistoryEntry& entry : importHistory) {
            if (entry.diagnostics.empty()) {
                continue;
            }
            html << "<h3>Import #" << entry.run.id << " - "
                 << h(entry.run.status) << "</h3>\n"
                 << "<p>Accepted records: " << entry.run.acceptedCount
                 << ", rejected records: " << entry.run.rejectedCount
                 << ", skipped duplicate files: " << entry.run.skippedFiles
                 << ", diagnostics: " << entry.diagnostics.size() << ".</p>\n"
                 << "<table>\n<tr><th>Code</th><th>File</th><th>Record</th>"
                    "<th>Message</th></tr>\n";
            const std::size_t shown =
                std::min<std::size_t>(200, entry.diagnostics.size());
            for (std::size_t i = 0; i < shown; ++i) {
                const Diagnostic& diagnostic = entry.diagnostics[i];
                html << "<tr><td>" << h(diagnostic.code) << "</td><td>"
                     << h(diagnostic.file) << "</td><td>"
                     << (diagnostic.recordIndex.has_value()
                             ? std::to_string(*diagnostic.recordIndex)
                             : std::string())
                     << "</td><td>" << h(diagnostic.message) << "</td></tr>\n";
            }
            html << "</table>\n";
        }
    }
    html << "<p>Timestamp assumptions applied to " << assumedCount
         << " event(s). No local timezone, DST, filename or import-time "
            "substitution is used.</p>\n";

    html << "<h2>Limitations</h2>\n<ul>\n";
    for (const auto& limitation : limitations) {
        html << "<li>" << h(limitation.get<std::string>()) << "</li>\n";
    }
    html << "</ul>\n";

    html << "<h2>Generated by</h2>\n<p>CaseLens Lite " << h(meta.appVersion)
         << ", analysis engine " << h(analysis.engineVersion) << ", generated "
         << h(generatedUtc) << ". Findings are indicators for analyst review, not "
            "a count of confirmed attacks.</p>\n";
    html << "</body>\n</html>\n";

    std::filesystem::path base = outputDirectory;
    if (base.empty()) {
        base = context.root / "reports";
    }
    std::error_code ec;
    std::filesystem::create_directories(base, ec);
    if (ec) {
        throw CaseLensError(ErrorCode::OutputFailed,
                            "cannot create report output folder");
    }

    const std::string folderBase = compactUtc(generatedUtc);
    std::string folderName = folderBase;
    int suffix = 1;
    while (std::filesystem::exists(base / utf8ToPath(folderName), ec)) {
        folderName = folderBase + "-" + std::to_string(suffix++);
    }
    const std::filesystem::path finalDir = base / utf8ToPath(folderName);
    const std::filesystem::path tempDir =
        base / utf8ToPath(".tmp-" + folderName + "-" +
                          std::to_string(GetCurrentProcessId()));
    std::filesystem::remove_all(tempDir, ec);
    std::filesystem::create_directories(tempDir, ec);
    if (ec) {
        throw CaseLensError(ErrorCode::OutputFailed,
                            "cannot create temporary report folder");
    }

    nlohmann::json outputHashes;
    try {
        writeText(tempDir / "timeline.csv", csv.str());
        writeText(tempDir / "findings.json", root.dump(2) + "\n");
        writeText(tempDir / "report.html", html.str());

        outputHashes = {
            {"timeline.csv", Hash::sha256File(tempDir / "timeline.csv")},
            {"findings.json", Hash::sha256File(tempDir / "findings.json")},
            {"report.html", Hash::sha256File(tempDir / "report.html")}};

        nlohmann::json evidenceManifest;
        evidenceManifest["schema_version"] = 1;
        evidenceManifest["case_id"] = meta.caseId;
        evidenceManifest["generated_utc"] = generatedUtc;
        evidenceManifest["tool"] = {{"name", "CaseLens Lite"},
                                    {"version", meta.appVersion},
                                    {"schema_version", meta.schemaVersion}};
        evidenceManifest["analysis_id"] = analysisId;
        evidenceManifest["artifacts"] = nlohmann::json::array();
        for (const ArtifactRow& artifact : artifacts) {
            const IntegrityCheck* check = findCheck(integrity, artifact.id);
            nlohmann::json item;
            item["artifact_id"] = artifact.id;
            item["category"] = artifact.category;
            item["format"] = artifact.format;
            item["original_path"] = artifact.originalPath;
            item["snapshot_relpath"] = artifact.snapshotRelpath;
            item["byte_size"] = artifact.byteSize;
            item["stored_sha256"] = artifact.sha256;
            item["current_sha256"] =
                check != nullptr && check->ok ? nlohmann::json(artifact.sha256)
                                              : nlohmann::json(nullptr);
            item["status"] = check != nullptr ? check->detail : "not checked";
            evidenceManifest["artifacts"].push_back(std::move(item));
        }
        evidenceManifest["manifests"] = nlohmann::json::array();
        for (const IntegrityCheck& check : integrity.artifacts) {
            if (check.kind != "manifest") {
                continue;
            }
            nlohmann::json item;
            item["import_id"] = check.artifactId;
            item["sha256"] = check.sha256;
            item["snapshot_relpath"] = check.snapshotRelpath;
            item["ok"] = check.ok;
            item["detail"] = check.detail;
            evidenceManifest["manifests"].push_back(std::move(item));
        }
        evidenceManifest["outputs"] = outputHashes;
        writeText(tempDir / "evidence_manifest.json",
                  evidenceManifest.dump(2) + "\n");

        std::filesystem::rename(tempDir, finalDir, ec);
        if (ec) {
            throw CaseLensError(ErrorCode::OutputFailed,
                                "cannot finalize report folder");
        }
    } catch (...) {
        std::filesystem::remove_all(tempDir, ec);
        throw;
    }

    const std::string outputRelpath = relativeToCase(context.root, finalDir);
    nlohmann::json metadata;
    metadata["analysis_id"] = analysisId;
    metadata["integrity_ok"] = integrity.ok;
    metadata["timeline_rows"] = events.size();
    metadata["finding_count"] = findings.size();
    metadata["outputs"] = outputHashes;
    repo::insertReport(db, analysisId, generatedUtc, outputRelpath, integrity.ok,
                       metadata.dump());

    ExportSummary summary;
    summary.outputDirectory = finalDir;
    summary.integrityOk = integrity.ok;
    summary.wroteReport = true;
    return summary;
}

} // namespace caselens
