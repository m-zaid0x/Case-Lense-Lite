// CaseLens Lite - src/cli/Commands.cpp
// CLI command implementations wired to CaseLens Core services.

#include <caselens/CaseService.hpp>
#include <caselens/Commands.hpp>
#include <caselens/Config.hpp>
#include <caselens/Errors.hpp>
#include <caselens/Escaping.hpp>
#include <caselens/Hash.hpp>
#include <caselens/Importer.hpp>
#include <caselens/Normalize.hpp>
#include <caselens/Paths.hpp>
#include <caselens/ReportService.hpp>
#include <caselens/Repositories.hpp>
#include <caselens/ReviewService.hpp>
#include <caselens/RuleEngine.hpp>
#include <caselens/Time.hpp>

#include <CLI/CLI.hpp>

#include <algorithm>
#include <cstdint>
#include <functional>
#include <iostream>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace caselens {
namespace {

std::string terminal(const std::string& text) {
    return sanitizeTerminal(text);
}

std::string optionalText(const std::optional<std::string>& value) {
    return value.value_or("");
}

int guarded(const std::function<int()>& action) {
    try {
        return action();
    } catch (const CaseLensError& error) {
        std::cerr << "Error [" << toString(error.code()) << "]: "
                  << terminal(error.what()) << "\n";
        if (!error.file().empty()) {
            std::cerr << "  file: " << terminal(error.file());
            if (error.recordIndex().has_value()) {
                std::cerr << "  record: " << *error.recordIndex();
            }
            std::cerr << "\n";
        }
        return exitCodeFor(error.code());
    } catch (const std::exception& error) {
        std::cerr << "Error [INTERNAL_ERROR]: " << terminal(error.what()) << "\n";
        return 6;
    }
}

Id parseId(const std::string& text) {
    if (text.empty()) {
        return 0;
    }
    try {
        std::size_t consumed = 0;
        const long long value = std::stoll(text, &consumed);
        if (consumed != text.size()) {
            throw std::invalid_argument("trailing characters");
        }
        return static_cast<Id>(value);
    } catch (...) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "invalid numeric identifier: " + text);
    }
}

std::optional<Severity> parseSeverity(const std::string& text) {
    if (text.empty()) {
        return std::nullopt;
    }
    const auto severity = severityFromString(asciiLower(trimAscii(text)));
    if (!severity.has_value()) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "--severity must be low, medium or high");
    }
    return severity;
}

Category parseCategory(const std::string& text) {
    const auto category = categoryFromString(asciiLower(trimAscii(text)));
    if (!category.has_value()) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "--category must be process, network or logon");
    }
    return *category;
}

Micros parseFilterTime(const std::string& text) {
    try {
        return parseTimestamp(text).utcUs;
    } catch (const CaseLensError& error) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            std::string("invalid timestamp filter: ") + error.what());
    }
}

Id requireAnalysis(Database& db, Id requested) {
    if (requested > 0) {
        const AnalysisRunRow run = repo::getAnalysisRun(db, requested);
        if (run.state != "complete") {
            throw CaseLensError(ErrorCode::InvalidRequest,
                                "analysis run is not complete");
        }
        return requested;
    }
    const auto latest = repo::latestCompletedAnalysis(db);
    if (!latest.has_value()) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "no completed analysis run is available");
    }
    return *latest;
}

std::string corpusHash(const std::vector<ArtifactRow>& artifacts,
                       const std::vector<Event>& events) {
    std::map<Id, std::int64_t> counts;
    for (const Event& event : events) {
        ++counts[event.source.artifactId];
    }
    std::vector<const ArtifactRow*> sorted;
    sorted.reserve(artifacts.size());
    for (const ArtifactRow& artifact : artifacts) {
        sorted.push_back(&artifact);
    }
    std::sort(sorted.begin(), sorted.end(),
              [](const ArtifactRow* left, const ArtifactRow* right) {
                  if (left->sha256 != right->sha256) {
                      return left->sha256 < right->sha256;
                  }
                  if (left->category != right->category) {
                      return left->category < right->category;
                  }
                  return left->format < right->format;
              });
    nlohmann::json array = nlohmann::json::array();
    for (const ArtifactRow* artifact : sorted) {
        nlohmann::json item;
        item["sha256"] = artifact->sha256;
        item["category"] = artifact->category;
        item["format"] = artifact->format;
        item["byte_size"] = artifact->byteSize;
        item["record_count"] = counts[artifact->id];
        array.push_back(std::move(item));
    }
    return Hash::sha256String(array.dump());
}

void printEventLine(const Event& event) {
    std::cout << event.id << "  " << formatUtc(event.time.utcUs) << "  "
              << toString(event.category) << "  host=" << terminal(event.host);
    if (event.user.has_value()) {
        std::cout << "  user=" << terminal(*event.user);
    }
    if (event.image.has_value()) {
        std::cout << "  image=" << terminal(*event.image);
    }
    if (event.destinationIp.has_value()) {
        std::cout << "  dst=" << terminal(*event.destinationIp);
        if (event.destinationPort.has_value()) {
            std::cout << ":" << *event.destinationPort;
        }
    }
    if (event.outcome.has_value()) {
        std::cout << "  outcome=" << terminal(*event.outcome);
    }
    std::cout << "\n";
}

void printFindingLine(const FindingSummary& finding) {
    std::cout << "#" << finding.findingId << " [" << toString(finding.severity) << "] "
              << terminal(finding.ruleId) << " - " << terminal(finding.title) << " ("
              << toString(finding.reviewStatus) << ")\n";
}

void printFindingDetail(const FindingDetail& detail) {
    const FindingSummary& finding = detail.summary;
    std::cout << "Finding #" << finding.findingId << "\n";
    std::cout << "Rule: " << terminal(finding.ruleId) << " (version "
              << terminal(finding.ruleVersion) << ")\n";
    std::cout << "Severity: " << toString(finding.severity) << "\n";
    std::cout << "Association: " << toString(finding.association) << "\n";
    std::cout << "Review status: " << toString(finding.reviewStatus) << "\n";
    std::cout << "Stable key: " << terminal(finding.findingKey) << "\n";
    std::cout << "Title: " << terminal(finding.title) << "\n";
    std::cout << "Explanation: " << terminal(finding.explanation) << "\n";
    if (finding.subjectRecordId.has_value()) {
        std::cout << "Subject record: " << *finding.subjectRecordId << "\n";
    }
    std::cout << "Details:\n" << terminal(finding.details.dump(2)) << "\n";

    std::cout << "Evidence locators:\n";
    if (finding.evidence.empty()) {
        std::cout << "  (none)\n";
    }
    for (const EvidenceRef& evidence : finding.evidence) {
        std::cout << "  record=" << evidence.recordId
                  << "  artifact=" << terminal(evidence.artifactSha256)
                  << "  category=" << terminal(evidence.category)
                  << "  index=" << evidence.recordIndex
                  << "  role=" << terminal(evidence.role) << "\n";
    }

    std::cout << "Review history:\n";
    if (detail.history.empty()) {
        std::cout << "  (none)\n";
    }
    for (const ReviewEntry& entry : detail.history) {
        std::cout << "  " << terminal(entry.changedUtc) << "  "
                  << terminal(entry.actor) << "  " << terminal(entry.oldStatus)
                  << " -> " << terminal(entry.newStatus);
        if (!entry.note.empty()) {
            std::cout << "  note: " << terminal(entry.note);
        }
        std::cout << "\n";
    }
}

void printRecordBundle(const RecordBundle& bundle) {
    std::cout << "Artifact: " << bundle.artifact.id << "\n";
    std::cout << "Artifact SHA-256: " << terminal(bundle.artifact.sha256) << "\n";
    std::cout << "Category: " << terminal(bundle.artifact.category) << "\n";
    std::cout << "Format: " << terminal(bundle.artifact.format) << "\n";
    std::cout << "Original path: " << terminal(bundle.artifact.originalPath) << "\n";
    std::cout << "Snapshot: " << terminal(bundle.artifact.snapshotRelpath) << "\n";
    std::cout << "Record index: " << bundle.record.index << "\n";
    std::cout << "Raw record JSON:\n" << terminal(bundle.record.fields.dump(2)) << "\n";

    if (!bundle.event.has_value()) {
        std::cout << "Normalized event: none\n";
        return;
    }
    const Event& event = *bundle.event;
    std::cout << "Normalized event:\n";
    std::cout << "  timestamp_utc: " << formatUtc(event.time.utcUs) << "\n";
    std::cout << "  timestamp_original: " << terminal(event.time.original) << "\n";
    if (event.time.assumedOffset.has_value()) {
        std::cout << "  timestamp_assumption: " << terminal(*event.time.assumedOffset)
                  << "\n";
    }
    std::cout << "  category: " << toString(event.category) << "\n";
    std::cout << "  host: " << terminal(event.host) << "\n";
    if (event.user.has_value()) {
        std::cout << "  user: " << terminal(*event.user) << "\n";
    }
    if (event.image.has_value()) {
        std::cout << "  image: " << terminal(*event.image) << "\n";
    }
    if (event.parentImage.has_value()) {
        std::cout << "  parent_image: " << terminal(*event.parentImage) << "\n";
    }
    if (event.commandLine.has_value()) {
        std::cout << "  command_line: " << terminal(*event.commandLine) << "\n";
    }
    if (event.destinationIp.has_value()) {
        std::cout << "  destination_ip: " << terminal(*event.destinationIp) << "\n";
    }
    if (event.destinationPort.has_value()) {
        std::cout << "  destination_port: " << *event.destinationPort << "\n";
    }
    if (event.destinationDomain.has_value()) {
        std::cout << "  destination_domain: " << terminal(*event.destinationDomain)
                  << "\n";
    }
    if (event.sourceIp.has_value()) {
        std::cout << "  source_ip: " << terminal(*event.sourceIp) << "\n";
    }
    if (event.outcome.has_value()) {
        std::cout << "  outcome: " << terminal(*event.outcome) << "\n";
    }
}

} // namespace

int runCli(int argc, wchar_t* argv[]) {
    CLI::App app{"CaseLens Lite v0.1.0 - Offline forensic analysis tool"};
    app.require_subcommand(1);

    int exitCode = 0;

    std::string createOut;
    std::string createId;
    std::string createTitle;
    std::string createAnalyst;
    std::string createDescription;
    auto* createCmd = app.add_subcommand("create", "Create a new case");
    createCmd->add_option("--out", createOut, "Output case folder")->required();
    createCmd->add_option("--id", createId, "Case ID")->required();
    createCmd->add_option("--title", createTitle, "Case title")->required();
    createCmd->add_option("--analyst", createAnalyst, "Analyst name")->required();
    createCmd->add_option("--description", createDescription, "Case description");
    createCmd->callback([&]() {
        exitCode = guarded([&]() -> int {
            CaseService service;
            service.createCase(createOut, createId, createTitle, createAnalyst,
                               createDescription);
            service.closeCase();
            std::cout << "Case created: " << terminal(createOut) << "\n";
            return 0;
        });
    });

    std::string importCase;
    std::string importPackage;
    auto* importCmd = app.add_subcommand("import", "Import an evidence package");
    importCmd->add_option("--case", importCase, "Case folder")->required();
    importCmd->add_option("--package", importPackage, "Package folder")->required();
    importCmd->callback([&]() {
        exitCode = guarded([&]() -> int {
            CaseService service;
            service.openCase(importCase);
            Importer importer;
            const ImportSummary summary =
                importer.run(service.context(), utf8ToPath(importPackage));
            service.closeCase();
            std::cout << "Import " << summary.status << ".\n"
                      << "Accepted records: " << summary.acceptedRecords << "\n"
                      << "Rejected records: " << summary.rejectedRecords << "\n"
                      << "Events: " << summary.events << "\n"
                      << "Imported files: " << summary.importedFiles << "\n"
                      << "Skipped duplicate files: " << summary.skippedFiles << "\n"
                      << "Failed files: " << summary.failedFiles << "\n";
            if (summary.omittedDiagnostics > 0) {
                std::cout << "Omitted diagnostics: " << summary.omittedDiagnostics
                          << "\n";
            }
            return summary.status == "complete" ? 0 : 3;
        });
    });

    std::string timelineCase;
    std::string timelineCategory;
    std::string timelineHost;
    std::string timelineUser;
    std::string timelineImage;
    std::string timelineFrom;
    std::string timelineTo;
    int timelineLimit = 100;
    int timelineOffset = 0;
    auto* timelineCmd = app.add_subcommand("timeline", "Query the event timeline");
    timelineCmd->add_option("--case", timelineCase, "Case folder")->required();
    timelineCmd->add_option("--category", timelineCategory, "Category filter");
    timelineCmd->add_option("--host", timelineHost, "Host filter");
    timelineCmd->add_option("--user", timelineUser, "User filter");
    timelineCmd->add_option("--image", timelineImage, "Image basename filter");
    timelineCmd->add_option("--from", timelineFrom, "Inclusive UTC lower bound");
    timelineCmd->add_option("--to", timelineTo, "Inclusive UTC upper bound");
    timelineCmd->add_option("--limit", timelineLimit, "Maximum rows (1-1000)");
    timelineCmd->add_option("--offset", timelineOffset, "Result offset");
    timelineCmd->callback([&]() {
        exitCode = guarded([&]() -> int {
            CaseService service;
            service.openCase(timelineCase);
            Database& db = service.database();

            EventQuery query;
            if (!timelineCategory.empty()) {
                query.category = parseCategory(timelineCategory);
            }
            if (!timelineHost.empty()) {
                query.hostKey = normalizeKey(timelineHost);
            }
            if (!timelineUser.empty()) {
                query.userKey = normalizeKey(timelineUser);
            }
            if (!timelineImage.empty()) {
                const auto imageKey = normalizeImage(timelineImage);
                if (!imageKey.has_value()) {
                    throw CaseLensError(ErrorCode::InvalidRequest,
                                        "invalid --image filter");
                }
                query.imageKey = *imageKey;
            }
            if (!timelineFrom.empty()) {
                query.fromUs = parseFilterTime(timelineFrom);
            }
            if (!timelineTo.empty()) {
                query.toUs = parseFilterTime(timelineTo);
            }
            if (query.fromUs.has_value() && query.toUs.has_value() &&
                *query.fromUs > *query.toUs) {
                throw CaseLensError(ErrorCode::InvalidRequest,
                                    "--from must not be later than --to");
            }
            if (timelineLimit < 1 || timelineLimit > 1000) {
                throw CaseLensError(ErrorCode::InvalidRequest,
                                    "--limit must be between 1 and 1000");
            }
            if (timelineOffset < 0) {
                throw CaseLensError(ErrorCode::InvalidRequest,
                                    "--offset must be non-negative");
            }

            std::int64_t total = 0;
            const std::vector<Event> events =
                repo::queryEvents(db, query, timelineLimit, timelineOffset, total);
            std::cout << "Showing " << events.size() << " of " << total
                      << " matching events";
            if (timelineOffset > 0) {
                std::cout << " (offset " << timelineOffset << ")";
            }
            std::cout << ".\n";
            for (const Event& event : events) {
                printEventLine(event);
            }
            service.closeCase();
            return 0;
        });
    });

    std::string analyzeCase;
    std::string analyzeRules;
    std::string analyzeIocs;
    auto* analyzeCmd = app.add_subcommand("analyze", "Run the rule pack");
    analyzeCmd->add_option("--case", analyzeCase, "Case folder")->required();
    analyzeCmd->add_option("--rules", analyzeRules, "Rule configuration file")
        ->required();
    analyzeCmd->add_option("--iocs", analyzeIocs, "IOC configuration file");
    analyzeCmd->callback([&]() {
        exitCode = guarded([&]() -> int {
            CaseService service;
            service.openCase(analyzeCase);
            Database& db = service.database();

            const RuleConfig rules = loadRuleConfig(utf8ToPath(analyzeRules));
            IocSet iocs;
            if (!analyzeIocs.empty()) {
                iocs = loadIocSet(utf8ToPath(analyzeIocs));
            } else {
                iocs.schemaVersion = 1;
                iocs.rawJson = "{\"schema_version\":1,\"indicators\":[]}";
                iocs.sha256 = Hash::sha256String(iocs.rawJson);
            }

            const std::vector<ArtifactRow> artifacts = repo::listArtifacts(db);
            std::vector<Event> events = repo::loadEvents(db);

            AnalysisInput input;
            input.events = events;
            input.engineVersion = "1.0.0";
            for (const ArtifactRow& artifact : artifacts) {
                input.artifacts[artifact.id] = artifact;
            }

            AnalysisRunRow run;
            run.startedUtc = nowUtc();
            run.state = "running";
            run.rulesJson = rules.rawJson;
            run.rulesSha256 = rules.sha256;
            run.iocsJson = iocs.rawJson;
            run.iocsSha256 = iocs.sha256;
            run.engineVersion = input.engineVersion;
            run.corpusSha256 = corpusHash(artifacts, events);
            run.eventCount = static_cast<std::int64_t>(events.size());
            run.observationCount = 0;

            Id analysisId = 0;
            {
                Transaction transaction(db);
                analysisId = repo::beginAnalysisRun(db, run);
                transaction.commit();
            }

            try {
                const std::vector<FindingDraft> drafts =
                    RuleEngine().evaluate(input, rules, iocs);

                {
                    Transaction transaction(db);
                    for (const FindingDraft& draft : drafts) {
                        Id findingId = 0;
                        const auto existing = repo::findFindingByKey(db, draft.key);
                        if (existing.has_value()) {
                            findingId = *existing;
                        } else {
                            const std::optional<Id> subject =
                                draft.subjectRecordId > 0
                                    ? std::optional<Id>(draft.subjectRecordId)
                                    : std::nullopt;
                            findingId = repo::insertFinding(
                                db, draft.key, draft.ruleId, draft.ruleVersion,
                                subject, nowUtc());
                        }
                        const Id occurrenceId = repo::insertOccurrence(
                            db, findingId, analysisId, draft.severity, draft.title,
                            draft.explanation, draft.association,
                            draft.details.dump());
                        for (const auto& evidence : draft.evidence) {
                            repo::insertFindingEvidence(db, occurrenceId,
                                                        evidence.first,
                                                        evidence.second);
                        }
                    }
                    repo::finishAnalysisRun(db, analysisId, "complete", nowUtc());
                    transaction.commit();
                }

                int high = 0;
                int medium = 0;
                int low = 0;
                for (const FindingDraft& draft : drafts) {
                    if (draft.severity == Severity::High) {
                        ++high;
                    } else if (draft.severity == Severity::Medium) {
                        ++medium;
                    } else {
                        ++low;
                    }
                }
                std::cout << "Analysis " << analysisId << " complete.\n"
                          << "Events: " << events.size() << "\n"
                          << "Findings: " << drafts.size() << " (" << high
                          << " high, " << medium << " medium, " << low << " low)\n";
            } catch (...) {
                try {
                    repo::finishAnalysisRun(db, analysisId, "failed", nowUtc());
                } catch (...) {
                }
                throw;
            }
            service.closeCase();
            return 0;
        });
    });

    std::string findingsCase;
    std::string findingsSeverity;
    std::string findingsAnalysis;
    auto* findingsCmd = app.add_subcommand("findings", "List findings");
    findingsCmd->add_option("--case", findingsCase, "Case folder")->required();
    findingsCmd->add_option("--severity", findingsSeverity, "Severity filter");
    findingsCmd->add_option("--analysis", findingsAnalysis, "Analysis run ID");
    findingsCmd->callback([&]() {
        exitCode = guarded([&]() -> int {
            CaseService service;
            service.openCase(findingsCase);
            Database& db = service.database();
            const Id analysisId = requireAnalysis(db, parseId(findingsAnalysis));
            const std::optional<Severity> severity = parseSeverity(findingsSeverity);
            const std::vector<FindingSummary> findings =
                repo::listFindings(db, analysisId, severity);
            std::cout << "Analysis " << analysisId << ": " << findings.size()
                      << " findings.\n";
            for (const FindingSummary& finding : findings) {
                printFindingLine(finding);
            }
            service.closeCase();
            return 0;
        });
    });

    std::string findingCase;
    std::string findingIdText;
    std::string findingAnalysis;
    auto* findingCmd = app.add_subcommand("finding", "Show one finding");
    findingCmd->add_option("--case", findingCase, "Case folder")->required();
    findingCmd->add_option("--id", findingIdText, "Finding ID")->required();
    findingCmd->add_option("--analysis", findingAnalysis, "Analysis run ID");
    findingCmd->callback([&]() {
        exitCode = guarded([&]() -> int {
            CaseService service;
            service.openCase(findingCase);
            Database& db = service.database();
            const Id findingId = parseId(findingIdText);
            if (findingId <= 0) {
                throw CaseLensError(ErrorCode::InvalidRequest,
                                    "--id must be a positive finding ID");
            }
            const Id analysisId = requireAnalysis(db, parseId(findingAnalysis));
            const FindingDetail detail = repo::getFinding(db, findingId, analysisId);
            printFindingDetail(detail);
            service.closeCase();
            return 0;
        });
    });

    std::string evidenceCase;
    std::string evidenceRecord;
    auto* evidenceCmd = app.add_subcommand("evidence", "Inspect a source record");
    evidenceCmd->add_option("--case", evidenceCase, "Case folder")->required();
    evidenceCmd->add_option("--record", evidenceRecord, "Record ID")->required();
    evidenceCmd->callback([&]() {
        exitCode = guarded([&]() -> int {
            CaseService service;
            service.openCase(evidenceCase);
            Database& db = service.database();
            const Id recordId = parseId(evidenceRecord);
            if (recordId <= 0) {
                throw CaseLensError(ErrorCode::InvalidRequest,
                                    "--record must be a positive record ID");
            }
            const RecordBundle bundle = repo::getRecordBundle(db, recordId);
            printRecordBundle(bundle);
            service.closeCase();
            return 0;
        });
    });

    std::string reviewCase;
    std::string reviewFinding;
    std::string reviewStatus;
    std::string reviewActor;
    std::string reviewNote;
    auto* reviewCmd = app.add_subcommand("review", "Update a finding review");
    reviewCmd->add_option("--case", reviewCase, "Case folder")->required();
    reviewCmd->add_option("--finding", reviewFinding, "Finding ID")->required();
    reviewCmd->add_option("--status", reviewStatus, "New review status")->required();
    reviewCmd->add_option("--actor", reviewActor, "Reviewer name")->required();
    reviewCmd->add_option("--note", reviewNote, "Review note");
    reviewCmd->callback([&]() {
        exitCode = guarded([&]() -> int {
            const Id findingId = parseId(reviewFinding);
            if (findingId <= 0) {
                throw CaseLensError(ErrorCode::InvalidRequest,
                                    "--finding must be a positive finding ID");
            }
            const auto status = reviewStatusFromString(asciiLower(trimAscii(reviewStatus)));
            if (!status.has_value()) {
                throw CaseLensError(ErrorCode::InvalidRequest,
                                    "unsupported review status: " + reviewStatus);
            }
            CaseService service;
            service.openCase(reviewCase);
            ReviewService reviews;
            reviews.setStatus(service.context(), findingId, *status, reviewActor,
                              reviewNote);
            service.closeCase();
            std::cout << "Finding " << findingId << " review status updated to "
                      << toString(*status) << ".\n";
            return 0;
        });
    });

    std::string reportCase;
    std::string reportAnalysis;
    auto* reportCmd = app.add_subcommand("report", "Generate an investigation report");
    reportCmd->add_option("--case", reportCase, "Case folder")->required();
    reportCmd->add_option("--analysis", reportAnalysis, "Analysis run ID");
    reportCmd->callback([&]() {
        exitCode = guarded([&]() -> int {
            CaseService service;
            service.openCase(reportCase);
            Database& db = service.database();
            const Id analysisId = requireAnalysis(db, parseId(reportAnalysis));
            ReportService reports;
            const ExportSummary summary =
                reports.generate(service.context(), analysisId,
                                 service.root() / "reports");
            service.closeCase();
            std::cout << "Report written to " << terminal(pathToUtf8(summary.outputDirectory))
                      << "\n";
            std::cout << "Integrity: "
                      << (summary.integrityOk ? "verified" : "INTEGRITY FAILURE")
                      << "\n";
            return summary.integrityOk ? 0 : 5;
        });
    });

    std::string verifyCase;
    auto* verifyCmd = app.add_subcommand("verify", "Verify evidence snapshots");
    verifyCmd->add_option("--case", verifyCase, "Case folder")->required();
    verifyCmd->callback([&]() {
        exitCode = guarded([&]() -> int {
            CaseService service;
            service.openCase(verifyCase);
            ReportService reports;
            const IntegrityReport report = reports.verify(service.context());
            service.closeCase();
            for (const IntegrityCheck& check : report.artifacts) {
                std::cout << (check.ok ? "OK   " : "FAIL ") << check.kind << " "
                          << check.artifactId << "  "
                          << terminal(check.snapshotRelpath) << "  "
                          << terminal(check.detail) << "\n";
            }
            std::cout << (report.ok ? "Integrity verified.\n"
                                    : "Integrity failure.\n");
            return report.ok ? 0 : 5;
        });
    });

    std::string infoCase;
    auto* infoCmd = app.add_subcommand("case-info", "Show case metadata");
    infoCmd->add_option("--case", infoCase, "Case folder")->required();
    infoCmd->callback([&]() {
        exitCode = guarded([&]() -> int {
            CaseService service;
            service.openCase(infoCase);
            Database& db = service.database();
            const CaseMeta& meta = service.meta();
            std::cout << "Case ID: " << terminal(meta.caseId) << "\n";
            std::cout << "Title: " << terminal(meta.title) << "\n";
            std::cout << "Analyst: " << terminal(meta.analyst) << "\n";
            std::cout << "Description: " << terminal(meta.description) << "\n";
            std::cout << "Created (UTC): " << terminal(meta.createdUtc) << "\n";
            std::cout << "Application version: " << terminal(meta.appVersion) << "\n";
            std::cout << "Schema version: " << meta.schemaVersion << "\n";
            std::cout << "Case folder: " << terminal(pathToUtf8(service.root())) << "\n";
            std::cout << "Events: " << repo::countEvents(db) << "\n";
            std::cout << "Records: " << repo::countRecords(db) << "\n";
            std::cout << "Artifacts: " << repo::listArtifacts(db).size() << "\n";
            if (const auto run = repo::latestImportRun(db); run.has_value()) {
                std::cout << "Latest import: " << run->id << " (" << terminal(run->status)
                          << "), accepted " << run->acceptedCount << ", rejected "
                          << run->rejectedCount << ", skipped " << run->skippedFiles
                          << "\n";
            } else {
                std::cout << "Latest import: none\n";
            }
            if (const auto analysis = repo::latestCompletedAnalysis(db);
                analysis.has_value()) {
                std::cout << "Latest completed analysis: " << *analysis << "\n";
            } else {
                std::cout << "Latest completed analysis: none\n";
            }
            service.closeCase();
            return 0;
        });
    });

    try {
        app.parse(argc, argv);
    } catch (const CLI::ParseError& error) {
        const int code = app.exit(error);
        return code == 0 ? 0 : 2;
    }

    return exitCode;
}

} // namespace caselens
