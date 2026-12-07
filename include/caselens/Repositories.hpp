// CaseLens Lite - include/caselens/Repositories.hpp
// All SQL queries for CaseLens Lite.
//
// Manual references:
//   §9  - SQLite storage specification (Appendix A)
//   §4.1 - Repositories own all SQL; callers do not concatenate query text.
//
// Every statement uses bound parameters. Optional values bind as SQL NULL.

#pragma once

#include <caselens/Database.hpp>
#include <caselens/Models.hpp>

#include <optional>
#include <string>
#include <vector>

namespace caselens::repo {

void insertCaseMeta(Database& db, const CaseMeta& meta);
CaseMeta loadCaseMeta(Database& db);
void markInterruptedRuns(Database& db, const std::string& nowUtc);

Id beginImportRun(Database& db,
                  const std::string& startedUtc,
                  const std::string& manifestJson,
                  const std::string& manifestSha256);
void updateImportRunCounts(Database& db, Id importId, int accepted, int rejected, int skipped);
void finishImportRun(Database& db, Id importId, const std::string& status,
                     const std::string& finishedUtc);

std::optional<ArtifactRow> findArtifact(Database& db, const std::string& sha256,
                                        const std::string& category,
                                        const std::string& format);
Id insertArtifact(Database& db, const ArtifactRow& artifact);
void linkImportArtifact(Database& db, Id importId, Id artifactId, const std::string& outcome);
Id insertRecord(Database& db, Id artifactId, std::int64_t recordIndex,
                const std::string& rawJson);
void insertEvent(Database& db, Id recordId, const Event& event);
void insertDiagnostic(Database& db, Id importId, std::optional<Id> artifactId,
                      std::optional<std::int64_t> recordIndex,
                      const std::string& filePath, const std::string& level,
                      const std::string& code, const std::string& message);
std::vector<Diagnostic> listDiagnostics(Database& db, Id importId);

std::vector<ArtifactRow> listArtifacts(Database& db);
std::optional<ArtifactRow> getArtifact(Database& db, Id artifactId);

std::vector<Event> loadEvents(Database& db);
std::vector<Event> queryEvents(Database& db, const EventQuery& query, int limit,
                               int offset, std::int64_t& total);
std::optional<Event> getEvent(Database& db, Id eventId);
std::optional<Event> getEventByRecord(Database& db, Id recordId);
RecordBundle getRecordBundle(Database& db, Id recordId);

Id beginAnalysisRun(Database& db, const AnalysisRunRow& run);
void finishAnalysisRun(Database& db, Id analysisId, const std::string& state,
                       const std::string& finishedUtc);
std::optional<Id> latestCompletedAnalysis(Database& db);
AnalysisRunRow getAnalysisRun(Database& db, Id analysisId);

std::optional<Id> findFindingByKey(Database& db, const std::string& key);
Id insertFinding(Database& db, const std::string& key, const std::string& ruleId,
                 const std::string& ruleVersion, std::optional<Id> subjectRecordId,
                 const std::string& firstSeenUtc);
Id insertOccurrence(Database& db, Id findingId, Id analysisId, Severity severity,
                    const std::string& title, const std::string& explanation,
                    Association association, const std::string& detailsJson);
void insertFindingEvidence(Database& db, Id occurrenceId, Id recordId,
                           const std::string& role);

std::vector<FindingSummary> listFindings(Database& db, Id analysisId,
                                         std::optional<Severity> severity);
FindingDetail getFinding(Database& db, Id findingId, Id analysisId);
std::vector<ReviewEntry> getReviewHistory(Database& db, Id findingId);
void insertReview(Database& db, Id findingId, const std::string& changedUtc,
                  const std::string& actor, const std::string& oldStatus,
                  const std::string& newStatus, const std::string& note);
void updateFindingReviewStatus(Database& db, Id findingId, const std::string& status);
std::string getFindingReviewStatus(Database& db, Id findingId);
bool findingInCompletedAnalysis(Database& db, Id findingId, Id analysisId);
bool findingInAnyCompletedAnalysis(Database& db, Id findingId);

void insertReport(Database& db, Id analysisId, const std::string& generatedUtc,
                  const std::string& outputRelpath, bool integrityOk,
                  const std::string& metadataJson);

std::int64_t countEvents(Database& db);
std::int64_t countRecords(Database& db);
std::optional<Id> latestImportId(Database& db);
std::optional<ImportRunRow> latestImportRun(Database& db);
std::vector<ImportRunRow> listImportRuns(Database& db);
std::vector<ManifestRef> listManifestRefs(Database& db);

} // namespace caselens::repo
