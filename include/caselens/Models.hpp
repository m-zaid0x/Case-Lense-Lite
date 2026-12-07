// CaseLens Lite - include/caselens/Models.hpp
// Core C++17 type definitions for CaseLens Lite.
//
// Manual references:
//   §10 - C++ types and interfaces
//   §9  - SQLite storage specification (event/record/field mapping)
//
// Fixed implementation decisions (§2):
//   - Missing values are std::optional / SQL NULL, never fake zero values.
//   - Raw row ID, event ID, source record ordinal and finding ID are distinct.

#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

namespace caselens {

using Id = std::int64_t;
using Micros = std::int64_t;

enum class Category { Process, Network, Logon };

std::string toString(Category category);
std::optional<Category> categoryFromString(const std::string& text);

enum class Severity { Low, Medium, High };

std::string toString(Severity severity);
std::optional<Severity> severityFromString(const std::string& text);

enum class Association { Direct, Strong, Tentative };

std::string toString(Association association);
std::optional<Association> associationFromString(const std::string& text);

enum class ReviewStatus {
    Unreviewed,
    NeedsInvestigation,
    Benign,
    ConfirmedSuspicious
};

std::string toString(ReviewStatus status);
std::optional<ReviewStatus> reviewStatusFromString(const std::string& text);

struct SourceRef {
    Id artifactId = 0;
    std::int64_t recordIndex = 0;
    Id recordId = 0;
};

struct Timestamp {
    Micros utcUs = 0;
    std::string original;
    std::optional<std::string> assumedOffset;
};

struct Event {
    Id id = 0;
    SourceRef source;
    Category category = Category::Process;
    Timestamp time;

    std::string host;
    std::string hostKey;

    std::optional<std::string> user;
    std::optional<std::string> userKey;
    std::optional<std::string> processGuid;
    std::optional<std::string> parentProcessGuid;
    std::optional<std::uint32_t> pid;
    std::optional<std::uint32_t> parentPid;
    std::optional<std::string> image;
    std::optional<std::string> imageKey;
    std::optional<std::string> parentImage;
    std::optional<std::string> parentImageKey;
    std::optional<std::string> commandLine;
    std::optional<std::string> sha256;

    std::optional<std::string> destinationIp;
    std::optional<std::uint32_t> destinationPort;
    std::optional<std::string> destinationDomain;
    std::optional<std::string> protocol;
    std::optional<std::string> outcome;
    std::optional<std::string> sourceIp;
    std::optional<std::string> logonType;

    nlohmann::json fields = nlohmann::json::object();
};

struct Diagnostic {
    std::string code;
    std::string message;
    std::string file;
    std::optional<std::int64_t> recordIndex;
};

struct RawRecord {
    std::int64_t index = 0;
    nlohmann::json fields = nlohmann::json::object();
};

struct ImportContext {
    Id artifactId = 0;
    std::string artifactSha256;
    Category category = Category::Process;
    std::string format;
    std::string file;
    std::optional<std::string> defaultUtcOffset;
};

struct NormalizedResult {
    std::optional<Event> event;
    std::vector<Diagnostic> diagnostics;
};

struct CaseMeta {
    std::string caseId;
    std::string title;
    std::string analyst;
    std::string description;
    std::string createdUtc;
    std::string appVersion;
    int schemaVersion = 1;
};

struct ArtifactRow {
    Id id = 0;
    std::string category;
    std::string format;
    std::string originalPath;
    std::string snapshotRelpath;
    std::string sha256;
    std::int64_t byteSize = 0;
    std::string importedUtc;
    std::string sourceTool;
};

struct ImportSummary {
    int acceptedRecords = 0;
    int rejectedRecords = 0;
    int skippedFiles = 0;
    int importedFiles = 0;
    int failedFiles = 0;
    int events = 0;
    int omittedDiagnostics = 0;
    std::string status;
};

struct ImportRunRow {
    Id id = 0;
    std::string startedUtc;
    std::optional<std::string> finishedUtc;
    std::string status;
    std::string manifestJson;
    std::string manifestSha256;
    int acceptedCount = 0;
    int rejectedCount = 0;
    int skippedFiles = 0;
};

struct ManifestRef {
    Id importId = 0;
    std::string sha256;
};

struct RuleConfig {
    int schemaVersion = 1;
    std::string rulePackVersion = "1.0.0";
    std::vector<std::string> enabledRules;
    std::vector<std::string> officeImages;
    std::vector<std::string> shellImages;
    std::vector<std::string> scriptHosts;
    std::vector<std::string> scriptExtensions;
    std::vector<std::string> encodedSwitches;
    std::vector<std::string> writablePrefixes;
    int failedThreshold = 5;
    int failedWindowSeconds = 300;
    int successAfterSeconds = 600;
    int networkAfterSeconds = 120;
    int pidFallbackSeconds = 120;
    std::int64_t maxRecords = 100000;
    std::int64_t maxFileBytes = 52428800;
    std::int64_t maxPackageBytes = 209715200;
    std::int64_t maxRecordBytes = 262144;
    int maxDiagnostics = 1000;
    std::string rawJson;
    std::string sha256;
};

struct Indicator {
    std::string type;
    std::string value;
    std::string label;
};

struct IocSet {
    int schemaVersion = 1;
    std::vector<Indicator> indicators;
    std::string rawJson;
    std::string sha256;
};

struct AnalysisInput {
    std::vector<Event> events;
    std::unordered_map<Id, ArtifactRow> artifacts;
    std::string engineVersion = "1.0.0";
};

struct FindingDraft {
    std::string key;
    std::string ruleId;
    std::string ruleVersion = "1.0.0";
    std::string title;
    std::string explanation;
    Id subjectRecordId = 0;
    Severity severity = Severity::Low;
    Association association = Association::Direct;
    std::vector<std::pair<Id, std::string>> evidence;
    nlohmann::json details = nlohmann::json::object();
};

struct EventQuery {
    std::optional<Category> category;
    std::optional<std::string> hostKey;
    std::optional<std::string> userKey;
    std::optional<std::string> imageKey;
    std::optional<Micros> fromUs;
    std::optional<Micros> toUs;
};

struct AnalysisRunRow {
    Id id = 0;
    std::string startedUtc;
    std::optional<std::string> finishedUtc;
    std::string state;
    std::string rulesJson;
    std::string rulesSha256;
    std::string iocsJson;
    std::string iocsSha256;
    std::string engineVersion;
    std::string corpusSha256;
    std::int64_t eventCount = 0;
    std::int64_t observationCount = 0;
};

struct EvidenceRef {
    Id recordId = 0;
    std::string artifactSha256;
    std::string category;
    std::int64_t recordIndex = 0;
    std::string role;
};

struct FindingSummary {
    Id findingId = 0;
    std::string findingKey;
    std::string ruleId;
    std::string ruleVersion;
    std::optional<Id> subjectRecordId;
    Severity severity = Severity::Low;
    Association association = Association::Direct;
    std::string title;
    std::string explanation;
    ReviewStatus reviewStatus = ReviewStatus::Unreviewed;
    nlohmann::json details = nlohmann::json::object();
    std::vector<EvidenceRef> evidence;
};

struct ReviewEntry {
    Id reviewId = 0;
    std::string changedUtc;
    std::string actor;
    std::string oldStatus;
    std::string newStatus;
    std::string note;
};

struct FindingDetail {
    FindingSummary summary;
    std::vector<ReviewEntry> history;
};

struct RecordBundle {
    RawRecord record;
    ArtifactRow artifact;
    std::optional<Event> event;
};

struct IntegrityCheck {
    std::string kind = "artifact";
    Id artifactId = 0;
    std::string sha256;
    std::string snapshotRelpath;
    bool ok = false;
    std::string detail;
};

struct IntegrityReport {
    bool ok = false;
    std::vector<IntegrityCheck> artifacts;
};

struct ExportSummary {
    std::filesystem::path outputDirectory;
    bool integrityOk = false;
    bool wroteReport = false;
};

} // namespace caselens
