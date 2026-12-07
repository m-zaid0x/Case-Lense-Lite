// CaseLens Lite - src/storage/Repositories.cpp
// All SQL queries for CaseLens Lite.

#include <caselens/Repositories.hpp>
#include <caselens/Errors.hpp>
#include <caselens/Time.hpp>

#include <algorithm>
#include <functional>
#include <utility>

namespace caselens::repo {
namespace {

constexpr const char* kEventColumns =
    "e.event_id,e.record_id,r.artifact_id,r.record_index,e.category,"
    "e.timestamp_us,e.timestamp_original,e.timestamp_assumption,"
    "e.host,e.host_key,e.user,e.user_key,e.process_guid,e.parent_process_guid,"
    "e.process_id,e.parent_process_id,e.image,e.image_key,e.parent_image,"
    "e.parent_image_key,e.command_line,e.sha256,e.destination_ip,"
    "e.destination_port,e.destination_domain,e.protocol,e.outcome,e.source_ip,"
    "e.logon_type,e.fields_json";

std::optional<std::uint32_t> optionalU32(const Statement& statement, int column) {
    const auto value = statement.columnOptionalInt64(column);
    if (!value.has_value()) {
        return std::nullopt;
    }
    return static_cast<std::uint32_t>(*value);
}

std::optional<std::int64_t> optionalU32AsInt(const std::optional<std::uint32_t>& value) {
    if (!value.has_value()) {
        return std::nullopt;
    }
    return static_cast<std::int64_t>(*value);
}

Event readEvent(Statement& statement) {
    Event event;
    event.id = statement.columnInt64(0);
    event.source.recordId = statement.columnInt64(1);
    event.source.artifactId = statement.columnInt64(2);
    event.source.recordIndex = statement.columnInt64(3);
    event.category = categoryFromString(statement.columnText(4)).value_or(Category::Process);
    event.time.utcUs = statement.columnInt64(5);
    event.time.original = statement.columnText(6);
    event.time.assumedOffset = statement.columnOptionalText(7);
    event.host = statement.columnText(8);
    event.hostKey = statement.columnText(9);
    event.user = statement.columnOptionalText(10);
    event.userKey = statement.columnOptionalText(11);
    event.processGuid = statement.columnOptionalText(12);
    event.parentProcessGuid = statement.columnOptionalText(13);
    event.pid = optionalU32(statement, 14);
    event.parentPid = optionalU32(statement, 15);
    event.image = statement.columnOptionalText(16);
    event.imageKey = statement.columnOptionalText(17);
    event.parentImage = statement.columnOptionalText(18);
    event.parentImageKey = statement.columnOptionalText(19);
    event.commandLine = statement.columnOptionalText(20);
    event.sha256 = statement.columnOptionalText(21);
    event.destinationIp = statement.columnOptionalText(22);
    event.destinationPort = optionalU32(statement, 23);
    event.destinationDomain = statement.columnOptionalText(24);
    event.protocol = statement.columnOptionalText(25);
    event.outcome = statement.columnOptionalText(26);
    event.sourceIp = statement.columnOptionalText(27);
    event.logonType = statement.columnOptionalText(28);
    try {
        event.fields = nlohmann::json::parse(statement.columnText(29));
    } catch (...) {
        event.fields = nlohmann::json::object();
    }
    return event;
}

ImportRunRow readImportRun(const Statement& statement) {
    ImportRunRow run;
    run.id = statement.columnInt64(0);
    run.startedUtc = statement.columnText(1);
    run.finishedUtc = statement.columnOptionalText(2);
    run.status = statement.columnText(3);
    run.manifestJson = statement.columnText(4);
    run.manifestSha256 = statement.columnText(5);
    run.acceptedCount = statement.columnInt(6);
    run.rejectedCount = statement.columnInt(7);
    run.skippedFiles = statement.columnInt(8);
    return run;
}

ArtifactRow readArtifact(Statement& statement) {
    ArtifactRow artifact;
    artifact.id = statement.columnInt64(0);
    artifact.category = statement.columnText(1);
    artifact.format = statement.columnText(2);
    artifact.originalPath = statement.columnText(3);
    artifact.snapshotRelpath = statement.columnText(4);
    artifact.sha256 = statement.columnText(5);
    artifact.byteSize = statement.columnInt64(6);
    artifact.importedUtc = statement.columnText(7);
    artifact.sourceTool = statement.columnText(8);
    return artifact;
}

std::string severityName(Severity severity) {
    return toString(severity);
}

std::string associationName(Association association) {
    return toString(association);
}

void bindEvent(Statement& statement, Id recordId, const Event& event) {
    statement.bindInt64(1, recordId)
        .bindText(2, toString(event.category))
        .bindInt64(3, event.time.utcUs)
        .bindText(4, event.time.original)
        .bindOptionalText(5, event.time.assumedOffset)
        .bindText(6, event.host)
        .bindText(7, event.hostKey)
        .bindOptionalText(8, event.user)
        .bindOptionalText(9, event.userKey)
        .bindOptionalText(10, event.processGuid)
        .bindOptionalText(11, event.parentProcessGuid)
        .bindOptionalInt64(12, optionalU32AsInt(event.pid))
        .bindOptionalInt64(13, optionalU32AsInt(event.parentPid))
        .bindOptionalText(14, event.image)
        .bindOptionalText(15, event.imageKey)
        .bindOptionalText(16, event.parentImage)
        .bindOptionalText(17, event.parentImageKey)
        .bindOptionalText(18, event.commandLine)
        .bindOptionalText(19, event.sha256)
        .bindOptionalText(20, event.destinationIp)
        .bindOptionalInt64(21, optionalU32AsInt(event.destinationPort))
        .bindOptionalText(22, event.destinationDomain)
        .bindOptionalText(23, event.protocol)
        .bindOptionalText(24, event.outcome)
        .bindOptionalText(25, event.sourceIp)
        .bindOptionalText(26, event.logonType)
        .bindText(27, event.fields.dump());
}

struct BindValue {
    enum class Kind { Text, Int64 } kind;
    std::string text;
    std::int64_t number = 0;
};

std::string buildWhere(const EventQuery& query, std::vector<BindValue>& binds) {
    std::string where = " WHERE 1=1";
    if (query.category.has_value()) {
        where += " AND e.category=?";
        binds.push_back({BindValue::Kind::Text, toString(*query.category), 0});
    }
    if (query.hostKey.has_value()) {
        where += " AND e.host_key=?";
        binds.push_back({BindValue::Kind::Text, *query.hostKey, 0});
    }
    if (query.userKey.has_value()) {
        where += " AND e.user_key=?";
        binds.push_back({BindValue::Kind::Text, *query.userKey, 0});
    }
    if (query.imageKey.has_value()) {
        where += " AND e.image_key=?";
        binds.push_back({BindValue::Kind::Text, *query.imageKey, 0});
    }
    if (query.fromUs.has_value()) {
        where += " AND e.timestamp_us>=?";
        binds.push_back({BindValue::Kind::Int64, {}, *query.fromUs});
    }
    if (query.toUs.has_value()) {
        where += " AND e.timestamp_us<=?";
        binds.push_back({BindValue::Kind::Int64, {}, *query.toUs});
    }
    return where;
}

void bindValues(Statement& statement, const std::vector<BindValue>& binds, int startIndex = 1) {
    int index = startIndex;
    for (const auto& bind : binds) {
        if (bind.kind == BindValue::Kind::Text) {
            statement.bindText(index, bind.text);
        } else {
            statement.bindInt64(index, bind.number);
        }
        ++index;
    }
}

void loadEvidence(Database& db, Id occurrenceId, std::vector<EvidenceRef>& evidence) {
    Statement statement = db.prepare(
        "SELECT fe.record_id, a.sha256, a.category, r.record_index, fe.evidence_role "
        "FROM finding_evidence fe "
        "JOIN records r ON r.record_id=fe.record_id "
        "JOIN artifacts a ON a.artifact_id=r.artifact_id "
        "WHERE fe.occurrence_id=? ORDER BY fe.record_id, fe.evidence_role;");
    statement.bindInt64(1, occurrenceId);
    while (statement.step()) {
        EvidenceRef ref;
        ref.recordId = statement.columnInt64(0);
        ref.artifactSha256 = statement.columnText(1);
        ref.category = statement.columnText(2);
        ref.recordIndex = statement.columnInt64(3);
        ref.role = statement.columnText(4);
        evidence.push_back(ref);
    }
}

} // namespace

void insertCaseMeta(Database& db, const CaseMeta& meta) {
    Statement statement = db.prepare(
        "INSERT INTO case_meta(id,case_id,title,analyst,description,created_utc,"
        "app_version,schema_version) VALUES(1,?,?,?,?,?,?,?);");
    statement.bindText(1, meta.caseId)
        .bindText(2, meta.title)
        .bindText(3, meta.analyst)
        .bindText(4, meta.description)
        .bindText(5, meta.createdUtc)
        .bindText(6, meta.appVersion)
        .bindInt(7, meta.schemaVersion);
    statement.step();
}

CaseMeta loadCaseMeta(Database& db) {
    Statement statement = db.prepare(
        "SELECT case_id,title,analyst,description,created_utc,app_version,schema_version "
        "FROM case_meta WHERE id=1;");
    if (!statement.step()) {
        throw CaseLensError(ErrorCode::InvalidRequest, "case metadata is missing");
    }
    CaseMeta meta;
    meta.caseId = statement.columnText(0);
    meta.title = statement.columnText(1);
    meta.analyst = statement.columnText(2);
    meta.description = statement.columnText(3);
    meta.createdUtc = statement.columnText(4);
    meta.appVersion = statement.columnText(5);
    meta.schemaVersion = statement.columnInt(6);
    return meta;
}

void markInterruptedRuns(Database& db, const std::string& nowUtc) {
    {
        Statement statement = db.prepare(
            "UPDATE import_runs SET status='interrupted', finished_utc=? "
            "WHERE status='running';");
        statement.bindText(1, nowUtc);
        statement.step();
    }
    {
        Statement statement = db.prepare(
            "UPDATE analysis_runs SET state='interrupted', finished_utc=? "
            "WHERE state='running';");
        statement.bindText(1, nowUtc);
        statement.step();
    }
}

Id beginImportRun(Database& db, const std::string& startedUtc,
                  const std::string& manifestJson, const std::string& manifestSha256) {
    Statement statement = db.prepare(
        "INSERT INTO import_runs(started_utc,manifest_json,manifest_sha256,status) "
        "VALUES(?,?,?,'running');");
    statement.bindText(1, startedUtc)
        .bindText(2, manifestJson)
        .bindText(3, manifestSha256);
    statement.step();
    return db.lastInsertRowid();
}

void updateImportRunCounts(Database& db, Id importId, int accepted, int rejected, int skipped) {
    Statement statement = db.prepare(
        "UPDATE import_runs SET accepted_count=?,rejected_count=?,skipped_files=? "
        "WHERE import_id=?;");
    statement.bindInt(1, accepted)
        .bindInt(2, rejected)
        .bindInt(3, skipped)
        .bindInt64(4, importId);
    statement.step();
}

void finishImportRun(Database& db, Id importId, const std::string& status,
                     const std::string& finishedUtc) {
    Statement statement = db.prepare(
        "UPDATE import_runs SET status=?,finished_utc=? WHERE import_id=?;");
    statement.bindText(1, status)
        .bindText(2, finishedUtc)
        .bindInt64(3, importId);
    statement.step();
}

std::optional<ArtifactRow> findArtifact(Database& db, const std::string& sha256,
                                        const std::string& category,
                                        const std::string& format) {
    Statement statement = db.prepare(
        "SELECT artifact_id,category,format,original_path,snapshot_relpath,sha256,"
        "byte_size,imported_utc,source_tool FROM artifacts "
        "WHERE sha256=? AND category=? AND format=?;");
    statement.bindText(1, sha256).bindText(2, category).bindText(3, format);
    if (!statement.step()) {
        return std::nullopt;
    }
    return readArtifact(statement);
}

Id insertArtifact(Database& db, const ArtifactRow& artifact) {
    Statement statement = db.prepare(
        "INSERT INTO artifacts(category,format,original_path,snapshot_relpath,sha256,"
        "byte_size,imported_utc,source_tool) VALUES(?,?,?,?,?,?,?,?);");
    statement.bindText(1, artifact.category)
        .bindText(2, artifact.format)
        .bindText(3, artifact.originalPath)
        .bindText(4, artifact.snapshotRelpath)
        .bindText(5, artifact.sha256)
        .bindInt64(6, artifact.byteSize)
        .bindText(7, artifact.importedUtc)
        .bindText(8, artifact.sourceTool);
    statement.step();
    return db.lastInsertRowid();
}

void linkImportArtifact(Database& db, Id importId, Id artifactId, const std::string& outcome) {
    Statement statement = db.prepare(
        "INSERT INTO import_artifacts(import_id,artifact_id,outcome) VALUES(?,?,?);");
    statement.bindInt64(1, importId).bindInt64(2, artifactId).bindText(3, outcome);
    statement.step();
}

Id insertRecord(Database& db, Id artifactId, std::int64_t recordIndex,
                const std::string& rawJson) {
    Statement statement = db.prepare(
        "INSERT INTO records(artifact_id,record_index,raw_json) VALUES(?,?,?);");
    statement.bindInt64(1, artifactId)
        .bindInt64(2, recordIndex)
        .bindText(3, rawJson);
    statement.step();
    return db.lastInsertRowid();
}

void insertEvent(Database& db, Id recordId, const Event& event) {
    Statement statement = db.prepare(
        "INSERT INTO events(record_id,category,timestamp_us,timestamp_original,"
        "timestamp_assumption,host,host_key,user,user_key,process_guid,"
        "parent_process_guid,process_id,parent_process_id,image,image_key,"
        "parent_image,parent_image_key,command_line,sha256,destination_ip,"
        "destination_port,destination_domain,protocol,outcome,source_ip,logon_type,"
        "fields_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);");
    bindEvent(statement, recordId, event);
    statement.step();
}

void insertDiagnostic(Database& db, Id importId, std::optional<Id> artifactId,
                      std::optional<std::int64_t> recordIndex,
                      const std::string& filePath, const std::string& level,
                      const std::string& code, const std::string& message) {
    Statement statement = db.prepare(
        "INSERT INTO diagnostics(import_id,artifact_id,record_index,file_path,level,code,message) "
        "VALUES(?,?,?,?,?,?,?);");
    statement.bindInt64(1, importId)
        .bindOptionalInt64(2, artifactId)
        .bindOptionalInt64(3, recordIndex)
        .bindText(4, filePath)
        .bindText(5, level)
        .bindText(6, code)
        .bindText(7, message);
    statement.step();
}

std::vector<Diagnostic> listDiagnostics(Database& db, Id importId) {
    Statement statement = db.prepare(
        "SELECT code,message,file_path,record_index FROM diagnostics "
        "WHERE import_id=? ORDER BY diagnostic_id;");
    statement.bindInt64(1, importId);
    std::vector<Diagnostic> diagnostics;
    while (statement.step()) {
        Diagnostic diagnostic;
        diagnostic.code = statement.columnText(0);
        diagnostic.message = statement.columnText(1);
        diagnostic.file = statement.columnText(2);
        diagnostic.recordIndex = statement.columnOptionalInt64(3);
        diagnostics.push_back(std::move(diagnostic));
    }
    return diagnostics;
}

std::vector<ArtifactRow> listArtifacts(Database& db) {
    Statement statement = db.prepare(
        "SELECT artifact_id,category,format,original_path,snapshot_relpath,sha256,"
        "byte_size,imported_utc,source_tool FROM artifacts ORDER BY artifact_id;");
    std::vector<ArtifactRow> artifacts;
    while (statement.step()) {
        artifacts.push_back(readArtifact(statement));
    }
    return artifacts;
}

std::optional<ArtifactRow> getArtifact(Database& db, Id artifactId) {
    Statement statement = db.prepare(
        "SELECT artifact_id,category,format,original_path,snapshot_relpath,sha256,"
        "byte_size,imported_utc,source_tool FROM artifacts WHERE artifact_id=?;");
    statement.bindInt64(1, artifactId);
    if (!statement.step()) {
        return std::nullopt;
    }
    return readArtifact(statement);
}

std::vector<Event> loadEvents(Database& db) {
    Statement statement = db.prepare(
        std::string("SELECT ") + kEventColumns +
        " FROM events e JOIN records r ON r.record_id=e.record_id "
        "ORDER BY e.timestamp_us ASC, e.event_id ASC;");
    std::vector<Event> events;
    while (statement.step()) {
        events.push_back(readEvent(statement));
    }
    return events;
}

std::vector<Event> queryEvents(Database& db, const EventQuery& query, int limit,
                               int offset, std::int64_t& total) {
    std::vector<BindValue> binds;
    const std::string where = buildWhere(query, binds);

    {
        Statement countStatement = db.prepare(
            "SELECT COUNT(*) FROM events e" + where + ";");
        bindValues(countStatement, binds);
        if (!countStatement.step()) {
            throw CaseLensError(ErrorCode::DbFailed, "cannot count timeline rows");
        }
        total = countStatement.columnInt64(0);
    }

    Statement statement = db.prepare(
        std::string("SELECT ") + kEventColumns +
        " FROM events e JOIN records r ON r.record_id=e.record_id" + where +
        " ORDER BY e.timestamp_us ASC, e.event_id ASC LIMIT ? OFFSET ?;");
    bindValues(statement, binds);
    statement.bindInt(static_cast<int>(binds.size()) + 1, limit);
    statement.bindInt(static_cast<int>(binds.size()) + 2, offset);

    std::vector<Event> events;
    while (statement.step()) {
        events.push_back(readEvent(statement));
    }
    return events;
}

std::optional<Event> getEvent(Database& db, Id eventId) {
    Statement statement = db.prepare(
        std::string("SELECT ") + kEventColumns +
        " FROM events e JOIN records r ON r.record_id=e.record_id "
        "WHERE e.event_id=?;");
    statement.bindInt64(1, eventId);
    if (!statement.step()) {
        return std::nullopt;
    }
    return readEvent(statement);
}

std::optional<Event> getEventByRecord(Database& db, Id recordId) {
    Statement statement = db.prepare(
        std::string("SELECT ") + kEventColumns +
        " FROM events e JOIN records r ON r.record_id=e.record_id "
        "WHERE e.record_id=?;");
    statement.bindInt64(1, recordId);
    if (!statement.step()) {
        return std::nullopt;
    }
    return readEvent(statement);
}

RecordBundle getRecordBundle(Database& db, Id recordId) {
    Statement statement = db.prepare(
        "SELECT r.record_id,r.record_index,r.raw_json,a.artifact_id,a.category,a.format,"
        "a.original_path,a.snapshot_relpath,a.sha256,a.byte_size,a.imported_utc,a.source_tool "
        "FROM records r JOIN artifacts a ON a.artifact_id=r.artifact_id "
        "WHERE r.record_id=?;");
    statement.bindInt64(1, recordId);
    if (!statement.step()) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "record not found: " + std::to_string(recordId));
    }

    RecordBundle bundle;
    bundle.record.index = statement.columnInt64(1);
    try {
        bundle.record.fields = nlohmann::json::parse(statement.columnText(2));
    } catch (...) {
        bundle.record.fields = nlohmann::json::object();
    }
    bundle.artifact.id = statement.columnInt64(3);
    bundle.artifact.category = statement.columnText(4);
    bundle.artifact.format = statement.columnText(5);
    bundle.artifact.originalPath = statement.columnText(6);
    bundle.artifact.snapshotRelpath = statement.columnText(7);
    bundle.artifact.sha256 = statement.columnText(8);
    bundle.artifact.byteSize = statement.columnInt64(9);
    bundle.artifact.importedUtc = statement.columnText(10);
    bundle.artifact.sourceTool = statement.columnText(11);
    bundle.event = getEventByRecord(db, recordId);
    return bundle;
}

Id beginAnalysisRun(Database& db, const AnalysisRunRow& run) {
    Statement statement = db.prepare(
        "INSERT INTO analysis_runs(started_utc,state,rules_json,rules_sha256,iocs_json,"
        "iocs_sha256,engine_version,corpus_sha256,event_count,observation_count) "
        "VALUES(?,'running',?,?,?,?,?,?,?,?);");
    statement.bindText(1, run.startedUtc)
        .bindText(2, run.rulesJson)
        .bindText(3, run.rulesSha256)
        .bindText(4, run.iocsJson)
        .bindText(5, run.iocsSha256)
        .bindText(6, run.engineVersion)
        .bindText(7, run.corpusSha256)
        .bindInt64(8, run.eventCount)
        .bindInt64(9, run.observationCount);
    statement.step();
    return db.lastInsertRowid();
}

void finishAnalysisRun(Database& db, Id analysisId, const std::string& state,
                       const std::string& finishedUtc) {
    Statement statement = db.prepare(
        "UPDATE analysis_runs SET state=?,finished_utc=? WHERE analysis_id=?;");
    statement.bindText(1, state)
        .bindText(2, finishedUtc)
        .bindInt64(3, analysisId);
    statement.step();
}

std::optional<Id> latestCompletedAnalysis(Database& db) {
    Statement statement = db.prepare(
        "SELECT analysis_id FROM analysis_runs WHERE state='complete' "
        "ORDER BY analysis_id DESC LIMIT 1;");
    if (!statement.step()) {
        return std::nullopt;
    }
    return statement.columnInt64(0);
}

AnalysisRunRow getAnalysisRun(Database& db, Id analysisId) {
    Statement statement = db.prepare(
        "SELECT analysis_id,started_utc,finished_utc,state,rules_json,rules_sha256,"
        "iocs_json,iocs_sha256,engine_version,corpus_sha256,event_count,observation_count "
        "FROM analysis_runs WHERE analysis_id=?;");
    statement.bindInt64(1, analysisId);
    if (!statement.step()) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "analysis run not found: " + std::to_string(analysisId));
    }
    AnalysisRunRow run;
    run.id = statement.columnInt64(0);
    run.startedUtc = statement.columnText(1);
    run.finishedUtc = statement.columnOptionalText(2);
    run.state = statement.columnText(3);
    run.rulesJson = statement.columnText(4);
    run.rulesSha256 = statement.columnText(5);
    run.iocsJson = statement.columnText(6);
    run.iocsSha256 = statement.columnText(7);
    run.engineVersion = statement.columnText(8);
    run.corpusSha256 = statement.columnText(9);
    run.eventCount = statement.columnInt64(10);
    run.observationCount = statement.columnInt64(11);
    return run;
}

std::optional<Id> findFindingByKey(Database& db, const std::string& key) {
    Statement statement = db.prepare(
        "SELECT finding_id FROM findings WHERE finding_key=?;");
    statement.bindText(1, key);
    if (!statement.step()) {
        return std::nullopt;
    }
    return statement.columnInt64(0);
}

Id insertFinding(Database& db, const std::string& key, const std::string& ruleId,
                 const std::string& ruleVersion, std::optional<Id> subjectRecordId,
                 const std::string& firstSeenUtc) {
    Statement statement = db.prepare(
        "INSERT INTO findings(finding_key,rule_id,rule_version,subject_record_id,"
        "review_status,first_seen_utc) VALUES(?,?,?,?,'unreviewed',?);");
    statement.bindText(1, key)
        .bindText(2, ruleId)
        .bindText(3, ruleVersion)
        .bindOptionalInt64(4, subjectRecordId)
        .bindText(5, firstSeenUtc);
    statement.step();
    return db.lastInsertRowid();
}

Id insertOccurrence(Database& db, Id findingId, Id analysisId, Severity severity,
                    const std::string& title, const std::string& explanation,
                    Association association, const std::string& detailsJson) {
    Statement statement = db.prepare(
        "INSERT INTO finding_occurrences(finding_id,analysis_id,severity,title,"
        "explanation,association,details_json) VALUES(?,?,?,?,?,?,?);");
    statement.bindInt64(1, findingId)
        .bindInt64(2, analysisId)
        .bindText(3, severityName(severity))
        .bindText(4, title)
        .bindText(5, explanation)
        .bindText(6, associationName(association))
        .bindText(7, detailsJson);
    statement.step();
    return db.lastInsertRowid();
}

void insertFindingEvidence(Database& db, Id occurrenceId, Id recordId,
                           const std::string& role) {
    Statement statement = db.prepare(
        "INSERT INTO finding_evidence(occurrence_id,record_id,evidence_role) "
        "VALUES(?,?,?);");
    statement.bindInt64(1, occurrenceId)
        .bindInt64(2, recordId)
        .bindText(3, role);
    statement.step();
}

std::vector<FindingSummary> listFindings(Database& db, Id analysisId,
                                         std::optional<Severity> severity) {
    std::string sql =
        "SELECT f.finding_id,f.finding_key,f.rule_id,f.rule_version,f.subject_record_id,"
        "o.occurrence_id,o.severity,o.association,o.title,o.explanation,o.details_json,"
        "f.review_status FROM findings f "
        "JOIN finding_occurrences o ON o.finding_id=f.finding_id "
        "WHERE o.analysis_id=?";
    if (severity.has_value()) {
        sql += " AND o.severity=?";
    }
    sql += " ORDER BY CASE o.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END,"
           " f.finding_id;";

    Statement statement = db.prepare(sql);
    statement.bindInt64(1, analysisId);
    if (severity.has_value()) {
        statement.bindText(2, severityName(*severity));
    }

    std::vector<FindingSummary> findings;
    std::vector<Id> occurrenceIds;
    while (statement.step()) {
        FindingSummary summary;
        summary.findingId = statement.columnInt64(0);
        summary.findingKey = statement.columnText(1);
        summary.ruleId = statement.columnText(2);
        summary.ruleVersion = statement.columnText(3);
        summary.subjectRecordId = statement.columnOptionalInt64(4);
        occurrenceIds.push_back(statement.columnInt64(5));
        summary.severity = severityFromString(statement.columnText(6)).value_or(Severity::Low);
        summary.association =
            associationFromString(statement.columnText(7)).value_or(Association::Direct);
        summary.title = statement.columnText(8);
        summary.explanation = statement.columnText(9);
        try {
            summary.details = nlohmann::json::parse(statement.columnText(10));
        } catch (...) {
            summary.details = nlohmann::json::object();
        }
        summary.reviewStatus =
            reviewStatusFromString(statement.columnText(11)).value_or(ReviewStatus::Unreviewed);
        findings.push_back(std::move(summary));
    }

    for (std::size_t i = 0; i < findings.size(); ++i) {
        loadEvidence(db, occurrenceIds[i], findings[i].evidence);
    }
    return findings;
}

FindingDetail getFinding(Database& db, Id findingId, Id analysisId) {
    Statement statement = db.prepare(
        "SELECT f.finding_id,f.finding_key,f.rule_id,f.rule_version,f.subject_record_id,"
        "o.occurrence_id,o.severity,o.association,o.title,o.explanation,o.details_json,"
        "f.review_status FROM findings f "
        "JOIN finding_occurrences o ON o.finding_id=f.finding_id "
        "WHERE f.finding_id=? AND o.analysis_id=?;");
    statement.bindInt64(1, findingId).bindInt64(2, analysisId);
    if (!statement.step()) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "finding not found in the selected analysis");
    }

    FindingDetail detail;
    detail.summary.findingId = statement.columnInt64(0);
    detail.summary.findingKey = statement.columnText(1);
    detail.summary.ruleId = statement.columnText(2);
    detail.summary.ruleVersion = statement.columnText(3);
    detail.summary.subjectRecordId = statement.columnOptionalInt64(4);
    const Id occurrenceId = statement.columnInt64(5);
    detail.summary.severity = severityFromString(statement.columnText(6)).value_or(Severity::Low);
    detail.summary.association =
        associationFromString(statement.columnText(7)).value_or(Association::Direct);
    detail.summary.title = statement.columnText(8);
    detail.summary.explanation = statement.columnText(9);
    try {
        detail.summary.details = nlohmann::json::parse(statement.columnText(10));
    } catch (...) {
        detail.summary.details = nlohmann::json::object();
    }
    detail.summary.reviewStatus =
        reviewStatusFromString(statement.columnText(11)).value_or(ReviewStatus::Unreviewed);
    loadEvidence(db, occurrenceId, detail.summary.evidence);
    detail.history = getReviewHistory(db, findingId);
    return detail;
}

std::vector<ReviewEntry> getReviewHistory(Database& db, Id findingId) {
    Statement statement = db.prepare(
        "SELECT review_id,changed_utc,actor,old_status,new_status,note "
        "FROM review_history WHERE finding_id=? ORDER BY review_id;");
    statement.bindInt64(1, findingId);
    std::vector<ReviewEntry> history;
    while (statement.step()) {
        ReviewEntry entry;
        entry.reviewId = statement.columnInt64(0);
        entry.changedUtc = statement.columnText(1);
        entry.actor = statement.columnText(2);
        entry.oldStatus = statement.columnText(3);
        entry.newStatus = statement.columnText(4);
        entry.note = statement.columnText(5);
        history.push_back(std::move(entry));
    }
    return history;
}

void insertReview(Database& db, Id findingId, const std::string& changedUtc,
                  const std::string& actor, const std::string& oldStatus,
                  const std::string& newStatus, const std::string& note) {
    Statement statement = db.prepare(
        "INSERT INTO review_history(finding_id,changed_utc,actor,old_status,new_status,note) "
        "VALUES(?,?,?,?,?,?);");
    statement.bindInt64(1, findingId)
        .bindText(2, changedUtc)
        .bindText(3, actor)
        .bindText(4, oldStatus)
        .bindText(5, newStatus)
        .bindText(6, note);
    statement.step();
}

void updateFindingReviewStatus(Database& db, Id findingId, const std::string& status) {
    Statement statement = db.prepare(
        "UPDATE findings SET review_status=? WHERE finding_id=?;");
    statement.bindText(1, status).bindInt64(2, findingId);
    statement.step();
}

std::string getFindingReviewStatus(Database& db, Id findingId) {
    Statement statement = db.prepare(
        "SELECT review_status FROM findings WHERE finding_id=?;");
    statement.bindInt64(1, findingId);
    if (!statement.step()) {
        throw CaseLensError(ErrorCode::InvalidRequest,
                            "finding not found: " + std::to_string(findingId));
    }
    return statement.columnText(0);
}

bool findingInCompletedAnalysis(Database& db, Id findingId, Id analysisId) {
    Statement statement = db.prepare(
        "SELECT 1 FROM finding_occurrences o "
        "JOIN analysis_runs a ON a.analysis_id=o.analysis_id "
        "WHERE o.finding_id=? AND o.analysis_id=? AND a.state='complete';");
    statement.bindInt64(1, findingId).bindInt64(2, analysisId);
    return statement.step();
}

bool findingInAnyCompletedAnalysis(Database& db, Id findingId) {
    Statement statement = db.prepare(
        "SELECT 1 FROM finding_occurrences o "
        "JOIN analysis_runs a ON a.analysis_id=o.analysis_id "
        "WHERE o.finding_id=? AND a.state='complete' LIMIT 1;");
    statement.bindInt64(1, findingId);
    return statement.step();
}

void insertReport(Database& db, Id analysisId, const std::string& generatedUtc,
                  const std::string& outputRelpath, bool integrityOk,
                  const std::string& metadataJson) {
    Statement statement = db.prepare(
        "INSERT INTO reports(analysis_id,generated_utc,output_relpath,integrity_ok,"
        "metadata_json) VALUES(?,?,?,?,?);");
    statement.bindInt64(1, analysisId)
        .bindText(2, generatedUtc)
        .bindText(3, outputRelpath)
        .bindInt(4, integrityOk ? 1 : 0)
        .bindText(5, metadataJson);
    statement.step();
}

std::int64_t countEvents(Database& db) {
    Statement statement = db.prepare("SELECT COUNT(*) FROM events;");
    if (!statement.step()) {
        return 0;
    }
    return statement.columnInt64(0);
}

std::int64_t countRecords(Database& db) {
    Statement statement = db.prepare("SELECT COUNT(*) FROM records;");
    if (!statement.step()) {
        return 0;
    }
    return statement.columnInt64(0);
}

std::optional<Id> latestImportId(Database& db) {
    Statement statement = db.prepare(
        "SELECT import_id FROM import_runs ORDER BY import_id DESC LIMIT 1;");
    if (!statement.step()) {
        return std::nullopt;
    }
    return statement.columnInt64(0);
}

std::optional<ImportRunRow> latestImportRun(Database& db) {
    Statement statement = db.prepare(
        "SELECT import_id,started_utc,finished_utc,status,manifest_json,"
        "manifest_sha256,accepted_count,rejected_count,skipped_files "
        "FROM import_runs ORDER BY import_id DESC LIMIT 1;");
    if (!statement.step()) {
        return std::nullopt;
    }
    return readImportRun(statement);
}

std::vector<ImportRunRow> listImportRuns(Database& db) {
    Statement statement = db.prepare(
        "SELECT import_id,started_utc,finished_utc,status,manifest_json,"
        "manifest_sha256,accepted_count,rejected_count,skipped_files "
        "FROM import_runs ORDER BY import_id;");
    std::vector<ImportRunRow> runs;
    while (statement.step()) {
        runs.push_back(readImportRun(statement));
    }
    return runs;
}

std::vector<ManifestRef> listManifestRefs(Database& db) {
    Statement statement = db.prepare(
        "SELECT import_id,manifest_sha256 FROM import_runs ORDER BY import_id;");
    std::vector<ManifestRef> refs;
    while (statement.step()) {
        ManifestRef ref;
        ref.importId = statement.columnInt64(0);
        ref.sha256 = statement.columnText(1);
        refs.push_back(std::move(ref));
    }
    return refs;
}

} // namespace caselens::repo
