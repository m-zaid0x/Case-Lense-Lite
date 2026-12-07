PRAGMA foreign_keys=ON;
BEGIN IMMEDIATE;
CREATE TABLE case_meta (
 id INTEGER PRIMARY KEY CHECK(id=1), case_id TEXT NOT NULL,
 title TEXT NOT NULL, analyst TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
 created_utc TEXT NOT NULL, app_version TEXT NOT NULL, schema_version INTEGER NOT NULL
);
CREATE TABLE artifacts (
 artifact_id INTEGER PRIMARY KEY, category TEXT NOT NULL, format TEXT NOT NULL,
 original_path TEXT NOT NULL, snapshot_relpath TEXT NOT NULL,
 sha256 TEXT NOT NULL, byte_size INTEGER NOT NULL CHECK(byte_size>=0),
 imported_utc TEXT NOT NULL, source_tool TEXT NOT NULL,
 UNIQUE(sha256,category,format)
);
CREATE TABLE import_runs (
 import_id INTEGER PRIMARY KEY, started_utc TEXT NOT NULL, finished_utc TEXT,
 manifest_json TEXT NOT NULL, manifest_sha256 TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('running','complete','partial','failed','interrupted')),
 accepted_count INTEGER NOT NULL DEFAULT 0,
 rejected_count INTEGER NOT NULL DEFAULT 0, skipped_files INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE import_artifacts (
 import_id INTEGER NOT NULL REFERENCES import_runs(import_id),
 artifact_id INTEGER NOT NULL REFERENCES artifacts(artifact_id),
 outcome TEXT NOT NULL CHECK(outcome IN ('imported','duplicate')),
 PRIMARY KEY(import_id,artifact_id)
);
CREATE TABLE records (
 record_id INTEGER PRIMARY KEY,
 artifact_id INTEGER NOT NULL REFERENCES artifacts(artifact_id),
 record_index INTEGER NOT NULL CHECK(record_index>=1),
 raw_json TEXT NOT NULL, UNIQUE(artifact_id,record_index)
);
CREATE TABLE diagnostics (
 diagnostic_id INTEGER PRIMARY KEY, import_id INTEGER NOT NULL REFERENCES import_runs(import_id),
 artifact_id INTEGER REFERENCES artifacts(artifact_id), record_index INTEGER,
 file_path TEXT NOT NULL, level TEXT NOT NULL, code TEXT NOT NULL, message TEXT NOT NULL
);
CREATE TABLE events (
 event_id INTEGER PRIMARY KEY, record_id INTEGER NOT NULL UNIQUE REFERENCES records(record_id),
 category TEXT NOT NULL CHECK(category IN ('process','network','logon','task','autorun')),
 timestamp_us INTEGER NOT NULL, timestamp_original TEXT NOT NULL,
 timestamp_assumption TEXT,
 host TEXT NOT NULL, host_key TEXT NOT NULL, user TEXT, user_key TEXT,
 process_guid TEXT, parent_process_guid TEXT, process_id INTEGER, parent_process_id INTEGER,
 image TEXT, image_key TEXT, parent_image TEXT, parent_image_key TEXT,
 command_line TEXT, sha256 TEXT, destination_ip TEXT, destination_port INTEGER,
 destination_domain TEXT, protocol TEXT, outcome TEXT, source_ip TEXT, logon_type TEXT,
 fields_json TEXT NOT NULL
);
CREATE TABLE observations (
 observation_id INTEGER PRIMARY KEY, record_id INTEGER NOT NULL UNIQUE REFERENCES records(record_id),
 category TEXT NOT NULL CHECK(category IN ('task','autorun')),
 host TEXT NOT NULL, host_key TEXT NOT NULL, user TEXT,
 fields_json TEXT NOT NULL
);
CREATE TABLE analysis_runs (
 analysis_id INTEGER PRIMARY KEY, started_utc TEXT NOT NULL, finished_utc TEXT,
 state TEXT NOT NULL CHECK(state IN ('running','complete','failed','interrupted')),
 rules_json TEXT NOT NULL, rules_sha256 TEXT NOT NULL,
 iocs_json TEXT NOT NULL, iocs_sha256 TEXT NOT NULL,
 engine_version TEXT NOT NULL, corpus_sha256 TEXT NOT NULL,
 event_count INTEGER NOT NULL, observation_count INTEGER NOT NULL
);
CREATE TABLE findings (
 finding_id INTEGER PRIMARY KEY, finding_key TEXT NOT NULL UNIQUE,
 rule_id TEXT NOT NULL, rule_version TEXT NOT NULL,
 subject_record_id INTEGER REFERENCES records(record_id),
 review_status TEXT NOT NULL DEFAULT 'unreviewed'
 CHECK(review_status IN ('unreviewed','needs-investigation','benign','confirmed-suspicious')),
 first_seen_utc TEXT NOT NULL
);
CREATE TABLE finding_occurrences (
 occurrence_id INTEGER PRIMARY KEY, finding_id INTEGER NOT NULL REFERENCES findings(finding_id),
 analysis_id INTEGER NOT NULL REFERENCES analysis_runs(analysis_id),
 severity TEXT NOT NULL CHECK(severity IN ('low','medium','high')),
 title TEXT NOT NULL, explanation TEXT NOT NULL,
 association TEXT NOT NULL CHECK(association IN ('direct','strong','tentative')),
 details_json TEXT NOT NULL, UNIQUE(finding_id,analysis_id)
);
CREATE TABLE finding_evidence (
 occurrence_id INTEGER NOT NULL REFERENCES finding_occurrences(occurrence_id),
 record_id INTEGER NOT NULL REFERENCES records(record_id),
 evidence_role TEXT NOT NULL, PRIMARY KEY(occurrence_id,record_id,evidence_role)
);
CREATE TABLE review_history (
 review_id INTEGER PRIMARY KEY, finding_id INTEGER NOT NULL REFERENCES findings(finding_id),
 changed_utc TEXT NOT NULL, actor TEXT NOT NULL, old_status TEXT NOT NULL,
 new_status TEXT NOT NULL, note TEXT NOT NULL
);
CREATE TABLE reports (
 report_id INTEGER PRIMARY KEY, analysis_id INTEGER NOT NULL REFERENCES analysis_runs(analysis_id),
 generated_utc TEXT NOT NULL, output_relpath TEXT NOT NULL,
 integrity_ok INTEGER NOT NULL CHECK(integrity_ok IN (0,1)), metadata_json TEXT NOT NULL
);
CREATE INDEX idx_event_time ON events(timestamp_us,event_id);
CREATE INDEX idx_event_guid ON events(host_key,process_guid,timestamp_us);
CREATE INDEX idx_event_pid ON events(host_key,process_id,timestamp_us);
CREATE INDEX idx_logon ON events(host_key,user_key,source_ip,timestamp_us);
CREATE INDEX idx_record_artifact ON records(artifact_id,record_index);
PRAGMA user_version=1;
COMMIT;
