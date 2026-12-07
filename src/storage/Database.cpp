// CaseLens Lite - src/storage/Database.cpp
// SQLite C API RAII wrappers.

#include <caselens/Database.hpp>
#include <caselens/Errors.hpp>

#include <sqlite3.h>

#include <utility>

namespace caselens {
namespace {

[[noreturn]] void throwDb(sqlite3* db, const std::string& context) {
    const char* message = db != nullptr ? sqlite3_errmsg(db) : "database is closed";
    throw CaseLensError(ErrorCode::DbFailed, context + ": " + (message ? message : "unknown"));
}

} // namespace

Database::~Database() {
    close();
}

Database::Database(Database&& other) noexcept : db_(other.db_) {
    other.db_ = nullptr;
}

Database& Database::operator=(Database&& other) noexcept {
    if (this != &other) {
        close();
        db_ = other.db_;
        other.db_ = nullptr;
    }
    return *this;
}

void Database::open(const std::filesystem::path& path) {
    close();
    const std::wstring wide = path.wstring();
    const int rc = sqlite3_open16(wide.c_str(), &db_);
    if (rc != SQLITE_OK) {
        const std::string message = db_ != nullptr ? sqlite3_errmsg(db_) : "cannot open database";
        if (db_ != nullptr) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        throw CaseLensError(ErrorCode::DbFailed, "cannot open database: " + message);
    }

    exec("PRAGMA foreign_keys=ON;");
    exec("PRAGMA busy_timeout=5000;");
    exec("PRAGMA journal_mode=WAL;");
    exec("PRAGMA synchronous=FULL;");

    Statement check = prepare("PRAGMA foreign_keys;");
    if (!check.step() || check.columnInt(0) != 1) {
        throw CaseLensError(ErrorCode::DbFailed, "foreign key enforcement is not enabled");
    }
}

void Database::close() noexcept {
    if (db_ != nullptr) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

void Database::exec(const std::string& sql) {
    if (db_ == nullptr) {
        throw CaseLensError(ErrorCode::DbFailed, "database is not open");
    }
    char* error = nullptr;
    const int rc = sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &error);
    if (rc != SQLITE_OK) {
        std::string message = error != nullptr ? error : sqlite3_errmsg(db_);
        if (error != nullptr) {
            sqlite3_free(error);
        }
        throw CaseLensError(ErrorCode::DbFailed, "SQL execution failed: " + message);
    }
}

Statement Database::prepare(const std::string& sql) {
    if (db_ == nullptr) {
        throw CaseLensError(ErrorCode::DbFailed, "database is not open");
    }
    return Statement(db_, sql);
}

int Database::userVersion() {
    Statement statement = prepare("PRAGMA user_version;");
    if (!statement.step()) {
        throw CaseLensError(ErrorCode::DbFailed, "cannot read user_version");
    }
    return statement.columnInt(0);
}

void Database::setUserVersion(int version) {
    exec("PRAGMA user_version=" + std::to_string(version) + ";");
}

Id Database::lastInsertRowid() const {
    return db_ != nullptr ? static_cast<Id>(sqlite3_last_insert_rowid(db_)) : 0;
}

int Database::changes() const {
    return db_ != nullptr ? sqlite3_changes(db_) : 0;
}

Statement::Statement(sqlite3* db, const std::string& sql) {
    if (db == nullptr) {
        throw CaseLensError(ErrorCode::DbFailed, "database is not open");
    }
    const int rc = sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt_, nullptr);
    if (rc != SQLITE_OK) {
        throwDb(db, "cannot prepare SQL");
    }
}

Statement::~Statement() {
    if (stmt_ != nullptr) {
        sqlite3_finalize(stmt_);
    }
}

Statement::Statement(Statement&& other) noexcept : stmt_(other.stmt_) {
    other.stmt_ = nullptr;
}

Statement& Statement::operator=(Statement&& other) noexcept {
    if (this != &other) {
        if (stmt_ != nullptr) {
            sqlite3_finalize(stmt_);
        }
        stmt_ = other.stmt_;
        other.stmt_ = nullptr;
    }
    return *this;
}

Statement& Statement::bindNull(int index) {
    sqlite3_bind_null(stmt_, index);
    return *this;
}

Statement& Statement::bindInt(int index, int value) {
    sqlite3_bind_int(stmt_, index, value);
    return *this;
}

Statement& Statement::bindInt64(int index, std::int64_t value) {
    sqlite3_bind_int64(stmt_, index, value);
    return *this;
}

Statement& Statement::bindDouble(int index, double value) {
    sqlite3_bind_double(stmt_, index, value);
    return *this;
}

Statement& Statement::bindText(int index, const std::string& value) {
    sqlite3_bind_text(stmt_, index, value.c_str(), static_cast<int>(value.size()),
                      SQLITE_TRANSIENT);
    return *this;
}

Statement& Statement::bindOptionalText(int index, const std::optional<std::string>& value) {
    if (value.has_value()) {
        return bindText(index, *value);
    }
    return bindNull(index);
}

Statement& Statement::bindOptionalInt64(int index, const std::optional<std::int64_t>& value) {
    if (value.has_value()) {
        return bindInt64(index, *value);
    }
    return bindNull(index);
}

Statement& Statement::bindOptionalInt(int index, const std::optional<int>& value) {
    if (value.has_value()) {
        return bindInt(index, *value);
    }
    return bindNull(index);
}

bool Statement::step() {
    const int rc = sqlite3_step(stmt_);
    if (rc == SQLITE_ROW) {
        return true;
    }
    if (rc == SQLITE_DONE) {
        return false;
    }
    throw CaseLensError(ErrorCode::DbFailed,
                        std::string("SQL step failed: ") + sqlite3_errstr(rc));
}

void Statement::reset() {
    sqlite3_reset(stmt_);
    sqlite3_clear_bindings(stmt_);
}

bool Statement::isNull(int column) const {
    return sqlite3_column_type(stmt_, column) == SQLITE_NULL;
}

std::int64_t Statement::columnInt64(int column) const {
    return sqlite3_column_int64(stmt_, column);
}

int Statement::columnInt(int column) const {
    return sqlite3_column_int(stmt_, column);
}

double Statement::columnDouble(int column) const {
    return sqlite3_column_double(stmt_, column);
}

std::string Statement::columnText(int column) const {
    const auto* text = sqlite3_column_text(stmt_, column);
    if (text == nullptr) {
        return {};
    }
    const int bytes = sqlite3_column_bytes(stmt_, column);
    return std::string(reinterpret_cast<const char*>(text), static_cast<std::size_t>(bytes));
}

std::optional<std::string> Statement::columnOptionalText(int column) const {
    if (isNull(column)) {
        return std::nullopt;
    }
    return columnText(column);
}

std::optional<std::int64_t> Statement::columnOptionalInt64(int column) const {
    if (isNull(column)) {
        return std::nullopt;
    }
    return columnInt64(column);
}

Transaction::Transaction(Database& database, bool immediate)
    : database_(&database), active_(true) {
    database_->exec(immediate ? "BEGIN IMMEDIATE;" : "BEGIN;");
}

Transaction::~Transaction() {
    if (active_ && database_ != nullptr) {
        try {
            database_->exec("ROLLBACK;");
        } catch (...) {
        }
    }
}

void Transaction::commit() {
    if (!active_) {
        return;
    }
    database_->exec("COMMIT;");
    active_ = false;
}

void Transaction::rollback() noexcept {
    if (!active_) {
        return;
    }
    try {
        database_->exec("ROLLBACK;");
    } catch (...) {
    }
    active_ = false;
}

} // namespace caselens
