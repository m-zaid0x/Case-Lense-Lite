// CaseLens Lite - include/caselens/Database.hpp
// SQLite C API RAII wrappers.
//
// Manual references:
//   §9  - SQLite storage specification
//   [S1] - Foreign key enforcement and PRAGMA statements
//
// Database executes mandatory PRAGMAs before any transaction, reads back
// foreign_keys and requires 1. Statement binds only through sqlite3_bind_*.
// Transaction uses BEGIN IMMEDIATE and rolls back from its destructor if it is
// not explicitly committed.

#pragma once

#include <caselens/Models.hpp>

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>

struct sqlite3;
struct sqlite3_stmt;

namespace caselens {

class Statement;

class Database {
public:
    Database() = default;
    ~Database();

    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;
    Database(Database&& other) noexcept;
    Database& operator=(Database&& other) noexcept;

    void open(const std::filesystem::path& path);
    void close() noexcept;

    bool isOpen() const noexcept { return db_ != nullptr; }
    sqlite3* handle() const noexcept { return db_; }

    void exec(const std::string& sql);
    Statement prepare(const std::string& sql);

    int userVersion();
    void setUserVersion(int version);

    Id lastInsertRowid() const;
    int changes() const;

private:
    sqlite3* db_ = nullptr;
};

class Statement {
public:
    Statement() = default;
    Statement(sqlite3* db, const std::string& sql);
    ~Statement();

    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;
    Statement(Statement&& other) noexcept;
    Statement& operator=(Statement&& other) noexcept;

    Statement& bindNull(int index);
    Statement& bindInt(int index, int value);
    Statement& bindInt64(int index, std::int64_t value);
    Statement& bindDouble(int index, double value);
    Statement& bindText(int index, const std::string& value);
    Statement& bindOptionalText(int index, const std::optional<std::string>& value);
    Statement& bindOptionalInt64(int index, const std::optional<std::int64_t>& value);
    Statement& bindOptionalInt(int index, const std::optional<int>& value);

    bool step();
    void reset();

    bool isNull(int column) const;
    std::int64_t columnInt64(int column) const;
    int columnInt(int column) const;
    double columnDouble(int column) const;
    std::string columnText(int column) const;
    std::optional<std::string> columnOptionalText(int column) const;
    std::optional<std::int64_t> columnOptionalInt64(int column) const;

    sqlite3_stmt* handle() const noexcept { return stmt_; }

private:
    sqlite3_stmt* stmt_ = nullptr;
};

class Transaction {
public:
    explicit Transaction(Database& database, bool immediate = true);
    ~Transaction();

    Transaction(const Transaction&) = delete;
    Transaction& operator=(const Transaction&) = delete;

    void commit();
    void rollback() noexcept;

private:
    Database* database_ = nullptr;
    bool active_ = false;
};

} // namespace caselens
