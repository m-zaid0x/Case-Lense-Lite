// CaseLens Lite - tests/integration/cli_test.cpp
// End-to-end CLI tests: command help, exit codes, workflow and integrity.

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include <windows.h>

namespace {

struct CommandResult {
    int exitCode = -1;
    std::string output;
};

std::filesystem::path uniqueRoot(const std::string& stem) {
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    return std::filesystem::temp_directory_path() /
           ("caselens-cli-" + stem + "-" + std::to_string(stamp));
}

std::wstring widen(const std::string& text) {
    if (text.empty()) {
        return {};
    }
    const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(),
                                         static_cast<int>(text.size()), nullptr, 0);
    std::wstring wide(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                        wide.data(), size);
    return wide;
}

std::string readText(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    std::ostringstream buffer;
    buffer << input.rdbuf();
    return buffer.str();
}

CommandResult runCli(const std::vector<std::string>& arguments) {
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const std::filesystem::path outputPath =
        std::filesystem::temp_directory_path() /
        ("caselens-cli-output-" + std::to_string(stamp) + ".txt");

    SECURITY_ATTRIBUTES attributes{};
    attributes.nLength = sizeof(attributes);
    attributes.bInheritHandle = TRUE;

    HANDLE output = CreateFileW(outputPath.c_str(), GENERIC_WRITE,
                                FILE_SHARE_READ, &attributes, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL, nullptr);
    if (output == INVALID_HANDLE_VALUE) {
        return {1, "cannot create CLI output file"};
    }

    std::wstring commandLine = L"\"" + widen(CASELENS_EXE_PATH) + L"\"";
    for (const std::string& argument : arguments) {
        commandLine += L" \"" + widen(argument) + L"\"";
    }
    std::vector<wchar_t> mutableCommand(commandLine.begin(), commandLine.end());
    mutableCommand.push_back(L'\0');

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdOutput = output;
    startup.hStdError = output;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    PROCESS_INFORMATION process{};
    const BOOL created =
        CreateProcessW(nullptr, mutableCommand.data(), nullptr, nullptr, TRUE, 0,
                       nullptr, nullptr, &startup, &process);
    if (!created) {
        CloseHandle(output);
        return {1, "cannot start CLI process"};
    }

    WaitForSingleObject(process.hProcess, INFINITE);
    DWORD exitCode = 1;
    GetExitCodeProcess(process.hProcess, &exitCode);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    CloseHandle(output);

    CommandResult result;
    result.exitCode = static_cast<int>(exitCode);
    result.output = readText(outputPath);
    std::error_code ec;
    std::filesystem::remove(outputPath, ec);
    return result;
}

int countLinesStartingWith(const std::string& text, const std::string& prefix) {
    int count = 0;
    std::istringstream stream(text);
    std::string line;
    while (std::getline(stream, line)) {
        if (line.rfind(prefix, 0) == 0) {
            ++count;
        }
    }
    return count;
}

std::filesystem::path findFirstSnapshotFile(const std::filesystem::path& caseRoot) {
    const std::filesystem::path evidence = caseRoot / "evidence";
    for (const auto& entry : std::filesystem::recursive_directory_iterator(evidence)) {
        if (!entry.is_regular_file()) {
            continue;
        }
        const std::string text = entry.path().generic_string();
        if (text.find("/manifests/") == std::string::npos) {
            return entry.path();
        }
    }
    return {};
}

} // namespace

TEST(CliTest, HelpAndParseErrorsUseDefinedExitCodes) {
    EXPECT_EQ(runCli({"--help"}).exitCode, 0);
    EXPECT_EQ(runCli({}).exitCode, 2);
    EXPECT_EQ(runCli({"unknown-command"}).exitCode, 2);
    EXPECT_EQ(runCli({"create", "--out"}).exitCode, 2);
    EXPECT_EQ(runCli({"timeline", "--case", "missing"}).exitCode, 2);
}

TEST(CliTest, CreateValidatesRequiredContentAndExistingFolders) {
    const auto root = uniqueRoot("create");
    const auto caseRoot = root / "case";
    std::error_code ec;
    std::filesystem::remove_all(root, ec);

    CommandResult result = runCli(
        {"create", "--out", caseRoot.string(), "--id", "  ", "--title", "T",
         "--analyst", "A"});
    EXPECT_EQ(result.exitCode, 2);
    EXPECT_NE(result.output.find("case ID must not be empty"), std::string::npos);

    result = runCli({"create", "--out", caseRoot.string(), "--id", "C1",
                     "--title", "Title", "--analyst", "Analyst"});
    EXPECT_EQ(result.exitCode, 0);
    EXPECT_TRUE(std::filesystem::exists(caseRoot / "caselens.db"));

    result = runCli({"create", "--out", caseRoot.string(), "--id", "C2",
                     "--title", "Title", "--analyst", "Analyst"});
    EXPECT_EQ(result.exitCode, 2);

    std::filesystem::remove_all(root, ec);
}

TEST(CliTest, FullWorkflowAndIntegrityFailure) {
    const std::filesystem::path source = CASELENS_SOURCE_DIR;
    const std::filesystem::path demo = source / "samples" / "demo";
    const auto root = uniqueRoot("workflow");
    const auto caseRoot = root / "case";
    std::error_code ec;
    std::filesystem::remove_all(root, ec);

    CommandResult result = runCli(
        {"create", "--out", caseRoot.string(), "--id", "CASE-CLI",
         "--title", "CLI workflow", "--analyst", "Tester"});
    ASSERT_EQ(result.exitCode, 0) << result.output;

    result = runCli({"import", "--case", caseRoot.string(),
                     "--package", demo.string()});
    ASSERT_EQ(result.exitCode, 0) << result.output;
    EXPECT_NE(result.output.find("Accepted records: 11"), std::string::npos);
    EXPECT_NE(result.output.find("Imported files: 3"), std::string::npos);

    result = runCli({"import", "--case", caseRoot.string(),
                     "--package", demo.string()});
    ASSERT_EQ(result.exitCode, 0) << result.output;
    EXPECT_NE(result.output.find("Skipped duplicate files: 3"), std::string::npos);

    result = runCli({"timeline", "--case", caseRoot.string()});
    ASSERT_EQ(result.exitCode, 0) << result.output;
    EXPECT_NE(result.output.find("Showing 11 of 11 matching events"), std::string::npos);

    EXPECT_EQ(runCli({"timeline", "--case", caseRoot.string(),
                      "--limit", "0"}).exitCode, 2);
    EXPECT_EQ(runCli({"timeline", "--case", caseRoot.string(),
                      "--category", "bogus"}).exitCode, 2);

    result = runCli({"analyze", "--case", caseRoot.string(),
                     "--rules", (source / "config" / "rules.json").string(),
                     "--iocs", (demo / "iocs.json").string()});
    ASSERT_EQ(result.exitCode, 0) << result.output;
    EXPECT_NE(result.output.find("Events: 11"), std::string::npos);
    EXPECT_NE(result.output.find("Findings: 6 (2 high, 4 medium, 0 low)"),
              std::string::npos);

    result = runCli({"findings", "--case", caseRoot.string(),
                     "--severity", "high"});
    ASSERT_EQ(result.exitCode, 0) << result.output;
    EXPECT_NE(result.output.find("2 findings."), std::string::npos);
    EXPECT_EQ(countLinesStartingWith(result.output, "#"), 2);

    result = runCli({"finding", "--case", caseRoot.string(), "--id", "1"});
    ASSERT_EQ(result.exitCode, 0) << result.output;
    EXPECT_NE(result.output.find("Finding #1"), std::string::npos);

    EXPECT_EQ(runCli({"finding", "--case", caseRoot.string(),
                      "--id", "999"}).exitCode, 2);

    result = runCli({"evidence", "--case", caseRoot.string(), "--record", "1"});
    ASSERT_EQ(result.exitCode, 0) << result.output;
    EXPECT_NE(result.output.find("Raw record JSON"), std::string::npos);

    EXPECT_EQ(runCli({"review", "--case", caseRoot.string(), "--finding", "1",
                      "--status", "invalid", "--actor", "Tester"}).exitCode,
              2);

    result = runCli({"review", "--case", caseRoot.string(), "--finding", "1",
                     "--status", "benign", "--actor", "Tester",
                     "--note", "reviewed in CLI test"});
    ASSERT_EQ(result.exitCode, 0) << result.output;

    result = runCli({"verify", "--case", caseRoot.string()});
    ASSERT_EQ(result.exitCode, 0) << result.output;
    EXPECT_NE(result.output.find("Integrity verified."), std::string::npos);

    result = runCli({"report", "--case", caseRoot.string()});
    ASSERT_EQ(result.exitCode, 0) << result.output;
    EXPECT_NE(result.output.find("Integrity: verified"), std::string::npos);

    result = runCli({"case-info", "--case", caseRoot.string()});
    ASSERT_EQ(result.exitCode, 0) << result.output;
    EXPECT_NE(result.output.find("Records: 11"), std::string::npos);
    EXPECT_NE(result.output.find("Artifacts: 3"), std::string::npos);

    const std::filesystem::path snapshot = findFirstSnapshotFile(caseRoot);
    ASSERT_FALSE(snapshot.empty());
    {
        std::ofstream output(snapshot, std::ios::binary | std::ios::app);
        ASSERT_TRUE(output);
        output.write("x", 1);
    }

    EXPECT_EQ(runCli({"verify", "--case", caseRoot.string()}).exitCode, 5);
    result = runCli({"report", "--case", caseRoot.string()});
    EXPECT_EQ(result.exitCode, 5);
    EXPECT_NE(result.output.find("INTEGRITY FAILURE"), std::string::npos);

    std::filesystem::remove_all(root, ec);
}

TEST(CliTest, PartialImportReturnsDataFailureExitCode) {
    const auto root = uniqueRoot("partial");
    const auto caseRoot = root / "case";
    const auto package = root / "package";
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    std::filesystem::create_directories(package, ec);

    {
        std::ofstream manifest(package / "package.json",
                               std::ios::binary | std::ios::trunc);
        manifest << R"({"schema_version":1,"package_id":"PARTIAL-001",
            "data_classification":"synthetic","artifacts":[
            {"path":"bad.csv","category":"process","format":"csv",
             "source_tool":"test"}]})";
    }
    {
        std::ofstream csv(package / "bad.csv", std::ios::binary | std::ios::trunc);
        csv << "timestamp,host,process_id,image\n"
               "2026-01-15T10:00:00Z,LAB-PC,1,cmd.exe,extra\n";
    }

    CommandResult result = runCli(
        {"create", "--out", caseRoot.string(), "--id", "CASE-PARTIAL",
         "--title", "Partial", "--analyst", "Tester"});
    ASSERT_EQ(result.exitCode, 0) << result.output;

    result = runCli({"import", "--case", caseRoot.string(),
                     "--package", package.string()});
    EXPECT_EQ(result.exitCode, 3);
    EXPECT_NE(result.output.find("Import failed"), std::string::npos);
    EXPECT_NE(result.output.find("Accepted records: 0"), std::string::npos);
    EXPECT_NE(result.output.find("Failed files: 1"), std::string::npos);

    std::filesystem::remove_all(root, ec);
}
