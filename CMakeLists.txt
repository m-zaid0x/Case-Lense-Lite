
cmake_minimum_required(VERSION 3.24)

project(CaseLensLite VERSION 0.1.0 LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "This release targets Windows only")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Dependencies
find_package(nlohmann_json CONFIG REQUIRED)
find_package(unofficial-sqlite3 CONFIG REQUIRED)
find_package(CLI11 CONFIG REQUIRED)
find_package(unofficial-vincentlaucsb-csv-parser CONFIG REQUIRED)
find_package(date CONFIG REQUIRED)

# Core source files
set(CASELENS_SOURCES
    src/core/Models.cpp
    src/core/Errors.cpp
    src/core/Config.cpp
    src/core/CaseService.cpp
    src/storage/Database.cpp
    src/storage/Repositories.cpp
    src/import/PackageValidator.cpp
    src/import/Importer.cpp
    src/import/Readers.cpp
    src/import/Adapters.cpp
    src/core/Normalize.cpp
    src/core/Time.cpp
    src/core/Hash.cpp
    src/core/Paths.cpp
    src/analysis/Correlation.cpp
    src/analysis/RuleEngine.cpp
    src/review/ReviewService.cpp
    src/report/ReportService.cpp
    src/report/Escaping.cpp
)

# Core library
add_library(caselens_core ${CASELENS_SOURCES})

target_include_directories(caselens_core PUBLIC include)

target_compile_definitions(caselens_core PUBLIC
    NOMINMAX
    WIN32_LEAN_AND_MEAN
    UNICODE
    _UNICODE
)

target_link_libraries(caselens_core
    PUBLIC
        nlohmann_json::nlohmann_json
        unofficial::sqlite3::sqlite3
        unofficial::vincentlaucsb-csv-parser::csv
        date::date
    PRIVATE
        bcrypt
        ws2_32
)

if(MSVC)
    target_compile_options(caselens_core PRIVATE
        /W4
        /permissive-
        /utf-8
    )
endif()

# Main executable
add_executable(caselens
    src/main.cpp
    src/cli/Commands.cpp
)

target_link_libraries(caselens PRIVATE
    caselens_core
    CLI11::CLI11
)

# Tests
include(CTest)

if(BUILD_TESTING)
    find_package(GTest CONFIG REQUIRED)

    add_executable(caselens_tests
        tests/test_main.cpp
        tests/unit/hash_test.cpp
        tests/unit/time_test.cpp
        tests/unit/normalize_test.cpp
        tests/unit/paths_test.cpp
        tests/unit/rules_test.cpp
        tests/unit/readers_test.cpp
        tests/unit/adapters_test.cpp
        tests/unit/config_test.cpp
        tests/unit/escaping_test.cpp
        tests/integration/demo_test.cpp
        tests/integration/import_reanalysis_test.cpp
        tests/integration/report_history_test.cpp
        tests/integration/review_test.cpp
        tests/integration/cli_test.cpp
    )

    add_dependencies(caselens_tests caselens)

    target_compile_definitions(caselens_tests PRIVATE
        CASELENS_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
        CASELENS_EXE_PATH="$<TARGET_FILE:caselens>"
    )

    target_link_libraries(caselens_tests PRIVATE
        caselens_core
        GTest::gtest_main
    )

    include(GoogleTest)
    gtest_discover_tests(caselens_tests)
endif()
