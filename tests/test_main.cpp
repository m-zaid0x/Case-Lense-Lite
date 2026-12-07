// CaseLens Lite - tests/test_main.cpp
// GoogleTest main entry point.
//
// Manual references:
//   §18 - Tests: required catalog
//   [S2] - GoogleTest discovery via gtest_discover_tests
//
// CMake wiring (CMakeLists.txt):
//   find_package(GTest CONFIG REQUIRED)
//   add_executable(caselens_tests tests/test_main.cpp ...)
//   gtest_discover_tests(caselens_tests)
//
// Test principles (§18):
//   - Each test records input, expected result, assertion
//   - Temporary local case directory; deterministic fixture times
//   - Never against production personal data
//   - Rule tests exercise pure functions
//   - End-to-end tests invoke compiled executable; assert exit status + outputs