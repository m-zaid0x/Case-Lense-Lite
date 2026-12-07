// CaseLens Lite - main.cpp
// Entry point for the CaseLens Lite CLI application.
//
// wmain receives UTF-16 arguments on Windows. CLI11 parses them through its
// wide-character overload; filesystem paths remain native wide paths inside
// the application.

#include <caselens/Commands.hpp>

int wmain(int argc, wchar_t* argv[]) {
    return caselens::runCli(argc, argv);
}
