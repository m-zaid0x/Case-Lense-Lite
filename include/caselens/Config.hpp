// CaseLens Lite - include/caselens/Config.hpp
// Rule pack and IOC configuration loading and validation.
//
// Manual references:
//   §13 - Rule pack settings and enabled rule IDs
//   §14 - IOC input schema and typed normalization
//
// Configuration files are untrusted input. Unknown keys, invalid types,
// unsupported rule IDs and invalid indicator values are rejected.

#pragma once

#include <caselens/Models.hpp>

#include <filesystem>

namespace caselens {

RuleConfig loadRuleConfig(const std::filesystem::path& path);
IocSet loadIocSet(const std::filesystem::path& path);

} // namespace caselens
