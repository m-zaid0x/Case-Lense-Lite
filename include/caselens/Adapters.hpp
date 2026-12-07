// CaseLens Lite - include/caselens/Adapters.hpp
// Process, Network and Logon record adapters.
//
// Manual references:
//   §7  - Category field contracts and numeric/string limits
//   §8  - Normalization and timestamp rules
//
// Adapters validate and normalize one decoded record. A valid record produces
// exactly one Event; a rejected record produces exactly one Diagnostic.

#pragma once

#include <caselens/Models.hpp>

namespace caselens {

struct AdapterLimits {
    std::size_t maxCommandText = 65536;
    std::size_t maxPathText = 4096;
    std::size_t maxNameText = 1024;
    std::size_t maxKeyText = 256;
};

class IArtifactAdapter {
public:
    virtual ~IArtifactAdapter() = default;
    virtual NormalizedResult convert(const RawRecord& record,
                                     const ImportContext& context) const = 0;
};

NormalizedResult normalizeRecord(const RawRecord& record,
                                 const ImportContext& context,
                                 const AdapterLimits& limits = {});

} // namespace caselens
