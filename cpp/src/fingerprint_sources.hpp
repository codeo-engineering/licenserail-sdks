// Internal (not installed, not part of the public API): what fingerprint collection reads, so tests can pass fakes and see
// which commands run and which files are read.
#pragma once

#include <functional>
#include <optional>
#include <string>

#include "licenserail/client.hpp"

namespace licenserail::detail {

struct FingerprintSources {
    /// A shell command's output (empty when it can't run).
    std::function<std::string(const std::string& command)> run;
    /// A file's content without trailing whitespace; nullopt when missing, unreadable or empty.
    std::function<std::optional<std::string>(const std::string& path)> read_file;
    /// Linux: `blkid -s UUID -o value <device>` (stdout only); nullopt on a failure exit or no output.
    std::function<std::optional<std::string>(const std::string& device)> blkid;
    /// An environment variable; nullopt when unset.
    std::function<std::optional<std::string>(const std::string& name)> env;
};

/// This device's commands, files and environment.
FingerprintSources system_fingerprint_sources();

/// What collect_fingerprint (and so Client) uses from now on; nullopt goes back to system_fingerprint_sources(). For tests.
void set_fingerprint_sources(std::optional<FingerprintSources> sources);

/// collect_fingerprint for this platform, reading through `sources`.
Fingerprint collect_fingerprint_from(const FingerprintSources& sources, const std::string& vendor, const std::string& product, bool include_disk_id,
                                     bool include_board_id);

}  // namespace licenserail::detail
