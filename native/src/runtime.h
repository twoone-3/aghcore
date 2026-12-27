#pragma once

#include "config.h"

#include <string>
#include <sys/types.h>
#include <utility>
#include <vector>

namespace agh {

bool readFile(const std::string& path, std::string& out);
bool writeAll(int fd, const std::string& data);
bool writeFileAtomic(const std::string& path, const std::string& data, mode_t mode,
                     uid_t uid = static_cast<uid_t>(-1), gid_t gid = static_cast<gid_t>(-1),
                     bool sync = true);
bool isExecutable(const std::string& path);

void logMsg(const Config& cfg, const std::string& english, const std::string& chinese);

int runProcess(const std::vector<std::string>& args,
               const std::vector<std::pair<std::string, std::string>>& environment = {},
               bool quiet = false);

// Run a command and capture its stdout (and optionally stderr).
int runCapture(const std::vector<std::string>& args, std::string& out, bool merge_stderr = true);

// Read the last `lines` lines of a file.  Returns false when the file is
// missing or empty.
bool tailFile(const std::string& path, int lines, std::string& out);

std::vector<std::string> splitWs(const std::string& value);

} // namespace agh
