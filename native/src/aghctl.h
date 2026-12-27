#pragma once

#include "config.h"

#include <string>

namespace agh {

inline constexpr const char* CORE_NAME = "aghcore";

bool isCoreRunning();
std::string configPath();
bool loadConfig(Config& cfg, std::string& error);
void setTimezone(const Config& cfg);

int cmdStatus(const Config& cfg, bool json, bool brief,
              const std::string& config_error = {});
int cmdStart(const Config& cfg);
int cmdStop(const Config& cfg);
int cmdToggle(const Config& cfg);
int cmdIptables(const Config& cfg, bool enable);
int cmdLogs(const Config& cfg, int log_type, int lines);
int cmdDebug(const Config& cfg);
int cmdDaemon(const Config& cfg);
int cmdConfig(const Config& cfg, int argc, char** argv);
int cmdHistory(const Config& cfg, int argc, char** argv);
int cmdRule(const Config& cfg, int argc, char** argv);
int cmdVersion();

} // namespace agh
