#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace agh {

// Fixed runtime layout.  These directory roots are intentionally not configurable.
inline constexpr const char* AGH_DIR = "/data/adb/aghcore";
inline constexpr const char* BIN_DIR = "/data/adb/aghcore/bin";
inline constexpr const char* DATA_DIR = "/data/adb/aghcore/data";
inline constexpr const char* FILTERS_DIR = "/data/adb/aghcore/data/filters";
inline constexpr const char* LOG_DIR = "/data/adb/aghcore/logs";
inline constexpr const char* RUN_DIR = "/data/adb/aghcore/run";
inline constexpr const char* BACKUP_DIR = "/data/adb/aghcore/backups";
inline constexpr const char* MODULE_DIR = "/data/adb/modules/aghcore";
inline constexpr const char* USER_RULES_PATH = "/data/adb/aghcore/data/user-rules.txt";
inline constexpr const char* STOP_MARKER_PATH = "/data/adb/aghcore/run/stopped";
inline constexpr const char* CORE_PID_PATH = "/data/adb/aghcore/run/aghcore.pid";
inline constexpr const char* READY_PATH = "/data/adb/aghcore/run/aghcore.ready";

inline std::string pathJoin(std::string_view dir, std::string_view name) {
  std::string out;
  out.reserve(dir.size() + name.size() + 1);
  out.append(dir);
  if (out.empty() || out.back() != '/') out.push_back('/');
  out.append(name);
  return out;
}

// Binary versions.
inline constexpr const char* AGHCTL_VERSION = "1.0.8";
inline constexpr const char* AGHCORE_VERSION = "1.0.8";

// Configuration defaults.
inline constexpr const char* DEFAULT_UPSTREAM1 = "https://doh.pub/dns-query";
inline constexpr const char* DEFAULT_UPSTREAM2 = "https://dns.alidns.com/dns-query";
inline constexpr const char* DEFAULT_BOOTSTRAP1 = "223.5.5.5";
inline constexpr const char* DEFAULT_BOOTSTRAP2 = "119.29.29.29";
inline constexpr const char* DEFAULT_UPSTREAM_MODE = "load_balance";
inline constexpr const char* DEFAULT_BLOCK_MODE = "zero_ip";
inline constexpr const char* DEFAULT_RUN_USER = "root";
inline constexpr const char* DEFAULT_RUN_GROUP = "65000";
inline constexpr const char* DEFAULT_TIMEZONE = "Asia/Shanghai";
inline constexpr int DEFAULT_REDIR_PORT = 5591;
inline constexpr int DEFAULT_STARTUP_TIMEOUT = 120;
inline constexpr int DEFAULT_CACHE = 1024;
inline constexpr int DEFAULT_TIMEOUT_MS = 5000;
inline constexpr int DEFAULT_FILTER_INTERVAL = 86400;

// Configuration bounds.
inline constexpr int PORT_MIN = 1;
inline constexpr int PORT_MAX = 65535;
inline constexpr int REDIR_PORT_MIN = PORT_MIN;
inline constexpr int REDIR_PORT_MAX = PORT_MAX;
inline constexpr int STARTUP_TIMEOUT_MIN = 1;
inline constexpr int STARTUP_TIMEOUT_MAX = 3600;
inline constexpr int CACHE_MIN = 0;
inline constexpr int CACHE_MAX = 1000000;
inline constexpr int TIMEOUT_MIN_MS = 100;
inline constexpr int TIMEOUT_MAX_MS = 60000;
inline constexpr int FILTER_INTERVAL_MIN = 0;
inline constexpr int FILTER_INTERVAL_MAX = 2592000;

// Shared runtime limits.
inline constexpr size_t MAX_RULE_DOWNLOAD = 4 * 1024 * 1024;
inline constexpr int FILTER_RETRY_SECONDS = 900;
inline constexpr int FILTER_FETCH_TIMEOUT_SECONDS = 180;
inline constexpr size_t MAX_QUERIES = 256;
inline constexpr size_t MAX_QUERY_WAITERS = 128;
inline constexpr size_t MAX_TCP_CONNS = 64;
inline constexpr size_t MAX_CACHE_KEY_BYTES = 1024;
inline constexpr size_t MAX_CACHE_RESPONSE_BYTES = 16 * 1024;
inline constexpr int TCP_IDLE_SECONDS = 10;
inline constexpr size_t MAX_CONTROL_LOG_BYTES = 256 * 1024;
inline constexpr size_t QUERY_LOG_ROTATE_BYTES = 2 * 1024 * 1024;

} // namespace agh
