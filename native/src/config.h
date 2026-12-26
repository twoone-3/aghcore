#pragma once

#include "constants.h"

#include <string>
#include <vector>

namespace agh {

struct FilterSource {
  std::string name;
  std::string url;
  int interval = 0; // 0 uses the global filter_interval
  bool enabled = true;
};

// Everything aghctl and aghcore need from agh.json.
struct Config {
  // [module]
  bool enable_iptables{true};
  int redir_port{DEFAULT_REDIR_PORT};
  int startup_timeout{DEFAULT_STARTUP_TIMEOUT};
  std::string run_user{DEFAULT_RUN_USER};
  std::string run_group{DEFAULT_RUN_GROUP};
  std::vector<std::string> ignore_dest_list;
  std::vector<std::string> ignore_src_list;
  std::vector<std::string> ignore_uid_list;
  std::string timezone{DEFAULT_TIMEZONE};

  // [aghcore]
  std::vector<std::string> upstreams{
      DEFAULT_UPSTREAM1,
      DEFAULT_UPSTREAM2,
  };
  std::string upstream_mode{DEFAULT_UPSTREAM_MODE};
  std::vector<std::string> bootstrap{
      DEFAULT_BOOTSTRAP1,
      DEFAULT_BOOTSTRAP2,
  };
  std::string block_mode{DEFAULT_BLOCK_MODE};
  std::vector<std::string> rules;
  int cache{DEFAULT_CACHE};
  int timeout{DEFAULT_TIMEOUT_MS};
  bool cache_optimistic{true};
  bool query_log{true};
  int filter_interval{DEFAULT_FILTER_INTERVAL};
  std::vector<FilterSource> filters;

  std::string language{"zh"};
};

// Pure helpers shared by runtime and config modules.
std::string trim(const std::string& s);
bool startsWith(const std::string& s, const std::string& prefix);
std::string replaceKeyLine(const std::string& text, const std::string& key,
                           const std::string& value, bool trim_left);
bool isDigitString(const std::string& s);
std::string toLower(std::string s);
std::string jsonEscape(const std::string& s);
std::string jsonBool(bool value);

// Config load / validation / serialization.
bool parseConfigText(const std::string& text, Config& cfg, std::string& error);
bool loadConfigFile(const std::string& path, Config& cfg, std::string& error);
std::string configJson(const Config& cfg);
std::vector<std::string> configKeys();
bool configValueJson(const Config& cfg, const std::string& key, std::string& out,
                     std::string& error);
bool applyConfigText(const std::string& text, const std::string& key, const std::string& value,
                     std::string& out, std::string& error);
bool applyConfigPatchText(const std::string& text, const std::string& patch,
                          std::string& out, std::string& error);

} // namespace agh
