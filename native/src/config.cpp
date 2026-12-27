#include "config.h"

#include "../third_party/json/json.h"

#include <arpa/inet.h>

#include <cctype>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <initializer_list>
#include <string>
#include <string_view>
#include <unistd.h>
#include <utility>
#include <vector>

using std::string;
using std::to_string;
using std::vector;

namespace agh {

// ---------------------------------------------------------------- public helpers

string trim(const string& s) {
  const size_t b = s.find_first_not_of(" \t\r\n");
  if (b == string::npos) return {};
  const size_t e = s.find_last_not_of(" \t\r\n");
  return s.substr(b, e - b + 1);
}

bool startsWith(const string& s, const string& prefix) {
  return s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0;
}

string replaceKeyLine(const string& text, const string& key, const string& value, bool trim_left) {
  const string prefix = key + "=";
  string out;
  bool found = false;
  size_t pos = 0;

  while (pos < text.size()) {
    const size_t end = text.find('\n', pos);
    string line = (end == string::npos) ? text.substr(pos) : text.substr(pos, end - pos);
    pos = (end == string::npos) ? text.size() : end + 1;

    if (startsWith(trim_left ? trim(line) : line, prefix)) {
      line = prefix + value;
      found = true;
    }
    out += line;
    out += '\n';
  }

  if (!found) out += prefix + value + "\n";
  return out;
}

bool isDigitString(const string& s) {
  if (s.empty()) return false;
  for (const unsigned char c : s) {
    if (c < '0' || c > '9') return false;
  }
  return true;
}

string toLower(string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

string jsonEscape(const string& s) {
  string out;
  out.reserve(s.size() + 8);
  for (const unsigned char c : s) {
    switch (c) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      default:
        if (c < 0x20) {
          char buf[7];
          std::snprintf(buf, sizeof buf, "\\u%04x", c);
          out += buf;
        } else {
          out += static_cast<char>(c);
        }
    }
  }
  return out;
}

string jsonBool(bool value) { return value ? "true" : "false"; }

namespace {

string formatJson(const json::Value& value, bool pretty) {
  json::Writer writer;
  writer.emitUtf8();
  if (pretty) {
    writer.indent("    ");
    writer.writeValueFormatted(value);
  } else {
    writer.writeValue(value);
  }
  return writer.getOutput();
}

// The JSON library's default Value is null and it has no direct array constructor;
// grow a null value into an empty array via append/remove.
json::Value emptyArray() {
  json::Value out;
  out.append(json::Value());
  out.remove(static_cast<size_t>(0));
  return out;
}

json::Value stringArrayValue(const vector<string>& values) {
  json::Value out = emptyArray();
  for (const string& value : values) out.append(json::Value(value));
  return out;
}

json::Value filterValue(const FilterSource& source) {
  json::Value out;
  out["name"] = source.name;
  out["url"] = source.url;
  out["interval"] = source.interval;
  out["enabled"] = source.enabled;
  return out;
}

json::Value filtersValue(const vector<FilterSource>& filters) {
  json::Value out = emptyArray();
  for (const FilterSource& source : filters) out.append(filterValue(source));
  return out;
}

json::Value configValue(const Config& cfg) {
  json::Value module;
  module["enable_iptables"] = cfg.enable_iptables;
  module["redir_port"] = cfg.redir_port;
  module["startup_timeout"] = cfg.startup_timeout;
  module["run_user"] = cfg.run_user;
  module["run_group"] = cfg.run_group;
  module["ignore_dest_list"] = stringArrayValue(cfg.ignore_dest_list);
  module["ignore_src_list"] = stringArrayValue(cfg.ignore_src_list);
  module["ignore_uid_list"] = stringArrayValue(cfg.ignore_uid_list);
  module["timezone"] = cfg.timezone;

  json::Value core;
  core["upstreams"] = stringArrayValue(cfg.upstreams);
  core["upstream_mode"] = cfg.upstream_mode;
  core["bootstrap"] = stringArrayValue(cfg.bootstrap);
  core["block_mode"] = cfg.block_mode;
  core["rules"] = stringArrayValue(cfg.rules);
  core["cache"] = cfg.cache;
  core["timeout"] = cfg.timeout;
  core["cache_optimistic"] = cfg.cache_optimistic;
  core["query_log"] = cfg.query_log;
  core["filter_interval"] = cfg.filter_interval;
  core["filters"] = filtersValue(cfg.filters);

  json::Value root;
  root["schema_version"] = 1;
  root["module"] = module;
  root["aghcore"] = core;
  return root;
}

// ---------------------------------------------------------------- validation

bool parseIntText(const string& text, int& out) {
  if (text.empty()) return false;
  errno = 0;
  char* end = nullptr;
  const long value = std::strtol(text.c_str(), &end, 10);
  if (errno != 0 || end == text.c_str() || *end != '\0' || value < INT_MIN || value > INT_MAX) {
    return false;
  }
  out = static_cast<int>(value);
  return true;
}

bool parseBoolText(const string& text, bool& out) {
  const string value = toLower(trim(text));
  if (value == "true") {
    out = true;
    return true;
  }
  if (value == "false") {
    out = false;
    return true;
  }
  return false;
}

bool validIpv4Text(const string& value) {
  in_addr address{};
  return inet_pton(AF_INET, value.c_str(), &address) == 1;
}

bool validHostnameText(const string& host) {
  if (host.empty() || host.size() > 253) return false;
  size_t label_len = 0;
  for (const unsigned char c : host) {
    if (c == '.') {
      if (label_len == 0) return false;
      label_len = 0;
      continue;
    }
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' ||
          c == '_')) {
      return false;
    }
    if (++label_len > 63) return false;
  }
  return label_len > 0;
}

bool validAuthorityText(const string& authority) {
  if (authority.empty() || authority.contains('/') || authority.contains('@')) return false;
  string host = authority;
  const size_t colon = authority.rfind(':');
  if (colon != string::npos) {
    if (authority.find(':') != colon) return false;
    host = authority.substr(0, colon);
    int port = 0;
    if (!parseIntText(authority.substr(colon + 1), port) || port < PORT_MIN || port > PORT_MAX) {
      return false;
    }
  }
  return validIpv4Text(host) || validHostnameText(host);
}

bool validPlainUpstreamToken(const string& token) {
  const size_t colon = token.rfind(':');
  if (colon == string::npos) return validIpv4Text(token);
  if (token.find(':') != colon) return false; // IPv6 upstreams are not supported.
  if (!validIpv4Text(token.substr(0, colon))) return false;
  int port = 0;
  return parseIntText(token.substr(colon + 1), port) && port >= PORT_MIN && port <= PORT_MAX;
}

bool validHttpsUrl(const string& value) {
  if (!startsWith(value, "https://")) return false;
  const string rest = value.substr(8);
  if (rest.empty()) return false;
  for (const unsigned char c : value) {
    if (c <= 0x20 || c >= 0x7F) return false;
  }
  const size_t slash = rest.find('/');
  const string authority = slash == string::npos ? rest : rest.substr(0, slash);
  if (!validAuthorityText(authority)) return false;
  if (slash != string::npos) {
    const string path = rest.substr(slash);
    if (path.empty() || path[0] != '/') return false;
  }
  return true;
}

bool validUpstreamToken(const string& token) {
  if (startsWith(token, "https://")) return validHttpsUrl(token);
  if (startsWith(token, "tls://") || startsWith(token, "dot://")) {
    const string rest = token.substr(6);
    return !rest.empty() && !rest.contains('/') && validAuthorityText(rest);
  }
  if (startsWith(token, "udp://") || startsWith(token, "tcp://")) {
    return validPlainUpstreamToken(token.substr(6));
  }
  return validPlainUpstreamToken(token);
}

bool validName(const string& value) {
  if (value.empty()) return false;
  for (const unsigned char c : value) {
    if (!std::isalnum(c) && c != '_' && c != '-' && c != '.') return false;
  }
  return true;
}

bool validFilterName(const string& value) {
  if (value.empty()) return false;
  for (const unsigned char c : value) {
    if (!std::isalnum(c) && c != '_' && c != '-') return false;
  }
  return true;
}

bool validUidToken(const string& token) {
  if (token.empty()) return false;
  for (const unsigned char c : token) {
    if (!std::isalnum(c) && c != '_' && c != '-') return false;
  }
  return true;
}

bool validIpToken(const string& token) {
  if (token.empty()) return false;
  for (const unsigned char c : token) {
    if (!std::isxdigit(c) && c != ':' && c != '.' && c != '/') return false;
  }
  return true;
}

bool validTimezone(const string& value) {
  if (value.empty()) return false;
  for (const unsigned char c : value) {
    if (!std::isalnum(c) && c != '_' && c != '-' && c != '.' && c != '/' && c != '+') {
      return false;
    }
  }
  return true;
}

bool validRulePath(const string& value) {
  if (value.empty()) return false;
  for (const unsigned char c : value) {
    if (c < 0x20 || c >= 0x7F) return false;
  }
  return true;
}

// ---------------------------------------------------------------- config reading

const json::Value* findKey(const json::Value& object, const char* key) {
  if (!object.isObject()) return nullptr;
  const auto& fields = object.asObject();
  const auto it = fields.find(key);
  return it == fields.end() ? nullptr : &it->second;
}

bool checkKeys(const json::Value& object, std::initializer_list<const char*> allowed,
               const string& prefix, string& error) {
  for (const auto& entry : object.asObject()) {
    const string& key = entry.first;
    bool ok = false;
    for (const char* item : allowed) {
      if (key == item) {
        ok = true;
        break;
      }
    }
    if (!ok) {
      error = "unknown key: " + prefix + key;
      return false;
    }
  }
  return true;
}

const json::Value* optionalObject(const json::Value& parent, const char* key, const string& path,
                                  string& error) {
  const json::Value* value = findKey(parent, key);
  if (value == nullptr) return nullptr;
  if (!value->isObject()) {
    error = path + " must be an object";
    return nullptr;
  }
  return value;
}

bool readString(const json::Value& object, const char* key, const string& path, string& out,
                string& error) {
  const json::Value* value = findKey(object, key);
  if (value == nullptr) return true;
  if (!value->isString()) {
    error = path + " must be a string";
    return false;
  }
  out = value->asString();
  return true;
}

bool readBool(const json::Value& object, const char* key, const string& path, bool& out,
              string& error) {
  const json::Value* value = findKey(object, key);
  if (value == nullptr) return true;
  if (!value->isBool()) {
    error = path + " must be a boolean";
    return false;
  }
  out = value->asBool();
  return true;
}

bool readInt(const json::Value& object, const char* key, const string& path, int min_value,
             int max_value, int& out, string& error) {
  const json::Value* value = findKey(object, key);
  if (value == nullptr) return true;
  if (!value->isNumber() || !value->asNumber().isInteger()) {
    error = path + " must be an integer";
    return false;
  }
  const int64_t raw = value->asNumber().asInt64();
  if (raw < min_value || raw > max_value) {
    error = path + " must be in " + to_string(min_value) + ".." + to_string(max_value);
    return false;
  }
  out = static_cast<int>(raw);
  return true;
}

bool readStringArray(const json::Value& object, const char* key, const string& path,
                     vector<string>& out, string& error) {
  const json::Value* value = findKey(object, key);
  if (value == nullptr) return true;
  if (!value->isArray()) {
    error = path + " must be an array of strings";
    return false;
  }
  vector<string> values;
  for (const json::Value& elem : value->asArray()) {
    if (!elem.isString()) {
      error = path + " must be an array of strings";
      return false;
    }
    values.push_back(elem.asString());
  }
  out = std::move(values);
  return true;
}

bool parseFilterItem(const json::Value& object, size_t index, FilterSource& out, string& error) {
  const string path = "aghcore.filters[" + to_string(index) + "]";
  if (!object.isObject()) {
    error = path + " must be an object";
    return false;
  }
  if (!checkKeys(object, {"name", "url", "interval", "enabled"}, path + ".", error)) {
    return false;
  }

  FilterSource source;
  if (!readString(object, "name", path + ".name", source.name, error)) return false;
  if (!readString(object, "url", path + ".url", source.url, error)) return false;
  if (!readBool(object, "enabled", path + ".enabled", source.enabled, error)) return false;
  if (!readInt(object, "interval", path + ".interval", FILTER_INTERVAL_MIN, FILTER_INTERVAL_MAX,
               source.interval, error)) {
    return false;
  }
  if (!validFilterName(source.name)) {
    error = path + ".name must contain only letters, digits, '_' or '-'";
    return false;
  }
  if (!validHttpsUrl(source.url)) {
    error = path + ".url must be an https URL";
    return false;
  }
  out = std::move(source);
  return true;
}

bool parseConfigDoc(const json::Value& doc, Config& cfg, string& error) {
  cfg = Config{};
  error.clear();
  if (!doc.isObject()) {
    error = "config root must be a JSON object";
    return false;
  }
  if (!checkKeys(doc, {"schema_version", "module", "aghcore"}, "", error)) return false;

  if (const json::Value* version = findKey(doc, "schema_version")) {
    if (!version->isNumber() || !version->asNumber().isInteger() ||
        version->asNumber().asInt64() != 1) {
      error = "schema_version must be 1";
      return false;
    }
  }

  if (const json::Value* module = optionalObject(doc, "module", "module", error)) {
    if (!checkKeys(*module,
                   {"enable_iptables", "redir_port", "startup_timeout", "run_user", "run_group",
                    "ignore_dest_list", "ignore_src_list", "ignore_uid_list", "timezone"},
                   "module.", error)) {
      return false;
    }
    if (!readBool(*module, "enable_iptables", "module.enable_iptables", cfg.enable_iptables,
                  error) ||
        !readInt(*module, "redir_port", "module.redir_port", REDIR_PORT_MIN, REDIR_PORT_MAX,
                 cfg.redir_port, error) ||
        !readInt(*module, "startup_timeout", "module.startup_timeout", STARTUP_TIMEOUT_MIN,
                 STARTUP_TIMEOUT_MAX, cfg.startup_timeout, error) ||
        !readString(*module, "run_user", "module.run_user", cfg.run_user, error) ||
        !readString(*module, "run_group", "module.run_group", cfg.run_group, error) ||
        !readString(*module, "timezone", "module.timezone", cfg.timezone, error) ||
        !readStringArray(*module, "ignore_dest_list", "module.ignore_dest_list",
                         cfg.ignore_dest_list, error) ||
        !readStringArray(*module, "ignore_src_list", "module.ignore_src_list", cfg.ignore_src_list,
                         error) ||
        !readStringArray(*module, "ignore_uid_list", "module.ignore_uid_list", cfg.ignore_uid_list,
                         error)) {
      return false;
    }
    if (!validName(cfg.run_user) || !validName(cfg.run_group)) {
      error = "module.run_user/run_group contains invalid characters";
      return false;
    }
    if (!validTimezone(cfg.timezone)) {
      error = "module.timezone contains invalid characters";
      return false;
    }
    for (const string& token : cfg.ignore_dest_list) {
      if (!validIpToken(token)) {
        error = "module.ignore_dest_list contains invalid characters";
        return false;
      }
    }
    for (const string& token : cfg.ignore_src_list) {
      if (!validIpToken(token)) {
        error = "module.ignore_src_list contains invalid characters";
        return false;
      }
    }
    for (const string& token : cfg.ignore_uid_list) {
      if (!validUidToken(token)) {
        error = "module.ignore_uid_list contains invalid characters";
        return false;
      }
    }
  } else if (!error.empty()) {
    return false;
  }

  if (const json::Value* core = optionalObject(doc, "aghcore", "aghcore", error)) {
    if (!checkKeys(*core,
                   {"upstreams", "upstream_mode", "bootstrap", "block_mode", "rules", "cache",
                    "timeout", "cache_optimistic", "query_log", "filter_interval", "filters"},
                   "aghcore.", error)) {
      return false;
    }
    if (!readStringArray(*core, "upstreams", "aghcore.upstreams", cfg.upstreams, error) ||
        !readString(*core, "upstream_mode", "aghcore.upstream_mode", cfg.upstream_mode, error) ||
        !readStringArray(*core, "bootstrap", "aghcore.bootstrap", cfg.bootstrap, error) ||
        !readString(*core, "block_mode", "aghcore.block_mode", cfg.block_mode, error) ||
        !readStringArray(*core, "rules", "aghcore.rules", cfg.rules, error) ||
        !readInt(*core, "cache", "aghcore.cache", CACHE_MIN, CACHE_MAX, cfg.cache, error) ||
        !readInt(*core, "timeout", "aghcore.timeout", TIMEOUT_MIN_MS, TIMEOUT_MAX_MS, cfg.timeout,
                 error) ||
        !readBool(*core, "cache_optimistic", "aghcore.cache_optimistic", cfg.cache_optimistic,
                  error) ||
        !readBool(*core, "query_log", "aghcore.query_log", cfg.query_log, error) ||
        !readInt(*core, "filter_interval", "aghcore.filter_interval", FILTER_INTERVAL_MIN,
                 FILTER_INTERVAL_MAX, cfg.filter_interval, error)) {
      return false;
    }
    cfg.upstream_mode = toLower(cfg.upstream_mode);
    if (cfg.upstream_mode != "round_robin" && cfg.upstream_mode != "parallel" &&
        cfg.upstream_mode != "load_balance") {
      error = "aghcore.upstream_mode must be round_robin, parallel or load_balance";
      return false;
    }
    cfg.block_mode = toLower(cfg.block_mode);
    if (cfg.block_mode != "zero_ip" && cfg.block_mode != "nxdomain") {
      error = "aghcore.block_mode must be zero_ip or nxdomain";
      return false;
    }
    if (cfg.upstreams.empty()) {
      error = "aghcore.upstreams must not be empty";
      return false;
    }
    for (const string& token : cfg.upstreams) {
      if (!validUpstreamToken(token)) {
        error = "aghcore.upstreams contains an invalid upstream: " + token;
        return false;
      }
    }
    if (cfg.bootstrap.empty()) {
      error = "aghcore.bootstrap must not be empty";
      return false;
    }
    for (const string& token : cfg.bootstrap) {
      if (!validPlainUpstreamToken(token)) {
        error = "aghcore.bootstrap contains an invalid IPv4 server: " + token;
        return false;
      }
    }
    for (const string& rule : cfg.rules) {
      if (!validRulePath(rule)) {
        error = "aghcore.rules contains an invalid path";
        return false;
      }
    }
    if (const json::Value* filters = findKey(*core, "filters")) {
      if (!filters->isArray()) {
        error = "aghcore.filters must be an array";
        return false;
      }
      vector<FilterSource> parsed;
      const auto& items = filters->asArray();
      for (size_t i = 0; i < items.size(); ++i) {
        const json::Value& item = items[i];
        if (!item.isObject()) {
          error = "aghcore.filters[" + to_string(i) + "] must be an object";
          return false;
        }
        FilterSource source;
        if (!parseFilterItem(item, i, source, error)) return false;
        for (const FilterSource& existing : parsed) {
          if (existing.name == source.name) {
            error = "duplicate aghcore.filters name: " + source.name;
            return false;
          }
        }
        parsed.push_back(std::move(source));
      }
      cfg.filters = std::move(parsed);
    }
  } else if (!error.empty()) {
    return false;
  }

  return true;
}

// ---------------------------------------------------------------- value editing

bool parseJsonValue(const string& text, json::Value& out, string& error) {
  json::Reader reader;
  if (!reader.parse(text, out)) {
    error = "invalid value: " + reader.getError();
    return false;
  }
  return true;
}

vector<string> splitWsLocal(const string& value) {
  vector<string> out;
  size_t pos = 0;
  while (pos < value.size()) {
    while (pos < value.size() &&
           (value[pos] == ' ' || value[pos] == '\t' || value[pos] == '\r' || value[pos] == '\n')) {
      ++pos;
    }
    if (pos >= value.size()) break;
    size_t end = pos;
    while (end < value.size() && value[end] != ' ' && value[end] != '\t' && value[end] != '\r' &&
           value[end] != '\n') {
      ++end;
    }
    out.push_back(value.substr(pos, end - pos));
    pos = end;
  }
  return out;
}

bool parseStringListValue(const string& raw, vector<string>& out, string& error) {
  const string value = trim(raw);
  if (value.empty() || value == "[]") {
    out.clear();
    return true;
  }
  if (value.front() != '[') {
    out = splitWsLocal(value);
    return true;
  }
  json::Value item;
  if (!parseJsonValue(value, item, error)) return false;
  if (!item.isArray()) {
    error = "value must be an array of strings";
    return false;
  }
  vector<string> values;
  for (const json::Value& elem : item.asArray()) {
    if (!elem.isString()) {
      error = "value must be an array of strings";
      return false;
    }
    values.push_back(elem.asString());
  }
  out = std::move(values);
  return true;
}

bool parseFiltersValue(const string& raw, vector<FilterSource>& out, string& error) {
  const string value = trim(raw);
  if (value.empty() || value == "[]") {
    out.clear();
    return true;
  }
  if (value.front() != '[') {
    error = "filters must be a JSON array";
    return false;
  }
  json::Value item;
  if (!parseJsonValue(value, item, error)) return false;
  if (!item.isArray()) {
    error = "filters must be a JSON array";
    return false;
  }
  const auto& items = item.asArray();
  vector<FilterSource> filters;
  for (size_t i = 0; i < items.size(); ++i) {
    const json::Value& object = items[i];
    if (!object.isObject()) {
      error = "filters[" + to_string(i) + "] must be an object";
      return false;
    }
    FilterSource source;
    if (!parseFilterItem(object, i, source, error)) return false;
    for (const FilterSource& existing : filters) {
      if (existing.name == source.name) {
        error = "duplicate filter name: " + source.name;
        return false;
      }
    }
    filters.push_back(std::move(source));
  }
  out = std::move(filters);
  return true;
}

bool setConfigValue(Config& cfg, const string& key, const string& raw, string& error) {
  const string value = trim(raw);

  if (key == "module.enable_iptables" || key == "aghcore.cache_optimistic" ||
      key == "aghcore.query_log") {
    bool parsed = false;
    if (!parseBoolText(value, parsed)) {
      error = key + " must be true or false";
      return false;
    }
    if (key == "module.enable_iptables")
      cfg.enable_iptables = parsed;
    else if (key == "aghcore.cache_optimistic")
      cfg.cache_optimistic = parsed;
    else
      cfg.query_log = parsed;
    return true;
  }

  if (key == "module.redir_port" || key == "module.startup_timeout" || key == "aghcore.cache" ||
      key == "aghcore.timeout" || key == "aghcore.filter_interval") {
    int parsed = 0;
    if (!parseIntText(value, parsed)) {
      error = key + " must be an integer";
      return false;
    }
    int min_value = 0;
    int max_value = 0;
    if (key == "module.redir_port") {
      min_value = REDIR_PORT_MIN;
      max_value = REDIR_PORT_MAX;
    } else if (key == "module.startup_timeout") {
      min_value = STARTUP_TIMEOUT_MIN;
      max_value = STARTUP_TIMEOUT_MAX;
    } else if (key == "aghcore.cache") {
      min_value = CACHE_MIN;
      max_value = CACHE_MAX;
    } else if (key == "aghcore.timeout") {
      min_value = TIMEOUT_MIN_MS;
      max_value = TIMEOUT_MAX_MS;
    } else {
      min_value = FILTER_INTERVAL_MIN;
      max_value = FILTER_INTERVAL_MAX;
    }
    if (parsed < min_value || parsed > max_value) {
      error = key + " must be in " + to_string(min_value) + ".." + to_string(max_value);
      return false;
    }
    if (key == "module.redir_port")
      cfg.redir_port = parsed;
    else if (key == "module.startup_timeout")
      cfg.startup_timeout = parsed;
    else if (key == "aghcore.cache")
      cfg.cache = parsed;
    else if (key == "aghcore.timeout")
      cfg.timeout = parsed;
    else
      cfg.filter_interval = parsed;
    return true;
  }

  if (key == "module.run_user" || key == "module.run_group") {
    if (!validName(value)) {
      error = key + " contains invalid characters";
      return false;
    }
    if (key == "module.run_user")
      cfg.run_user = value;
    else
      cfg.run_group = value;
    return true;
  }

  if (key == "module.timezone") {
    if (!validTimezone(value)) {
      error = "module.timezone contains invalid characters";
      return false;
    }
    cfg.timezone = value;
    return true;
  }

  if (key == "module.ignore_dest_list" || key == "module.ignore_src_list" ||
      key == "module.ignore_uid_list") {
    vector<string> values;
    string input = value;
    if (key == "module.ignore_uid_list" && (value.empty() || value.front() != '[')) {
      for (char& c : input) {
        if (c == ',' || c == ';') c = ' ';
      }
    }
    if (!parseStringListValue(input, values, error)) return false;
    for (const string& token : values) {
      if (key == "module.ignore_uid_list" ? !validUidToken(token) : !validIpToken(token)) {
        error = key + " contains invalid characters";
        return false;
      }
    }
    if (key == "module.ignore_dest_list")
      cfg.ignore_dest_list = std::move(values);
    else if (key == "module.ignore_src_list")
      cfg.ignore_src_list = std::move(values);
    else
      cfg.ignore_uid_list = std::move(values);
    return true;
  }

  if (key == "aghcore.upstreams" || key == "aghcore.bootstrap" || key == "aghcore.rules") {
    vector<string> values;
    if (!parseStringListValue(value, values, error)) return false;
    if (key == "aghcore.upstreams") {
      if (values.empty()) {
        error = "aghcore.upstreams must not be empty";
        return false;
      }
      for (const string& token : values) {
        if (!validUpstreamToken(token)) {
          error = "invalid upstream: " + token;
          return false;
        }
      }
      cfg.upstreams = std::move(values);
    } else if (key == "aghcore.bootstrap") {
      if (values.empty()) {
        error = "aghcore.bootstrap must not be empty";
        return false;
      }
      for (const string& token : values) {
        if (!validPlainUpstreamToken(token)) {
          error = "invalid bootstrap server: " + token;
          return false;
        }
      }
      cfg.bootstrap = std::move(values);
    } else if (key == "aghcore.rules") {
      for (const string& token : values) {
        if (!validRulePath(token)) {
          error = "aghcore.rules contains an invalid path";
          return false;
        }
      }
      cfg.rules = std::move(values);
    }
    return true;
  }

  if (key == "aghcore.upstream_mode") {
    const string lowered = toLower(value);
    if (lowered != "round_robin" && lowered != "parallel" && lowered != "load_balance") {
      error = "aghcore.upstream_mode must be round_robin, parallel or load_balance";
      return false;
    }
    cfg.upstream_mode = lowered;
    return true;
  }

  if (key == "aghcore.block_mode") {
    const string lowered = toLower(value);
    if (lowered != "zero_ip" && lowered != "nxdomain") {
      error = "aghcore.block_mode must be zero_ip or nxdomain";
      return false;
    }
    cfg.block_mode = lowered;
    return true;
  }

  if (key == "aghcore.filters") {
    vector<FilterSource> filters;
    if (!parseFiltersValue(value, filters, error)) return false;
    cfg.filters = std::move(filters);
    return true;
  }

  error = "unknown key: " + key;
  return false;
}

} // namespace

// ---------------------------------------------------------------- public API

bool parseConfigText(const string& text, Config& cfg, string& error) {
  if (trim(text).empty()) {
    cfg = Config{};
    error.clear();
    return true;
  }
  json::Value doc;
  json::Reader reader;
  if (!reader.parse(text, doc)) {
    error = reader.getError();
    return false;
  }
  return parseConfigDoc(doc, cfg, error);
}

bool loadConfigFile(const string& path, Config& cfg, string& error) {
  if (access(path.c_str(), F_OK) != 0) {
    if (errno != ENOENT) {
      error = "cannot read " + path;
      return false;
    }
    cfg = Config{};
    error.clear();
    return true;
  }
  json::Value doc;
  json::Reader reader;
  if (!reader.parseFile(path, doc)) {
    error = reader.getError();
    return false;
  }
  return parseConfigDoc(doc, cfg, error);
}

string configJson(const Config& cfg) { return formatJson(configValue(cfg), false); }

vector<string> configKeys() {
  return {
      "module.enable_iptables",
      "module.redir_port",
      "module.startup_timeout",
      "module.run_user",
      "module.run_group",
      "module.ignore_dest_list",
      "module.ignore_src_list",
      "module.ignore_uid_list",
      "module.timezone",
      "aghcore.upstreams",
      "aghcore.upstream_mode",
      "aghcore.bootstrap",
      "aghcore.block_mode",
      "aghcore.rules",
      "aghcore.cache",
      "aghcore.timeout",
      "aghcore.cache_optimistic",
      "aghcore.query_log",
      "aghcore.filter_interval",
      "aghcore.filters",
  };
}

bool configValueJson(const Config& cfg, const string& key, string& out, string& error) {
  const json::Value root = configValue(cfg);
  const size_t dot = key.find('.');
  if (dot == string::npos) {
    error = "unknown key: " + key;
    return false;
  }
  const string section_name = key.substr(0, dot);
  const string field_name = key.substr(dot + 1);
  const json::Value* section = findKey(root, section_name.c_str());
  if (section == nullptr || !section->isObject()) {
    error = "unknown key: " + key;
    return false;
  }
  const json::Value* value = findKey(*section, field_name.c_str());
  if (value == nullptr) {
    error = "unknown key: " + key;
    return false;
  }
  out = formatJson(*value, false);
  return true;
}

bool applyConfigText(const string& text, const string& key, const string& value, string& out,
                     string& error) {
  Config cfg;
  if (!parseConfigText(text, cfg, error)) return false;
  if (!setConfigValue(cfg, key, value, error)) return false;
  out = formatJson(configValue(cfg), true);
  if (out.empty() || out.back() != '\n') out += '\n';
  Config verified;
  if (!parseConfigText(out, verified, error)) return false;
  return true;
}

bool applyConfigPatchText(const string& text, const string& patch, string& out, string& error) {
  json::Value document;
  json::Reader reader;
  if (!reader.parse(patch, document) || !document.isObject()) {
    error = "invalid configuration patch";
    return false;
  }

  Config cfg;
  if (!parseConfigText(text, cfg, error)) return false;
  const auto& fields = document.asObject();
  for (const auto& entry : fields) {
    string raw;
    if (entry.second.isString())
      raw = entry.second.asString();
    else
      raw = entry.second.dump(true, "");
    if (!setConfigValue(cfg, entry.first, raw, error)) return false;
  }

  out = formatJson(configValue(cfg), true);
  if (out.empty() || out.back() != '\n') out += '\n';
  Config verified;
  if (!parseConfigText(out, verified, error)) return false;
  return true;
}

} // namespace agh
