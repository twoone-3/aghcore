#include "aghctl.h"
#include "constants.h"
#include "runtime.h"

#include "../third_party/json/json.h"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using std::string;
using std::vector;

namespace agh {
namespace {

string fieldString(const json::Value& value, const char* key) {
  if (!value.isObject()) return {};
  const auto& object = value.asObject();
  const auto it = object.find(key);
  if (it == object.end() || !it->second.isString()) return {};
  return it->second.asString();
}

bool parseCount(const char* text, long& out) {
  if (text == nullptr || *text == '\0') return false;
  errno = 0;
  char* end = nullptr;
  const long value = std::strtol(text, &end, 10);
  if (errno != 0 || end == text || *end != '\0' || value < 0) return false;
  out = value;
  return true;
}

void appendLines(const string& path, vector<json::Value>& items) {
  string text;
  if (!readFile(path, text)) return;
  json::Reader reader;
  size_t pos = 0;
  while (pos < text.size()) {
    const size_t end = text.find('\n', pos);
    string line = (end == string::npos) ? text.substr(pos) : text.substr(pos, end - pos);
    pos = (end == string::npos) ? text.size() : end + 1;
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (trim(line).empty()) continue;
    json::Value parsed;
    if (!reader.parse(line, parsed) || !parsed.isObject()) continue;
    items.push_back(std::move(parsed));
  }
}

void printUsage() {
  std::fprintf(stderr,
               "usage: aghctl history [--json] [--search TEXT] [--status STATUS] "
               "[--type TYPE] [--offset N] [--limit N]\n"
               "  status: blocked, allowed, refused, failed\n");
}

} // namespace

int cmdHistory(const Config& cfg, int argc, char** argv) {
  (void)cfg;
  bool json_output = false;
  string search;
  string status;
  string type;
  long offset = 0;
  long limit = 100;

  for (int i = 0; i < argc; ++i) {
    const char* arg = argv[i];
    auto need_value = [&](const char* option) -> const char* {
      if (i + 1 >= argc) {
        std::fprintf(stderr, "%s requires a value\n", option);
        return nullptr;
      }
      return argv[++i];
    };

    if (std::strcmp(arg, "--json") == 0) {
      json_output = true;
    } else if (std::strcmp(arg, "--search") == 0 || std::strcmp(arg, "-s") == 0) {
      const char* value = need_value(arg);
      if (value == nullptr) return 1;
      search = trim(value);
    } else if (std::strcmp(arg, "--status") == 0) {
      const char* value = need_value(arg);
      if (value == nullptr) return 1;
      status = toLower(trim(value));
    } else if (std::strcmp(arg, "--type") == 0) {
      const char* value = need_value(arg);
      if (value == nullptr) return 1;
      type = toLower(trim(value));
    } else if (std::strcmp(arg, "--offset") == 0) {
      const char* value = need_value(arg);
      if (value == nullptr) return 1;
      if (!parseCount(value, offset)) {
        std::fprintf(stderr, "invalid offset: %s\n", value);
        return 1;
      }
    } else if (std::strcmp(arg, "--limit") == 0) {
      const char* value = need_value(arg);
      if (value == nullptr) return 1;
      if (!parseCount(value, limit) || limit < 1) {
        std::fprintf(stderr, "invalid limit: %s\n", value);
        return 1;
      }
      if (limit > 500) limit = 500;
    } else if (std::strcmp(arg, "--help") == 0 || std::strcmp(arg, "-h") == 0) {
      printUsage();
      return 0;
    } else {
      std::fprintf(stderr, "unknown history option: %s\n", arg);
      printUsage();
      return 1;
    }
  }

  vector<json::Value> all;
  appendLines(pathJoin(LOG_DIR, "query.log.1"), all);
  appendLines(pathJoin(LOG_DIR, "query.log"), all);

  const string needle = toLower(search);
  const string wanted_type = toLower(type);
  vector<const json::Value*> matched;
  matched.reserve(all.size());
  for (const json::Value& item : all) {
    if (!status.empty() && toLower(fieldString(item, "status")) != status) continue;
    if (!wanted_type.empty() && toLower(fieldString(item, "qtype")) != wanted_type) continue;
    if (!needle.empty()) {
      const string haystack = toLower(fieldString(item, "qname") + " " +
                                     fieldString(item, "client") + " " +
                                     fieldString(item, "rule") + " " +
                                     fieldString(item, "rule_source") + " " +
                                     fieldString(item, "action") + " " +
                                     fieldString(item, "detail"));
      if (haystack.find(needle) == string::npos) continue;
    }
    matched.push_back(&item);
  }

  const size_t total = matched.size();
  const size_t start = static_cast<size_t>(offset) < total ? static_cast<size_t>(offset) : total;
  const size_t count =
      std::min(static_cast<size_t>(limit), total > start ? total - start : static_cast<size_t>(0));

  if (!json_output) {
    for (size_t i = 0; i < count; ++i) {
      const json::Value& item = *matched[total - 1 - (start + i)];
      string line = fieldString(item, "time");
      line += " ";
      line += fieldString(item, "status");
      line += " ";
      line += fieldString(item, "action");
      line += " ";
      line += fieldString(item, "qtype");
      line += " ";
      line += fieldString(item, "qname");
      const string client = fieldString(item, "client");
      if (!client.empty()) line += " " + client;
      const string rule = fieldString(item, "rule");
      if (!rule.empty()) {
        line += " " + rule;
        const string source = fieldString(item, "rule_source");
        if (!source.empty()) line += " [" + source + "]";
      }
      const string upstream = fieldString(item, "upstream");
      if (!upstream.empty()) line += " " + upstream;
      const string detail = fieldString(item, "detail");
      if (!detail.empty()) line += " " + detail;
      std::printf("%s\n", line.c_str());
    }
    return 0;
  }

  json::Value items;
  items.append(json::Value());
  items.remove(static_cast<size_t>(0));
  for (size_t i = 0; i < count; ++i) {
    items.append(*matched[total - 1 - (start + i)]);
  }

  json::Value out;
  out["total"] = static_cast<int64_t>(total);
  out["offset"] = static_cast<int64_t>(offset);
  out["limit"] = static_cast<int64_t>(limit);
  out["items"] = std::move(items);
  std::printf("%s\n", out.dump(true, "").c_str());
  return 0;
}

} // namespace agh
