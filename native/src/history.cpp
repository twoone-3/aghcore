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
#include <fcntl.h>
#include <functional>
#include <sys/stat.h>
#include <unistd.h>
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

void collectReverseLines(const string& path, size_t needed,
                         const std::function<bool(const json::Value&)>& accept,
                         vector<json::Value>& matched) {
  if (matched.size() >= needed) return;
  const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return;
  struct stat st{};
  if (fstat(fd, &st) != 0 || st.st_size <= 0) {
    close(fd);
    return;
  }
  const off_t start = st.st_size > 2 * 1024 * 1024 ? st.st_size - 2 * 1024 * 1024 : 0;
  if (lseek(fd, start, SEEK_SET) < 0) {
    close(fd);
    return;
  }
  string text;
  text.reserve(static_cast<size_t>(st.st_size - start));
  char buffer[8192];
  ssize_t got;
  while ((got = read(fd, buffer, sizeof buffer)) > 0) {
    text.append(buffer, static_cast<size_t>(got));
  }
  close(fd);
  if (start > 0) {
    const size_t newline = text.find('\n');
    if (newline != string::npos) text.erase(0, newline + 1);
  }
  json::Reader reader;
  size_t end = text.size();
  while (end > 0 && matched.size() < needed) {
    while (end > 0 && text[end - 1] == '\n') --end;
    if (end == 0) break;
    const size_t newline = text.rfind('\n', end - 1);
    size_t begin = newline == string::npos ? 0 : newline + 1;
    string line = text.substr(begin, end - begin);
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (!trim(line).empty()) {
      json::Value parsed;
      if (reader.parse(line, parsed) && parsed.isObject() && accept(parsed)) {
        matched.push_back(std::move(parsed));
      }
    }
    if (newline == string::npos) break;
    end = newline;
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

  const string needle = toLower(search);
  const string wanted_type = toLower(type);
  vector<json::Value> matched;
  const size_t needed = static_cast<size_t>(offset) + static_cast<size_t>(limit);
  auto accept = [&](const json::Value& item) {
    if (!status.empty() && toLower(fieldString(item, "status")) != status) return false;
    if (!wanted_type.empty()) {
      const string qtype = toLower(fieldString(item, "qtype"));
      if (wanted_type == "other") {
        if (qtype == "a" || qtype == "aaaa" || qtype == "txt" || qtype == "mx" ||
            qtype == "ns" || qtype == "soa" || qtype == "srv" || qtype == "ptr" ||
            qtype == "cname" || qtype == "caa") {
          return false;
        }
      } else if (qtype != wanted_type) {
        return false;
      }
    }
    if (!needle.empty()) {
      const string haystack = toLower(fieldString(item, "qname") + " " +
                                     fieldString(item, "client") + " " +
                                     fieldString(item, "rule") + " " +
                                     fieldString(item, "rule_source") + " " +
                                     fieldString(item, "action") + " " +
                                     fieldString(item, "detail"));
      if (haystack.find(needle) == string::npos) return false;
    }
    return true;
  };
  collectReverseLines(pathJoin(LOG_DIR, "query.log"), needed, accept, matched);
  collectReverseLines(pathJoin(LOG_DIR, "query.log.1"), needed, accept, matched);

  const size_t total = matched.size();
  const size_t start = static_cast<size_t>(offset) < total ? static_cast<size_t>(offset) : total;
  const size_t count =
      std::min(static_cast<size_t>(limit), total > start ? total - start : static_cast<size_t>(0));

  if (!json_output) {
    for (size_t i = 0; i < count; ++i) {
      const json::Value& item = matched[start + i];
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
    items.append(matched[start + i]);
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
