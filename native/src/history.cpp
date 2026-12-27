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
#include <string>
#include <sys/stat.h>
#include <unistd.h>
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

bool isOtherQtype(const string& qtype) {
  if (qtype.empty()) return false;
  static const char* const known[] = {
      "a", "aaaa", "https", "cname", "txt", "mx", "srv", "ptr",
  };
  for (const char* value : known) {
    if (qtype == value) return false;
  }
  return true;
}

void collectReverseLines(const string& path, size_t page_offset, size_t page_limit,
                         bool unfiltered,
                         const std::function<bool(const json::Value&)>& accept,
                         vector<json::Value>& page_items, size_t& total) {
  const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return;
  struct stat st{};
  if (fstat(fd, &st) != 0 || st.st_size <= 0) {
    close(fd);
    return;
  }
  json::Reader reader;
  auto process_line = [&](string line) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    const string trimmed = trim(line);
    if (trimmed.empty()) return;
    if (unfiltered) {
      if (trimmed.front() == '{' && trimmed.back() == '}') {
        const size_t index = total++;
        if (index >= page_offset && page_items.size() < page_limit) {
          json::Value parsed;
          if (reader.parse(line, parsed) && parsed.isObject()) {
            page_items.push_back(std::move(parsed));
          } else {
            --total;
          }
        }
      }
      return;
    }
    json::Value parsed;
    if (reader.parse(line, parsed) && parsed.isObject() && accept(parsed)) {
      const size_t index = total++;
      if (index >= page_offset && page_items.size() < page_limit) {
        page_items.push_back(std::move(parsed));
      }
    }
  };

  const size_t chunk_size = 8192;
  off_t read_pos = st.st_size;
  string carry;
  while (read_pos > 0) {
    const size_t want = static_cast<size_t>(
        std::min<off_t>(static_cast<off_t>(chunk_size), read_pos));
    read_pos -= static_cast<off_t>(want);
    if (lseek(fd, read_pos, SEEK_SET) < 0) break;
    string chunk(want, '\0');
    size_t got = 0;
    while (got < want) {
      const ssize_t n = read(fd, chunk.data() + got, want - got);
      if (n < 0) {
        if (errno == EINTR) continue;
        break;
      }
      if (n == 0) break;
      got += static_cast<size_t>(n);
    }
    if (got == 0) break;
    chunk.resize(got);
    string data;
    data.reserve(chunk.size() + carry.size());
    data += chunk;
    data += carry;
    carry.clear();

    size_t end = data.size();
    while (end > 0) {
      while (end > 0 && data[end - 1] == '\n') --end;
      if (end == 0) break;
      const size_t newline = data.rfind('\n', end - 1);
      if (newline == string::npos) {
        if (read_pos > 0) {
          carry.assign(data.data(), end);
        } else {
          process_line(data.substr(0, end));
        }
        break;
      }
      process_line(data.substr(newline + 1, end - newline - 1));
      end = newline;
    }
  }
  close(fd);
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
  auto accept = [&](const json::Value& item) {
    if (!status.empty() && toLower(fieldString(item, "status")) != status) return false;
    if (!wanted_type.empty()) {
      const string qtype = toLower(fieldString(item, "qtype"));
      if (wanted_type == "other") {
        if (!isOtherQtype(qtype)) return false;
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

  const bool unfiltered = status.empty() && wanted_type.empty() && needle.empty();
  vector<json::Value> page_items;
  size_t total = 0;
  const size_t page_offset = static_cast<size_t>(offset);
  const size_t page_limit = static_cast<size_t>(limit);
  collectReverseLines(pathJoin(LOG_DIR, "query.log"), page_offset, page_limit, unfiltered,
                      accept, page_items, total);
  collectReverseLines(pathJoin(LOG_DIR, "query.log.1"), page_offset, page_limit, unfiltered,
                      accept, page_items, total);

  if (!json_output) {
    for (const json::Value& item : page_items) {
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
  for (const json::Value& item : page_items) {
    items.append(item);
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
