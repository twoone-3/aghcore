#pragma once

// Private declarations shared by aghcore's internal translation units.

#include <netinet/in.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <list>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "config.h"
#include "upstream_tls.h"

namespace agh {

using Clock = std::chrono::steady_clock;

struct StringViewHash {
  using is_transparent = void;
  size_t operator()(std::string_view s) const noexcept { return std::hash<std::string_view>{}(s); }
};

struct StringViewEqual {
  using is_transparent = void;
  bool operator()(std::string_view a, std::string_view b) const noexcept { return a == b; }
};

struct ParsedQuery {
  uint16_t id = 0;
  uint16_t flags = 0;
  std::array<char, 256> qname{};
  size_t qname_len = 0;
  uint16_t qtype = 0;
  uint16_t qclass = 0;
  size_t question_end = 12;
  bool edns = false;
  bool edns_do = false;
  bool edns_ecs = false;
  std::string ecs_option;
  uint16_t udp_size = 512;

  std::string_view qnameView() const { return {qname.data(), qname_len}; }
};

bool parseQuery(const std::vector<uint8_t>& msg, ParsedQuery& query);

std::vector<uint8_t> buildHeaderError(const std::vector<uint8_t>& request, uint8_t rcode);

std::vector<uint8_t> buildBlockedResponse(const std::vector<uint8_t>& request,
                                          const ParsedQuery& query, bool nxdomain);

std::vector<uint8_t> buildServfail(const std::vector<uint8_t>& request, const ParsedQuery& query);

std::vector<uint8_t> buildRefused(const std::vector<uint8_t>& request, const ParsedQuery& query);

std::vector<uint8_t> truncateForUdp(const std::vector<uint8_t>& response, const ParsedQuery& query);

std::string dnsTypeText(uint16_t type);

struct TtlField {
  size_t offset = 0;
  uint32_t ttl = 0;
};

bool collectCacheInfo(const std::vector<uint8_t>& message, std::vector<TtlField>& fields,
                      uint32_t& cache_ttl);

bool responseMatches(const std::vector<uint8_t>& response, uint16_t expected_id,
                     const ParsedQuery& query, bool& truncated);

struct RuleMatchInfo {
  bool matched = false;
  bool blocked = false;
  bool allow = false;
  bool important = false;
  bool glob = false;
  bool domain_glob = false;
  uint32_t source_index = 0;
  std::string pattern;

  // Rule text in the supported syntax, e.g. "||example.com^" or "@@||example.com^$important".
  std::string ruleText() const;
};

struct GlobIndex {
  std::vector<std::pair<std::string, uint32_t>> wild;
  std::unordered_map<std::string, std::vector<std::pair<std::string, uint32_t>>, StringViewHash,
                     StringViewEqual>
      by_suffix;
  std::unordered_map<std::string, std::vector<std::pair<std::string, uint32_t>>, StringViewHash,
                     StringViewEqual>
      by_prefix;

  void add(const std::string& pattern, uint32_t source);
  bool match(std::string_view candidate, std::string& pattern, uint32_t& source) const;
  size_t size() const;
  bool empty() const { return wild.empty() && by_suffix.empty() && by_prefix.empty(); }
};

struct PatternGroup {
  std::unordered_map<std::string, uint32_t, StringViewHash, StringViewEqual> suffixes;
  GlobIndex domain_globs;
  GlobIndex globs;

  bool match(std::string_view qname, bool& glob, bool& domain_glob, std::string& pattern,
             uint32_t& source) const;
};

struct RuleSet {
  PatternGroup allow_normal;
  PatternGroup allow_important;
  PatternGroup block_normal;
  PatternGroup block_important;
  std::vector<std::string> sources;
  size_t skipped = 0;

  bool match(std::string_view qname, RuleMatchInfo& info) const;
  size_t size() const;

  const std::string& sourceName(uint32_t source_index) const;
};

bool loadRulesFiles(const std::vector<std::string>& paths, RuleSet& rules, std::string& error);

class Cache {
public:
  explicit Cache(size_t capacity);

  bool get(std::string_view key, std::vector<uint8_t>& out, bool allow_stale, bool& stale);
  size_t size() const { return items_.size(); }
  void put(std::string_view key, const std::vector<uint8_t>& response, std::vector<TtlField> fields,
           uint32_t min_ttl);

private:
  struct CacheEntry {
    std::vector<uint8_t> response;
    std::vector<TtlField> fields;
    uint32_t min_ttl = 0;
    Clock::time_point stored{};
  };

  using CacheList = std::list<std::pair<std::string, CacheEntry>>;

  size_t capacity_ = 0;
  CacheList items_;
  std::unordered_map<std::string_view, CacheList::iterator, StringViewHash, StringViewEqual> index_;
};

struct Options {
  sockaddr_in listen_addr{};
  std::vector<std::string> rules_paths;
  std::string query_log_path;
  std::string stats_path;
  std::string filters_dir;
  std::vector<FilterSource> filters;
  int filter_interval = 86400;
  std::vector<Upstream> upstreams;
  std::string upstream_mode = DEFAULT_UPSTREAM_MODE;
  std::vector<sockaddr_in> bootstrap;
  std::string block_mode = "zero_ip";
  size_t cache_entries = 1024;
  int timeout_ms = 5000;
  bool cache_optimistic = true;
  bool verbose = false;
};

bool parseArgs(int argc, char** argv, Options& options, bool& exit_ok);

} // namespace agh
