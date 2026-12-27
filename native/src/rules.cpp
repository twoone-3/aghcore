#include "core_internal.h"
#include "core_util.h"

#include <sys/stat.h>

#include <cerrno>
#include <cstddef>
#include <cstring>
#include <fstream>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

using std::string;
using std::string_view;
using std::vector;

namespace agh {
namespace {

struct RawRule {
  bool allow = false;
  bool important = false;
  bool badfilter = false;
  bool glob = false;
  bool domain_glob = false;
  uint32_t source_index = 0;
  string pattern;

  string key() const {
    string key = allow ? "A|" : "B|";
    key += important ? "1|" : "0|";
    key += domain_glob ? "D|" : (glob ? "G|" : "S|");
    key += pattern;
    return key;
  }
};

string baseName(const string& path) {
  const size_t slash = path.find_last_of('/');
  return slash == string::npos ? path : path.substr(slash + 1);
}

bool globMatch(string_view pattern, string_view text) {
  size_t p = 0;
  size_t t = 0;
  size_t star = string::npos;
  size_t star_match = 0;

  while (t < text.size()) {
    if (p < pattern.size() && (pattern[p] == '?' || pattern[p] == text[t])) {
      ++p;
      ++t;
    } else if (p < pattern.size() && pattern[p] == '*') {
      star = p++;
      star_match = t;
    } else if (star != string::npos) {
      p = star + 1;
      t = ++star_match;
    } else {
      return false;
    }
  }
  while (p < pattern.size() && pattern[p] == '*') ++p;
  return p == pattern.size();
}

bool validRulePattern(const string& pattern) {
  if (pattern.empty()) return false;
  for (const unsigned char c : pattern) {
    if (c <= 0x20 || c >= 0x7F) return false;
  }
  return true;
}

void parseRuleLine(const string& raw_line, uint32_t source_index, vector<RawRule>& out,
                   size_t& skipped) {
  string line = trimWs(raw_line);
  if (line.empty() || line[0] == '!' || line[0] == '#') return;

  // hosts format: 0.0.0.0 domain [domain...]
  const size_t first_space = line.find_first_of(" \t");
  if (first_space != string::npos) {
    const string first = line.substr(0, first_space);
    if (first == "0.0.0.0" || first == "127.0.0.1" || first == "::" || first == "::1") {
      size_t pos = first_space;
      while (pos < line.size()) {
        while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) {
          ++pos;
        }
        if (pos >= line.size() || line[pos] == '#') break;
        size_t end = pos;
        while (end < line.size() && line[end] != ' ' && line[end] != '\t' && line[end] != '#') {
          ++end;
        }
        string domain = line.substr(pos, end - pos);
        pos = end;
        if (domain.empty()) continue;
        if (domain.find_first_of("*?/|^@$") != string::npos) {
          ++skipped;
          continue;
        }
        domain = toLowerAscii(domain);
        while (!domain.empty() && domain.back() == '.') domain.pop_back();
        if (domain.empty() || !validRulePattern(domain)) {
          ++skipped;
          continue;
        }
        RawRule rule;
        rule.source_index = source_index;
        rule.pattern = std::move(domain);
        out.push_back(std::move(rule));
      }
      return;
    }
  }

  bool allow = false;
  string rule = line;
  if (startsWith(rule, "@@")) {
    allow = true;
    rule = rule.substr(2);
  }
  if (rule.empty()) {
    ++skipped;
    return;
  }

  bool important = false;
  bool badfilter = false;
  const size_t dollar = rule.find('$');
  if (dollar != string::npos) {
    const string options = rule.substr(dollar + 1);
    rule = rule.substr(0, dollar);
    if (options.empty()) {
      ++skipped;
      return;
    }
    size_t pos = 0;
    while (pos < options.size()) {
      size_t comma = options.find(',', pos);
      const string option =
          trimWs(comma == string::npos ? options.substr(pos) : options.substr(pos, comma - pos));
      if (option == "important") {
        important = true;
      } else if (option == "badfilter") {
        badfilter = true;
      } else {
        ++skipped;
        return;
      }
      if (comma == string::npos) break;
      pos = comma + 1;
    }
  }

  if (startsWith(rule, "||") && rule.size() > 2) {
    string pattern = rule.substr(2);
    const bool end_caret = pattern.back() == '^';
    if (end_caret) pattern.pop_back();
    if (pattern.empty()) {
      ++skipped;
      return;
    }
    if (pattern.contains('*') || pattern.contains('?')) {
      if (pattern.find_first_of("/ \t\r\n|^@") != string::npos || !validRulePattern(pattern)) {
        ++skipped;
        return;
      }
      RawRule entry;
      entry.allow = allow;
      entry.important = important;
      entry.badfilter = badfilter;
      entry.glob = true;
      entry.domain_glob = true;
      entry.source_index = source_index;
      entry.pattern = toLowerAscii(pattern);
      out.push_back(std::move(entry));
      return;
    }
    if (!end_caret) {
      ++skipped;
      return;
    }
    if (pattern.find_first_of("*/ \t\r\n") != string::npos || !validRulePattern(pattern)) {
      ++skipped;
      return;
    }
    pattern = toLowerAscii(pattern);
    while (!pattern.empty() && pattern.back() == '.') pattern.pop_back();
    if (pattern.empty()) {
      ++skipped;
      return;
    }
    RawRule entry;
    entry.allow = allow;
    entry.important = important;
    entry.badfilter = badfilter;
    entry.source_index = source_index;
    entry.pattern = std::move(pattern);
    out.push_back(std::move(entry));
    return;
  }

  if (rule.contains('*') || rule.contains('?')) {
    if (!rule.empty() && rule.back() == '^') rule.pop_back();
    if (rule.empty() || rule.find_first_of("/ \t\r\n|^@") != string::npos ||
        !validRulePattern(rule)) {
      ++skipped;
      return;
    }
    RawRule entry;
    entry.allow = allow;
    entry.important = important;
    entry.badfilter = badfilter;
    entry.glob = true;
    entry.source_index = source_index;
    entry.pattern = toLowerAscii(rule);
    out.push_back(std::move(entry));
    return;
  }

  // Regex and unsupported rule syntax are skipped for now.
  ++skipped;
}

} // namespace

void GlobIndex::add(const string& pattern_value, uint32_t source) {
  if (pattern_value.empty()) return;
  const size_t first = pattern_value.find_first_of("*?");
  const size_t last = pattern_value.find_last_of("*?");
  if (first == string::npos || last == string::npos) {
    wild.emplace_back(pattern_value, source);
    return;
  }
  if (last + 1 < pattern_value.size()) {
    by_suffix[pattern_value.substr(last + 1)].emplace_back(pattern_value, source);
  } else if (first > 0) {
    by_prefix[pattern_value.substr(0, first)].emplace_back(pattern_value, source);
  } else {
    wild.emplace_back(pattern_value, source);
  }
}

size_t GlobIndex::size() const {
  size_t count = wild.size();
  for (const auto& entry : by_suffix) count += entry.second.size();
  for (const auto& entry : by_prefix) count += entry.second.size();
  return count;
}

bool GlobIndex::match(string_view candidate, string& out_pattern, uint32_t& out_source) const {
  auto match_list = [&](const vector<std::pair<string, uint32_t>>& list) -> bool {
    for (const auto& entry : list) {
      if (globMatch(entry.first, candidate)) {
        out_pattern = entry.first;
        out_source = entry.second;
        return true;
      }
    }
    return false;
  };
  if (match_list(wild)) return true;
  if (!by_suffix.empty()) {
    for (size_t pos = 0; pos < candidate.size(); ++pos) {
      const auto it = by_suffix.find(candidate.substr(pos));
      if (it != by_suffix.end() && match_list(it->second)) return true;
    }
  }
  if (!by_prefix.empty()) {
    for (size_t len = 1; len <= candidate.size(); ++len) {
      const auto it = by_prefix.find(candidate.substr(0, len));
      if (it != by_prefix.end() && match_list(it->second)) return true;
    }
  }
  return false;
}

string RuleMatchInfo::ruleText() const {
  if (!matched) return {};
  string out = allow ? "@@" : "";
  if (domain_glob) {
    out += "||";
    out += pattern;
    out += "^";
  } else if (glob) {
    out += pattern;
  } else {
    out += "||";
    out += pattern;
    out += "^";
  }
  if (important) out += "$important";
  return out;
}

bool PatternGroup::match(string_view qname, bool& glob, bool& domain_glob, string& pattern,
                         uint32_t& source) const {
  auto match_suffix = [&](string_view candidate) -> bool {
    const auto it = suffixes.find(candidate);
    if (it == suffixes.end()) return false;
    glob = false;
    domain_glob = false;
    pattern.assign(candidate.data(), candidate.size());
    source = it->second;
    return true;
  };
  auto match_domain_glob = [&](string_view candidate) -> bool {
    string matched_pattern;
    uint32_t matched_source = 0;
    if (!domain_globs.match(candidate, matched_pattern, matched_source)) return false;
    glob = true;
    domain_glob = true;
    pattern = std::move(matched_pattern);
    source = matched_source;
    return true;
  };
  if (match_suffix(qname)) return true;
  size_t dot = qname.find('.');
  while (dot != string_view::npos) {
    if (match_suffix(qname.substr(dot + 1))) return true;
    dot = qname.find('.', dot + 1);
  }
  if (match_domain_glob(qname)) return true;
  dot = qname.find('.');
  while (dot != string_view::npos) {
    if (match_domain_glob(qname.substr(dot + 1))) return true;
    dot = qname.find('.', dot + 1);
  }
  if (!globs.empty()) {
    string matched_pattern;
    uint32_t matched_source = 0;
    if (globs.match(qname, matched_pattern, matched_source)) {
      glob = true;
      domain_glob = false;
      pattern = std::move(matched_pattern);
      source = matched_source;
      return true;
    }
  }
  return false;
}

bool RuleSet::match(string_view qname, RuleMatchInfo& info) const {
  info = RuleMatchInfo{};
  if (qname.empty()) return false;
  auto apply = [&](const PatternGroup& group, bool allow, bool important) -> bool {
    bool glob = false;
    bool domain_glob = false;
    string pattern;
    uint32_t source = 0;
    if (!group.match(qname, glob, domain_glob, pattern, source)) return false;
    info.matched = true;
    info.blocked = !allow;
    info.allow = allow;
    info.important = important;
    info.glob = glob;
    info.domain_glob = domain_glob;
    info.source_index = source;
    info.pattern = std::move(pattern);
    return true;
  };
  if (apply(allow_important, true, true)) return true;
  if (apply(block_important, false, true)) return true;
  if (apply(allow_normal, true, false)) return true;
  if (apply(block_normal, false, false)) return true;
  return false;
}

const string& RuleSet::sourceName(uint32_t source_index) const {
  static const string empty;
  if (source_index >= sources.size()) return empty;
  return sources[source_index];
}

size_t RuleSet::size() const {
  auto group_size = [](const PatternGroup& group) {
    return group.suffixes.size() + group.domain_globs.size() + group.globs.size();
  };
  return group_size(allow_normal) + group_size(allow_important) +
         group_size(block_normal) + group_size(block_important);
}

bool loadRulesFiles(const vector<string>& paths, RuleSet& rules, string& error) {
  vector<RawRule> raw;
  size_t skipped = 0;
  vector<string> sources;
  for (size_t path_index = 0; path_index < paths.size(); ++path_index) {
    const string& path = paths[path_index];
    struct stat st{};
    if (stat(path.c_str(), &st) != 0) {
      if (errno == ENOENT) continue;
      error = "cannot stat " + path + ": " + std::strerror(errno);
      return false;
    }
    std::ifstream input(path);
    if (!input) {
      error = "cannot open " + path;
      return false;
    }
    const uint32_t source_index = static_cast<uint32_t>(sources.size());
    sources.push_back(baseName(path));
    string line;
    while (std::getline(input, line)) {
      parseRuleLine(line, source_index, raw, skipped);
    }
  }

  std::unordered_set<string> badfilters;
  for (const RawRule& rule : raw) {
    if (rule.badfilter) badfilters.insert(rule.key());
  }

  rules = RuleSet{};
  rules.skipped = skipped;
  rules.sources = std::move(sources);
  for (const RawRule& rule : raw) {
    if (rule.badfilter) continue;
    if (!badfilters.empty() && badfilters.find(rule.key()) != badfilters.end()) {
      continue;
    }
    PatternGroup* group = nullptr;
    if (rule.allow) {
      group = rule.important ? &rules.allow_important : &rules.allow_normal;
    } else {
      group = rule.important ? &rules.block_important : &rules.block_normal;
    }
    if (rule.domain_glob) {
      group->domain_globs.add(rule.pattern, rule.source_index);
    } else if (rule.glob) {
      group->globs.add(rule.pattern, rule.source_index);
    } else {
      group->suffixes.insert({rule.pattern, rule.source_index});
    }
  }
  return true;
}

} // namespace agh
