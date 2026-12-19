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
  string pattern;

  string key() const {
    string key = allow ? "A|" : "B|";
    key += important ? "1|" : "0|";
    key += glob ? "G|" : "S|";
    key += pattern;
    return key;
  }
};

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

void parseRuleLine(const string& raw_line, vector<RawRule>& out, size_t& skipped) {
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
        if (domain.find_first_of("*/|^@$") != string::npos) {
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

  if (startsWith(rule, "||") && rule.size() >= 4 && rule.back() == '^') {
    string domain = rule.substr(2, rule.size() - 3);
    if (domain.find_first_of("*/ \t\r\n") != string::npos || !validRulePattern(domain)) {
      ++skipped;
      return;
    }
    domain = toLowerAscii(domain);
    while (!domain.empty() && domain.back() == '.') domain.pop_back();
    if (domain.empty()) {
      ++skipped;
      return;
    }
    RawRule entry;
    entry.allow = allow;
    entry.important = important;
    entry.badfilter = badfilter;
    entry.glob = false;
    entry.pattern = std::move(domain);
    out.push_back(std::move(entry));
    return;
  }

  if (rule.contains('*')) {
    if (rule.find_first_of("/ \t\r\n|^@") != string::npos || !validRulePattern(rule)) {
      ++skipped;
      return;
    }
    RawRule entry;
    entry.allow = allow;
    entry.important = important;
    entry.badfilter = badfilter;
    entry.glob = true;
    entry.pattern = toLowerAscii(rule);
    out.push_back(std::move(entry));
    return;
  }

  // Regex and unsupported rule syntax are skipped for now.
  ++skipped;
}

} // namespace

bool PatternGroup::matches(string_view qname) const {
  if (suffixes.find(qname) != suffixes.end()) return true;
  size_t dot = qname.find('.');
  while (dot != string_view::npos) {
    if (suffixes.find(qname.substr(dot + 1)) != suffixes.end()) return true;
    dot = qname.find('.', dot + 1);
  }
  for (const string& pattern : globs) {
    if (globMatch(pattern, qname)) return true;
  }
  return false;
}

bool RuleSet::matches(string_view qname, bool& important) const {
  important = false;
  if (qname.empty()) return false;
  if (allow_important.matches(qname)) return false;
  if (block_important.matches(qname)) {
    important = true;
    return true;
  }
  if (allow_normal.matches(qname)) return false;
  return block_normal.matches(qname);
}

size_t RuleSet::size() const {
  return allow_normal.suffixes.size() + allow_normal.globs.size() +
         allow_important.suffixes.size() + allow_important.globs.size() +
         block_normal.suffixes.size() + block_normal.globs.size() +
         block_important.suffixes.size() + block_important.globs.size();
}

bool loadRulesFiles(const vector<string>& paths, RuleSet& rules, string& error) {
  vector<RawRule> raw;
  size_t skipped = 0;
  for (const string& path : paths) {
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
    string line;
    while (std::getline(input, line)) {
      parseRuleLine(line, raw, skipped);
    }
  }

  std::unordered_set<string> badfilters;
  for (const RawRule& rule : raw) {
    if (rule.badfilter) badfilters.insert(rule.key());
  }

  rules = RuleSet{};
  rules.skipped = skipped;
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
    if (rule.glob) {
      group->globs.push_back(rule.pattern);
    } else {
      group->suffixes.insert(rule.pattern);
    }
  }
  return true;
}

} // namespace agh
