#include "config.h"
#include "constants.h"
#include "core_internal.h"
#include "core_util.h"
#include "upstream_tls.h"

#include <arpa/inet.h>
#include <netinet/in.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

using std::strcmp;
using std::string;
using std::to_string;
using std::vector;

namespace agh {
namespace {

bool setEndpoint(const string& spec, bool require_port, uint16_t default_port, sockaddr_in& out) {
  string host = spec;
  uint16_t port = default_port;

  const size_t colon = spec.rfind(':');
  if (colon != string::npos) {
    if (spec.find(':') != colon) return false; // IPv6 is not supported yet.
    host = spec.substr(0, colon);
    if (!parsePortText(spec.substr(colon + 1), port)) return false;
  } else if (require_port) {
    return false;
  }

  if (host.empty()) return false;

  in_addr address{};
  if (inet_pton(AF_INET, host.c_str(), &address) != 1) return false;

  std::memset(&out, 0, sizeof out);
  out.sin_family = AF_INET;
  out.sin_addr = address;
  out.sin_port = htons(port);
  return true;
}

bool hasPath(const vector<string>& paths, const string& target) {
  for (const string& path : paths) {
    if (path == target) return true;
  }
  return false;
}

bool optionsFromConfig(const Config& cfg, Options& options, string& error) {
  options = Options{};
  if (!setEndpoint("127.0.0.1:" + to_string(cfg.redir_port), true, 0, options.listen_addr)) {
    error = "invalid module.redir_port";
    return false;
  }
  for (const string& rule : cfg.rules) options.rules_paths.push_back(rule);
  options.filters_dir = FILTERS_DIR;
  options.filters = cfg.filters;
  for (const FilterSource& source : cfg.filters) {
    if (!source.enabled) continue;
    const string path = options.filters_dir + "/" + source.name + ".txt";
    if (!hasPath(options.rules_paths, path)) options.rules_paths.push_back(path);
  }
  if (!hasPath(options.rules_paths, USER_RULES_PATH)) {
    options.rules_paths.push_back(USER_RULES_PATH);
  }
  options.filter_interval = cfg.filter_interval;
  options.query_log_path =
      cfg.query_log ? pathJoin(LOG_DIR, "query.log") : string();
  options.stats_path = pathJoin(RUN_DIR, "aghcore-stats.json");

  for (const string& spec : cfg.upstreams) {
    Upstream upstream;
    string parse_error;
    if (!parseUpstream(spec, upstream, parse_error)) {
      error = "invalid upstream " + spec + ": " + parse_error;
      return false;
    }
    options.upstreams.push_back(std::move(upstream));
  }
  for (const string& spec : cfg.bootstrap) {
    sockaddr_in endpoint{};
    if (!setEndpoint(spec, false, 53, endpoint)) {
      error = "invalid bootstrap server: " + spec;
      return false;
    }
    options.bootstrap.push_back(endpoint);
  }
  options.upstream_mode = cfg.upstream_mode;
  options.block_mode = cfg.block_mode;
  options.cache_entries = static_cast<size_t>(cfg.cache);
  options.timeout_ms = cfg.timeout;
  options.cache_optimistic = cfg.cache_optimistic;
  return true;
}

void printUsage(const char* program) {
  std::printf("Usage: %s [options]\n"
              "\n"
              "Experimental minimal DNS forwarder/filter core.\n"
              "\n"
              "Options:\n"
              "  --config FILE            Read agh.json (CLI options override it)\n"
              "  --listen ADDR:PORT       IPv4 listen address (default 127.0.0.1:5591);\n"
              "                           [::1]:PORT is enabled on the same port\n"
              "  --rules FILE             Extra rule file, repeatable\n"
              "  --upstream URL           UDP/TCP IP[:PORT], DoT tls://HOST[:PORT], or DoH\n"
              "                           https://HOST[:PORT][/PATH] (repeatable; overrides\n"
              "                           configured upstreams)\n"
              "  --upstream-mode MODE     load_balance, round_robin or parallel (default load_balance)\n"
              "  --bootstrap HOST[:PORT]  Bootstrap DNS for TLS/HTTPS hostnames, repeatable\n"
              "                           (overrides configured bootstrap servers)\n"
              "  --block-mode MODE        zero_ip or nxdomain (default zero_ip)\n"
              "  --cache N                Cache entries, 0 disables (default 1024)\n"
              "  --timeout MS             Per-upstream timeout in ms (default 5000)\n"
              "  --cache-optimistic BOOL  Serve stale cache and refresh (default true)\n"
              "  --filter-interval SEC    Rule update interval, 0 disables (default 86400)\n"
              "  --query-log FILE         Append JSONL query history to FILE (rotated at 2 MiB)\n"
              "  --stats FILE             Write JSON runtime statistics to FILE\n"
              "  -v, --verbose            Log queries and responses to stderr\n"
              "  -h, --help               Show this help\n"
              "  --version                Show version\n"
              "\n"
              "Rule update sources are configured in agh.json as aghcore.filters.\n"
              "Supported rules: ||domain^, *substring* / *glob*, @@ exceptions,\n"
              "0.0.0.0/127.0.0.1 hosts lines, $important and $badfilter.\n"
              "Behavior: zero_ip blocks A/AAAA with 0.0.0.0 / :: (TTL 10), other types\n"
              "with NODATA; nxdomain blocks with NXDOMAIN; ANY queries are refused.\n"
              "IPv4/IPv6 loopback listeners; DNS upstreams are IPv4 and support plain UDP/TCP,\n"
              "DoT (TLS 1.2/1.3), and DoH over HTTP/2 (ALPN h2, no HTTP/1.1 fallback).\n"
              "TLS certificate verification uses SSL_CERT_DIR or the Android system CA store.\n",
              program);
}

} // namespace

bool parseArgs(int argc, char** argv, Options& options, bool& exit_ok) {
  exit_ok = false;

  for (int i = 1; i < argc; ++i) {
    if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
      printUsage(argv[0]);
      exit_ok = true;
      return true;
    }
    if (strcmp(argv[i], "--version") == 0) {
      std::printf("aghcore %s\n", AGHCORE_VERSION);
      exit_ok = true;
      return true;
    }
  }

  string config_path;
  for (int i = 1; i < argc; ++i) {
    if (strcmp(argv[i], "--config") == 0) {
      if (i + 1 >= argc) {
        std::fprintf(stderr, "--config requires a value\n");
        return false;
      }
      config_path = argv[++i];
    }
  }

  Config cfg;
  string config_error;
  if (!config_path.empty() && !loadConfigFile(config_path, cfg, config_error)) {
    std::fprintf(stderr, "cannot load config %s: %s\n", config_path.c_str(), config_error.c_str());
    return false;
  }
  if (!optionsFromConfig(cfg, options, config_error)) {
    std::fprintf(stderr, "%s\n", config_error.c_str());
    return false;
  }

  bool upstream_set = false;
  bool bootstrap_set = false;

  for (int i = 1; i < argc; ++i) {
    const char* arg = argv[i];
    if (strcmp(arg, "--config") == 0) {
      ++i;
      continue;
    }

    auto need_value = [&](const char* name) -> const char* {
      if (i + 1 >= argc) {
        std::fprintf(stderr, "%s requires a value\n", name);
        return nullptr;
      }
      return argv[++i];
    };

    if (strcmp(arg, "--listen") == 0) {
      const char* value = need_value("--listen");
      if (value == nullptr) return false;
      if (!setEndpoint(value, true, 0, options.listen_addr)) {
        std::fprintf(stderr, "invalid IPv4 listen address: %s\n", value);
        return false;
      }
    } else if (strcmp(arg, "--rules") == 0) {
      const char* value = need_value("--rules");
      if (value == nullptr) return false;
      if (*value == '\0') {
        std::fprintf(stderr, "--rules cannot be empty\n");
        return false;
      }
      options.rules_paths.emplace_back(value);
    } else if (strcmp(arg, "--upstream-mode") == 0) {
      const char* value = need_value("--upstream-mode");
      if (value == nullptr) return false;
      options.upstream_mode = toLowerAscii(value);
      if (options.upstream_mode != "round_robin" && options.upstream_mode != "parallel" &&
          options.upstream_mode != "load_balance") {
        std::fprintf(stderr, "invalid upstream mode: %s\n", value);
        return false;
      }
    } else if (strcmp(arg, "--block-mode") == 0) {
      const char* value = need_value("--block-mode");
      if (value == nullptr) return false;
      options.block_mode = toLowerAscii(value);
      if (options.block_mode != "zero_ip" && options.block_mode != "nxdomain") {
        std::fprintf(stderr, "invalid block mode: %s\n", value);
        return false;
      }
    } else if (strcmp(arg, "--cache-optimistic") == 0) {
      const char* value = need_value("--cache-optimistic");
      if (value == nullptr) return false;
      const string mode = toLowerAscii(value);
      if (mode != "true" && mode != "false") {
        std::fprintf(stderr, "--cache-optimistic must be true or false\n");
        return false;
      }
      options.cache_optimistic = (mode == "true");
    } else if (strcmp(arg, "--filter-interval") == 0) {
      const char* value = need_value("--filter-interval");
      if (value == nullptr) return false;
      if (!isDigits(value)) {
        std::fprintf(stderr, "invalid filter interval: %s\n", value);
        return false;
      }
      const long seconds = std::strtol(value, nullptr, 10);
      if (seconds < FILTER_INTERVAL_MIN || seconds > FILTER_INTERVAL_MAX) {
        std::fprintf(stderr, "filter interval must be %d..%d seconds\n", FILTER_INTERVAL_MIN,
                     FILTER_INTERVAL_MAX);
        return false;
      }
      options.filter_interval = static_cast<int>(seconds);
    } else if (strcmp(arg, "--upstream") == 0) {
      const char* value = need_value("--upstream");
      if (value == nullptr) return false;
      Upstream upstream;
      string error;
      if (!parseUpstream(value, upstream, error)) {
        std::fprintf(stderr, "invalid upstream %s: %s\n", value, error.c_str());
        return false;
      }
      if (!upstream_set) {
        options.upstreams.clear();
        upstream_set = true;
      }
      options.upstreams.push_back(std::move(upstream));
    } else if (strcmp(arg, "--bootstrap") == 0) {
      const char* value = need_value("--bootstrap");
      if (value == nullptr) return false;
      sockaddr_in endpoint{};
      if (!setEndpoint(value, false, 53, endpoint)) {
        std::fprintf(stderr, "invalid IPv4 bootstrap server: %s\n", value);
        return false;
      }
      if (!bootstrap_set) {
        options.bootstrap.clear();
        bootstrap_set = true;
      }
      options.bootstrap.push_back(endpoint);
    } else if (strcmp(arg, "--cache") == 0) {
      const char* value = need_value("--cache");
      if (value == nullptr) return false;
      if (!isDigits(value)) {
        std::fprintf(stderr, "invalid cache size: %s\n", value);
        return false;
      }
      errno = 0;
      char* end = nullptr;
      const unsigned long long n = std::strtoull(value, &end, 10);
      if (errno != 0 || end == value || *end != '\0' ||
          n > static_cast<unsigned long long>(CACHE_MAX)) {
        std::fprintf(stderr, "invalid cache size: %s\n", value);
        return false;
      }
      options.cache_entries = static_cast<size_t>(n);
    } else if (strcmp(arg, "--query-log") == 0) {
      const char* value = need_value("--query-log");
      if (value == nullptr) return false;
      options.query_log_path = value;
    } else if (strcmp(arg, "--stats") == 0) {
      const char* value = need_value("--stats");
      if (value == nullptr) return false;
      options.stats_path = value;
    } else if (strcmp(arg, "--timeout") == 0) {
      const char* value = need_value("--timeout");
      if (value == nullptr) return false;
      if (!isDigits(value)) {
        std::fprintf(stderr, "invalid timeout: %s\n", value);
        return false;
      }
      const long ms = std::strtol(value, nullptr, 10);
      if (ms < TIMEOUT_MIN_MS || ms > TIMEOUT_MAX_MS) {
        std::fprintf(stderr, "timeout must be between %d and %d ms\n", TIMEOUT_MIN_MS,
                     TIMEOUT_MAX_MS);
        return false;
      }
      options.timeout_ms = static_cast<int>(ms);
    } else if (strcmp(arg, "-v") == 0 || strcmp(arg, "--verbose") == 0) {
      options.verbose = true;
    } else {
      std::fprintf(stderr, "unknown option: %s\n", arg);
      return false;
    }
  }

  if (options.upstreams.empty()) {
    std::fprintf(stderr, "at least one upstream is required\n");
    return false;
  }
  if (options.bootstrap.empty()) {
    std::fprintf(stderr, "at least one bootstrap server is required\n");
    return false;
  }
  return true;
}

} // namespace agh
