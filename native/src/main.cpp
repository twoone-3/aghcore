#include "aghctl.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/stat.h>

using std::fprintf;
using std::getenv;
using std::printf;
using std::strcmp;
using std::string;
using std::strtol;

namespace {

void setupPath() {
  const char* prefixes[] = {"/data/adb/magisk", "/data/adb/ksu/bin", "/data/adb/ap/bin"};
  const char* current = getenv("PATH");
  string path = (current != nullptr && *current != '\0') ? current : "/system/bin:/system/xbin";

  for (const char* prefix : prefixes) {
    struct stat st{};
    if (stat(prefix, &st) == 0 && S_ISDIR(st.st_mode)) {
      path = string(prefix) + ":" + path;
    }
  }
  setenv("PATH", path.c_str(), 1);
}

void usage(const char* program) {
  printf("Usage: %s <command> [args]\n"
         "\n"
         "Commands:\n"
         "  start                      Start DNS core and apply iptables\n"
         "  stop                       Stop DNS core and remove iptables rules\n"
         "  toggle                     Start if stopped, stop if running\n"
         "  status [--json] [--brief]  Show runtime status\n"
         "  iptables enable|disable    Apply or remove DNS redirect rules\n"
         "  logs [core|control|query] [n] Print the last n log lines (default 100)\n"
         "  debug                      Collect debug information\n"
         "  daemon                     Run the disable-flag watcher (service.sh)\n"
         "  config get [key|--json]    Read agh.json\n"
         "  config set [--json] <key> <value>\n"
         "                             Update agh.json atomically (dotted key or JSON patch)\n"
         "  config list|path           List keys or print agh.json path\n"
         "  history [options]          Search query history (JSONL query.log)\n"
         "  rule add <block|allow> <domain> [--important]\n"
         "                             Add a user rule and reload the core\n"
         "  version                    Print aghctl version\n"
         "\n"
         "Environment:\n"
         "  AGH_CONFIG                 Path to agh.json\n"
         "\n"
         "Exit codes:\n"
         "  0                          Success, or status running\n"
         "  1                          Failure, or status stopped\n"
         "\n"
         "Examples:\n"
         "  aghctl status --json --brief\n"
         "  aghctl logs control 50\n"
         "  aghctl history --search example.com --status blocked --json\n"
         "  aghctl rule add allow example.com\n",
         program);
}

} // namespace

int main(int argc, char** argv) {
  setupPath();

  if (argc < 2) {
    usage(argv[0]);
    return 1;
  }

  const char* command = argv[1];

  if (strcmp(command, "-h") == 0 || strcmp(command, "--help") == 0 ||
      strcmp(command, "help") == 0) {
    usage(argv[0]);
    return 0;
  }
  if (strcmp(command, "version") == 0 || strcmp(command, "--version") == 0) {
    return agh::cmdVersion();
  }

  bool status_json = false;
  bool status_brief = false;
  if (strcmp(command, "status") == 0) {
    for (int i = 2; i < argc; ++i) {
      if (strcmp(argv[i], "--json") == 0 || strcmp(argv[i], "-j") == 0) {
        status_json = true;
      } else if (strcmp(argv[i], "--brief") == 0 || strcmp(argv[i], "-b") == 0) {
        status_brief = true;
      }
    }
  }

  agh::Config cfg;
  string config_error;
  const bool config_ok = agh::loadConfig(cfg, config_error);
  if (!config_ok) {
    bool allow_fallback = strcmp(command, "status") == 0 ||
                          strcmp(command, "stop") == 0 ||
                          strcmp(command, "logs") == 0 ||
                          strcmp(command, "debug") == 0 ||
                          strcmp(command, "history") == 0;
    if (strcmp(command, "toggle") == 0 && agh::isCoreRunning()) allow_fallback = true;
    if (strcmp(command, "config") == 0 && argc >= 3 &&
        (strcmp(argv[2], "path") == 0 || strcmp(argv[2], "list") == 0 ||
         strcmp(argv[2], "set") == 0)) {
      allow_fallback = true;
    }
    if (strcmp(command, "iptables") == 0 && argc >= 3 && strcmp(argv[2], "disable") == 0) {
      allow_fallback = true;
    }
    if (!allow_fallback) {
      fprintf(stderr, "config error: %s\n", config_error.c_str());
      return 1;
    }
    fprintf(stderr, "config error: %s (continuing without valid config)\n",
            config_error.c_str());
    cfg = agh::Config{};
  }
  agh::setTimezone(cfg);

  if (strcmp(command, "start") == 0) return agh::cmdStart(cfg);
  if (strcmp(command, "stop") == 0) return agh::cmdStop(cfg);
  if (strcmp(command, "toggle") == 0) return agh::cmdToggle(cfg);

  if (strcmp(command, "status") == 0) {
    return agh::cmdStatus(cfg, status_json, status_brief, config_error);
  }

  if (strcmp(command, "iptables") == 0) {
    if (argc < 3) {
      usage(argv[0]);
      return 1;
    }
    if (strcmp(argv[2], "enable") == 0) return agh::cmdIptables(cfg, true);
    if (strcmp(argv[2], "disable") == 0) return agh::cmdIptables(cfg, false);
    fprintf(stderr, "unknown iptables action: %s\n", argv[2]);
    return 1;
  }

  if (strcmp(command, "logs") == 0) {
    int log_type = 0;
    if (argc > 2) {
      if (strcmp(argv[2], "control") == 0) {
        log_type = 1;
      } else if (strcmp(argv[2], "query") == 0) {
        log_type = 2;
      } else if (strcmp(argv[2], "core") != 0) {
        fprintf(stderr, "unknown log: %s (expected core, control, or query)\n", argv[2]);
        return 1;
      }
    }
    if (argc > 4) {
      fprintf(stderr, "usage: aghctl logs [core|control|query] [n]\n");
      return 1;
    }

    int lines = 100;
    if (argc > 3) {
      errno = 0;
      char* end = nullptr;
      const long count = strtol(argv[3], &end, 10);
      if (errno != 0 || end == argv[3] || *end != '\0' || count < 1 || count > 1000000) {
        fprintf(stderr, "invalid line count: %s\n", argv[3]);
        return 1;
      }
      lines = static_cast<int>(count);
    }
    return agh::cmdLogs(cfg, log_type, lines);
  }

  if (strcmp(command, "debug") == 0) return agh::cmdDebug(cfg);
  if (strcmp(command, "daemon") == 0) return agh::cmdDaemon(cfg);

  if (strcmp(command, "config") == 0) {
    return agh::cmdConfig(cfg, argc - 2, argv + 2);
  }

  if (strcmp(command, "history") == 0) {
    return agh::cmdHistory(cfg, argc - 2, argv + 2);
  }

  if (strcmp(command, "rule") == 0) {
    return agh::cmdRule(cfg, argc - 2, argv + 2);
  }

  usage(argv[0]);
  return 1;
}
