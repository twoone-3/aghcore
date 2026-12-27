#include "aghctl.h"
#include "constants.h"
#include "runtime.h"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

using std::fprintf;
using std::printf;
using std::strcmp;
using std::string;
using std::to_string;
using std::vector;

namespace agh {

namespace {

string coreName(const Config&) { return CORE_NAME; }

string detectLanguage() {
  char buffer[PROP_VALUE_MAX] = {0};
  const char* keys[] = {"persist.sys.locale", "ro.product.locale", "persist.sys.language"};
  for (const char* key : keys) {
    buffer[0] = '\0';
    if (__system_property_get(key, buffer) > 0) {
      if (toLower(buffer).contains("en")) return "en";
    }
  }
  return "zh";
}

bool mkdirP(const string& path) {
  if (path.empty()) return false;

  string current;
  size_t i = 0;
  if (path[0] == '/') {
    current = "/";
    i = 1;
  }

  while (i <= path.size()) {
    const size_t slash = path.find('/', i);
    const string part = (slash == string::npos) ? path.substr(i) : path.substr(i, slash - i);

    if (!part.empty()) {
      if (!current.empty() && current.back() != '/') current += '/';
      current += part;
      if (mkdir(current.c_str(), 0755) != 0 && errno != EEXIST) return false;
    }

    if (slash == string::npos) break;
    i = slash + 1;
  }
  return true;
}

bool ensureParentDir(const string& path) {
  const size_t slash = path.rfind('/');
  if (slash == string::npos || slash == 0) return true;
  return mkdirP(path.substr(0, slash));
}

void prepareCorePaths(const Config& cfg, uid_t uid, gid_t gid) {
  if (uid == 0) return;
  const string dirs[] = {RUN_DIR, LOG_DIR, FILTERS_DIR};
  for (const string& dir : dirs) {
    if (chown(dir.c_str(), uid, gid) != 0) {
      logMsg(cfg, "Warning: cannot chown " + dir + ": " + std::strerror(errno),
             "警告：无法修改目录所有者 " + dir + "：" + std::strerror(errno));
    }
    chmod(dir.c_str(), 0755);
  }
  const string files[] = {
      pathJoin(LOG_DIR, "query.log"),
      pathJoin(LOG_DIR, "query.log.1"),
      pathJoin(RUN_DIR, "aghcore-stats.json"),
  };
  for (const string& file : files) {
    if (chown(file.c_str(), uid, gid) != 0 && errno != ENOENT) {
      logMsg(cfg, "Warning: cannot chown " + file + ": " + std::strerror(errno),
             "警告：无法修改文件所有者 " + file + "：" + std::strerror(errno));
    }
  }
}

mode_t fileMode(const string& path, mode_t fallback) {
  struct stat st{};
  if (stat(path.c_str(), &st) == 0) return st.st_mode & 07777;
  return fallback;
}

string joinPids(const vector<int>& pids) {
  string out;
  for (size_t i = 0; i < pids.size(); ++i) {
    if (i) out += ' ';
    out += to_string(pids[i]);
  }
  return out;
}

// ---------------------------------------------------------------- logging

string extractPropValue(const string& text, const string& key) {
  size_t pos = 0;
  while (pos < text.size()) {
    const size_t end = text.find('\n', pos);
    string line = (end == string::npos) ? text.substr(pos) : text.substr(pos, end - pos);
    pos = (end == string::npos) ? text.size() : end + 1;

    if (!line.empty() && line.back() == '\r') line.pop_back();
    const string trimmed = trim(line);
    if (startsWith(trimmed, key + "=")) return trim(trimmed.substr(key.size() + 1));
  }
  return {};
}

void updateDescription(const Config& cfg, const string& english, const string& chinese) {
  const string description = (cfg.language == "en") ? english : chinese;
  const string prop = pathJoin(MODULE_DIR, "module.prop");

  string text;
  if (!readFile(prop, text)) return;

  if (isExecutable("/data/adb/ksud")) {
    const string id = extractPropValue(text, "id");
    runProcess({"/data/adb/ksud", "module", "config", "set", "override.description", description},
               {{"KSU_MODULE", id}, {"MODULE_ID", id}}, true);
    return;
  }

  if (isExecutable("/data/adb/apd")) {
    const string id = extractPropValue(text, "id");
    runProcess({"/data/adb/apd", "module", "config", "set", "override.description", description},
               {{"MODULE_ID", id}}, true);
    return;
  }

  const string out = replaceKeyLine(text, "description", description, false);
  writeFileAtomic(prop, out, fileMode(prop, 0644));
}

int startFailed(const Config& cfg, const string& english, const string& chinese) {
  logMsg(cfg, english, chinese);
  updateDescription(cfg, "🔴 Error occurred", "🔴 启动过程出现错误");
  return 1;
}

// ---------------------------------------------------------------- processes

bool isAghPid(int pid) {
  if (pid <= 0) return false;

  const string base = "/proc/" + to_string(pid);
  string comm;
  if (!readFile(base + "/comm", comm)) return false;
  if (trim(comm) != CORE_NAME) return false;

  string stat_line;
  if (!readFile(base + "/stat", stat_line)) return false;

  const size_t close_paren = stat_line.rfind(')');
  if (close_paren == string::npos || close_paren + 2 >= stat_line.size()) return false;
  return stat_line[close_paren + 2] != 'Z';
}

vector<int> findAghPids() {
  vector<int> pids;
  DIR* dir = opendir("/proc");
  if (dir == nullptr) return pids;

  while (struct dirent* entry = readdir(dir)) {
    if (!isDigitString(entry->d_name)) continue;
    const int pid = std::atoi(entry->d_name);
    if (isAghPid(pid)) pids.push_back(pid);
  }
  closedir(dir);
  std::sort(pids.begin(), pids.end());
  return pids;
}

bool findAghPid(int& pid) {
  const vector<int> pids = findAghPids();
  if (pids.empty()) return false;
  pid = pids.front();
  return true;
}

bool readCorePidFile(int& pid) {
  string text;
  if (!readFile(CORE_PID_PATH, text)) return false;
  text = trim(text);
  if (text.empty() || !isDigitString(text)) return false;
  errno = 0;
  char* end = nullptr;
  const long value = std::strtol(text.c_str(), &end, 10);
  if (errno != 0 || end == text.c_str() || *end != '\0' || value <= 0 || value > INT_MAX) {
    return false;
  }
  pid = static_cast<int>(value);
  return true;
}

vector<int> findCorePids() {
  int pid = 0;
  if (readCorePidFile(pid) && isAghPid(pid)) return {pid};
  return findAghPids();
}

void moveToSystemCgroup() {
  const char* files[] = {
      "/sys/fs/cgroup/cgroup.procs",     "/dev/memcg/system/cgroup.procs",
      "/dev/cpuctl/system/cgroup.procs", "/dev/cpuset/system-background/cgroup.procs",
      "/dev/blkio/cgroup.procs",
  };
  const string pid = to_string(getpid()) + "\n";
  for (const char* file : files) {
    const int fd = open(file, O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
      writeAll(fd, pid);
      close(fd);
    }
  }
}

bool waitForAghPid(int pid, int limit) {
  for (int waited = 0; waited < limit; ++waited) {
    if (isAghPid(pid)) return true;
    if (kill(pid, 0) != 0 && errno == ESRCH) return false;
    sleep(1);
  }
  return isAghPid(pid);
}

bool isDnsListening(int port) {
  char suffix[16];
  std::snprintf(suffix, sizeof suffix, ":%04X", port);
  const size_t suffix_len = std::strlen(suffix);

  struct SocketTable {
    const char* path;
    bool tcp;
  };
  const SocketTable tables[] = {
      {"/proc/net/udp", false},
      {"/proc/net/udp6", false},
      {"/proc/net/tcp", true},
      {"/proc/net/tcp6", true},
  };
  for (const SocketTable& table : tables) {
    string text;
    if (!readFile(table.path, text)) continue;
    size_t pos = 0;
    bool header = true;
    while (pos < text.size()) {
      const size_t end = text.find('\n', pos);
      string line = (end == string::npos) ? text.substr(pos) : text.substr(pos, end - pos);
      pos = (end == string::npos) ? text.size() : end + 1;
      if (header) {
        header = false;
        continue;
      }
      const vector<string> fields = splitWs(line);
      if (fields.size() < 4) continue;
      const string& address = fields[1];
      if (address.size() < suffix_len ||
          address.compare(address.size() - suffix_len, suffix_len, suffix) != 0) {
        continue;
      }
      if (table.tcp && fields[3] != "0A") continue;
      return true;
    }
  }
  return false;
}

// 0 = ready, 1 = process died, 2 = timeout.
int waitForDnsReady(int pid, int port, int timeout) {
  for (int waited = 0; waited < timeout; ++waited) {
    if (!isAghPid(pid)) return 1;
    if (isDnsListening(port)) return 0;
    sleep(1);
  }
  return 2;
}

bool resolveIds(const Config& cfg, uid_t& uid, gid_t& gid, string& error) {
  if (cfg.run_user.empty()) {
    error = "run_user is empty";
    return false;
  }
  if (isDigitString(cfg.run_user)) {
    uid = static_cast<uid_t>(std::strtoul(cfg.run_user.c_str(), nullptr, 10));
  } else {
    const struct passwd* pw = getpwnam(cfg.run_user.c_str());
    if (pw == nullptr) {
      error = "unknown user: " + cfg.run_user;
      return false;
    }
    uid = pw->pw_uid;
  }

  if (cfg.run_group.empty()) {
    error = "run_group is empty";
    return false;
  }
  if (isDigitString(cfg.run_group)) {
    gid = static_cast<gid_t>(std::strtoul(cfg.run_group.c_str(), nullptr, 10));
  } else {
    const struct group* gr = getgrnam(cfg.run_group.c_str());
    if (gr == nullptr) {
      error = "unknown group: " + cfg.run_group;
      return false;
    }
    gid = gr->gr_gid;
  }
  return true;
}

} // namespace

// ---------------------------------------------------------------- start / stop

int cmdStart(const Config& cfg) {
  moveToSystemCgroup();
  unlink(STOP_MARKER_PATH);

  const string selected = coreName(cfg);

  int existing_pid = 0;
  if (findAghPid(existing_pid)) {
    writeFileAtomic(CORE_PID_PATH, to_string(existing_pid) + "\n", 0644,
                    static_cast<uid_t>(-1), static_cast<gid_t>(-1), false);
    const string suffix = " [PID: " + to_string(existing_pid) + "]";
    logMsg(cfg, selected + " is already running" + suffix, selected + " 已经在运行" + suffix);
    return 0;
  }
  unlink(CORE_PID_PATH);

  setenv("SSL_CERT_DIR", "/system/etc/security/cacerts/", 1);
  setenv("TZ", cfg.timezone.c_str(), 1);
  tzset();

  mkdirP(BIN_DIR);
  mkdirP(FILTERS_DIR);
  mkdirP(LOG_DIR);
  mkdirP(RUN_DIR);
  mkdirP(BACKUP_DIR);

  const string core_log = pathJoin(LOG_DIR, "core.log");
  const string core_log_prev = pathJoin(LOG_DIR, "core.log.1");
  rename(core_log.c_str(), core_log_prev.c_str());

  uid_t uid = 0;
  gid_t gid = 0;
  string id_error;
  if (!resolveIds(cfg, uid, gid, id_error)) {
    return startFailed(cfg, "😭 " + id_error, "😭 " + id_error);
  }
  prepareCorePaths(cfg, uid, gid);

  const string binary = pathJoin(BIN_DIR, "aghcore");
  if (!isExecutable(binary)) {
    return startFailed(cfg, "😭 " + selected + " binary is not executable: " + binary,
                       "😭 " + selected + " 二进制不可执行: " + binary);
  }

  const pid_t pid = fork();
  if (pid < 0) {
    const string reason = std::strerror(errno);
    return startFailed(cfg, "😭 fork failed: " + reason, "😭 fork 失败: " + reason);
  }

  if (pid == 0) {
    const int devnull = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (devnull >= 0) {
      dup2(devnull, STDIN_FILENO);
      if (devnull > STDERR_FILENO) close(devnull);
    }

    const int out = open(core_log.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (out < 0) _exit(125);
    dup2(out, STDOUT_FILENO);
    dup2(out, STDERR_FILENO);
    if (out > STDERR_FILENO) close(out);

    setgroups(0, nullptr);
    if (setgid(gid) != 0) {
      std::perror("setgid");
      _exit(126);
    }
    if (setuid(uid) != 0) {
      std::perror("setuid");
      _exit(126);
    }

    vector<string> args = {binary, "--config", configPath()};
    vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (string& arg : args) argv.push_back(const_cast<char*>(arg.c_str()));
    argv.push_back(nullptr);
    execv(binary.c_str(), argv.data());
    std::perror("execv");
    _exit(127);
  }

  const int core_pid = static_cast<int>(pid);
  if (!waitForAghPid(core_pid, 10)) {
    logMsg(cfg, "😭 Error occurred, check logs for details (run `aghctl debug` for a report)",
           "😭 出现错误，请检查日志以获取详细信息（可运行 `aghctl debug` 生成报告）");
    updateDescription(cfg, "🔴 Error occurred", "🔴 启动过程出现错误");
    return 1;
  }
  writeFileAtomic(CORE_PID_PATH, to_string(core_pid) + "\n", 0644,
                  static_cast<uid_t>(-1), static_cast<gid_t>(-1), false);
  if (!cfg.enable_iptables) {
    const string pid_suffix = " [PID: " + to_string(core_pid) + "]";
    logMsg(cfg, "🟢 " + selected + " is running" + pid_suffix + " (iptables: disabled)",
           "🟢 " + selected + " 运行中" + pid_suffix + " (iptables: 关闭)");
    updateDescription(cfg, "🟢 Running" + pid_suffix + " (iptables: OFF)",
                      "🟢 运行中" + pid_suffix + " (iptables: 关闭)");
    return 0;
  }

  const int ready = waitForDnsReady(core_pid, cfg.redir_port, cfg.startup_timeout);
  if (ready == 0) {
    logMsg(cfg, "DNS listener is up on port " + to_string(cfg.redir_port),
           "DNS 监听已就绪，端口 " + to_string(cfg.redir_port));
  } else if (ready == 1) {
    cmdIptables(cfg, false);
    logMsg(cfg,
           "😭 " + selected + " exited during startup, check logs for details "
           "(run `aghctl debug` for a report)",
           "😭 " + selected + " 启动过程中退出，请检查日志以获取详细信息（可运行 `aghctl debug` 生成报告）");
    updateDescription(cfg, "🔴 Error occurred", "🔴 启动过程出现错误");
    return 1;
  } else {
    logMsg(cfg,
           "😭 DNS listener did not come up within " + to_string(cfg.startup_timeout) +
               "s, skipping iptables to keep the device online",
           "😭 DNS 监听在 " + to_string(cfg.startup_timeout) +
               " 秒内未就绪，跳过 iptables 以保持设备联网");
    updateDescription(
        cfg, "🟡 Running [PID: " + to_string(core_pid) + "] (iptables: SKIPPED, listener timeout)",
        "🟡 运行中 [PID: " + to_string(core_pid) + "] (iptables: 已跳过，监听超时)");
    return 0;
  }

  if (cmdIptables(cfg, true) == 0) {
    const string pid_suffix = " [PID: " + to_string(core_pid) + "]";
    logMsg(cfg, "🟢 " + selected + " is running" + pid_suffix + " (iptables: enabled)",
           "🟢 " + selected + " 运行中" + pid_suffix + " (iptables: 已启用)");
    updateDescription(cfg, "🟢 Running" + pid_suffix + " (iptables: ON)",
                      "🟢 运行中" + pid_suffix + " (iptables: 开启)");
    return 0;
  }

  logMsg(cfg, "😭 Error occurred applying iptables", "😭 应用 iptables 规则时出错");
  updateDescription(cfg, "🔴 Error applying iptables", "🔴 应用 iptables 出错");
  cmdIptables(cfg, false);
  return 1;
}

int cmdStop(const Config& cfg) {
  mkdirP(RUN_DIR);
  const int marker = open(STOP_MARKER_PATH, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (marker >= 0) close(marker);
  cmdIptables(cfg, false);

  const vector<int> pids = findAghPids();
  if (!pids.empty()) {
    for (const int pid : pids) kill(pid, SIGTERM);

    int waited = 0;
    while (waited < 5 && !findAghPids().empty()) {
      sleep(1);
      ++waited;
    }

    for (const int pid : findAghPids()) kill(pid, SIGKILL);
    for (int waited = 0; waited < 20 && !findAghPids().empty(); ++waited) {
      usleep(100000);
    }
    if (!findAghPids().empty()) {
      logMsg(cfg, "Warning: " + coreName(cfg) + " process did not exit after SIGKILL",
             "警告：" + coreName(cfg) + " 进程在 SIGKILL 后仍未退出");
    }

    const string suffix = " [PID: " + joinPids(pids) + "]";
    logMsg(cfg, "🔴 " + coreName(cfg) + " stopped" + suffix,
           "🔴 " + coreName(cfg) + " 已停止" + suffix);
  } else {
    logMsg(cfg, "🔴 " + coreName(cfg) + " is not running", "🔴 " + coreName(cfg) + " 未在运行");
  }

  unlink(CORE_PID_PATH);
  updateDescription(cfg, "🔴 Stopped", "🔴 已停止");
  return 0;
}

int cmdToggle(const Config& cfg) {
  if (!findAghPids().empty()) return cmdStop(cfg);
  return cmdStart(cfg);
}

// ---------------------------------------------------------------- status / logs / config

int cmdStatus(const Config& cfg, bool json, bool brief, const string& config_error) {
  const vector<int> pids = findCorePids();
  const bool running = !pids.empty();
  const bool dns_ready = running && isDnsListening(cfg.redir_port);
  const string pid_json = running ? to_string(pids.front()) : "null";

  if (json) {
    string out = "{";
    out += "\"running\":" + jsonBool(running);
    out += ",\"pid\":" + pid_json;
    out += ",\"pids\":[";
    for (size_t i = 0; i < pids.size(); ++i) {
      if (i) out += ',';
      out += to_string(pids[i]);
    }
    out += "],\"port\":" + to_string(cfg.redir_port);
    out += ",\"dns_listening\":" + jsonBool(dns_ready);
    out += ",\"core\":\"aghcore\"";

    string stats;
    if (readFile(pathJoin(RUN_DIR, "aghcore-stats.json"), stats)) {
      const string text = trim(stats);
      if (text.size() >= 2 && text.front() == '{' && text.back() == '}') {
        out += ",\"stats\":" + text;
      }
    }

    if (!brief) {
      if (config_error.empty()) {
        out += ",\"iptables\":" + jsonBool(cfg.enable_iptables);
        out += ",\"config\":" + configJson(cfg);
      } else {
        out += ",\"config_error\":\"" + jsonEscape(config_error) + "\"";
      }
    }

    out += "}\n";
    printf("%s", out.c_str());
  } else if (running) {
    printf("running [PID: %d]%s\n", pids.front(),
           dns_ready ? " (dns: ready)" : " (dns: not ready)");
  } else {
    printf("stopped\n");
  }

  return running ? 0 : 1;
}

int cmdLogs(const Config& cfg, int log_type, int lines) {
  (void)cfg;
  const char* name = log_type == 1 ? "control.log" : log_type == 2 ? "query.log" : "core.log";
  const string file = pathJoin(LOG_DIR, name);
  string out;
  if (!tailFile(file, lines > 0 ? lines : 100, out)) {
    if (access(file.c_str(), F_OK) != 0) {
      fprintf(stderr, "cannot read %s: %s\n", file.c_str(), std::strerror(errno));
    } else {
      fprintf(stderr, "no log data in %s\n", file.c_str());
    }
    return 1;
  }
  std::fwrite(out.data(), 1, out.size(), stdout);
  return 0;
}

bool writeConfigValue(const string& path, const string& key, const string& value, string& error) {
  string text;
  if (!readFile(path, text)) {
    if (access(path.c_str(), F_OK) == 0) {
      error = "cannot read " + path;
      return false;
    }
  }

  string out;
  if (!applyConfigText(text, key, value, out, error)) return false;
  if (!ensureParentDir(path)) {
    error = "cannot create parent directory for " + path;
    return false;
  }
  if (!writeFileAtomic(path, out, fileMode(path, 0644))) {
    error = "cannot write " + path;
    return false;
  }
  return true;
}

bool writeConfigPatch(const string& path, const string& patch, string& error) {
  string text;
  if (!readFile(path, text)) {
    if (access(path.c_str(), F_OK) == 0) {
      error = "cannot read " + path;
      return false;
    }
  }

  string out;
  if (!applyConfigPatchText(text, patch, out, error)) return false;
  if (!ensureParentDir(path)) {
    error = "cannot create parent directory for " + path;
    return false;
  }
  if (!writeFileAtomic(path, out, fileMode(path, 0644))) {
    error = "cannot write " + path;
    return false;
  }
  return true;
}

int cmdConfig(const Config& cfg, int argc, char** argv) {
  if (argc < 1 || argv == nullptr) {
    fprintf(stderr, "usage: aghctl config {get|set|list|path}\n");
    return 1;
  }

  const char* action = argv[0];

  if (strcmp(action, "path") == 0) {
    printf("%s\n", configPath().c_str());
    return 0;
  }

  if (strcmp(action, "list") == 0) {
    for (const string& key : configKeys()) printf("%s\n", key.c_str());
    return 0;
  }

  if (strcmp(action, "get") == 0) {
    if (argc < 2 || strcmp(argv[1], "--json") == 0) {
      printf("%s\n", configJson(cfg).c_str());
      return 0;
    }
    string value;
    string error;
    if (!configValueJson(cfg, argv[1], value, error)) {
      fprintf(stderr, "%s\n", error.c_str());
      return 1;
    }
    printf("%s\n", value.c_str());
    return 0;
  }

  if (strcmp(action, "set") == 0) {
    if (argc >= 3 && strcmp(argv[1], "--json") == 0) {
      string patch = argv[2];
      for (int i = 3; i < argc; ++i) {
        patch += ' ';
        patch += argv[i];
      }
      string error;
      if (!writeConfigPatch(configPath(), patch, error)) {
        fprintf(stderr, "%s\n", error.c_str());
        return 1;
      }
      return 0;
    }
    if (argc < 3) {
      fprintf(stderr, "usage: aghctl config set <key> <value>\n");
      return 1;
    }

    const string key = argv[1];
    string value = argv[2];
    for (int i = 3; i < argc; ++i) {
      value += ' ';
      value += argv[i];
    }

    string error;
    if (!writeConfigValue(configPath(), key, value, error)) {
      fprintf(stderr, "%s\n", error.c_str());
      return 1;
    }
    return 0;
  }

  fprintf(stderr, "usage: aghctl config {get|set|list|path}\n");
  return 1;
}

bool normalizeRuleDomain(const string& input, string& out) {
  string domain = toLower(trim(input));
  while (!domain.empty() && domain.back() == '.') domain.pop_back();
  if (domain.empty() || domain.size() > 253) return false;
  size_t label_len = 0;
  for (const unsigned char c : domain) {
    if (c == '.') {
      if (label_len == 0 || label_len > 63) return false;
      label_len = 0;
      continue;
    }
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
    if (++label_len > 63) return false;
  }
  if (label_len == 0) return false;
  out = domain;
  return true;
}

int cmdRule(const Config& cfg, int argc, char** argv) {
  if (argc < 3 || strcmp(argv[0], "add") != 0) {
    fprintf(stderr, "usage: aghctl rule add <block|allow> <domain> [--important]\n");
    return 1;
  }
  const string action = toLower(argv[1]);
  if (action != "block" && action != "allow") {
    fprintf(stderr, "unknown rule action: %s (expected block or allow)\n", argv[1]);
    return 1;
  }
  string domain;
  if (!normalizeRuleDomain(argv[2], domain)) {
    fprintf(stderr, "invalid domain: %s\n", argv[2]);
    return 1;
  }
  bool important = false;
  for (int i = 3; i < argc; ++i) {
    if (strcmp(argv[i], "--important") == 0) {
      important = true;
    } else {
      fprintf(stderr, "unknown rule option: %s\n", argv[i]);
      return 1;
    }
  }

  string rule = action == "allow" ? "@@||" : "||";
  rule += domain;
  rule += '^';
  if (important) rule += "$important";

  const string path = USER_RULES_PATH;
  string content;
  struct stat st{};
  if (stat(path.c_str(), &st) == 0) {
    if (!readFile(path, content)) {
      fprintf(stderr, "cannot read %s\n", path.c_str());
      return 1;
    }
  }

  size_t pos = 0;
  while (pos < content.size()) {
    const size_t end = content.find('\n', pos);
    const string line = (end == string::npos) ? content.substr(pos) : content.substr(pos, end - pos);
    pos = (end == string::npos) ? content.size() : end + 1;
    if (toLower(trim(line)) == rule) {
      printf("rule already exists: %s\n", rule.c_str());
      return 0;
    }
  }

  if (!mkdirP(DATA_DIR)) {
    fprintf(stderr, "cannot create %s\n", DATA_DIR);
    return 1;
  }
  if (!content.empty() && content.back() != '\n') content += '\n';
  content += rule;
  content += '\n';
  if (!writeFileAtomic(path, content, 0644)) {
    fprintf(stderr, "cannot write %s\n", path.c_str());
    return 1;
  }

  const vector<int> pids = findAghPids();
  for (const int pid : pids) kill(pid, SIGHUP);
  printf("added rule: %s (%s)\n", rule.c_str(), path.c_str());
  logMsg(cfg, "Added user rule: " + rule, "已添加用户规则: " + rule);
  return 0;
}

int cmdVersion() {
  printf("aghctl %s\n", AGHCTL_VERSION);
  return 0;
}

// ---------------------------------------------------------------- public loaders

bool isCoreRunning() { return !findCorePids().empty(); }

string configPath() {
  const char* path = std::getenv("AGH_CONFIG");
  if (path != nullptr && *path != '\0') return path;
  return pathJoin(AGH_DIR, "agh.json");
}

bool loadConfig(Config& cfg, string& error) {
  if (!loadConfigFile(configPath(), cfg, error)) return false;
  cfg.language = detectLanguage();
  return true;
}

void setTimezone(const Config& cfg) {
  setenv("TZ", cfg.timezone.c_str(), 1);
  tzset();
}

} // namespace agh
