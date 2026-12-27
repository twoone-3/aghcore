#include "aghctl.h"
#include "constants.h"
#include "runtime.h"

#include <cstdio>
#include <ctime>
#include <dirent.h>
#include <string>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <vector>

using std::string;

namespace agh {
namespace {

void appendSection(string& out, const string& title) { out += "== " + title + " ==\n"; }

string androidProp(const char* name) {
  char buffer[PROP_VALUE_MAX] = {0};
  if (__system_property_get(name, buffer) > 0) return buffer;
  return {};
}

string dateString() {
  char buffer[64];
  const std::time_t now = std::time(nullptr);
  struct tm local{};
  localtime_r(&now, &local);
  std::strftime(buffer, sizeof buffer, "%a %b %d %H:%M:%S %Z %Y", &local);
  return buffer;
}

string rootMethod() {
  struct stat st{};
  if (stat("/data/adb/magisk", &st) == 0) return "Magisk";
  if (stat("/data/adb/ksu", &st) == 0) return "KernelSU";
  if (stat("/data/adb/ap", &st) == 0) return "APatch";
  return "Unknown";
}

void appendCommand(string& out, const std::vector<string>& args, const string& failure_note) {
  string text;
  const int rc = runCapture(args, text);
  if (!text.empty()) {
    out += text;
    if (out.back() != '\n') out += '\n';
  }
  if (rc != 0 && text.empty()) {
    out += failure_note;
    out += '\n';
  }
}

void appendProcesses(string& out) {
  DIR* dir = opendir("/proc");
  if (dir == nullptr) {
    out += "(cannot open /proc)\n";
    return;
  }

  bool found = false;
  while (struct dirent* entry = readdir(dir)) {
    if (!isDigitString(entry->d_name)) continue;

    const string base = "/proc/" + string(entry->d_name);
    string comm;
    if (!readFile(base + "/comm", comm)) continue;
    if (trim(comm) != CORE_NAME) continue;

    found = true;
    string cmdline;
    readFile(base + "/cmdline", cmdline);
    for (char& c : cmdline) {
      if (c == '\0') c = ' ';
    }
    while (!cmdline.empty() && cmdline.back() == ' ') cmdline.pop_back();

    out += entry->d_name;
    out += " ";
    out += CORE_NAME;
    if (!cmdline.empty()) {
      out += " ";
      out += cmdline;
    }
    out += '\n';
  }
  closedir(dir);

  if (!found) out += "(none)\n";
}

} // namespace

int cmdDebug(const Config& cfg) {
  (void)cfg;
  string out;
  out += "==== AGH Core Debug Report ====\n";
  out += dateString();
  out += "\n\n";

  appendSection(out, "System Info");
  appendCommand(out, {"uname", "-a"}, "(uname failed)");

  const string android_version = androidProp("ro.build.version.release");
  const string device = androidProp("ro.product.model");
  out += "Android Version: " + android_version + "\n";
  out += "Device: " + device + "\n";

  string arch;
  const int arch_rc = runCapture({"uname", "-m"}, arch);
  if (arch_rc == 0 && !arch.empty()) {
    while (!arch.empty() && (arch.back() == '\n' || arch.back() == '\r')) arch.pop_back();
    out += "Architecture: " + arch + "\n";
  } else {
    out += "Architecture: unknown\n";
  }
  out += "\n";

  appendSection(out, "DNS Core Version");
  const string core = CORE_NAME;
  const string binary = pathJoin(BIN_DIR, "aghcore");
  if (isExecutable(binary)) {
    appendCommand(out, {binary, "--version"}, "(" + core + " --version failed)");
  } else {
    out += core + " binary not found\n";
  }
  out += "\n";

  appendSection(out, "Root Method");
  out += rootMethod() + "\n\n";

  appendSection(out, "BusyBox Version");
  appendCommand(out, {"busybox", "--version"}, "BusyBox not found");
  out += "\n";

  appendSection(out, "AGH Directory Listing");
  appendCommand(out, {"ls", "-lR", AGH_DIR}, "(ls failed)");
  out += "\n";

  appendSection(out, "AGH Core Log (last 30 lines)");
  string tail;
  if (tailFile(pathJoin(LOG_DIR, "core.log"), 30, tail)) {
    out += tail;
  } else {
    out += "(no core.log)\n";
  }
  out += "\n";

  appendSection(out, "AGH Control Log (last 50 lines)");
  if (tailFile(pathJoin(LOG_DIR, "control.log"), 50, tail)) {
    out += tail;
  } else {
    out += "(no control.log)\n";
  }
  out += "\n";

  appendSection(out, "DNS Query Log (last 30 lines)");
  if (tailFile(pathJoin(LOG_DIR, "query.log"), 30, tail)) {
    out += tail;
  } else {
    out += "(no query.log)\n";
  }
  out += "\n";

  appendSection(out, "DNS Core Stats");
  string stats;
  if (readFile(pathJoin(RUN_DIR, "aghcore-stats.json"), stats)) {
    out += stats;
    if (!out.empty() && out.back() != '\n') out += '\n';
  } else {
    out += "(no aghcore-stats.json)\n";
  }
  out += "\n";

  appendSection(out, "AGH Config (agh.json)");
  string settings;
  if (readFile(configPath(), settings)) {
    out += settings;
    if (!out.empty() && out.back() != '\n') out += '\n';
  } else {
    out += "(agh.json not readable)\n";
  }
  out += "\n";

  appendSection(out, "Running Processes (DNS core)");
  appendProcesses(out);
  out += "\n";

  appendSection(out, "iptables -t nat -L -n -v");
  appendCommand(out, {"iptables", "-w", "64", "-t", "nat", "-L", "-n", "-v"}, "(iptables failed)");
  out += "\n";

  appendSection(out, "ip6tables -t nat -L -n -v");
  string ip6_nat;
  const int ip6_rc = runCapture({"ip6tables", "-w", "64", "-t", "nat", "-L", "-n", "-v"}, ip6_nat);
  if (ip6_rc != 0 && (ip6_nat.contains("Table does not exist") ||
                      ip6_nat.contains("can't initialize ip6tables table"))) {
    out += "(IPv6 NAT table is not available on this device)\n";
  } else {
    if (!ip6_nat.empty()) {
      out += ip6_nat;
      if (out.back() != '\n') out += '\n';
    } else if (ip6_rc != 0) {
      out += "(ip6tables failed)\n";
    }
  }
  out += "\n";

  appendSection(out, "Network Interfaces");
  appendCommand(out, {"ip", "addr"}, "(ip addr failed)");

  mkdir(LOG_DIR, 0755);
  const string log_path = pathJoin(LOG_DIR, "debug-report.txt");
  if (!writeFileAtomic(log_path, out, 0644, static_cast<uid_t>(-1), static_cast<gid_t>(-1), false)) {
    std::fprintf(stderr, "cannot write %s\n", log_path.c_str());
    return 1;
  }

  std::printf("Debug info collected in %s\n", log_path.c_str());
  return 0;
}

} // namespace agh
