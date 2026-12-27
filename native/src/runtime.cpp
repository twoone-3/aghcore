#include "runtime.h"
#include "constants.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

using std::string;
using std::vector;

namespace agh {

bool readFile(const string& path, string& out) {
  const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;

  out.clear();
  char buffer[8192];
  ssize_t n;
  while ((n = read(fd, buffer, sizeof buffer)) > 0) {
    out.append(buffer, static_cast<size_t>(n));
  }
  const bool ok = (n == 0);
  close(fd);
  return ok;
}

bool writeAll(int fd, const string& data) {
  const char* p = data.data();
  size_t left = data.size();
  while (left > 0) {
    const ssize_t n = write(fd, p, left);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) return false;
    p += n;
    left -= static_cast<size_t>(n);
  }
  return true;
}

bool writeFileAtomic(const string& path, const string& data, mode_t mode, uid_t uid, gid_t gid,
                     bool sync) {
  string tmpl = path + ".tmp.XXXXXX";
  vector<char> name(tmpl.begin(), tmpl.end());
  name.push_back('\0');

  const int fd = mkstemp(name.data());
  if (fd < 0) return false;

  bool ok = writeAll(fd, data);
  if (ok && uid != static_cast<uid_t>(-1) && fchown(fd, uid, gid) != 0 && errno != EPERM) {
    ok = false;
  }
  if (ok && fchmod(fd, mode & 07777) != 0) ok = false;
  if (ok && sync && fdatasync(fd) != 0) ok = false;
  if (close(fd) != 0) ok = false;

  if (!ok) {
    unlink(name.data());
    return false;
  }
  if (rename(name.data(), path.c_str()) != 0) {
    unlink(name.data());
    return false;
  }
  return true;
}

bool isExecutable(const string& path) { return access(path.c_str(), X_OK) == 0; }

namespace {

// Keep the control log bounded.  Module events are infrequent, so a 256 KiB
// cap is enough for several boot cycles and avoids an ever-growing file.
void trimModuleLog(const string& path) {
  struct stat st{};
  if (stat(path.c_str(), &st) != 0 || st.st_size <= static_cast<off_t>(MAX_CONTROL_LOG_BYTES)) {
    return;
  }

  string tail;
  if (tailFile(path, 1000, tail)) {
    writeFileAtomic(path, tail, 0644, static_cast<uid_t>(-1), static_cast<gid_t>(-1), false);
  }
}

} // namespace

void logMsg(const Config& cfg, const string& english, const string& chinese) {
  const string& message = (cfg.language == "en") ? english : chinese;

  char timestamp[32];
  const std::time_t now = std::time(nullptr);
  struct tm local{};
  localtime_r(&now, &local);
  std::strftime(timestamp, sizeof timestamp, "%Y-%m-%d %H:%M:%S", &local);

  const string line = string(timestamp) + " " + message;
  std::printf("%s\n", line.c_str());
  std::fflush(stdout);

  const string log_path = pathJoin(LOG_DIR, "control.log");
  mkdir(LOG_DIR, 0755);
  trimModuleLog(log_path);

  const int fd = open(log_path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
  if (fd >= 0) {
    writeAll(fd, line + "\n");
    close(fd);
  }
}

int runProcess(const vector<string>& args, const vector<std::pair<string, string>>& environment,
               bool quiet) {
  if (args.empty()) return -1;

  vector<char*> argv;
  argv.reserve(args.size() + 1);
  for (const string& arg : args) argv.push_back(const_cast<char*>(arg.c_str()));
  argv.push_back(nullptr);

  const pid_t pid = fork();
  if (pid < 0) return -1;

  if (pid == 0) {
    if (quiet) {
      const int devnull = open("/dev/null", O_WRONLY | O_CLOEXEC);
      if (devnull >= 0) {
        dup2(devnull, STDOUT_FILENO);
        dup2(devnull, STDERR_FILENO);
        close(devnull);
      }
    }
    for (const auto& entry : environment) {
      setenv(entry.first.c_str(), entry.second.c_str(), 1);
    }
    execvp(argv[0], argv.data());
    _exit(127);
  }

  int status = 0;
  while (waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) return -1;
  }
  if (WIFEXITED(status)) return WEXITSTATUS(status);
  if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
  return -1;
}

int runCapture(const vector<string>& args, string& out, bool merge_stderr) {
  out.clear();
  if (args.empty()) return -1;

  vector<char*> argv;
  argv.reserve(args.size() + 1);
  for (const string& arg : args) argv.push_back(const_cast<char*>(arg.c_str()));
  argv.push_back(nullptr);

  int fds[2];
  if (pipe(fds) != 0) return -1;

  const pid_t pid = fork();
  if (pid < 0) {
    close(fds[0]);
    close(fds[1]);
    return -1;
  }

  if (pid == 0) {
    close(fds[0]);
    dup2(fds[1], STDOUT_FILENO);
    if (merge_stderr) dup2(fds[1], STDERR_FILENO);
    close(fds[1]);
    execvp(argv[0], argv.data());
    _exit(127);
  }

  close(fds[1]);

  char buffer[4096];
  while (true) {
    const ssize_t n = read(fds[0], buffer, sizeof buffer);
    if (n > 0) {
      out.append(buffer, static_cast<size_t>(n));
      continue;
    }
    if (n == 0) break;
    if (errno == EINTR) continue;
    break;
  }
  close(fds[0]);

  int status = 0;
  while (waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) return -1;
  }
  if (WIFEXITED(status)) return WEXITSTATUS(status);
  if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
  return -1;
}

bool tailFile(const string& path, int lines, string& out) {
  if (lines <= 0) return false;
  const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  struct stat st{};
  if (fstat(fd, &st) != 0 || st.st_size <= 0) {
    close(fd);
    return false;
  }

  const off_t file_size = st.st_size;
  const size_t wanted = static_cast<size_t>(lines);
  const size_t chunk_size = 8192;
  vector<string> chunks;
  size_t newline_count = 0;
  off_t read_pos = file_size;
  while (read_pos > 0) {
    const size_t want = static_cast<size_t>(
        std::min<off_t>(static_cast<off_t>(chunk_size), read_pos));
    read_pos -= static_cast<off_t>(want);
    if (lseek(fd, read_pos, SEEK_SET) < 0) {
      close(fd);
      return false;
    }
    string chunk(want, '\0');
    size_t got = 0;
    while (got < want) {
      const ssize_t n = read(fd, chunk.data() + got, want - got);
      if (n < 0) {
        if (errno == EINTR) continue;
        close(fd);
        return false;
      }
      if (n == 0) break;
      got += static_cast<size_t>(n);
    }
    chunk.resize(got);
    if (chunk.empty()) break;
    for (const char c : chunk) {
      if (c == '\n') ++newline_count;
    }
    chunks.push_back(std::move(chunk));
    if (newline_count > wanted + 1) break;
  }
  close(fd);

  string data;
  size_t total_size = 0;
  for (const string& chunk : chunks) total_size += chunk.size();
  data.reserve(total_size);
  for (auto it = chunks.rbegin(); it != chunks.rend(); ++it) data += *it;
  if (data.empty()) return false;

  if (read_pos > 0) {
    const size_t newline = data.find('\n');
    if (newline == string::npos) return false;
    data.erase(0, newline + 1);
  }

  vector<string> all;
  size_t pos = 0;
  while (pos < data.size()) {
    const size_t end = data.find('\n', pos);
    if (end == string::npos) {
      all.push_back(data.substr(pos));
      break;
    }
    all.push_back(data.substr(pos, end - pos));
    pos = end + 1;
  }

  if (!all.empty() && all.back().empty()) all.pop_back();

  const size_t begin =
      (all.size() > static_cast<size_t>(lines)) ? all.size() - static_cast<size_t>(lines) : 0;
  out.clear();
  for (size_t i = begin; i < all.size(); ++i) {
    out += all[i];
    out += '\n';
  }
  return !out.empty();
}

vector<string> splitWs(const string& value) {
  vector<string> out;
  size_t i = 0;
  while (i < value.size()) {
    while (i < value.size() &&
           (value[i] == ' ' || value[i] == '\t' || value[i] == '\n' || value[i] == '\r')) {
      ++i;
    }
    const size_t start = i;
    while (i < value.size() && value[i] != ' ' && value[i] != '\t' && value[i] != '\n' &&
           value[i] != '\r') {
      ++i;
    }
    if (i > start) out.push_back(value.substr(start, i - start));
  }
  return out;
}

} // namespace agh
