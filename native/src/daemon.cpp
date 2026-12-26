#include "aghctl.h"
#include "constants.h"
#include "runtime.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <string>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/wait.h>
#include <unistd.h>

using std::strcmp;
using std::strerror;
using std::string;

namespace agh {
namespace {

volatile sig_atomic_t g_stop = 0;
volatile sig_atomic_t g_child = 0;

void onStopSignal(int) { g_stop = 1; }
void onChildSignal(int) { g_child = 1; }

bool bootCompleted() {
  char value[PROP_VALUE_MAX] = {0};
  if (__system_property_get("init.svc.bootanim", value) <= 0) return false;
  return strcmp(value, "stopped") == 0;
}

void waitForBoot() {
  while (!bootCompleted()) sleep(12);
}

bool moduleDisabled() { return access(pathJoin(MODULE_DIR, "disable").c_str(), F_OK) == 0; }

void reapChildren() {
  while (waitpid(-1, nullptr, WNOHANG) > 0) {
  }
}

void installSignalHandlers() {
  struct sigaction stop_action{};
  stop_action.sa_handler = onStopSignal;
  sigemptyset(&stop_action.sa_mask);
  stop_action.sa_flags = 0;
  sigaction(SIGTERM, &stop_action, nullptr);
  sigaction(SIGINT, &stop_action, nullptr);

  struct sigaction child_action{};
  child_action.sa_handler = onChildSignal;
  sigemptyset(&child_action.sa_mask);
  child_action.sa_flags = 0;
  sigaction(SIGCHLD, &child_action, nullptr);
}

} // namespace

int cmdDaemon(const Config& cfg) {
  waitForBoot();

  mkdir(RUN_DIR, 0755);
  const string lock_path = pathJoin(RUN_DIR, "aghd.lock");
  const int lock_fd = open(lock_path.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0644);
  if (lock_fd < 0) {
    const string reason = strerror(errno);
    logMsg(cfg, "😭 Cannot open daemon lock: " + lock_path + ": " + reason,
           "😭 无法打开守护进程锁: " + lock_path + ": " + reason);
    return 1;
  }

  if (flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
    const int lock_error = errno;
    if (lock_error != EWOULDBLOCK && lock_error != EAGAIN) {
      const string reason = strerror(lock_error);
      logMsg(cfg, "😭 Cannot lock daemon: " + reason, "😭 无法锁定守护进程: " + reason);
    }
    close(lock_fd);
    return (lock_error == EWOULDBLOCK || lock_error == EAGAIN) ? 0 : 1;
  }

  installSignalHandlers();

  const int inotify_fd = inotify_init1(IN_CLOEXEC);
  if (inotify_fd < 0) {
    const string reason = strerror(errno);
    logMsg(cfg, "😭 inotify_init1 failed: " + reason, "😭 inotify_init1 失败: " + reason);
    close(lock_fd);
    return 1;
  }

  const int watch = inotify_add_watch(
      inotify_fd, MODULE_DIR, IN_CREATE | IN_DELETE | IN_MOVED_TO | IN_MOVED_FROM | IN_ATTRIB);
  if (watch < 0) {
    const string reason = strerror(errno);
    logMsg(cfg, "😭 Cannot watch module directory: " + string(MODULE_DIR) + ": " + reason,
           "😭 无法监听模块目录: " + string(MODULE_DIR) + ": " + reason);
    close(inotify_fd);
    close(lock_fd);
    return 1;
  }

  using Clock = std::chrono::steady_clock;
  const auto stopMarkerExists = []() { return access(STOP_MARKER_PATH, F_OK) == 0; };

  bool disabled = moduleDisabled();
  bool core_was_running = false;
  int crash_count = 0;
  Clock::time_point running_since{};
  Clock::time_point next_restart{};
  if (disabled) {
    cmdStop(cfg);
  } else if (cmdStart(cfg) == 0) {
    core_was_running = true;
    running_since = Clock::now();
  } else {
    crash_count = 1;
    next_restart = Clock::now() + std::chrono::seconds(10);
  }

  Clock::time_point next_watchdog = Clock::now() + std::chrono::seconds(10);
  char buffer[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
  while (!g_stop) {
    if (g_child) {
      g_child = 0;
      reapChildren();
    }

    struct pollfd pfd{};
    pfd.fd = inotify_fd;
    pfd.events = POLLIN;
    const int poll_rc = poll(&pfd, 1, 10000);
    if (poll_rc < 0) {
      if (errno == EINTR) continue;
      break;
    }

    if (poll_rc > 0 && (pfd.revents & POLLIN)) {
      const ssize_t count = read(inotify_fd, buffer, sizeof buffer);
      if (count < 0) {
        if (errno == EINTR) continue;
        break;
      }
      bool changed = false;
      for (char* p = buffer; p < buffer + count;) {
        const struct inotify_event* event = reinterpret_cast<const struct inotify_event*>(p);

        if (event->mask & IN_IGNORED) {
          g_stop = 1;
        } else if (event->mask & IN_Q_OVERFLOW) {
          changed = true;
        } else if (event->len > 0 && strcmp(event->name, "disable") == 0) {
          changed = true;
        }

        p += sizeof(struct inotify_event) + event->len;
      }

      if (changed) {
        const bool now_disabled = moduleDisabled();
        if (now_disabled != disabled) {
          disabled = now_disabled;
          if (disabled) {
            cmdStop(cfg);
            core_was_running = false;
          } else {
            crash_count = 0;
            next_restart = Clock::time_point{};
            if (cmdStart(cfg) == 0) {
              core_was_running = true;
              running_since = Clock::now();
            } else {
              core_was_running = false;
              crash_count = 1;
              next_restart = Clock::now() + std::chrono::seconds(10);
            }
          }
        }
      }
    }

    if (disabled) continue;
    const Clock::time_point now = Clock::now();
    if (now < next_watchdog) continue;
    next_watchdog = now + std::chrono::seconds(10);

    if (stopMarkerExists()) {
      core_was_running = false;
      continue;
    }

    if (isCoreRunning()) {
      if (!core_was_running) {
        core_was_running = true;
        running_since = now;
        crash_count = 0;
      } else if (now - running_since > std::chrono::seconds(60)) {
        crash_count = 0;
      }
      continue;
    }

    if (core_was_running) {
      core_was_running = false;
      const bool healthy_before = now - running_since > std::chrono::seconds(60);
      if (cfg.enable_iptables) cmdIptables(cfg, false);
      logMsg(cfg, "aghcore exited unexpectedly; removed DNS redirect and scheduling restart",
             "aghcore 异常退出；已移除 DNS 重定向并准备重启");
      if (healthy_before) crash_count = 0;
      const int shift = crash_count > 0 ? (crash_count - 1 < 4 ? crash_count - 1 : 4) : 0;
      const int delay = crash_count == 0 ? 1 : (5 << shift);
      const int capped = delay > 60 ? 60 : delay;
      ++crash_count;
      next_restart = now + std::chrono::seconds(capped);
    }

    if (now >= next_restart) {
      logMsg(cfg, "restarting aghcore (attempt " + std::to_string(crash_count) + ")",
             "正在重启 aghcore（第 " + std::to_string(crash_count) + " 次尝试）");
      if (cmdStart(cfg) == 0) {
        core_was_running = true;
        running_since = Clock::now();
      } else {
        core_was_running = false;
        const int shift = crash_count > 1 ? (crash_count - 1 < 4 ? crash_count - 1 : 4) : 0;
        const int delay = std::min(60, 5 << shift);
        next_restart = Clock::now() + std::chrono::seconds(delay);
        ++crash_count;
      }
    }
  }

  close(inotify_fd);
  close(lock_fd);
  return 0;
}

} // namespace agh
