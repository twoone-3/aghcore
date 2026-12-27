// Experimental minimal DNS forwarder/filter core.
//
// This is intentionally separate from aghctl: it listens on a
// loopback UDP/TCP port, matches the simple ||domain^ / *substring* rules used
// by the module, forwards everything else to plain UDP, DoT, or DoH upstreams,
// and keeps a small TTL cache.  Clients connect over IPv4 or IPv6 loopback;
// upstream connections remain IPv4 and there is no Web API.

#include "constants.h"
#include "core_internal.h"
#include "core_util.h"
#include "upstream_tls.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

using std::string;
using std::string_view;
using std::to_string;
using std::vector;

namespace agh {
namespace {

constexpr uint16_t TYPE_ANY = 255;

volatile sig_atomic_t g_stop = 0;
volatile sig_atomic_t g_reload = 0;

void onStopSignal(int) { g_stop = 1; }
void onReloadSignal(int) { g_reload = 1; }

void onFatalSignal(int signal_number) {
  const char prefix[] = "fatal signal ";
  char digits[16];
  size_t len = 0;
  unsigned value = static_cast<unsigned>(signal_number);
  if (value == 0) {
    digits[len++] = '0';
  } else {
    char reversed[12];
    size_t count = 0;
    while (value > 0 && count < sizeof reversed) {
      reversed[count++] = static_cast<char>('0' + value % 10);
      value /= 10;
    }
    while (count > 0) digits[len++] = reversed[--count];
  }
  digits[len++] = '\n';
  const ssize_t ignored1 = write(STDERR_FILENO, prefix, sizeof prefix - 1);
  const ssize_t ignored2 = write(STDERR_FILENO, digits, len);
  (void)ignored1;
  (void)ignored2;
  _exit(128 + signal_number);
}

void installSignalHandlers() {
  struct sigaction stop_action{};
  stop_action.sa_handler = onStopSignal;
  sigemptyset(&stop_action.sa_mask);
  sigaction(SIGINT, &stop_action, nullptr);
  sigaction(SIGTERM, &stop_action, nullptr);

  struct sigaction reload_action{};
  reload_action.sa_handler = onReloadSignal;
  sigemptyset(&reload_action.sa_mask);
  sigaction(SIGHUP, &reload_action, nullptr);

  struct sigaction ignore_action{};
  ignore_action.sa_handler = SIG_IGN;
  sigemptyset(&ignore_action.sa_mask);
  sigaction(SIGPIPE, &ignore_action, nullptr);

  struct sigaction fatal_action{};
  fatal_action.sa_handler = onFatalSignal;
  sigemptyset(&fatal_action.sa_mask);
  for (const int signal_number : {SIGSEGV, SIGABRT, SIGBUS, SIGILL, SIGFPE}) {
    sigaction(signal_number, &fatal_action, nullptr);
  }
}

string endpointText(const sockaddr_in& endpoint) {
  char ip[INET_ADDRSTRLEN] = {0};
  if (inet_ntop(AF_INET, &endpoint.sin_addr, ip, sizeof ip) == nullptr) return "?";
  return string(ip) + ":" + to_string(ntohs(endpoint.sin_port));
}

struct ClientAddress {
  sockaddr_storage storage{};
  socklen_t length = 0;
};

string clientText(const ClientAddress& client) {
  char ip[INET6_ADDRSTRLEN] = "?";
  if (client.storage.ss_family == AF_INET) {
    const auto* address = reinterpret_cast<const sockaddr_in*>(&client.storage);
    inet_ntop(AF_INET, &address->sin_addr, ip, sizeof ip);
    return string(ip) + ":" + to_string(ntohs(address->sin_port));
  }
  if (client.storage.ss_family == AF_INET6) {
    const auto* address = reinterpret_cast<const sockaddr_in6*>(&client.storage);
    inet_ntop(AF_INET6, &address->sin6_addr, ip, sizeof ip);
    return "[" + string(ip) + "]:" + to_string(ntohs(address->sin6_port));
  }
  return "?";
}

struct Attempt {
  enum class State { None, Udp, TcpConnecting, TcpSending, TcpReading, TlsPending, Failed };

  size_t upstream_index = 0;
  int fd = -1;
  State state = State::None;
  uint16_t upstream_id = 0;
  uint64_t serial = 0;
  bool tcp = false;
  bool shared_udp = false;
  vector<uint8_t> tcp_send;
  size_t tcp_sent = 0;
  vector<uint8_t> tcp_read;
  bool tcp_got_len = false;
  size_t tcp_expected = 0;
  std::shared_ptr<std::atomic<bool>> tls_cancel;
  bool health_counted = false;
  Clock::time_point started{};
  Clock::time_point deadline{};
};

struct QueryWaiter {
  bool from_tcp = false;
  int client_tcp_fd = -1;
  ClientAddress client_addr{};
  ParsedQuery parsed;
};

struct Query {
  bool from_tcp = false;
  int client_tcp_fd = -1;
  ClientAddress client_addr{};
  ParsedQuery parsed;
  vector<QueryWaiter> waiters;
  vector<uint8_t> request;
  string cache_key;
  bool background = false;
  bool parallel = false;
  size_t start_upstream = 0;
  vector<size_t> upstream_order;
  size_t next_upstream_count = 0;
  string last_upstream;
  string last_error;
  string allow_rule;
  string allow_rule_source;
  bool allow_rule_important = false;
  vector<Attempt> attempts;
  Clock::time_point started{};
};

struct QueryLogFields {
  const char* status = "allowed";
  const char* action = "UPSTREAM";
  string rule;
  string rule_source;
  bool rule_important = false;
  string upstream;
  long long duration_ms = -1;
  string detail;
};

struct TcpConn {
  vector<uint8_t> in;
  vector<uint8_t> out;
  bool query_pending = false;
  Clock::time_point deadline{};
  ClientAddress peer{};
};

struct FilterState {
  FilterSource config;
  string path;
  int interval = 0;
  Clock::time_point next_update{};
  uint64_t token = 0;
  bool in_flight = false;
  Clock::time_point in_flight_at{};
};

struct UpstreamHealth {
  double latency_ms = 100.0;
  bool has_sample = false;
  uint32_t consecutive_failures = 0;
  uint32_t active = 0;
  Clock::time_point cooldown_until{};
};

class Server {
public:
  explicit Server(const Options& options)
      : options_(options), cache_(options.cache_entries), io_buf_(65536) {
    upstream_health_.resize(options_.upstreams.size());
    udp_sockets_.resize(options_.upstreams.size());
    if (options_.filter_interval > 0 && !options_.filters_dir.empty()) {
      for (const FilterSource& source : options_.filters) {
        if (!source.enabled) continue;
        const int interval = source.interval > 0 ? source.interval : options_.filter_interval;
        if (interval <= 0) continue;
        FilterState state;
        state.config = source;
        state.path = options_.filters_dir + "/" + source.name + ".txt";
        state.interval = interval;
        filter_sources_.push_back(std::move(state));
      }
    }
  }

  ~Server() { cleanup(); }

  int run() {
    if (!reloadRules(true)) {
      coreLog("starting without rules; all queries will be forwarded");
    }
    if (!setupListeners()) return 1;
    if (!setupEpoll()) return 1;
    writeReadyFile();
    started_epoch_ = std::time(nullptr);
    openQueryLog();
    flushStats(true);
    next_rule_check_ = Clock::now() + std::chrono::seconds(30);

    bool has_tls = filterUpdatesEnabled();
    string upstreams;
    for (const Upstream& upstream : options_.upstreams) {
      if (!upstreams.empty()) upstreams += ", ";
      upstreams += upstream.display;
      if (upstream.kind == Upstream::Kind::Tls || upstream.kind == Upstream::Kind::Https) {
        has_tls = true;
      }
    }
    if (has_tls) {
      tls_client_ = std::make_unique<TlsUpstreamClient>(options_.upstreams, options_.bootstrap,
                                                        options_.timeout_ms, options_.verbose);
      if (!tls_client_->start()) {
        coreLog("cannot start TLS worker; TLS upstreams and rule updates will fail");
        tls_client_.reset();
      }
      if (tls_client_ && tls_client_->wakeFd() >= 0) {
        PollRef wake_ref;
        wake_ref.kind = PollRef::Kind::TlsWake;
        wake_ref.fd = tls_client_->wakeFd();
        addEpoll(wake_ref.fd, wake_ref, EPOLLIN);
      }
    }
    scheduleInitialFilterUpdate();
    coreLog("listening on %s and [::1]:%u (udp+tcp), upstreams: %s (%s), cache: %zu, "
            "timeout: %dms",
            endpointText(options_.listen_addr).c_str(),
            static_cast<unsigned>(ntohs(options_.listen_addr.sin_port)), upstreams.c_str(),
            options_.upstream_mode.c_str(), options_.cache_entries, options_.timeout_ms);

    while (!g_stop) {
      const Clock::time_point now = Clock::now();
      if (g_reload && !rule_loading_.load()) {
        g_reload = 0;
        requestRuleReload(true);
      }
      if (now >= next_rule_check_) {
        requestRuleReload(false);
        next_rule_check_ = now + std::chrono::seconds(30);
      }
      processRuleReload();
      processFilterUpdates(now);
      if (tls_client_ && now >= next_tls_prune_) {
        tls_client_->pruneIdle();
        next_tls_prune_ = now + std::chrono::seconds(30);
      }
      flushStats(false);
      flushQueryLog(false);
      if (now >= next_timeout_check_) {
        processTimeouts(now);
        next_timeout_check_ = computeNextTimeout();
      }
      pollOnce();
    }

    coreLog("stopping");
    flushStats(true);
    cleanup();
    return 0;
  }

private:
  enum class QueryResult { Blocked, Refused, Cached, Forwarded, Failed };

  struct PollRef {
    enum class Kind { ListenUdp, ListenTcp, ClientTcp, QueryFd, UpstreamUdp, TlsWake };
    Kind kind = Kind::ListenUdp;
    int fd = -1;
    int query_id = 0;
    int attempt_index = 0;
    int upstream_index = 0;
  };

  struct SharedUdpSocket {
    int fd = -1;
    sockaddr_in target{};
    std::unordered_map<uint16_t, std::pair<int, size_t>> pending;
  };

  struct RuleFileStamp {
    time_t mtime = 0;
    off_t size = 0;
    bool valid = false;
  };

  struct RuleLoadResult {
    bool ready = false;
    bool ok = false;
    RuleSet rules;
    vector<RuleFileStamp> stamps;
    string error;
  };

  bool filterUpdatesEnabled() const { return !filter_sources_.empty(); }

  struct EpollEntry {
    uint32_t generation = 0;
    PollRef ref;
  };

  int epoll_fd_ = -1;
  uint32_t next_epoll_generation_ = 1;
  std::unordered_map<int, EpollEntry> epoll_refs_;
  vector<epoll_event> epoll_events_;

  bool addEpoll(int fd, const PollRef& ref, uint32_t events) {
    if (epoll_fd_ < 0 || fd < 0) return false;
    epoll_event ev{};
    ev.events = events;
    auto it = epoll_refs_.find(fd);
    if (it != epoll_refs_.end()) {
      const uint32_t generation = it->second.generation;
      ev.data.u64 = (static_cast<uint64_t>(generation) << 32) |
                    static_cast<uint32_t>(fd);
      if (epoll_ctl(epoll_fd_, EPOLL_CTL_MOD, fd, &ev) != 0) return false;
      it->second.ref = ref;
      return true;
    }
    uint32_t generation = next_epoll_generation_++;
    if (generation == 0) generation = next_epoll_generation_++;
    ev.data.u64 = (static_cast<uint64_t>(generation) << 32) |
                  static_cast<uint32_t>(fd);
    if (epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, fd, &ev) != 0) {
      if (errno != EEXIST || epoll_ctl(epoll_fd_, EPOLL_CTL_MOD, fd, &ev) != 0) {
        return false;
      }
    }
    epoll_refs_[fd] = EpollEntry{generation, ref};
    return true;
  }

  void removeEpoll(int fd) {
    if (epoll_fd_ < 0 || fd < 0) return;
    if (epoll_refs_.erase(fd) > 0) {
      epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, fd, nullptr);
    }
  }

  bool setupEpoll() {
    epoll_fd_ = epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd_ < 0) {
      coreLog("epoll_create1 failed: %s", std::strerror(errno));
      return false;
    }
    auto add_listener = [&](int fd, PollRef::Kind kind) {
      PollRef ref;
      ref.kind = kind;
      ref.fd = fd;
      if (!addEpoll(fd, ref, EPOLLIN)) {
        coreLog("epoll add listener failed: %s", std::strerror(errno));
        return false;
      }
      return true;
    };
    return add_listener(udp_fd_, PollRef::Kind::ListenUdp) &&
           add_listener(tcp_fd_, PollRef::Kind::ListenTcp) &&
           add_listener(udp6_fd_, PollRef::Kind::ListenUdp) &&
           add_listener(tcp6_fd_, PollRef::Kind::ListenTcp);
  }

  void syncTcpConnEpoll(int fd) {
    auto it = tcp_conns_.find(fd);
    if (it == tcp_conns_.end()) {
      removeEpoll(fd);
      return;
    }
    uint32_t events = 0;
    if (!it->second.query_pending && it->second.out.empty()) events |= EPOLLIN;
    if (!it->second.out.empty()) events |= EPOLLOUT;
    PollRef ref;
    ref.kind = PollRef::Kind::ClientTcp;
    ref.fd = fd;
    addEpoll(fd, ref, events);
  }

  void updateAttemptEpoll(int qid, size_t attempt_index) {
    auto it = queries_.find(qid);
    if (it == queries_.end() || attempt_index >= it->second.attempts.size()) return;
    const Attempt& attempt = it->second.attempts[attempt_index];
    if (attempt.shared_udp || attempt.fd < 0) return;
    uint32_t events = 0;
    switch (attempt.state) {
      case Attempt::State::Udp:
      case Attempt::State::TcpReading:
        events = EPOLLIN;
        break;
      case Attempt::State::TcpConnecting:
      case Attempt::State::TcpSending:
        events = EPOLLOUT;
        break;
      default:
        removeEpoll(attempt.fd);
        return;
    }
    PollRef ref;
    ref.kind = PollRef::Kind::QueryFd;
    ref.fd = attempt.fd;
    ref.query_id = qid;
    ref.attempt_index = static_cast<int>(attempt_index);
    addEpoll(attempt.fd, ref, events);
  }

  int createSocket(int type, int family = AF_INET) {
    const int fd = socket(family, type, 0);
    if (fd >= 0) setCloexec(fd);
    return fd;
  }

  bool bindLoopback(int family, int type, int& out_fd) {
    const int fd = createSocket(type, family);
    if (fd < 0) {
      coreLog("socket failed: %s", std::strerror(errno));
      return false;
    }
    const int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

    const string label = family == AF_INET
                             ? endpointText(options_.listen_addr)
                             : "[::1]:" + to_string(ntohs(options_.listen_addr.sin_port));
    if (family == AF_INET) {
      if (bind(fd, reinterpret_cast<const sockaddr*>(&options_.listen_addr),
               sizeof(options_.listen_addr)) != 0) {
        coreLog("bind %s failed: %s", label.c_str(), std::strerror(errno));
        close(fd);
        return false;
      }
    } else {
      setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
      sockaddr_in6 address{};
      address.sin6_family = AF_INET6;
      address.sin6_addr = in6addr_loopback;
      address.sin6_port = options_.listen_addr.sin_port;
      if (bind(fd, reinterpret_cast<const sockaddr*>(&address), sizeof address) != 0) {
        coreLog("bind %s failed: %s", label.c_str(), std::strerror(errno));
        close(fd);
        return false;
      }
    }

    if (type == SOCK_STREAM && listen(fd, 128) != 0) {
      coreLog("listen %s failed: %s", label.c_str(), std::strerror(errno));
      close(fd);
      return false;
    }
    if (!setNonblocking(fd)) {
      coreLog("cannot make %s non-blocking: %s", label.c_str(), std::strerror(errno));
      close(fd);
      return false;
    }
    out_fd = fd;
    return true;
  }

  void writeReadyFile() {
    mkdir(RUN_DIR, 0755);
    const string data = std::to_string(getpid()) + " " +
                        std::to_string(ntohs(options_.listen_addr.sin_port)) + "\n";
    const int fd = open(READY_PATH, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return;
    const char* ptr = data.data();
    size_t left = data.size();
    while (left > 0) {
      const ssize_t n = write(fd, ptr, left);
      if (n < 0) {
        if (errno == EINTR) continue;
        break;
      }
      ptr += n;
      left -= static_cast<size_t>(n);
    }
    close(fd);
  }

  bool setupListeners() {
    return bindLoopback(AF_INET, SOCK_DGRAM, udp_fd_) &&
           bindLoopback(AF_INET, SOCK_STREAM, tcp_fd_) &&
           bindLoopback(AF_INET6, SOCK_DGRAM, udp6_fd_) &&
           bindLoopback(AF_INET6, SOCK_STREAM, tcp6_fd_);
  }

  void cleanup() {
    if (tls_client_) {
      tls_client_->stop();
      tls_client_.reset();
    }
    if (rule_thread_.joinable()) rule_thread_.join();
    for (auto& entry : queries_) closeQueryAttempts(entry.second);
    queries_.clear();
    tls_attempts_.clear();
    inflight_queries_.clear();
    for (SharedUdpSocket& sock : udp_sockets_) {
      if (sock.fd >= 0) {
        close(sock.fd);
        sock.fd = -1;
      }
      sock.pending.clear();
    }
    for (auto& entry : tcp_conns_) close(entry.first);
    tcp_conns_.clear();
    if (udp_fd_ >= 0) {
      close(udp_fd_);
      udp_fd_ = -1;
    }
    if (tcp_fd_ >= 0) {
      close(tcp_fd_);
      tcp_fd_ = -1;
    }
    if (udp6_fd_ >= 0) {
      close(udp6_fd_);
      udp6_fd_ = -1;
    }
    if (tcp6_fd_ >= 0) {
      close(tcp6_fd_);
      tcp6_fd_ = -1;
    }
    if (urandom_fd_ >= 0) {
      close(urandom_fd_);
      urandom_fd_ = -1;
    }
    if (query_log_ != nullptr) {
      std::fflush(query_log_);
      std::fclose(query_log_);
      query_log_ = nullptr;
    }
    if (epoll_fd_ >= 0) {
      close(epoll_fd_);
      epoll_fd_ = -1;
    }
    epoll_refs_.clear();
    epoll_events_.clear();
    unlink(READY_PATH);
  }

  void openQueryLog() {
    if (options_.query_log_path.empty()) return;
    query_log_ = std::fopen(options_.query_log_path.c_str(), "a");
    if (query_log_ == nullptr) {
      coreLog("cannot open query log %s: %s", options_.query_log_path.c_str(),
              std::strerror(errno));
      return;
    }
    struct stat st{};
    if (fstat(fileno(query_log_), &st) == 0 && st.st_size > 0) {
      query_log_bytes_ = static_cast<size_t>(st.st_size);
    }
    query_log_pending_bytes_ = 0;
    query_log_flush_at_ = Clock::time_point{};
  }

  void rotateQueryLog() {
    if (query_log_ != nullptr) {
      std::fclose(query_log_);
      query_log_ = nullptr;
    }
    const string backup = options_.query_log_path + ".1";
    std::rename(options_.query_log_path.c_str(), backup.c_str());
    query_log_ = std::fopen(options_.query_log_path.c_str(), "a");
    query_log_bytes_ = 0;
    query_log_pending_bytes_ = 0;
    query_log_flush_at_ = Clock::time_point{};
    if (query_log_ == nullptr) {
      coreLog("cannot reopen query log %s: %s", options_.query_log_path.c_str(),
              std::strerror(errno));
    }
  }

  void writeQueryLog(const ClientAddress& client, const ParsedQuery& query,
                     const QueryLogFields& fields) {
    if (query_log_ == nullptr) return;
    if (query_log_bytes_ >= QUERY_LOG_ROTATE_BYTES) rotateQueryLog();
    if (query_log_ == nullptr) return;

    const auto now_system = std::chrono::system_clock::now();
    const long long ts_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(now_system.time_since_epoch())
            .count();
    string timestamp;
    const time_t now = ts_ms / 1000;
    if (now == query_log_timestamp_epoch_) {
      timestamp = query_log_timestamp_;
    } else {
      struct tm local{};
      localtime_r(&now, &local);
      char text[32] = {0};
      std::strftime(text, sizeof text, "%Y-%m-%d %H:%M:%S", &local);
      query_log_timestamp_epoch_ = now;
      query_log_timestamp_.assign(text);
      timestamp = query_log_timestamp_;
    }

    string qname;
    if (query.qname_len == 0) {
      qname = "<root>";
    } else {
      for (size_t i = 0; i < query.qname_len; ++i) {
        const unsigned char c = static_cast<unsigned char>(query.qname[i]);
        if (c > 0x20 && c < 0x7F) {
          qname += static_cast<char>(c);
        } else {
          char escaped[5];
          std::snprintf(escaped, sizeof escaped, "\\x%02x", c);
          qname += escaped;
        }
      }
    }

    string detail = fields.detail;
    for (char& c : detail) {
      const unsigned char u = static_cast<unsigned char>(c);
      if (u < 0x20 || u >= 0x7F) c = ' ';
    }

    string line = "{";
    line += "\"ts\":" + to_string(ts_ms);
    line += ",\"time\":\"" + jsonEscape(timestamp) + "\"";
    line += ",\"client\":\"" + jsonEscape(clientText(client)) + "\"";
    line += ",\"qname\":\"" + jsonEscape(qname) + "\"";
    line += ",\"qtype\":\"" + jsonEscape(dnsTypeText(query.qtype)) + "\"";
    line += ",\"status\":\"" + jsonEscape(fields.status) + "\"";
    line += ",\"action\":\"" + jsonEscape(fields.action) + "\"";
    line += ",\"detail\":\"" + jsonEscape(detail) + "\"";
    line += ",\"rule\":\"" + jsonEscape(fields.rule) + "\"";
    line += ",\"rule_source\":\"" + jsonEscape(fields.rule_source) + "\"";
    line += ",\"rule_important\":";
    line += jsonBool(fields.rule_important);
    line += ",\"upstream\":\"" + jsonEscape(fields.upstream) + "\"";
    line += ",\"duration_ms\":" + to_string(fields.duration_ms);
    line += "}\n";

    const size_t written = std::fwrite(line.data(), 1, line.size(), query_log_);
    if (written > 0) {
      if (query_log_pending_bytes_ == 0) {
        query_log_flush_at_ = Clock::now() + std::chrono::seconds(1);
      }
      query_log_bytes_ += written;
      query_log_pending_bytes_ += written;
    }
  }

  void flushQueryLog(bool force) {
    if (query_log_ == nullptr) return;
    if (!force && query_log_pending_bytes_ == 0) return;
    const Clock::time_point now = Clock::now();
    if (!force && now < query_log_flush_at_ &&
        query_log_pending_bytes_ < 64 * 1024) return;
    if (std::fflush(query_log_) != 0) {
      coreLog("cannot flush query log %s: %s", options_.query_log_path.c_str(),
              std::strerror(errno));
    }
    query_log_flush_at_ = now + std::chrono::seconds(1);
    query_log_pending_bytes_ = 0;
  }

  void recordQuery(const ClientAddress& client, const ParsedQuery& query, QueryResult result,
                   const QueryLogFields& fields) {
    ++stat_total_;
    if (!stats_dirty_) {
      stats_dirty_ = true;
      stats_flush_at_ = Clock::now() + std::chrono::seconds(2);
    }
    switch (result) {
      case QueryResult::Blocked:
        ++stat_blocked_;
        break;
      case QueryResult::Refused:
        ++stat_refused_;
        break;
      case QueryResult::Cached:
        ++stat_cached_;
        break;
      case QueryResult::Forwarded:
        ++stat_forwarded_;
        break;
      case QueryResult::Failed:
        ++stat_failed_;
        break;
    }
    writeQueryLog(client, query, fields);
  }

  void flushStats(bool force) {
    if (options_.stats_path.empty()) {
      stats_dirty_ = false;
      return;
    }
    if (!force && (!stats_dirty_ || Clock::now() < stats_flush_at_)) return;

    const time_t now = std::time(nullptr);
    const int64_t uptime =
        started_epoch_ > 0 && now > started_epoch_ ? static_cast<int64_t>(now - started_epoch_) : 0;
    string content = "{";
    content += "\"total\":" + to_string(stat_total_);
    content += ",\"blocked\":" + to_string(stat_blocked_);
    content += ",\"refused\":" + to_string(stat_refused_);
    content += ",\"cached\":" + to_string(stat_cached_);
    content += ",\"forwarded\":" + to_string(stat_forwarded_);
    content += ",\"failed\":" + to_string(stat_failed_);
    content += ",\"cache_entries\":" + to_string(cache_.size());
    content += ",\"uptime\":" + to_string(uptime);
    content += "}\n";

    const string temp_path = options_.stats_path + ".tmp";
    FILE* file = std::fopen(temp_path.c_str(), "w");
    if (file == nullptr) {
      if (!stats_write_failed_) {
        stats_write_failed_ = true;
        coreLog("cannot write stats %s: %s", options_.stats_path.c_str(), std::strerror(errno));
      }
      return;
    }
    const bool write_ok = std::fwrite(content.data(), 1, content.size(), file) == content.size() &&
                          std::fflush(file) == 0;
    fchmod(fileno(file), 0644);
    std::fclose(file);
    if (!write_ok || std::rename(temp_path.c_str(), options_.stats_path.c_str()) != 0) {
      std::remove(temp_path.c_str());
      if (!stats_write_failed_) {
        stats_write_failed_ = true;
        coreLog("cannot replace stats %s: %s", options_.stats_path.c_str(), std::strerror(errno));
      }
      return;
    }
    stats_write_failed_ = false;
    stats_dirty_ = false;
    stats_flush_at_ = Clock::time_point{};
  }

  uint16_t randomU16() {
    if (urandom_fd_ < 0) {
      urandom_fd_ = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    }
    if (urandom_fd_ >= 0) {
      if (random_buf_pos_ + 2 > random_buf_.size()) {
        random_buf_.resize(256);
        const ssize_t n = read(urandom_fd_, random_buf_.data(), random_buf_.size());
        if (n >= 2) {
          random_buf_.resize(static_cast<size_t>(n));
          random_buf_pos_ = 0;
        } else {
          random_buf_.clear();
          random_buf_pos_ = 0;
        }
      }
      if (random_buf_pos_ + 2 <= random_buf_.size()) {
        const uint16_t value = readU16(random_buf_.data() + random_buf_pos_);
        random_buf_pos_ += 2;
        return value;
      }
    }
    if (rng_state_ == 0) {
      rng_state_ = static_cast<uint32_t>(getpid()) ^
                   static_cast<uint32_t>(Clock::now().time_since_epoch().count());
    }
    rng_state_ = rng_state_ * 1664525u + 1013904223u;
    return static_cast<uint16_t>(rng_state_ >> 16);
  }

  bool computeRuleStamps(bool force, vector<RuleFileStamp>& stamps, bool& changed) {
    stamps.assign(options_.rules_paths.size(), RuleFileStamp{});
    changed = force || rules_stamps_.size() != options_.rules_paths.size();
    for (size_t i = 0; i < options_.rules_paths.size(); ++i) {
      const string& path = options_.rules_paths[i];
      struct stat st{};
      if (stat(path.c_str(), &st) == 0) {
        stamps[i].mtime = st.st_mtime;
        stamps[i].size = st.st_size;
        stamps[i].valid = true;
      } else if (force && errno != ENOENT) {
        coreLog("cannot stat rules file %s: %s", path.c_str(), std::strerror(errno));
      }
      if (!force && (i >= rules_stamps_.size() || stamps[i].valid != rules_stamps_[i].valid ||
                     (stamps[i].valid && (stamps[i].mtime != rules_stamps_[i].mtime ||
                                          stamps[i].size != rules_stamps_[i].size)))) {
        changed = true;
      }
    }
    return true;
  }

  bool reloadRules(bool force) {
    vector<RuleFileStamp> stamps;
    bool changed = false;
    computeRuleStamps(force, stamps, changed);
    if (!changed) return true;

    RuleSet loaded;
    string error;
    if (!loadRulesFiles(options_.rules_paths, loaded, error)) {
      coreLog("cannot load rules: %s (keeping previous rules)", error.c_str());
      return false;
    }
    const size_t total = loaded.size();
    if (loaded.skipped > 0) {
      coreLog("loaded %zu rules (%zu unsupported/skipped)", total, loaded.skipped);
    } else {
      coreLog("loaded %zu rules", total);
    }
    rules_ = std::move(loaded);
    rules_stamps_ = std::move(stamps);
    return true;
  }

  void scheduleRuleReload(bool force) {
    if (rule_loading_.load()) {
      if (force) rule_pending_force_.store(true);
      rule_pending_.store(true);
      return;
    }
    vector<RuleFileStamp> stamps;
    bool changed = false;
    computeRuleStamps(force, stamps, changed);
    if (!changed) return;
    if (rule_thread_.joinable()) rule_thread_.join();
    rule_loading_ = true;
    rule_thread_ = std::thread([this, stamps = std::move(stamps)]() mutable {
      RuleSet loaded;
      string error;
      const bool ok = loadRulesFiles(options_.rules_paths, loaded, error);
      {
        std::lock_guard<std::mutex> lock(rule_result_mu_);
        rule_result_.ready = true;
        rule_result_.ok = ok;
        rule_result_.rules = std::move(loaded);
        rule_result_.stamps = std::move(stamps);
        rule_result_.error = std::move(error);
      }
      rule_loading_ = false;
    });
  }

  void requestRuleReload(bool force) {
    processRuleReload();
    if (rule_loading_.load()) {
      if (force) rule_pending_force_.store(true);
      rule_pending_.store(true);
      return;
    }
    scheduleRuleReload(force);
  }

  void processRuleReload() {
    if (rule_loading_.load()) return;
    RuleLoadResult result;
    bool had_result = false;
    {
      std::lock_guard<std::mutex> lock(rule_result_mu_);
      if (rule_result_.ready) {
        result.ready = true;
        result.ok = rule_result_.ok;
        result.rules = std::move(rule_result_.rules);
        result.stamps = std::move(rule_result_.stamps);
        result.error = std::move(rule_result_.error);
        rule_result_.ready = false;
        had_result = true;
      }
    }
    if (had_result) {
      if (!result.ok) {
        coreLog("cannot load rules: %s (keeping previous rules)", result.error.c_str());
      } else {
        const size_t total = result.rules.size();
        if (result.rules.skipped > 0) {
          coreLog("loaded %zu rules (%zu unsupported/skipped)", total, result.rules.skipped);
        } else {
          coreLog("loaded %zu rules", total);
        }
        rules_ = std::move(result.rules);
        rules_stamps_ = std::move(result.stamps);
      }
    }
    if (rule_pending_.load() && !rule_loading_.load()) {
      const bool force = rule_pending_force_.exchange(false);
      rule_pending_.store(false);
      scheduleRuleReload(force);
    }
  }

  void eraseInflight(int qid, const string& key) {
    const auto it = inflight_queries_.find(key);
    if (it != inflight_queries_.end() && it->second == qid) inflight_queries_.erase(it);
  }

  void markAttemptActive(Attempt& attempt) {
    if (!attempt.health_counted && attempt.upstream_index < upstream_health_.size()) {
      ++upstream_health_[attempt.upstream_index].active;
      attempt.health_counted = true;
    }
  }

  void markAttemptInactive(Attempt& attempt) {
    if (attempt.health_counted && attempt.upstream_index < upstream_health_.size()) {
      UpstreamHealth& health = upstream_health_[attempt.upstream_index];
      if (health.active > 0) --health.active;
      attempt.health_counted = false;
    }
  }

  void recordUpstreamSuccess(size_t index, double latency_ms) {
    if (index >= upstream_health_.size()) return;
    UpstreamHealth& health = upstream_health_[index];
    health.consecutive_failures = 0;
    health.cooldown_until = Clock::time_point{};
    if (!health.has_sample) {
      health.latency_ms = latency_ms;
      health.has_sample = true;
    } else {
      health.latency_ms = health.latency_ms * 0.7 + latency_ms * 0.3;
    }
    if (health.latency_ms < 1.0) health.latency_ms = 1.0;
    if (health.latency_ms > 60000.0) health.latency_ms = 60000.0;
  }

  void recordUpstreamFailure(size_t index) {
    if (index >= upstream_health_.size()) return;
    UpstreamHealth& health = upstream_health_[index];
    if (health.consecutive_failures < 10) ++health.consecutive_failures;
    const int shift = static_cast<int>(
        std::min<uint32_t>(health.consecutive_failures > 0 ? health.consecutive_failures - 1 : 0,
                           5));
    const int cooldown_seconds = std::min(60, 2 << shift);
    health.cooldown_until = Clock::now() + std::chrono::seconds(cooldown_seconds);
  }

  double upstreamScore(size_t index, Clock::time_point now) const {
    const UpstreamHealth& health = upstream_health_[index];
    const double latency = health.has_sample ? health.latency_ms : 100.0;
    double score = (latency + 1.0) * (1.0 + static_cast<double>(health.active));
    if (now < health.cooldown_until) {
      const auto remaining =
          std::chrono::duration_cast<std::chrono::milliseconds>(health.cooldown_until - now)
              .count();
      score += 1000000.0 + static_cast<double>(remaining);
    }
    return score;
  }

  vector<size_t> buildUpstreamOrder() {
    vector<size_t> order;
    const size_t count = options_.upstreams.size();
    order.reserve(count);
    for (size_t i = 0; i < count; ++i) order.push_back(i);
    const size_t tie_start = round_robin_++;
    const Clock::time_point now = Clock::now();
    std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
      const double sa = upstreamScore(a, now);
      const double sb = upstreamScore(b, now);
      if (sa != sb) return sa < sb;
      return ((a + tie_start) % count) < ((b + tie_start) % count);
    });
    return order;
  }

  void assignQueryUpstream(Query& query) {
    if (options_.upstreams.empty()) return;
    if (options_.upstream_mode == "load_balance" && options_.upstreams.size() > 1) {
      query.upstream_order = buildUpstreamOrder();
      query.start_upstream = query.upstream_order.front();
      return;
    }
    query.start_upstream = round_robin_++ % options_.upstreams.size();
  }

  void cancelTlsAttempt(Attempt& attempt) {
    if (attempt.tls_cancel) {
      attempt.tls_cancel->store(true);
      attempt.tls_cancel.reset();
    }
  }

  void removeTlsAttempt(const Attempt& attempt) {
    if (attempt.serial != 0) tls_attempts_.erase(attempt.serial);
  }

  void noteTimeoutDeadline(Clock::time_point deadline) {
    if (deadline < next_timeout_check_) next_timeout_check_ = deadline;
  }

  Clock::time_point computeNextTimeout() const {
    Clock::time_point best = Clock::time_point::max();
    for (const auto& entry : queries_) {
      for (const Attempt& attempt : entry.second.attempts) {
        if (attempt.state != Attempt::State::None && attempt.state != Attempt::State::Failed &&
            attempt.deadline < best) {
          best = attempt.deadline;
        }
      }
    }
    for (const auto& entry : tcp_conns_) {
      if (!entry.second.query_pending && entry.second.deadline < best) {
        best = entry.second.deadline;
      }
    }
    return best;
  }

  void setTcpDeadline(TcpConn& conn) {
    conn.deadline = Clock::now() + std::chrono::seconds(TCP_IDLE_SECONDS);
    noteTimeoutDeadline(conn.deadline);
  }

  void releaseAttemptSocket(Attempt& attempt) {
    if (attempt.shared_udp) {
      if (attempt.upstream_index < udp_sockets_.size()) {
        udp_sockets_[attempt.upstream_index].pending.erase(attempt.upstream_id);
      }
      attempt.shared_udp = false;
      attempt.fd = -1;
      return;
    }
    if (attempt.fd >= 0) {
      removeEpoll(attempt.fd);
      close(attempt.fd);
      attempt.fd = -1;
    }
  }

  void closeQueryAttempts(Query& query) {
    for (Attempt& attempt : query.attempts) {
      removeTlsAttempt(attempt);
      releaseAttemptSocket(attempt);
      cancelTlsAttempt(attempt);
      markAttemptInactive(attempt);
    }
  }

  void processTimeouts(const Clock::time_point& now) {
    struct ExpiredAttempt {
      int qid = 0;
      size_t attempt_index = 0;
      uint64_t serial = 0;
    };
    vector<ExpiredAttempt> expired;
    for (const auto& entry : queries_) {
      const Query& query = entry.second;
      for (size_t i = 0; i < query.attempts.size(); ++i) {
        const Attempt& attempt = query.attempts[i];
        if (attempt.state != Attempt::State::None && attempt.state != Attempt::State::Failed &&
            now >= attempt.deadline) {
          expired.push_back({entry.first, i, attempt.serial});
        }
      }
    }
    for (const ExpiredAttempt& item : expired) {
      auto it = queries_.find(item.qid);
      if (it == queries_.end()) continue;
      if (item.attempt_index >= it->second.attempts.size()) continue;
      const Attempt& attempt = it->second.attempts[item.attempt_index];
      if (attempt.state == Attempt::State::None || attempt.state == Attempt::State::Failed ||
          attempt.serial != item.serial) {
        continue;
      }
      attemptFailed(item.qid, item.attempt_index, "timeout");
    }

    vector<int> expired_conns;
    for (const auto& entry : tcp_conns_) {
      if (!entry.second.query_pending && now >= entry.second.deadline) {
        expired_conns.push_back(entry.first);
      }
    }
    for (const int fd : expired_conns) destroyTcpConn(fd);
  }

  void attemptFailed(int qid, size_t attempt_index, const string& reason) {
    auto it = queries_.find(qid);
    if (it == queries_.end()) return;
    Query& query = it->second;
    if (attempt_index >= query.attempts.size()) return;
    Attempt& attempt = query.attempts[attempt_index];
    if (attempt.state == Attempt::State::Failed) return;
    removeTlsAttempt(attempt);
    releaseAttemptSocket(attempt);
    cancelTlsAttempt(attempt);
    markAttemptInactive(attempt);
    recordUpstreamFailure(attempt.upstream_index);
    attempt.tcp_send.clear();
    attempt.tcp_read.clear();
    attempt.state = Attempt::State::Failed;
    if (!reason.empty()) query.last_error = reason;
    if (attempt.upstream_index < options_.upstreams.size()) {
      query.last_upstream = options_.upstreams[attempt.upstream_index].display;
    }
    if (query.parallel) {
      for (const Attempt& active : query.attempts) {
        if (active.state != Attempt::State::Failed) return;
      }
      finishServfail(qid);
      return;
    }
    launchNextSequential(qid);
  }

  bool sendAttemptTcp(int qid, size_t attempt_index, string& error) {
    auto it = queries_.find(qid);
    if (it == queries_.end() || attempt_index >= it->second.attempts.size()) {
      error = "attempt vanished";
      return false;
    }
    Query& query = it->second;
    Attempt& attempt = query.attempts[attempt_index];
    while (attempt.tcp_sent < attempt.tcp_send.size()) {
      const ssize_t n = send(attempt.fd, attempt.tcp_send.data() + attempt.tcp_sent,
                             attempt.tcp_send.size() - attempt.tcp_sent, MSG_NOSIGNAL);
      if (n > 0) {
        attempt.tcp_sent += static_cast<size_t>(n);
        continue;
      }
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        return true;
      }
      error = "TCP send failed";
      return false;
    }
    attempt.state = Attempt::State::TcpReading;
    updateAttemptEpoll(qid, attempt_index);
    return true;
  }

  int sharedUdpSocket(size_t upstream_index, const sockaddr_in& target, string& error) {
    if (upstream_index >= udp_sockets_.size()) {
      udp_sockets_.resize(options_.upstreams.size());
    }
    SharedUdpSocket& sock = udp_sockets_[upstream_index];
    if (sock.fd >= 0) return sock.fd;
    const int fd = createSocket(SOCK_DGRAM);
    if (fd < 0) {
      error = "socket failed";
      return -1;
    }
    if (!setNonblocking(fd)) {
      close(fd);
      error = "set_nonblocking failed";
      return -1;
    }
    if (connect(fd, reinterpret_cast<const sockaddr*>(&target), sizeof target) != 0) {
      close(fd);
      error = "UDP connect failed";
      return -1;
    }
    sock.fd = fd;
    sock.target = target;
    PollRef ref;
    ref.kind = PollRef::Kind::UpstreamUdp;
    ref.fd = fd;
    ref.upstream_index = static_cast<int>(upstream_index);
    addEpoll(fd, ref, EPOLLIN);
    return fd;
  }

  uint16_t nextSharedUdpId(size_t upstream_index) {
    auto& pending = udp_sockets_[upstream_index].pending;
    uint16_t id = randomU16();
    for (int tries = 0; tries < 65536 && pending.find(id) != pending.end(); ++tries) ++id;
    return id;
  }

  bool beginAttempt(int qid, size_t attempt_index, string& error) {
    auto it = queries_.find(qid);
    if (it == queries_.end() || attempt_index >= it->second.attempts.size()) {
      error = "attempt vanished";
      return false;
    }
    Query& query = it->second;
    Attempt& attempt = query.attempts[attempt_index];
    if (attempt.upstream_index >= options_.upstreams.size()) {
      error = "invalid upstream index";
      return false;
    }
    const Upstream& selected = options_.upstreams[attempt.upstream_index];
    removeTlsAttempt(attempt);
    attempt.serial = ++next_attempt_serial_;
    attempt.fd = -1;
    attempt.shared_udp = false;
    attempt.tcp_send.clear();
    attempt.tcp_sent = 0;
    attempt.tcp_read.clear();
    attempt.tcp_got_len = false;
    attempt.tcp_expected = 0;
    attempt.state = Attempt::State::None;
    attempt.started = Clock::now();
    markAttemptActive(attempt);

    auto fail = [&](const string& message) {
      if (attempt.fd >= 0 && !attempt.shared_udp) {
        removeEpoll(attempt.fd);
        close(attempt.fd);
      }
      if (attempt.shared_udp && attempt.upstream_index < udp_sockets_.size()) {
        udp_sockets_[attempt.upstream_index].pending.erase(attempt.upstream_id);
      }
      attempt.fd = -1;
      attempt.shared_udp = false;
      markAttemptInactive(attempt);
      attempt.state = Attempt::State::None;
      attempt.tcp_send.clear();
      attempt.tcp_read.clear();
      error = message;
      return false;
    };

    if (selected.kind == Upstream::Kind::Tls || selected.kind == Upstream::Kind::Https) {
      if (!tls_client_) return fail("TLS worker unavailable");
      if (query.request.size() < 2) return fail("invalid query");
      attempt.upstream_id = selected.kind == Upstream::Kind::Https ? 0 : randomU16();
      vector<uint8_t> request = query.request;
      writeU16(request, 0, attempt.upstream_id);
      attempt.state = Attempt::State::TlsPending;
      // The worker enforces timeout_ms; leave a small margin so the main
      // loop does not discard a job that is just finishing.
      attempt.deadline = Clock::now() + std::chrono::milliseconds(options_.timeout_ms * 2 + 1000);
      noteTimeoutDeadline(attempt.deadline);
      attempt.tls_cancel = std::make_shared<std::atomic<bool>>(false);
      tls_attempts_[attempt.serial] = {qid, attempt_index};
      tls_client_->submit(qid, attempt.serial, attempt.upstream_index, std::move(request),
                          attempt.tls_cancel);
      return true;
    }

    const sockaddr_in upstream = selected.address;
    const bool tcp = attempt.tcp || selected.kind == Upstream::Kind::Tcp;
    attempt.tcp = tcp;

    if (!tcp && selected.kind == Upstream::Kind::Udp) {
      string sock_error;
      const int fd = sharedUdpSocket(attempt.upstream_index, upstream, sock_error);
      if (fd < 0) return fail(sock_error);
      const uint16_t id = nextSharedUdpId(attempt.upstream_index);
      vector<uint8_t> outgoing = query.request;
      if (outgoing.size() < 2) return fail("invalid query");
      writeU16(outgoing, 0, id);
      const ssize_t sent = send(fd, outgoing.data(), outgoing.size(), MSG_NOSIGNAL);
      if (sent != static_cast<ssize_t>(outgoing.size())) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
          return fail("UDP send busy");
        }
        return fail("UDP send failed");
      }
      attempt.upstream_id = id;
      attempt.fd = fd;
      attempt.shared_udp = true;
      attempt.state = Attempt::State::Udp;
      attempt.deadline = Clock::now() + std::chrono::milliseconds(options_.timeout_ms);
      noteTimeoutDeadline(attempt.deadline);
      udp_sockets_[attempt.upstream_index].pending[id] = {qid, attempt_index};
      return true;
    }

    if (!tcp) return fail("unsupported upstream");

    const int fd = createSocket(SOCK_STREAM);
    if (fd < 0) return fail("socket failed");
    attempt.fd = fd;
    attempt.upstream_id = randomU16();

    if (query.request.size() < 2 || query.request.size() > 65535) {
      return fail("invalid TCP query size");
    }
    attempt.tcp_send.resize(2 + query.request.size());
    writeU16(attempt.tcp_send, 0, static_cast<uint16_t>(query.request.size()));
    std::memcpy(attempt.tcp_send.data() + 2, query.request.data(), query.request.size());
    writeU16(attempt.tcp_send, 2, attempt.upstream_id);
    if (!setNonblocking(fd)) return fail("set_nonblocking failed");

    const int rc = connect(fd, reinterpret_cast<const sockaddr*>(&upstream), sizeof upstream);
    if (rc == 0) {
      attempt.state = Attempt::State::TcpSending;
      attempt.deadline = Clock::now() + std::chrono::milliseconds(options_.timeout_ms);
      noteTimeoutDeadline(attempt.deadline);
      updateAttemptEpoll(qid, attempt_index);
      string send_error;
      if (!sendAttemptTcp(qid, attempt_index, send_error)) {
        return fail(send_error);
      }
      return true;
    }
    if (errno == EINPROGRESS) {
      attempt.state = Attempt::State::TcpConnecting;
      attempt.deadline = Clock::now() + std::chrono::milliseconds(options_.timeout_ms);
      noteTimeoutDeadline(attempt.deadline);
      updateAttemptEpoll(qid, attempt_index);
      return true;
    }
    return fail("TCP connect failed");
  }

  void launchNextSequential(int qid) {
    while (true) {
      auto it = queries_.find(qid);
      if (it == queries_.end()) return;
      Query& query = it->second;
      const size_t upstream_count = options_.upstreams.size();
      if (query.next_upstream_count >= upstream_count) {
        finishServfail(qid);
        return;
      }
      size_t index = 0;
      if (query.upstream_order.size() == upstream_count) {
        index = query.upstream_order[query.next_upstream_count];
      } else {
        index = (query.start_upstream + query.next_upstream_count) % upstream_count;
      }
      ++query.next_upstream_count;
      const size_t attempt_index = query.attempts.size();
      Attempt attempt;
      attempt.upstream_index = index;
      query.attempts.push_back(std::move(attempt));

      string error;
      if (beginAttempt(qid, attempt_index, error)) return;

      auto current = queries_.find(qid);
      if (current == queries_.end()) return;
      Query& current_query = current->second;
      if (attempt_index < current_query.attempts.size()) {
        current_query.attempts[attempt_index].state = Attempt::State::Failed;
      }
      recordUpstreamFailure(index);
      if (!error.empty()) current_query.last_error = error;
      current_query.last_upstream = options_.upstreams[index].display;
    }
  }

  void startParallelAttempts(int qid) {
    auto it = queries_.find(qid);
    if (it == queries_.end()) return;
    Query& query = it->second;
    const size_t upstream_count = options_.upstreams.size();
    query.attempts.reserve(upstream_count);
    for (size_t i = 0; i < upstream_count; ++i) {
      Attempt attempt;
      attempt.upstream_index = (query.start_upstream + i) % upstream_count;
      query.attempts.push_back(std::move(attempt));
    }
    for (size_t i = 0; i < upstream_count; ++i) {
      string error;
      if (beginAttempt(qid, i, error)) continue;
      auto current = queries_.find(qid);
      if (current == queries_.end()) return;
      Query& current_query = current->second;
      current_query.attempts[i].state = Attempt::State::Failed;
      recordUpstreamFailure(current_query.attempts[i].upstream_index);
      if (!error.empty()) current_query.last_error = error;
      current_query.last_upstream =
          options_.upstreams[current_query.attempts[i].upstream_index].display;
    }
    auto current = queries_.find(qid);
    if (current == queries_.end()) return;
    for (const Attempt& attempt : current->second.attempts) {
      if (attempt.state != Attempt::State::Failed) return;
    }
    finishServfail(qid);
  }

  void startQueryAttempts(int qid) {
    auto it = queries_.find(qid);
    if (it == queries_.end()) return;
    if (it->second.parallel) {
      startParallelAttempts(qid);
    } else {
      launchNextSequential(qid);
    }
  }

  void handleTlsCompletions() {
    if (!tls_client_) return;
    vector<TlsUpstreamClient::Completion> completions;
    tls_client_->drainCompletions(completions);
    for (auto& completion : completions) {
      const auto found = tls_attempts_.find(completion.token);
      if (found == tls_attempts_.end()) continue;
      const int matched_qid = found->second.first;
      const size_t matched_index = found->second.second;
      tls_attempts_.erase(found);
      auto query_it = queries_.find(matched_qid);
      if (query_it == queries_.end() ||
          matched_index >= query_it->second.attempts.size()) {
        continue;
      }
      const Attempt& attempt = query_it->second.attempts[matched_index];
      if (attempt.state != Attempt::State::TlsPending || attempt.serial != completion.token) {
        continue;
      }
      if (!completion.error.empty()) {
        if (options_.verbose) {
          coreLog("TLS upstream failed: %s", completion.error.c_str());
        }
        attemptFailed(matched_qid, matched_index, completion.error);
        continue;
      }
      handleUpstreamResponse(matched_qid, matched_index, std::move(completion.response));
    }
  }

  void handleSharedUdp(size_t upstream_index) {
    if (upstream_index >= udp_sockets_.size()) return;
    SharedUdpSocket& sock = udp_sockets_[upstream_index];
    if (sock.fd < 0) return;
    while (true) {
      const ssize_t n = recv(sock.fd, io_buf_.data(), io_buf_.size(), 0);
      if (n < 0) {
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        if (options_.verbose) {
          coreLog("shared UDP upstream recv failed: %s", std::strerror(errno));
        }
        break;
      }
      if (n < 2) continue;
      const uint16_t id = readU16(io_buf_.data());
      const auto it = sock.pending.find(id);
      if (it == sock.pending.end()) continue;
      const int qid = it->second.first;
      const size_t attempt_index = it->second.second;
      auto query_it = queries_.find(qid);
      if (query_it == queries_.end() ||
          attempt_index >= query_it->second.attempts.size()) {
        sock.pending.erase(it);
        continue;
      }
      const Attempt& attempt = query_it->second.attempts[attempt_index];
      if (attempt.state != Attempt::State::Udp || !attempt.shared_udp ||
          attempt.upstream_id != id) {
        sock.pending.erase(it);
        continue;
      }
      vector<uint8_t> response(io_buf_.begin(), io_buf_.begin() + n);
      handleUpstreamResponse(qid, attempt_index, std::move(response));
    }
  }

  void handleUpstreamFdEvent(int qid, size_t attempt_index, int fd, short revents) {
    auto it = queries_.find(qid);
    if (it == queries_.end()) return;
    if (attempt_index >= it->second.attempts.size()) return;
    if (it->second.attempts[attempt_index].fd != fd) return;
    const Attempt::State state = it->second.attempts[attempt_index].state;

    if (state == Attempt::State::Udp) {
      if (revents & (POLLERR | POLLNVAL)) {
        attemptFailed(qid, attempt_index, "UDP socket error");
        return;
      }
      if (revents & POLLIN) {
        const ssize_t n = recv(fd, io_buf_.data(), io_buf_.size(), 0);
        if (n < 0) {
          if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return;
          attemptFailed(qid, attempt_index, "UDP receive failed");
          return;
        }
        if (n == 0) {
          attemptFailed(qid, attempt_index, "empty UDP response");
          return;
        }
        vector<uint8_t> response(io_buf_.begin(), io_buf_.begin() + n);
        handleUpstreamResponse(qid, attempt_index, std::move(response));
        return;
      }
      if (revents & POLLHUP) attemptFailed(qid, attempt_index, "UDP socket closed");
      return;
    }

    if (state == Attempt::State::TcpConnecting) {
      if (!(revents & (POLLOUT | POLLERR | POLLHUP | POLLNVAL))) return;
      int error = 0;
      socklen_t error_len = sizeof error;
      if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &error_len) != 0 || error != 0) {
        attemptFailed(qid, attempt_index, "TCP connect failed");
        return;
      }
      auto current = queries_.find(qid);
      if (current == queries_.end() || attempt_index >= current->second.attempts.size() ||
          current->second.attempts[attempt_index].fd != fd) {
        return;
      }
      current->second.attempts[attempt_index].state = Attempt::State::TcpSending;
      updateAttemptEpoll(qid, attempt_index);
      string send_error;
      if (!sendAttemptTcp(qid, attempt_index, send_error)) {
        attemptFailed(qid, attempt_index, send_error);
      }
      return;
    }

    if (state == Attempt::State::TcpSending) {
      if (revents & (POLLERR | POLLHUP | POLLNVAL)) {
        attemptFailed(qid, attempt_index, "TCP send error");
        return;
      }
      if (revents & POLLOUT) {
        string send_error;
        if (!sendAttemptTcp(qid, attempt_index, send_error)) {
          attemptFailed(qid, attempt_index, send_error);
        }
      }
      return;
    }

    if (state == Attempt::State::TcpReading) {
      if (revents & (POLLERR | POLLNVAL)) {
        attemptFailed(qid, attempt_index, "TCP socket error");
        return;
      }
      if (!(revents & (POLLIN | POLLHUP))) return;

      const ssize_t n = recv(fd, io_buf_.data(), io_buf_.size(), 0);
      if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return;
        attemptFailed(qid, attempt_index, "TCP receive failed");
        return;
      }
      if (n == 0) {
        attemptFailed(qid, attempt_index, "TCP connection closed");
        return;
      }

      auto current = queries_.find(qid);
      if (current == queries_.end() || attempt_index >= current->second.attempts.size() ||
          current->second.attempts[attempt_index].fd != fd) {
        return;
      }
      Attempt& attempt = current->second.attempts[attempt_index];
      attempt.tcp_read.insert(attempt.tcp_read.end(), io_buf_.begin(), io_buf_.begin() + n);
      if (!attempt.tcp_got_len && attempt.tcp_read.size() >= 2) {
        const uint16_t length = readU16(attempt.tcp_read.data());
        if (length == 0) {
          attemptFailed(qid, attempt_index, "empty TCP response");
          return;
        }
        attempt.tcp_got_len = true;
        attempt.tcp_expected = length;
      }
      if (attempt.tcp_got_len && attempt.tcp_read.size() >= 2 + attempt.tcp_expected) {
        vector<uint8_t> response(attempt.tcp_read.begin() + 2,
                                 attempt.tcp_read.begin() + 2 + attempt.tcp_expected);
        handleUpstreamResponse(qid, attempt_index, std::move(response));
      }
    }
  }

  void handleUpstreamResponse(int qid, size_t attempt_index, vector<uint8_t> response) {
    auto it = queries_.find(qid);
    if (it == queries_.end()) return;
    if (attempt_index >= it->second.attempts.size()) return;
    Query& query = it->second;
    Attempt& attempt = query.attempts[attempt_index];
    if (attempt.state == Attempt::State::Failed) return;

    bool truncated = false;
    if (!responseMatches(response, attempt.upstream_id, query.parsed, truncated)) {
      attemptFailed(qid, attempt_index, "invalid upstream response");
      return;
    }
    const Upstream& selected = options_.upstreams[attempt.upstream_index];
    if (truncated && !attempt.tcp && selected.kind == Upstream::Kind::Udp) {
      releaseAttemptSocket(attempt);
      attempt.tcp = true;
      attempt.state = Attempt::State::None;
      attempt.tcp_send.clear();
      attempt.tcp_sent = 0;
      attempt.tcp_read.clear();
      attempt.tcp_got_len = false;
      attempt.tcp_expected = 0;
      string error;
      if (!beginAttempt(qid, attempt_index, error)) {
        attemptFailed(qid, attempt_index, error);
      }
      return;
    }

    const uint16_t rcode = readU16(response.data() + 2) & 0x000F;
    if (rcode == 2) {
      attemptFailed(qid, attempt_index, "SERVFAIL");
      return;
    }

    query.last_upstream = selected.display;
    {
      const auto attempt_ms =
          std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - attempt.started)
              .count();
      recordUpstreamSuccess(attempt.upstream_index, static_cast<double>(attempt_ms));
    }
    if (options_.cache_entries > 0 && !truncated &&
        query.cache_key.size() <= MAX_CACHE_KEY_BYTES &&
        response.size() <= MAX_CACHE_RESPONSE_BYTES) {
      vector<TtlField> fields;
      uint32_t cache_ttl = 0;
      if (collectCacheInfo(response, fields, cache_ttl) && cache_ttl > 0) {
        cache_.put(query.cache_key, response, std::move(fields), cache_ttl);
      }
    }
    if (!query.background) {
      const auto elapsed =
          std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - query.started)
              .count();
      QueryLogFields log;
      log.status = "allowed";
      log.action = query.allow_rule.empty() ? "UPSTREAM" : "ALLOW";
      log.rule = query.allow_rule;
      log.rule_source = query.allow_rule_source;
      log.rule_important = query.allow_rule_important;
      log.upstream = query.last_upstream;
      log.duration_ms = elapsed;
      log.detail = to_string(elapsed) + "ms";
      if (!query.last_upstream.empty()) {
        log.detail = query.last_upstream + " " + log.detail;
      }
      recordQuery(query.client_addr, query.parsed, QueryResult::Forwarded, log);
    }
    finishQueryWithResponse(qid, std::move(response));
  }

  void finishServfail(int qid) {
    auto it = queries_.find(qid);
    if (it == queries_.end()) return;
    if (it->second.background) {
      const string key = it->second.cache_key;
      eraseInflight(qid, key);
      closeQueryAttempts(it->second);
      queries_.erase(it);
      refreshing_keys_.erase(key);
      return;
    }
    const ParsedQuery parsed = it->second.parsed;
    const vector<uint8_t> request = it->second.request;
    const string upstream = it->second.last_upstream;
    const string error = it->second.last_error.empty() ? "upstream error" : it->second.last_error;
    const Clock::time_point now = Clock::now();
    const auto elapsed =
        std::chrono::duration_cast<std::chrono::milliseconds>(now - it->second.started).count();
    if (now >= next_failure_log_) {
      next_failure_log_ = now + std::chrono::seconds(5);
      coreLog("query failed: %s (upstream %s): %s", parsed.qname.data(),
              upstream.empty() ? "unknown" : upstream.c_str(), error.c_str());
    }
    string detail = "SERVFAIL " + to_string(elapsed) + "ms";
    if (!upstream.empty()) detail += " " + upstream + ":";
    detail += " " + error;
    QueryLogFields log;
    log.status = "failed";
    log.action = "FAILED";
    log.detail = detail;
    log.upstream = upstream;
    log.duration_ms = elapsed;
    recordQuery(it->second.client_addr, parsed, QueryResult::Failed, log);
    finishQueryWithResponse(qid, buildServfail(request, parsed));
  }

  void finishQueryWithResponse(int qid, vector<uint8_t> response) {
    auto it = queries_.find(qid);
    if (it == queries_.end()) return;
    Query query = std::move(it->second);
    queries_.erase(it);
    closeQueryAttempts(query);
    if (query.background) {
      eraseInflight(qid, query.cache_key);
      refreshing_keys_.erase(query.cache_key);
      return;
    }
    eraseInflight(qid, query.cache_key);
    for (const QueryWaiter& waiter : query.waiters) {
      replyClient(waiter.from_tcp, waiter.client_tcp_fd, waiter.client_addr, waiter.parsed,
                  response);
    }
    replyClient(query.from_tcp, query.client_tcp_fd, query.client_addr, query.parsed,
                std::move(response));
  }

  void replyClient(bool from_tcp, int tcp_fd, const ClientAddress& address,
                   const ParsedQuery& parsed, vector<uint8_t> response) {
    if (response.size() < 12) return;
    writeU16(response, 0, parsed.id);

    if (from_tcp) {
      auto it = tcp_conns_.find(tcp_fd);
      if (it == tcp_conns_.end() || response.size() > 65535) return;
      TcpConn& conn = it->second;
      conn.query_pending = false;
      conn.out.clear();
      conn.out.resize(2);
      writeU16(conn.out, 0, static_cast<uint16_t>(response.size()));
      conn.out.insert(conn.out.end(), response.begin(), response.end());
      setTcpDeadline(conn);
      syncTcpConnEpoll(tcp_fd);
      return;
    }

    if (response.size() > parsed.udp_size) {
      vector<uint8_t> truncated = truncateForUdp(response, parsed);
      if (!truncated.empty()) response = std::move(truncated);
    }
    if (response.size() > 65535) return;
    const int fd = address.storage.ss_family == AF_INET6 ? udp6_fd_ : udp_fd_;
    const ssize_t sent =
        sendto(fd, response.data(), response.size(), 0,
               reinterpret_cast<const sockaddr*>(&address.storage), address.length);
    if (sent < 0 && options_.verbose) {
      coreLog("sendto client failed: %s", std::strerror(errno));
    }
  }

  void processRequest(vector<uint8_t> request, bool from_tcp, int tcp_fd,
                      const ClientAddress& client_addr) {
    if (request.size() < 12) {
      if (from_tcp) destroyTcpConn(tcp_fd);
      return;
    }

    const uint16_t query_flags = readU16(request.data() + 2);
    if ((query_flags & 0x8000) != 0) {
      if (from_tcp) destroyTcpConn(tcp_fd);
      return;
    }

    ParsedQuery parsed;
    parsed.id = readU16(request.data());
    const uint16_t opcode = static_cast<uint16_t>((query_flags >> 11) & 0x0F);
    if (opcode != 0) {
      if (options_.verbose) {
        coreLog("reject unsupported opcode from client");
      }
      replyClient(from_tcp, tcp_fd, client_addr, parsed, buildHeaderError(request, 4));
      return;
    }

    if (!parseQuery(request, parsed)) {
      replyClient(from_tcp, tcp_fd, client_addr, parsed, buildHeaderError(request, 1));
      return;
    }

    if (parsed.qtype == TYPE_ANY) {
      if (options_.verbose) {
        coreLog("refuse ANY %s", parsed.qname.data());
      }
      QueryLogFields log;
      log.status = "refused";
      log.action = "REFUSED";
      log.detail = "ANY";
      recordQuery(client_addr, parsed, QueryResult::Refused, log);
      replyClient(from_tcp, tcp_fd, client_addr, parsed, buildRefused(request, parsed));
      return;
    }

    RuleMatchInfo match;
    const bool rule_matched = rules_.match(parsed.qnameView(), match);
    if (rule_matched && match.blocked) {
      if (options_.verbose) {
        coreLog("block %s type %u", parsed.qname.data(), static_cast<unsigned>(parsed.qtype));
      }
      QueryLogFields log;
      log.status = "blocked";
      log.action = "BLOCK";
      log.rule = match.ruleText();
      log.rule_source = rules_.sourceName(match.source_index);
      log.rule_important = match.important;
      log.detail = match.important ? "RULE IMPORTANT" : "RULE";
      recordQuery(client_addr, parsed, QueryResult::Blocked, log);
      replyClient(from_tcp, tcp_fd, client_addr, parsed,
                  buildBlockedResponse(request, parsed, options_.block_mode == "nxdomain"));
      return;
    }
    const bool explicit_allow = rule_matched && match.allow;
    const string allow_rule = explicit_allow ? match.ruleText() : string();
    const string allow_rule_source = explicit_allow ? rules_.sourceName(match.source_index) : string();
    const bool allow_rule_important = explicit_allow && match.important;

    string cache_key_text;
    cache_key_text.reserve(parsed.qname_len + 64 + parsed.ecs_option.size());
    cache_key_text += std::to_string(parsed.qname_len);
    cache_key_text += ':';
    cache_key_text.append(parsed.qname.data(), parsed.qname_len);
    cache_key_text += '|';
    cache_key_text += std::to_string(parsed.qtype);
    cache_key_text += '|';
    cache_key_text += std::to_string(parsed.qclass);
    cache_key_text += (parsed.flags & 0x0100) != 0 ? "|rd" : "|nord";
    cache_key_text += (parsed.flags & 0x0020) != 0 ? "|ad" : "|noad";
    cache_key_text += (parsed.flags & 0x0010) != 0 ? "|cd" : "|nocd";
    cache_key_text += parsed.edns ? "|edns" : "|noedns";
    cache_key_text += parsed.edns_do ? "|do" : "|nod";
    if (parsed.edns_ecs) {
      cache_key_text += "|ecs=";
      cache_key_text += parsed.ecs_option;
    }
    const string_view key_view(cache_key_text);
    const bool cache_key_ok = cache_key_text.size() <= MAX_CACHE_KEY_BYTES;
    if (options_.cache_entries > 0 && cache_key_ok) {
      vector<uint8_t> cached;
      bool stale = false;
      if (cache_.get(key_view, cached, options_.cache_optimistic, stale)) {
        if (options_.verbose) {
          coreLog("%s %s type %u", stale ? "stale cache hit" : "cache hit", parsed.qname.data(),
                  static_cast<unsigned>(parsed.qtype));
        }
        QueryLogFields log;
        log.status = "allowed";
        log.action = explicit_allow ? "ALLOW" : "CACHE";
        log.rule = allow_rule;
        log.rule_source = allow_rule_source;
        log.rule_important = allow_rule_important;
        log.duration_ms = 0;
        log.detail = stale ? "STALE" : "HIT";
        recordQuery(client_addr, parsed, QueryResult::Cached, log);
        if (parsed.question_end > 12 && parsed.question_end <= request.size() &&
            parsed.question_end <= cached.size()) {
          size_t response_question_end = 12;
          if (skipName(cached.data(), cached.size(), response_question_end)) {
            response_question_end += 4;
            if (response_question_end == parsed.question_end) {
              std::memcpy(cached.data() + 12, request.data() + 12,
                          parsed.question_end - 12);
            }
          }
        }
        replyClient(from_tcp, tcp_fd, client_addr, parsed, std::move(cached));
        if (stale) startRefreshQuery(string(key_view), parsed, std::move(request));
        return;
      }
    }

    const string coalesce_key(key_view);
    const auto inflight = inflight_queries_.find(coalesce_key);
    if (inflight != inflight_queries_.end()) {
      auto existing = queries_.find(inflight->second);
      if (existing != queries_.end()) {
        if (existing->second.background) {
          if (from_tcp) {
            auto conn = tcp_conns_.find(tcp_fd);
            if (conn == tcp_conns_.end()) return;
            conn->second.query_pending = true;
            setTcpDeadline(conn->second);
          }
          Query& promoted = existing->second;
          promoted.background = false;
          promoted.from_tcp = from_tcp;
          promoted.client_tcp_fd = tcp_fd;
          promoted.client_addr = client_addr;
          promoted.parsed = parsed;
          promoted.allow_rule = allow_rule;
          promoted.allow_rule_source = allow_rule_source;
          promoted.allow_rule_important = allow_rule_important;
          promoted.started = Clock::now();
          refreshing_keys_.erase(coalesce_key);
          return;
        }
        if (from_tcp) {
          auto conn = tcp_conns_.find(tcp_fd);
          if (conn == tcp_conns_.end()) return;
          if (existing->second.waiters.size() >= MAX_QUERY_WAITERS) {
            QueryLogFields log;
            log.status = "failed";
            log.action = "FAILED";
            log.detail = "BUSY";
            recordQuery(client_addr, parsed, QueryResult::Failed, log);
            replyClient(from_tcp, tcp_fd, client_addr, parsed, buildServfail(request, parsed));
            return;
          }
          conn->second.query_pending = true;
          setTcpDeadline(conn->second);
        } else if (existing->second.waiters.size() >= MAX_QUERY_WAITERS) {
          QueryLogFields log;
          log.status = "failed";
          log.action = "FAILED";
          log.detail = "BUSY";
          recordQuery(client_addr, parsed, QueryResult::Failed, log);
          replyClient(from_tcp, tcp_fd, client_addr, parsed, buildServfail(request, parsed));
          return;
        }
        QueryWaiter waiter;
        waiter.from_tcp = from_tcp;
        waiter.client_tcp_fd = tcp_fd;
        waiter.client_addr = client_addr;
        waiter.parsed = parsed;
        existing->second.waiters.push_back(waiter);
        return;
      }
      inflight_queries_.erase(inflight);
    }

    if (queries_.size() >= MAX_QUERIES) {
      QueryLogFields log;
      log.status = "failed";
      log.action = "FAILED";
      log.detail = "BUSY";
      recordQuery(client_addr, parsed, QueryResult::Failed, log);
      replyClient(from_tcp, tcp_fd, client_addr, parsed, buildServfail(request, parsed));
      return;
    }

    const int qid = next_query_id_++;
    Query query;
    query.from_tcp = from_tcp;
    query.client_tcp_fd = tcp_fd;
    query.client_addr = client_addr;
    query.parsed = parsed;
    query.request = std::move(request);
    query.cache_key = coalesce_key;
    query.parallel = options_.upstream_mode == "parallel" && options_.upstreams.size() > 1;
    assignQueryUpstream(query);
    query.allow_rule = allow_rule;
    query.allow_rule_source = allow_rule_source;
    query.allow_rule_important = allow_rule_important;
    query.started = Clock::now();
    queries_.emplace(qid, std::move(query));
    inflight_queries_[coalesce_key] = qid;

    if (from_tcp) {
      auto conn = tcp_conns_.find(tcp_fd);
      if (conn == tcp_conns_.end()) {
        eraseInflight(qid, coalesce_key);
        queries_.erase(qid);
        return;
      }
      conn->second.query_pending = true;
      setTcpDeadline(conn->second);
    }

    startQueryAttempts(qid);
  }

  void startRefreshQuery(const string& key, const ParsedQuery& parsed, vector<uint8_t> request) {
    if (!refreshing_keys_.insert(key).second) return;
    if (queries_.size() >= MAX_QUERIES || options_.upstreams.empty() ||
        inflight_queries_.find(key) != inflight_queries_.end()) {
      refreshing_keys_.erase(key);
      return;
    }
    const int qid = next_query_id_++;
    Query query;
    query.background = true;
    query.parsed = parsed;
    query.request = std::move(request);
    query.cache_key = key;
    query.parallel = options_.upstream_mode == "parallel" && options_.upstreams.size() > 1;
    assignQueryUpstream(query);
    query.started = Clock::now();
    queries_.emplace(qid, std::move(query));
    inflight_queries_[key] = qid;
    startQueryAttempts(qid);
  }

  void handleUdpListener(int fd) {
    while (true) {
      ClientAddress from;
      from.length = sizeof from.storage;
      const ssize_t n = recvfrom(fd, io_buf_.data(), io_buf_.size(), 0,
                                 reinterpret_cast<sockaddr*>(&from.storage), &from.length);
      if (n < 0) {
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        coreLog("recvfrom failed: %s", std::strerror(errno));
        break;
      }
      if (n == 0) continue;
      vector<uint8_t> request(io_buf_.begin(), io_buf_.begin() + n);
      processRequest(std::move(request), false, -1, from);
    }
  }

  void handleTcpAccept(int listen_fd) {
    while (true) {
      ClientAddress from;
      from.length = sizeof from.storage;
      const int fd = accept(listen_fd, reinterpret_cast<sockaddr*>(&from.storage), &from.length);
      if (fd < 0) {
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        coreLog("accept failed: %s", std::strerror(errno));
        break;
      }
      setCloexec(fd);
      if (!setNonblocking(fd) || tcp_conns_.size() >= MAX_TCP_CONNS) {
        close(fd);
        continue;
      }
      TcpConn conn;
      conn.peer = from;
      setTcpDeadline(conn);
      tcp_conns_.emplace(fd, std::move(conn));
      syncTcpConnEpoll(fd);
    }
  }

  void destroyTcpConn(int fd) {
    auto same_fd = [fd](const QueryWaiter& waiter) {
      return waiter.from_tcp && waiter.client_tcp_fd == fd;
    };
    for (auto it = queries_.begin(); it != queries_.end();) {
      Query& query = it->second;
      if (query.from_tcp && query.client_tcp_fd == fd) {
        bool promoted = false;
        for (size_t i = 0; i < query.waiters.size(); ++i) {
          if (same_fd(query.waiters[i])) continue;
          QueryWaiter waiter = query.waiters[i];
          query.waiters.erase(query.waiters.begin() + static_cast<std::ptrdiff_t>(i));
          query.from_tcp = waiter.from_tcp;
          query.client_tcp_fd = waiter.client_tcp_fd;
          query.client_addr = waiter.client_addr;
          query.parsed = waiter.parsed;
          if (query.from_tcp) {
            auto conn = tcp_conns_.find(query.client_tcp_fd);
            if (conn != tcp_conns_.end()) {
              conn->second.query_pending = true;
              setTcpDeadline(conn->second);
              syncTcpConnEpoll(query.client_tcp_fd);
            }
          }
          promoted = true;
          break;
        }
        query.waiters.erase(std::remove_if(query.waiters.begin(), query.waiters.end(), same_fd),
                            query.waiters.end());
        if (!promoted) {
          eraseInflight(it->first, query.cache_key);
          closeQueryAttempts(query);
          it = queries_.erase(it);
          continue;
        }
        ++it;
        continue;
      }
      query.waiters.erase(std::remove_if(query.waiters.begin(), query.waiters.end(), same_fd),
                          query.waiters.end());
      ++it;
    }
    auto it = tcp_conns_.find(fd);
    if (it != tcp_conns_.end()) {
      removeEpoll(fd);
      close(fd);
      tcp_conns_.erase(it);
    }
  }

  void dispatchTcpFrames(int fd) {
    while (true) {
      auto it = tcp_conns_.find(fd);
      if (it == tcp_conns_.end()) return;
      TcpConn& conn = it->second;
      if (conn.query_pending || !conn.out.empty() || conn.in.size() < 2) return;
      const uint16_t length = readU16(conn.in.data());
      if (length == 0) {
        destroyTcpConn(fd);
        return;
      }
      if (conn.in.size() < 2 + length) return;
      vector<uint8_t> request(conn.in.begin() + 2, conn.in.begin() + 2 + length);
      const ClientAddress peer = conn.peer;
      conn.in.erase(conn.in.begin(), conn.in.begin() + 2 + length);
      processRequest(std::move(request), true, fd, peer);
    }
  }

  void flushTcp(int fd) {
    auto it = tcp_conns_.find(fd);
    if (it == tcp_conns_.end()) return;
    TcpConn& conn = it->second;

    while (!conn.out.empty()) {
      const ssize_t n = send(fd, conn.out.data(), conn.out.size(), MSG_NOSIGNAL);
      if (n > 0) {
        conn.out.erase(conn.out.begin(), conn.out.begin() + n);
        continue;
      }
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        return;
      }
      destroyTcpConn(fd);
      return;
    }
    if (conn.query_pending) {
      syncTcpConnEpoll(fd);
      return;
    }
    if (!conn.in.empty()) {
      dispatchTcpFrames(fd);
      syncTcpConnEpoll(fd);
      return;
    }
    destroyTcpConn(fd);
  }

  void handleTcpClientEvent(int fd, short revents) {
    auto it = tcp_conns_.find(fd);
    if (it == tcp_conns_.end()) return;
    if (revents & (POLLERR | POLLNVAL)) {
      destroyTcpConn(fd);
      return;
    }
    if ((revents & POLLHUP) && !(revents & POLLIN)) {
      destroyTcpConn(fd);
      return;
    }

    if (revents & POLLIN) {
      auto conn_it = tcp_conns_.find(fd);
      if (conn_it == tcp_conns_.end()) return;
      if (!conn_it->second.query_pending && conn_it->second.out.empty()) {
        const ssize_t n = recv(fd, io_buf_.data(), io_buf_.size(), 0);
        if (n == 0) {
          destroyTcpConn(fd);
          return;
        }
        if (n < 0) {
          if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            destroyTcpConn(fd);
          }
          return;
        }

        TcpConn& conn = conn_it->second;
        conn.in.insert(conn.in.end(), io_buf_.begin(), io_buf_.begin() + n);
        dispatchTcpFrames(fd);
        syncTcpConnEpoll(fd);
      }
    }

    if (revents & POLLOUT) flushTcp(fd);
  }

  void scheduleInitialFilterUpdate() {
    const Clock::time_point now = Clock::now();
    const time_t now_epoch = std::time(nullptr);
    for (FilterState& state : filter_sources_) {
      state.next_update = Clock::time_point::max();
      if (!tls_client_) continue;
      struct stat st{};
      if (stat(state.path.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
        const long long age =
            static_cast<long long>(now_epoch) - static_cast<long long>(st.st_mtime);
        if (age < state.interval) {
          long long wait = static_cast<long long>(state.interval) - (age > 0 ? age : 0);
          if (wait < 5) wait = 5;
          state.next_update = now + std::chrono::seconds(wait);
          continue;
        }
      }
      state.next_update = now + std::chrono::seconds(2);
    }
  }

  void processFilterUpdates(const Clock::time_point& now) {
    if (!tls_client_) return;
    for (FilterState& state : filter_sources_) {
      if (state.in_flight &&
          now - state.in_flight_at >= std::chrono::seconds(FILTER_FETCH_TIMEOUT_SECONDS)) {
        state.in_flight = false;
        state.in_flight_at = {};
        if (filter_fetches_in_flight_ > 0) --filter_fetches_in_flight_;
        scheduleFilterRetry(state);
      }
      if (state.in_flight || now < state.next_update) continue;
      if (filter_fetches_in_flight_ >= 1) return;
      state.token = next_fetch_token_++;
      state.in_flight = true;
      state.in_flight_at = Clock::now();
      ++filter_fetches_in_flight_;
      if (options_.verbose) {
        coreLog("downloading rules '%s' from %s", state.config.name.c_str(),
                state.config.url.c_str());
      }
      if (!tls_client_->submitFetch(state.token, state.config.url, MAX_RULE_DOWNLOAD)) {
        state.in_flight = false;
        state.in_flight_at = {};
        if (filter_fetches_in_flight_ > 0) --filter_fetches_in_flight_;
        scheduleFilterRetry(state);
      }
    }
  }

  void scheduleFilterRetry(FilterState& state) {
    int retry = std::min(state.interval, FILTER_RETRY_SECONDS);
    if (retry < 30) retry = 30;
    state.next_update = Clock::now() + std::chrono::seconds(retry);
  }

  void handleFilterFetches() {
    if (!tls_client_) return;
    vector<TlsUpstreamClient::FetchCompletion> fetches;
    tls_client_->drainFetches(fetches);
    bool reload_needed = false;
    for (auto& fetch : fetches) {
      FilterState* state = nullptr;
      for (FilterState& candidate : filter_sources_) {
        if (candidate.in_flight && candidate.token == fetch.token) {
          state = &candidate;
          break;
        }
      }
      if (state == nullptr) continue;
      state->in_flight = false;
      if (filter_fetches_in_flight_ > 0) --filter_fetches_in_flight_;
      if (!fetch.error.empty()) {
        coreLog("rule update failed for %s: %s", state->config.url.c_str(), fetch.error.c_str());
        scheduleFilterRetry(*state);
        continue;
      }
      if (mkdir(options_.filters_dir.c_str(), 0755) != 0 && errno != EEXIST) {
        coreLog("cannot create filter directory %s: %s", options_.filters_dir.c_str(),
                std::strerror(errno));
        scheduleFilterRetry(*state);
        continue;
      }
      const string temp = state->path + ".tmp";
      bool ok = true;
      FILE* file = std::fopen(temp.c_str(), "wb");
      if (file == nullptr) {
        ok = false;
      } else {
        if (std::fwrite(fetch.body.data(), 1, fetch.body.size(), file) != fetch.body.size()) {
          ok = false;
        }
        if (ok && std::fflush(file) != 0) ok = false;
        if (ok && fdatasync(fileno(file)) != 0) ok = false;
        fchmod(fileno(file), 0644);
        if (std::fclose(file) != 0) ok = false;
      }
      if (!ok || std::rename(temp.c_str(), state->path.c_str()) != 0) {
        const int saved_errno = errno;
        std::remove(temp.c_str());
        coreLog("cannot write rule file %s: %s", state->path.c_str(), std::strerror(saved_errno));
        scheduleFilterRetry(*state);
        continue;
      }
      coreLog("updated rules '%s' from %s (%zu bytes)", state->config.name.c_str(),
              state->config.url.c_str(), fetch.body.size());
      state->next_update = Clock::now() + std::chrono::seconds(state->interval);
      reload_needed = true;
    }
    if (reload_needed) requestRuleReload(false);
  }

  void pollOnce() {
    const Clock::time_point now = Clock::now();
    Clock::time_point next = now + std::chrono::seconds(60);
    if (next_rule_check_ < next) next = next_rule_check_;
    if (filterUpdatesEnabled()) {
      for (const FilterState& state : filter_sources_) {
        if (!state.in_flight && state.next_update < next) next = state.next_update;
      }
    }
    if (stats_dirty_ && !options_.stats_path.empty() && stats_flush_at_ < next) {
      next = stats_flush_at_;
    }
    if (query_log_ != nullptr && query_log_pending_bytes_ > 0 &&
        query_log_flush_at_ < next) {
      next = query_log_flush_at_;
    }
    if (rule_loading_.load()) {
      const Clock::time_point soon = now + std::chrono::milliseconds(100);
      if (soon < next) next = soon;
    }
    if (next_timeout_check_ < next) next = next_timeout_check_;
    int timeout_ms =
        static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(next - now).count());
    if (timeout_ms < 0) timeout_ms = 0;
    if (timeout_ms > 60000) timeout_ms = 60000;

    const size_t max_events = std::max<size_t>(64, epoll_refs_.size());
    if (epoll_events_.size() < max_events) epoll_events_.resize(max_events);
    const int rc = epoll_wait(epoll_fd_, epoll_events_.data(),
                              static_cast<int>(epoll_events_.size()), timeout_ms);
    if (rc < 0) {
      if (errno == EINTR) return;
      coreLog("epoll_wait failed: %s", std::strerror(errno));
      g_stop = 1;
      return;
    }
    if (rc == 0) return;

    for (int i = 0; i < rc; ++i) {
      const uint64_t event_data = epoll_events_[i].data.u64;
      const int fd = static_cast<int>(static_cast<uint32_t>(event_data & 0xFFFFFFFFu));
      const uint32_t generation = static_cast<uint32_t>(event_data >> 32);
      const uint32_t ev = epoll_events_[i].events;
      const auto ref_it = epoll_refs_.find(fd);
      if (ref_it == epoll_refs_.end() || ref_it->second.generation != generation) continue;
      const PollRef ref = ref_it->second.ref;
      short revents = 0;
      if (ev & EPOLLIN) revents |= POLLIN;
      if (ev & EPOLLOUT) revents |= POLLOUT;
      if (ev & EPOLLERR) revents |= POLLERR;
      if (ev & EPOLLHUP) revents |= POLLHUP;
      if (revents == 0) continue;
      switch (ref.kind) {
        case PollRef::Kind::ListenUdp:
          if (revents & POLLIN) handleUdpListener(ref.fd);
          break;
        case PollRef::Kind::ListenTcp:
          if (revents & POLLIN) handleTcpAccept(ref.fd);
          break;
        case PollRef::Kind::ClientTcp:
          handleTcpClientEvent(ref.fd, revents);
          break;
        case PollRef::Kind::QueryFd:
          handleUpstreamFdEvent(ref.query_id, static_cast<size_t>(ref.attempt_index), ref.fd,
                                revents);
          break;
        case PollRef::Kind::UpstreamUdp:
          if (revents & (POLLIN | POLLERR | POLLHUP)) {
            handleSharedUdp(static_cast<size_t>(ref.upstream_index));
          }
          break;
        case PollRef::Kind::TlsWake:
          if (revents & POLLIN) {
            handleTlsCompletions();
            handleFilterFetches();
          }
          break;
      }
      if (g_stop) break;
    }
  }

  Options options_;
  Cache cache_;
  RuleSet rules_;
  int udp_fd_ = -1;
  int tcp_fd_ = -1;
  int udp6_fd_ = -1;
  int tcp6_fd_ = -1;
  int urandom_fd_ = -1;
  vector<uint8_t> random_buf_;
  size_t random_buf_pos_ = 0;
  uint32_t rng_state_ = 0;
  int next_query_id_ = 1;
  size_t round_robin_ = 0;
  vector<UpstreamHealth> upstream_health_;
  vector<SharedUdpSocket> udp_sockets_;
  uint64_t next_attempt_serial_ = 0;
  std::unordered_set<string> refreshing_keys_;
  vector<uint8_t> io_buf_;
  std::unordered_map<int, Query> queries_;
  std::unordered_map<uint64_t, std::pair<int, size_t>> tls_attempts_;
  std::unordered_map<string, int> inflight_queries_;
  std::unordered_map<int, TcpConn> tcp_conns_;
  vector<RuleFileStamp> rules_stamps_;
  Clock::time_point next_rule_check_{};
  Clock::time_point next_tls_prune_{};
  Clock::time_point next_timeout_check_{};
  FILE* query_log_ = nullptr;
  size_t query_log_bytes_ = 0;
  size_t query_log_pending_bytes_ = 0;
  time_t query_log_timestamp_epoch_ = 0;
  string query_log_timestamp_;
  Clock::time_point query_log_flush_at_{};
  time_t started_epoch_ = 0;
  uint64_t stat_total_ = 0;
  uint64_t stat_blocked_ = 0;
  uint64_t stat_refused_ = 0;
  uint64_t stat_cached_ = 0;
  uint64_t stat_forwarded_ = 0;
  uint64_t stat_failed_ = 0;
  bool stats_dirty_ = false;
  bool stats_write_failed_ = false;
  Clock::time_point stats_flush_at_{};
  std::unique_ptr<TlsUpstreamClient> tls_client_;
  Clock::time_point next_failure_log_{};
  vector<FilterState> filter_sources_;
  int filter_fetches_in_flight_ = 0;
  uint64_t next_fetch_token_ = 1;
  std::atomic<bool> rule_loading_{false};
  std::atomic<bool> rule_pending_{false};
  std::atomic<bool> rule_pending_force_{false};
  std::mutex rule_result_mu_;
  RuleLoadResult rule_result_;
  std::thread rule_thread_;
};

} // namespace

int runServer(const Options& options) {
  installSignalHandlers();
  Server server(options);
  return server.run();
}

} // namespace agh

int main(int argc, char** argv) {
  agh::Options options;
  bool exit_ok = false;
  if (!agh::parseArgs(argc, argv, options, exit_ok)) return 1;
  if (exit_ok) return 0;
  return agh::runServer(options);
}
