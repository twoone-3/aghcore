#include "upstream_tls.h"
#include "constants.h"
#include "core_util.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>

#include <nghttp2/nghttp2.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <ranges>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

using std::atomic;
using std::lock_guard;
using std::make_unique;
using std::move;
using std::mutex;
using std::string;
using std::to_string;
using std::unique_ptr;
using std::vector;

namespace agh {
namespace {

using Clock = std::chrono::steady_clock;

constexpr int TLS_WORKERS = 16;
constexpr size_t MAX_POOL_PER_UPSTREAM = 16;
constexpr int POOL_IDLE_SECONDS = 30;
constexpr size_t MAX_PENDING_JOBS = 512;
constexpr size_t MAX_HTTP_BODY = 131072;

bool validHostname(const string& host) {
  if (host.empty() || host.size() > 253) return false;
  size_t label_len = 0;
  for (const unsigned char c : host) {
    if (c == '.') {
      if (label_len == 0) return false;
      label_len = 0;
      continue;
    }
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' ||
          c == '_')) {
      return false;
    }
    if (++label_len > 63) return false;
  }
  return label_len > 0;
}

bool parseAuthority(const string& authority, uint16_t default_port, string& host, uint16_t& port,
                    bool& ip_literal, sockaddr_in& address, string& error) {
  if (authority.empty()) {
    error = "empty host";
    return false;
  }
  if (authority.contains('/') || authority.contains('@')) {
    error = "invalid authority";
    return false;
  }

  host = authority;
  port = default_port;
  const size_t colon = authority.rfind(':');
  if (colon != string::npos) {
    if (authority.find(':') != colon) {
      error = "IPv6 literals are not supported";
      return false;
    }
    host = authority.substr(0, colon);
    if (!parsePortText(authority.substr(colon + 1), port)) {
      error = "invalid port";
      return false;
    }
  }
  if (host.empty()) {
    error = "empty host";
    return false;
  }

  std::memset(&address, 0, sizeof address);
  address.sin_family = AF_INET;
  address.sin_port = htons(port);
  ip_literal = inet_pton(AF_INET, host.c_str(), &address.sin_addr) == 1;
  if (!ip_literal && !validHostname(host)) {
    error = "invalid hostname";
    return false;
  }
  return true;
}

bool parsePlainEndpoint(const string& spec, uint16_t default_port, sockaddr_in& address,
                        string& error) {
  string host;
  uint16_t port = default_port;
  const size_t colon = spec.rfind(':');
  if (colon != string::npos) {
    if (spec.find(':') != colon) {
      error = "IPv6 literals are not supported";
      return false;
    }
    host = spec.substr(0, colon);
    if (!parsePortText(spec.substr(colon + 1), port)) {
      error = "invalid port";
      return false;
    }
  } else {
    host = spec;
  }
  if (host.empty()) {
    error = "empty host";
    return false;
  }
  std::memset(&address, 0, sizeof address);
  address.sin_family = AF_INET;
  address.sin_port = htons(port);
  if (inet_pton(AF_INET, host.c_str(), &address.sin_addr) != 1) {
    error = "expected an IPv4 address";
    return false;
  }
  return true;
}

int remainingMs(Clock::time_point deadline) {
  const auto ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
  if (ms <= 0) return 0;
  if (ms > 60000) return 60000;
  return static_cast<int>(ms);
}

struct CancelToken {
  const atomic<bool>* stopping = nullptr;
  const std::shared_ptr<atomic<bool>>* cancel = nullptr;

  bool requested() const {
    return (stopping != nullptr && stopping->load()) ||
           (cancel != nullptr && *cancel != nullptr && (*cancel)->load());
  }
};

bool waitFd(int fd, short events, Clock::time_point deadline, const CancelToken& cancel) {
  while (true) {
    if (cancel.requested()) return false;
    const int ms = remainingMs(deadline);
    if (ms <= 0) return false;
    const bool cancellable = cancel.stopping != nullptr || cancel.cancel != nullptr;
    const int timeout = cancellable && ms > 200 ? 200 : ms;
    pollfd pfd{};
    pfd.fd = fd;
    pfd.events = events;
    const int rc = poll(&pfd, 1, timeout);
    if (rc < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (rc == 0) continue;
    return true;
  }
}

uint16_t randomId() {
  static atomic<uint32_t> counter{static_cast<uint32_t>(getpid())};
  uint32_t x = counter.fetch_add(0x9E3779B9u);
  x ^= static_cast<uint32_t>(Clock::now().time_since_epoch().count());
  x ^= x >> 16;
  return static_cast<uint16_t>(x & 0xFFFF);
}

struct BioContext {
  int fd = -1;
  Clock::time_point deadline{};
  const atomic<bool>* stopping = nullptr;
  std::shared_ptr<atomic<bool>> cancel;
  string error;
};

int bioRecv(void* ctx, unsigned char* buf, size_t len) {
  BioContext* bio = static_cast<BioContext*>(ctx);
  const CancelToken cancel{bio->stopping, &bio->cancel};
  while (true) {
    if (cancel.requested()) {
      bio->error = "cancelled";
      return MBEDTLS_ERR_NET_RECV_FAILED;
    }
    const ssize_t n = recv(bio->fd, buf, len, 0);
    if (n > 0) return static_cast<int>(n);
    if (n == 0) {
      bio->error = "connection closed by peer";
      return MBEDTLS_ERR_NET_CONN_RESET;
    }
    if (errno == EINTR) continue;
    if (errno != EAGAIN && errno != EWOULDBLOCK) {
      bio->error = string("recv: ") + std::strerror(errno);
      return MBEDTLS_ERR_NET_RECV_FAILED;
    }
    if (!waitFd(bio->fd, POLLIN, bio->deadline, cancel)) {
      bio->error = cancel.requested() ? "cancelled" : "read timeout";
      return MBEDTLS_ERR_NET_RECV_FAILED;
    }
  }
}

int bioSend(void* ctx, const unsigned char* buf, size_t len) {
  BioContext* bio = static_cast<BioContext*>(ctx);
  const CancelToken cancel{bio->stopping, &bio->cancel};
  while (true) {
    if (cancel.requested()) {
      bio->error = "cancelled";
      return MBEDTLS_ERR_NET_SEND_FAILED;
    }
    const ssize_t n = send(bio->fd, buf, len, MSG_NOSIGNAL);
    if (n >= 0) return static_cast<int>(n);
    if (errno == EINTR) continue;
    if (errno != EAGAIN && errno != EWOULDBLOCK) {
      bio->error = string("send: ") + std::strerror(errno);
      return MBEDTLS_ERR_NET_SEND_FAILED;
    }
    if (!waitFd(bio->fd, POLLOUT, bio->deadline, cancel)) {
      bio->error = cancel.requested() ? "cancelled" : "write timeout";
      return MBEDTLS_ERR_NET_SEND_FAILED;
    }
  }
}

string tlsErrorText(int code) {
  switch (code) {
    case MBEDTLS_ERR_NET_RECV_FAILED:
      return "network receive failed";
    case MBEDTLS_ERR_NET_SEND_FAILED:
      return "network send failed";
    case MBEDTLS_ERR_NET_CONN_RESET:
      return "connection reset by peer";
    default:
      break;
  }
  char buffer[256] = {0};
  mbedtls_strerror(code, buffer, sizeof buffer);
  if (buffer[0] == '\0') return "error " + to_string(code);
  return buffer;
}

string verifyErrorText(uint32_t flags) {
  char buffer[512] = {0};
  mbedtls_x509_crt_verify_info(buffer, sizeof buffer, "", flags);
  string text(buffer);
  for (char& c : text) {
    if (c == '\n' || c == '\r' || c == '\t') c = ' ';
  }
  while (!text.empty() && text.back() == ' ') text.pop_back();
  return text.empty() ? ("flags " + to_string(flags)) : text;
}

struct TlsConnection {
  int fd = -1;
  BioContext bio{};
  mbedtls_ssl_context ssl;
  mbedtls_ssl_config conf;
  mbedtls_ctr_drbg_context drbg;
  mbedtls_entropy_context entropy;
  bool ssl_inited = false;
  bool conf_inited = false;
  bool drbg_inited = false;
  bool entropy_inited = false;
  Clock::time_point last_used{};

  nghttp2_session* h2_session = nullptr;
  int32_t h2_stream_id = -1;
  bool h2_stream_done = false;
  bool h2_goaway = false;
  int h2_status = 0;
  vector<uint8_t> h2_body;
  size_t h2_body_offset = 0;
  vector<uint8_t> h2_response;
  string h2_error;
  Clock::time_point h2_deadline{};

  ~TlsConnection() {
    if (h2_session != nullptr) nghttp2_session_del(h2_session);
    if (ssl_inited) mbedtls_ssl_free(&ssl);
    if (conf_inited) mbedtls_ssl_config_free(&conf);
    if (drbg_inited) mbedtls_ctr_drbg_free(&drbg);
    if (entropy_inited) mbedtls_entropy_free(&entropy);
    if (fd >= 0) close(fd);
  }
};

string sslFailure(const TlsConnection& conn, const char* what, int code) {
  if (!conn.bio.error.empty()) {
    return string(what) + ": " + conn.bio.error;
  }
  return string(what) + ": " + tlsErrorText(code);
}

bool readFileLimited(const string& path, string& out) {
  FILE* file = std::fopen(path.c_str(), "rb");
  if (file == nullptr) return false;
  char buffer[4096];
  out.clear();
  while (true) {
    const size_t n = std::fread(buffer, 1, sizeof buffer, file);
    if (n > 0) {
      out.append(buffer, n);
      if (out.size() > 1024 * 1024) {
        std::fclose(file);
        return false;
      }
    }
    if (n < sizeof buffer) {
      const bool eof = std::feof(file) != 0;
      std::fclose(file);
      return eof;
    }
  }
}

bool encodeName(const string& host, vector<uint8_t>& out) {
  if (host.empty() || host.size() > 253) return false;
  size_t start = 0;
  while (start < host.size()) {
    const size_t dot = host.find('.', start);
    const string label = dot == string::npos ? host.substr(start) : host.substr(start, dot - start);
    if (label.empty() || label.size() > 63) return false;
    out.push_back(static_cast<uint8_t>(label.size()));
    out.insert(out.end(), label.begin(), label.end());
    if (dot == string::npos) break;
    start = dot + 1;
  }
  out.push_back(0);
  return true;
}

bool resolveWithBootstrap(const string& host, const vector<sockaddr_in>& bootstrap,
                          Clock::time_point deadline, in_addr& address, string& error,
                          const CancelToken& cancel) {
  if (bootstrap.empty()) {
    error = "no bootstrap DNS server configured";
    return false;
  }
  vector<uint8_t> question;
  if (!encodeName(host, question)) {
    error = "invalid hostname";
    return false;
  }
  for (size_t server_index = 0; server_index < bootstrap.size(); ++server_index) {
    if (cancel.requested()) break;
    const sockaddr_in& server = bootstrap[server_index];
    const Clock::time_point now = Clock::now();
    if (now >= deadline) break;
    const auto remaining = deadline - now;
    const size_t servers_left = bootstrap.size() - server_index;
    Clock::time_point server_deadline = now + remaining / static_cast<long long>(servers_left);
    if (server_deadline <= now) server_deadline = deadline;
    const uint16_t id = randomId();
    vector<uint8_t> query(12, 0);
    writeU16(query, 0, id);
    writeU16(query, 2, 0x0100); // RD
    writeU16(query, 4, 1);      // QDCOUNT
    query.insert(query.end(), question.begin(), question.end());
    query.push_back(0);
    query.push_back(1); // A
    query.push_back(0);
    query.push_back(1); // IN

    const int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) continue;
    setCloexec(fd);
    if (!setNonblocking(fd)) {
      close(fd);
      continue;
    }
    if (connect(fd, reinterpret_cast<const sockaddr*>(&server), sizeof server) != 0) {
      close(fd);
      continue;
    }
    const ssize_t sent = send(fd, query.data(), query.size(), MSG_NOSIGNAL);
    if (sent != static_cast<ssize_t>(query.size())) {
      close(fd);
      continue;
    }

    bool resolved = false;
    while (!resolved && remainingMs(server_deadline) > 0) {
      if (cancel.requested()) break;
      if (!waitFd(fd, POLLIN, server_deadline, cancel)) break;
      uint8_t buffer[2048];
      const ssize_t n = recv(fd, buffer, sizeof buffer, 0);
      if (n < 0) {
        if (errno == EINTR) continue;
        break;
      }
      if (n < 12) continue;
      if (readU16(buffer) != id || (readU16(buffer + 2) & 0x8000) == 0) continue;
      if ((readU16(buffer + 2) & 0x000F) != 0) continue;
      const uint16_t qd = readU16(buffer + 4);
      const uint16_t an = readU16(buffer + 6);
      size_t offset = 12;
      bool ok = true;
      for (uint16_t i = 0; i < qd; ++i) {
        if (!skipName(buffer, static_cast<size_t>(n), offset) ||
            offset + 4 > static_cast<size_t>(n)) {
          ok = false;
          break;
        }
        offset += 4;
      }
      if (!ok) continue;
      for (uint16_t i = 0; i < an; ++i) {
        if (!skipName(buffer, static_cast<size_t>(n), offset) ||
            offset + 10 > static_cast<size_t>(n)) {
          break;
        }
        const uint16_t type = readU16(buffer + offset);
        const uint16_t cls = readU16(buffer + offset + 2);
        const uint16_t rdlen = readU16(buffer + offset + 8);
        offset += 10;
        if (offset + rdlen > static_cast<size_t>(n)) break;
        if (type == 1 && cls == 1 && rdlen == 4) {
          std::memcpy(&address, buffer + offset, 4);
          resolved = true;
          break;
        }
        offset += rdlen;
      }
    }
    close(fd);
    if (resolved) return true;
    if (cancel.requested()) {
      error = "bootstrap resolution cancelled";
      return false;
    }
  }
  if (cancel.requested()) {
    error = "bootstrap resolution cancelled for " + host;
  } else {
    error = "bootstrap resolution failed for " + host;
  }
  return false;
}

bool sslWriteAll(TlsConnection& conn, const uint8_t* data, size_t len, Clock::time_point deadline,
                 string& error) {
  conn.bio.deadline = deadline;
  size_t offset = 0;
  while (offset < len) {
    const int chunk = static_cast<int>(std::min<size_t>(len - offset, 16384));
    conn.bio.error.clear();
    const int rc = mbedtls_ssl_write(&conn.ssl, data + offset, static_cast<size_t>(chunk));
    if (rc > 0) {
      offset += static_cast<size_t>(rc);
      continue;
    }
    if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
      if (remainingMs(deadline) <= 0) {
        error = "TLS write timeout";
        return false;
      }
      continue;
    }
    error = sslFailure(conn, "TLS write failed", rc);
    return false;
  }
  return true;
}

// Reads up to `len` bytes. Returns bytes read (>0), 0 on clean EOF, -1 on error.
int sslReadSome(TlsConnection& conn, uint8_t* data, size_t len, Clock::time_point deadline,
                bool allow_eof, string& error) {
  conn.bio.deadline = deadline;
  while (true) {
    conn.bio.error.clear();
    const int rc = mbedtls_ssl_read(&conn.ssl, data, len);
    if (rc > 0) return rc;
    if (rc == 0) {
      if (allow_eof) return 0;
      error = "TLS connection closed";
      return -1;
    }
    if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
      if (remainingMs(deadline) <= 0) {
        error = "TLS read timeout";
        return -1;
      }
      continue;
    }
    if (allow_eof && rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) return 0;
    error = sslFailure(conn, "TLS read failed", rc);
    return -1;
  }
}

bool sslReadExact(TlsConnection& conn, vector<uint8_t>& out, size_t len, Clock::time_point deadline,
                  string& error) {
  out.resize(len);
  size_t offset = 0;
  while (offset < len) {
    const int n = sslReadSome(conn, out.data() + offset, len - offset, deadline, false, error);
    if (n <= 0) return false;
    offset += static_cast<size_t>(n);
  }
  return true;
}

ssize_t h2SendCallback(nghttp2_session*, const uint8_t* data, size_t length, int, void* user_data) {
  TlsConnection* conn = static_cast<TlsConnection*>(user_data);
  string write_error;
  if (!sslWriteAll(*conn, data, length, conn->h2_deadline, write_error)) {
    conn->h2_error = write_error;
    return NGHTTP2_ERR_CALLBACK_FAILURE;
  }
  return static_cast<ssize_t>(length);
}

ssize_t h2DataReadCallback(nghttp2_session*, int32_t, uint8_t* buf, size_t length,
                           uint32_t* data_flags, nghttp2_data_source* source, void*) {
  TlsConnection* conn = static_cast<TlsConnection*>(source->ptr);
  if (conn->h2_body_offset >= conn->h2_body.size()) {
    *data_flags |= NGHTTP2_DATA_FLAG_EOF;
    return 0;
  }
  const size_t remaining = conn->h2_body.size() - conn->h2_body_offset;
  const size_t n = std::min(length, remaining);
  std::memcpy(buf, conn->h2_body.data() + conn->h2_body_offset, n);
  conn->h2_body_offset += n;
  if (conn->h2_body_offset >= conn->h2_body.size()) {
    *data_flags |= NGHTTP2_DATA_FLAG_EOF;
  }
  return static_cast<ssize_t>(n);
}

int h2OnHeaderCallback(nghttp2_session*, const nghttp2_frame* frame, const uint8_t* name,
                       size_t namelen, const uint8_t* value, size_t valuelen, uint8_t,
                       void* user_data) {
  TlsConnection* conn = static_cast<TlsConnection*>(user_data);
  if (conn == nullptr || frame->hd.stream_id != conn->h2_stream_id) return 0;
  if (namelen == 7 && std::memcmp(name, ":status", 7) == 0) {
    const string status(reinterpret_cast<const char*>(value), valuelen);
    if (status.empty() || status.size() > 3 || !isDigits(status)) {
      conn->h2_error = "invalid HTTP/2 :status";
      return 0;
    }
    conn->h2_status = std::atoi(status.c_str());
  }
  return 0;
}

int h2OnDataChunkRecvCallback(nghttp2_session*, uint8_t, int32_t stream_id, const uint8_t* data,
                              size_t len, void* user_data) {
  TlsConnection* conn = static_cast<TlsConnection*>(user_data);
  if (conn == nullptr || stream_id != conn->h2_stream_id) return 0;
  if (conn->h2_response.size() + len > MAX_HTTP_BODY) {
    conn->h2_error = "HTTP/2 response body too large";
    return 0;
  }
  conn->h2_response.insert(conn->h2_response.end(), data, data + len);
  return 0;
}

int h2OnStreamCloseCallback(nghttp2_session*, int32_t stream_id, uint32_t error_code,
                            void* user_data) {
  TlsConnection* conn = static_cast<TlsConnection*>(user_data);
  if (conn == nullptr || stream_id != conn->h2_stream_id) return 0;
  conn->h2_stream_done = true;
  if (error_code != 0) {
    conn->h2_error = "HTTP/2 stream reset: " + string(nghttp2_http2_strerror(error_code)) + " (" +
                     to_string(error_code) + ")";
  }
  return 0;
}

int h2OnFrameRecvCallback(nghttp2_session*, const nghttp2_frame* frame, void* user_data) {
  TlsConnection* conn = static_cast<TlsConnection*>(user_data);
  if (conn != nullptr && frame->hd.type == NGHTTP2_GOAWAY) {
    conn->h2_goaway = true;
  }
  return 0;
}

bool initH2Session(TlsConnection& conn, Clock::time_point deadline, string& error) {
  nghttp2_session_callbacks* callbacks = nullptr;
  if (nghttp2_session_callbacks_new(&callbacks) != 0) {
    error = "HTTP/2 callbacks init failed";
    return false;
  }
  nghttp2_session_callbacks_set_send_callback(callbacks, h2SendCallback);
  nghttp2_session_callbacks_set_on_header_callback(callbacks, h2OnHeaderCallback);
  nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, h2OnDataChunkRecvCallback);
  nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, h2OnStreamCloseCallback);
  nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, h2OnFrameRecvCallback);

  const int rv = nghttp2_session_client_new(&conn.h2_session, callbacks, &conn);
  nghttp2_session_callbacks_del(callbacks);
  if (rv != 0) {
    conn.h2_session = nullptr;
    error = "HTTP/2 session init failed: " + string(nghttp2_strerror(rv));
    return false;
  }
  conn.h2_deadline = deadline;
  const int settings_rv = nghttp2_submit_settings(conn.h2_session, NGHTTP2_FLAG_NONE, nullptr, 0);
  if (settings_rv != 0) {
    error = "HTTP/2 submit settings failed: " + string(nghttp2_strerror(settings_rv));
    return false;
  }
  const int send_rv = nghttp2_session_send(conn.h2_session);
  if (send_rv != 0) {
    error = conn.h2_error.empty()
                ? "HTTP/2 preface send failed: " + string(nghttp2_strerror(send_rv))
                : conn.h2_error;
    return false;
  }
  return true;
}

struct HttpsUrl {
  string host;
  uint16_t port = 443;
  string path = "/";
  bool ip_literal = false;
  sockaddr_in address{};
};

bool parseHttpsUrl(const string& url, HttpsUrl& out, string& error) {
  if (!startsWith(url, "https://")) {
    error = "URL must use https://";
    return false;
  }
  const string rest = url.substr(8);
  if (rest.empty()) {
    error = "missing URL host";
    return false;
  }
  const size_t slash = rest.find('/');
  const string authority = slash == string::npos ? rest : rest.substr(0, slash);
  out.path = slash == string::npos ? "/" : rest.substr(slash);
  for (const unsigned char c : out.path) {
    if (c <= 0x20 || c >= 0x7F) {
      error = "invalid URL path";
      return false;
    }
  }
  return parseAuthority(authority, 443, out.host, out.port, out.ip_literal, out.address, error);
}

enum class ChunkResult { Incomplete, Complete, Error };

bool parseChunkSizeLine(const string& in, size_t pos, size_t line_end, size_t& chunk_size) {
  string size_text = in.substr(pos, line_end - pos);
  const size_t semi = size_text.find(';');
  if (semi != string::npos) size_text.resize(semi);
  size_t begin = 0;
  while (begin < size_text.size() && (size_text[begin] == ' ' || size_text[begin] == '\t')) {
    ++begin;
  }
  size_t end = size_text.size();
  while (end > begin && (size_text[end - 1] == ' ' || size_text[end - 1] == '\t')) {
    --end;
  }
  if (end <= begin) return false;
  chunk_size = 0;
  for (size_t i = begin; i < end; ++i) {
    const unsigned char c = static_cast<unsigned char>(size_text[i]);
    int digit = -1;
    if (c >= '0' && c <= '9')
      digit = c - '0';
    else if (c >= 'a' && c <= 'f')
      digit = c - 'a' + 10;
    else if (c >= 'A' && c <= 'F')
      digit = c - 'A' + 10;
    if (digit < 0 || chunk_size > (64u * 1024u * 1024u)) return false;
    chunk_size = chunk_size * 16 + static_cast<size_t>(digit);
  }
  return true;
}

struct ChunkedScan {
  enum class State { Size, Data, Trailer, Complete, Error };

  State state = State::Size;
  size_t pos = 0;
  size_t remaining = 0;
  bool started = false;

  ChunkResult feed(const string& in, size_t body_start) {
    if (state == State::Complete) return ChunkResult::Complete;
    if (state == State::Error) return ChunkResult::Error;
    if (!started) {
      pos = body_start;
      started = true;
    }
    while (true) {
      if (state == State::Size) {
        const size_t line_end = in.find("\r\n", pos);
        if (line_end == string::npos) return ChunkResult::Incomplete;
        size_t chunk_size = 0;
        if (!parseChunkSizeLine(in, pos, line_end, chunk_size)) {
          state = State::Error;
          return ChunkResult::Error;
        }
        pos = line_end + 2;
        if (chunk_size == 0) {
          state = State::Trailer;
          continue;
        }
        remaining = chunk_size;
        state = State::Data;
        continue;
      }
      if (state == State::Data) {
        if (in.size() < pos + remaining + 2) return ChunkResult::Incomplete;
        if (in.compare(pos + remaining, 2, "\r\n") != 0) {
          state = State::Error;
          return ChunkResult::Error;
        }
        pos += remaining + 2;
        remaining = 0;
        state = State::Size;
        continue;
      }
      if (state == State::Trailer) {
        if (in.size() < pos + 2) return ChunkResult::Incomplete;
        if (in.compare(pos, 2, "\r\n") == 0) {
          state = State::Complete;
          return ChunkResult::Complete;
        }
        if (in.find("\r\n\r\n", pos) == string::npos) return ChunkResult::Incomplete;
        state = State::Complete;
        return ChunkResult::Complete;
      }
      return ChunkResult::Error;
    }
  }
};

ChunkResult decodeChunkedBody(const string& in, string& out) {
  out.clear();
  size_t pos = 0;
  while (true) {
    const size_t line_end = in.find("\r\n", pos);
    if (line_end == string::npos) return ChunkResult::Incomplete;
    size_t chunk_size = 0;
    if (!parseChunkSizeLine(in, pos, line_end, chunk_size)) return ChunkResult::Error;
    pos = line_end + 2;
    if (chunk_size == 0) {
      if (in.size() < pos + 2) return ChunkResult::Incomplete;
      if (in.compare(pos, 2, "\r\n") == 0) return ChunkResult::Complete;
      if (in.find("\r\n\r\n", pos) == string::npos) {
        return ChunkResult::Incomplete;
      }
      return ChunkResult::Complete;
    }
    if (pos > in.size() || chunk_size > in.size() - pos || in.size() - pos - chunk_size < 2) {
      return ChunkResult::Incomplete;
    }
    out.append(in.data() + pos, chunk_size);
    pos += chunk_size;
    if (in.compare(pos, 2, "\r\n") != 0) return ChunkResult::Error;
    pos += 2;
  }
}

} // namespace

struct TlsUpstreamClient::Impl {
  struct Job {
    enum class Kind { Dns, Fetch };

    Kind kind = Kind::Dns;
    int query_id = 0;
    uint64_t token = 0;
    size_t upstream_index = 0;
    vector<uint8_t> query;
    string url;
    size_t max_bytes = 0;
    Clock::time_point deadline{};
    std::shared_ptr<atomic<bool>> cancel;
  };

  struct CachedAddress {
    in_addr address{};
    Clock::time_point expires{};
  };

  struct ResolverFailure {
    Clock::time_point until{};
    string error;
  };

  Impl(const vector<Upstream>& upstreams, const vector<sockaddr_in>& bootstrap, int timeout_ms,
       bool verbose)
      : upstreams_(upstreams), bootstrap_(bootstrap), timeout_ms_(timeout_ms), verbose_(verbose),
        pool_(upstreams.size()) {}

  ~Impl() { stop(); }

  bool start() {
    if (started_) return true;
    if (!loadCaBundle()) {
      coreLog("warning: no CA certificates loaded; TLS verification will fail");
    } else if (verbose_) {
      coreLog("loaded %zu CA certificate files", ca_count_);
    }
    int fds[2] = {-1, -1};
    if (pipe(fds) != 0) {
      coreLog("pipe failed: %s", std::strerror(errno));
      return false;
    }
    wake_read_ = fds[0];
    wake_write_ = fds[1];
    setCloexec(wake_read_);
    setCloexec(wake_write_);
    setNonblocking(wake_read_);
    setNonblocking(wake_write_);

    stopping_ = false;
    started_ = true;
    bool has_tls_upstream = false;
    for (const Upstream& upstream : upstreams_) {
      if (upstream.kind == Upstream::Kind::Tls || upstream.kind == Upstream::Kind::Https) {
        has_tls_upstream = true;
        break;
      }
    }
    const int dns_worker_count =
        has_tls_upstream ? std::max(1, TLS_WORKERS - 1) : 0;
    workers_.reserve(static_cast<size_t>(dns_worker_count));
    for (int i = 0; i < dns_worker_count; ++i) {
      workers_.emplace_back([this]() { workerLoop(); });
    }
    fetch_worker_ = std::thread([this]() { fetchWorkerLoop(); });
    return true;
  }

  void stop() {
    if (started_) {
      stopping_ = true;
      resolver_cv_.notify_all();
      {
        lock_guard<mutex> lock(job_mu_);
        jobs_.clear();
        fetch_jobs_.clear();
      }
      job_cv_.notify_all();
      fetch_cv_.notify_all();
      for (std::thread& worker : workers_) {
        if (worker.joinable()) worker.join();
      }
      workers_.clear();
      if (fetch_worker_.joinable()) fetch_worker_.join();
      started_ = false;
    }
    {
      lock_guard<mutex> lock(pool_mu_);
      for (auto& list : pool_) list.clear();
    }
    if (wake_read_ >= 0) {
      close(wake_read_);
      wake_read_ = -1;
    }
    if (wake_write_ >= 0) {
      close(wake_write_);
      wake_write_ = -1;
    }
    if (ca_inited_) {
      mbedtls_x509_crt_free(&ca_chain_);
      ca_inited_ = false;
    }
    job_mu_.lock();
    jobs_.clear();
    fetch_jobs_.clear();
    job_mu_.unlock();
    completion_mu_.lock();
    completions_.clear();
    completion_mu_.unlock();
    fetch_mu_.lock();
    fetch_completions_.clear();
    fetch_mu_.unlock();
  }

  int wakeFd() const { return wake_read_; }

  void submit(int query_id, uint64_t token, size_t upstream_index, vector<uint8_t> query,
              std::shared_ptr<atomic<bool>> cancel = nullptr) {
    if (stopping_ || upstream_index >= upstreams_.size()) return;
    Job job;
    job.query_id = query_id;
    job.token = token;
    job.upstream_index = upstream_index;
    job.query = move(query);
    job.deadline = Clock::now() + std::chrono::milliseconds(timeout_ms_ * 2);
    job.cancel = move(cancel);
    bool rejected = false;
    {
      lock_guard<mutex> lock(job_mu_);
      if (stopping_) return;
      if (jobs_.size() >= MAX_PENDING_JOBS) {
        rejected = true;
      } else {
        jobs_.push_back(move(job));
      }
    }
    if (rejected) {
      finishJob(job, {}, "busy");
      return;
    }
    job_cv_.notify_one();
  }

  bool submitFetch(uint64_t token, const string& url, size_t max_bytes) {
    if (stopping_ || url.empty() || max_bytes == 0) return false;
    Job job;
    job.kind = Job::Kind::Fetch;
    job.token = token;
    job.url = url;
    job.max_bytes = max_bytes;
    {
      lock_guard<mutex> lock(job_mu_);
      if (stopping_) return false;
      fetch_jobs_.push_back(move(job));
    }
    fetch_cv_.notify_one();
    return true;
  }

  void drainCompletions(vector<Completion>& out) {
    if (wake_read_ >= 0) {
      uint8_t buffer[256];
      while (true) {
        const ssize_t n = read(wake_read_, buffer, sizeof buffer);
        if (n > 0) continue;
        if (n < 0 && errno == EINTR) continue;
        break;
      }
    }
    lock_guard<mutex> lock(completion_mu_);
    out.clear();
    out.swap(completions_);
  }

  void drainFetches(vector<FetchCompletion>& out) {
    lock_guard<mutex> lock(fetch_mu_);
    out.clear();
    out.swap(fetch_completions_);
  }

  void wakeWorkers() {
    if (wake_write_ >= 0) {
      const uint8_t byte = 1;
      const ssize_t ignored = write(wake_write_, &byte, 1);
      (void)ignored;
    }
  }

  void workerLoop() {
    while (true) {
      Job job;
      {
        std::unique_lock<mutex> lock(job_mu_);
        job_cv_.wait(lock, [this]() { return stopping_ || !jobs_.empty(); });
        if (stopping_) return;
        job = move(jobs_.front());
        jobs_.pop_front();
      }
      if (job.cancel && job.cancel->load()) continue;
      if (job.kind == Job::Kind::Dns && Clock::now() >= job.deadline) {
        finishJob(job, {}, "timeout");
        continue;
      }
      runJob(move(job));
    }
  }

  void fetchWorkerLoop() {
    while (true) {
      Job job;
      {
        std::unique_lock<mutex> lock(job_mu_);
        fetch_cv_.wait(lock, [this]() { return stopping_ || !fetch_jobs_.empty(); });
        if (stopping_) return;
        job = move(fetch_jobs_.front());
        fetch_jobs_.pop_front();
      }
      runJob(move(job));
    }
  }

  void finishJob(const Job& job, vector<uint8_t> response, string error) {
    Completion completion;
    completion.query_id = job.query_id;
    completion.token = job.token;
    completion.response = move(response);
    completion.error = move(error);
    {
      lock_guard<mutex> lock(completion_mu_);
      completions_.push_back(move(completion));
    }
    wakeWorkers();
  }

  void finishFetch(const Job& job, string body, string error) {
    FetchCompletion completion;
    completion.token = job.token;
    completion.body = move(body);
    completion.error = move(error);
    {
      lock_guard<mutex> lock(fetch_mu_);
      fetch_completions_.push_back(move(completion));
    }
    wakeWorkers();
  }

  void logJobError(const Upstream& upstream, const string& error) {
    if (!verbose_) {
      lock_guard<mutex> lock(error_log_mu_);
      const Clock::time_point now = Clock::now();
      auto it = last_error_log_.find(upstream.display);
      if (it != last_error_log_.end() && now - it->second < std::chrono::seconds(15)) {
        return;
      }
      last_error_log_[upstream.display] = now;
    }
    coreLog("upstream %s failed: %s", upstream.display.c_str(), error.c_str());
  }

  void logFetchError(const string& url, const string& error) {
    coreLog("rule update download failed for %s: %s", url.c_str(), error.c_str());
  }

  void runJob(Job job) {
    if (job.kind == Job::Kind::Fetch) {
      string body;
      string error;
      if (!fetchHttpsText(job.url, job.max_bytes, body, error)) {
        logFetchError(job.url, error);
        finishFetch(job, {}, error);
        return;
      }
      finishFetch(job, move(body), {});
      return;
    }
    if (job.upstream_index >= upstreams_.size()) {
      finishJob(job, {}, "invalid upstream index");
      return;
    }
    const Upstream& upstream = upstreams_[job.upstream_index];
    auto next_deadline = [&]() {
      Clock::time_point deadline = Clock::now() + std::chrono::milliseconds(timeout_ms_);
      if (deadline > job.deadline) deadline = job.deadline;
      return deadline;
    };
    Clock::time_point deadline = next_deadline();
    if (deadline <= Clock::now()) {
      finishJob(job, {}, "timeout");
      return;
    }

    for (int attempt = 0; attempt < 2; ++attempt) {
      if (job.cancel && job.cancel->load()) return;
      const CancelToken cancel{&stopping_, &job.cancel};
      if (cancel.requested()) return;
      unique_ptr<TlsConnection> connection;
      bool reused = false;
      string error;
      if (!acquireConnection(job.upstream_index, deadline, connection, reused, error, cancel)) {
        if (!cancel.requested()) {
          logJobError(upstream, error);
          finishJob(job, {}, error);
        }
        return;
      }
      connection->bio.stopping = &stopping_;
      connection->bio.cancel = job.cancel;

      vector<uint8_t> response;
      bool keep_alive = true;
      const bool ok =
          upstream.kind == Upstream::Kind::Https
              ? exchangeHttps(*connection, upstream, job.query, deadline, response, keep_alive,
                              error)
              : exchangeTls(*connection, job.query, deadline, response, keep_alive, error);
      if (ok) {
        if (keep_alive) releaseConnection(job.upstream_index, move(connection));
        finishJob(job, move(response), {});
        return;
      }
      connection.reset();
      if (reused && attempt == 0) {
        // A reused keep-alive connection may be stale. Discard only this
        // connection and retry; leave the rest of the upstream pool intact.
        deadline = next_deadline();
        if (deadline <= Clock::now()) {
          logJobError(upstream, error);
          finishJob(job, {}, "timeout");
          return;
        }
        continue;
      }
      logJobError(upstream, error);
      finishJob(job, {}, error);
      return;
    }
  }

  static bool idleSocketAlive(int fd) {
    if (fd < 0) return false;
    pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLIN;
    const int rc = poll(&pfd, 1, 0);
    if (rc < 0) return errno == EINTR;
    if (rc == 0) return true;
    return (pfd.revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) == 0;
  }

  void clearPool(size_t upstream_index) {
    lock_guard<mutex> lock(pool_mu_);
    if (upstream_index < pool_.size()) pool_[upstream_index].clear();
  }

  void pruneIdle() {
    const Clock::time_point now = Clock::now();
    lock_guard<mutex> lock(pool_mu_);
    for (auto& list : pool_) {
      list.erase(
          std::remove_if(list.begin(), list.end(), [&](const unique_ptr<TlsConnection>& conn) {
            return !conn || now - conn->last_used > std::chrono::seconds(POOL_IDLE_SECONDS) ||
                   !idleSocketAlive(conn->fd);
          }),
          list.end());
    }
  }

  bool acquireConnection(size_t upstream_index, Clock::time_point deadline,
                         unique_ptr<TlsConnection>& out, bool& reused, string& error,
                         const CancelToken& cancel) {
    reused = false;
    {
      lock_guard<mutex> lock(pool_mu_);
      auto& list = pool_[upstream_index];
      const Clock::time_point now = Clock::now();
      while (!list.empty()) {
        unique_ptr<TlsConnection> candidate = move(list.back());
        list.pop_back();
        if (now - candidate->last_used <= std::chrono::seconds(POOL_IDLE_SECONDS) &&
            idleSocketAlive(candidate->fd)) {
          reused = true;
          out = move(candidate);
          return true;
        }
      }
    }
    return createConnection(upstreams_[upstream_index], upstream_index, deadline, out, error,
                            cancel);
  }

  void releaseConnection(size_t upstream_index, unique_ptr<TlsConnection> connection) {
    if (!connection) return;
    connection->last_used = Clock::now();
    lock_guard<mutex> lock(pool_mu_);
    auto& list = pool_[upstream_index];
    if (stopping_ || list.size() >= MAX_POOL_PER_UPSTREAM) return;
    list.push_back(move(connection));
  }

  bool resolveHost(const Upstream& upstream, Clock::time_point deadline, in_addr& address,
                   string& error, const CancelToken& cancel) {
    if (upstream.ip_literal) {
      address = upstream.address.sin_addr;
      return true;
    }
    {
      std::unique_lock<mutex> lock(resolver_mu_);
      while (true) {
        if (cancel.requested()) {
          error = "bootstrap resolution cancelled";
          return false;
        }
        const Clock::time_point now = Clock::now();
        const auto cached = resolver_cache_.find(upstream.host);
        if (cached != resolver_cache_.end() && cached->second.expires > now) {
          address = cached->second.address;
          return true;
        }
        const auto failed = resolver_failures_.find(upstream.host);
        if (failed != resolver_failures_.end()) {
          if (failed->second.until > now) {
            error = failed->second.error;
            return false;
          }
          resolver_failures_.erase(failed);
        }
        if (resolving_.insert(upstream.host).second) break;
        if (!resolver_cv_.wait_until(lock, deadline, [&]() {
              return cancel.requested() ||
                     resolving_.find(upstream.host) == resolving_.end();
            })) {
          error = "bootstrap resolution timeout for " + upstream.host;
          return false;
        }
      }
    }

    string resolve_error;
    in_addr resolved{};
    const bool ok =
        resolveWithBootstrap(upstream.host, bootstrap_, deadline, resolved, resolve_error, cancel);

    bool result = false;
    {
      lock_guard<mutex> lock(resolver_mu_);
      resolving_.erase(upstream.host);
      const Clock::time_point now = Clock::now();
      const auto cached = resolver_cache_.find(upstream.host);
      if (ok) {
        resolver_failures_.erase(upstream.host);
        if (cached == resolver_cache_.end()) {
          resolver_cache_[upstream.host] = CachedAddress{resolved, now + std::chrono::hours(24)};
        } else {
          cached->second.address = resolved;
          cached->second.expires = now + std::chrono::hours(24);
        }
        address = resolved;
        result = true;
      } else if (cancel.requested()) {
        error = "bootstrap resolution cancelled";
      } else if (cached != resolver_cache_.end()) {
        // Keep using the last known address if a later refresh fails; DNS
        // server IPs rarely change and blocking new connections during a
        // transient bootstrap timeout is much worse.
        resolver_failures_.erase(upstream.host);
        if (verbose_) {
          coreLog("bootstrap refresh failed for %s (%s), using cached address",
                  upstream.host.c_str(), resolve_error.c_str());
        }
        cached->second.expires = now + std::chrono::minutes(5);
        address = cached->second.address;
        result = true;
      } else {
        error =
            resolve_error.empty() ? "bootstrap resolution failed for " + upstream.host : resolve_error;
        resolver_failures_[upstream.host] = ResolverFailure{now + std::chrono::seconds(5), error};
      }
    }
    resolver_cv_.notify_all();
    return result;
  }

  bool createTlsTransport(const string& host, uint16_t port, in_addr address, const char** alpn,
                          Clock::time_point deadline, unique_ptr<TlsConnection>& out,
                          string& error, const CancelToken& cancel) {
    auto connection = make_unique<TlsConnection>();
    connection->bio.fd = socket(AF_INET, SOCK_STREAM, 0);
    if (connection->bio.fd < 0) {
      error = "socket failed: " + string(std::strerror(errno));
      return false;
    }
    connection->fd = connection->bio.fd;
    connection->bio.deadline = deadline;
    connection->bio.stopping = cancel.stopping;
    if (cancel.cancel != nullptr) connection->bio.cancel = *cancel.cancel;
    setCloexec(connection->fd);
    if (!setNonblocking(connection->fd)) {
      error = "cannot make socket non-blocking";
      return false;
    }

    sockaddr_in target{};
    target.sin_family = AF_INET;
    target.sin_addr = address;
    target.sin_port = htons(port);
    const int rc =
        connect(connection->fd, reinterpret_cast<const sockaddr*>(&target), sizeof target);
    if (rc != 0) {
      if (errno != EINPROGRESS) {
        error = "connect failed: " + string(std::strerror(errno));
        return false;
      }
      if (!waitFd(connection->fd, POLLOUT, deadline, cancel)) {
        error = cancel.requested() ? "connect cancelled" : "connect timeout";
        return false;
      }
      int socket_error = 0;
      socklen_t socket_error_len = sizeof socket_error;
      if (getsockopt(connection->fd, SOL_SOCKET, SO_ERROR, &socket_error, &socket_error_len) != 0 ||
          socket_error != 0) {
        error = "connect failed: " + string(std::strerror(socket_error));
        return false;
      }
    }

    mbedtls_entropy_init(&connection->entropy);
    connection->entropy_inited = true;
    mbedtls_ctr_drbg_init(&connection->drbg);
    connection->drbg_inited = true;
    static const unsigned char personalization[] = "aghcore";
    int tls_rc =
        mbedtls_ctr_drbg_seed(&connection->drbg, mbedtls_entropy_func, &connection->entropy,
                              personalization, sizeof personalization - 1);
    if (tls_rc != 0) {
      error = "TLS RNG init failed: " + tlsErrorText(tls_rc);
      return false;
    }

    mbedtls_ssl_init(&connection->ssl);
    connection->ssl_inited = true;
    mbedtls_ssl_config_init(&connection->conf);
    connection->conf_inited = true;
    tls_rc = mbedtls_ssl_config_defaults(&connection->conf, MBEDTLS_SSL_IS_CLIENT,
                                         MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (tls_rc != 0) {
      error = "TLS config failed: " + tlsErrorText(tls_rc);
      return false;
    }
    mbedtls_ssl_conf_authmode(&connection->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&connection->conf, &ca_chain_, nullptr);
    mbedtls_ssl_conf_rng(&connection->conf, mbedtls_ctr_drbg_random, &connection->drbg);
    if (alpn != nullptr) {
      mbedtls_ssl_conf_alpn_protocols(&connection->conf, alpn);
    }

    tls_rc = mbedtls_ssl_setup(&connection->ssl, &connection->conf);
    if (tls_rc != 0) {
      error = "TLS setup failed: " + tlsErrorText(tls_rc);
      return false;
    }
    mbedtls_ssl_set_hostname(&connection->ssl, host.c_str());
    connection->bio.deadline = deadline;
    mbedtls_ssl_set_bio(&connection->ssl, &connection->bio, bioSend, bioRecv, nullptr);

    while (true) {
      if (cancel.requested()) {
        error = "TLS handshake cancelled";
        return false;
      }
      connection->bio.error.clear();
      tls_rc = mbedtls_ssl_handshake(&connection->ssl);
      if (tls_rc == 0) break;
      if (tls_rc == MBEDTLS_ERR_SSL_WANT_READ || tls_rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
        if (remainingMs(deadline) <= 0) {
          error = "TLS handshake timeout";
          return false;
        }
        continue;
      }
      const uint32_t verify = mbedtls_ssl_get_verify_result(&connection->ssl);
      if (verify != 0) {
        error = "TLS certificate verification failed: " + verifyErrorText(verify);
      } else {
        error = sslFailure(*connection, "TLS handshake failed", tls_rc);
      }
      return false;
    }
    out = move(connection);
    return true;
  }

  bool createConnection(const Upstream& upstream, size_t upstream_index, Clock::time_point deadline,
                        unique_ptr<TlsConnection>& out, string& error,
                        const CancelToken& cancel) {
    in_addr address{};
    if (!resolveHost(upstream, deadline, address, error, cancel)) return false;

    static const char* k_alpn_h2[] = {"h2", nullptr};
    unique_ptr<TlsConnection> connection;
    if (!createTlsTransport(upstream.host, upstream.port, address,
                            upstream.kind == Upstream::Kind::Https ? k_alpn_h2 : nullptr, deadline,
                            connection, error, cancel)) {
      return false;
    }
    if (upstream.kind == Upstream::Kind::Https) {
      const char* selected = mbedtls_ssl_get_alpn_protocol(&connection->ssl);
      if (selected == nullptr || std::strcmp(selected, "h2") != 0) {
        error = "DoH server did not negotiate HTTP/2 (ALPN h2)";
        return false;
      }
      if (!initH2Session(*connection, deadline, error)) return false;
    }
    connection->last_used = Clock::now();
    out = move(connection);
    return true;
  }

  bool exchangeTls(TlsConnection& connection, const vector<uint8_t>& query,
                   Clock::time_point deadline, vector<uint8_t>& response, bool& keep_alive,
                   string& error) {
    vector<uint8_t> frame(2 + query.size());
    writeU16(frame, 0, static_cast<uint16_t>(query.size()));
    std::memcpy(frame.data() + 2, query.data(), query.size());
    if (!sslWriteAll(connection, frame.data(), frame.size(), deadline, error)) {
      return false;
    }
    vector<uint8_t> length_bytes;
    if (!sslReadExact(connection, length_bytes, 2, deadline, error)) return false;
    const uint16_t length = readU16(length_bytes.data());
    if (length == 0) {
      error = "empty DoT response";
      return false;
    }
    if (!sslReadExact(connection, response, length, deadline, error)) return false;
    keep_alive = true;
    return true;
  }

  bool exchangeHttps(TlsConnection& connection, const Upstream& upstream,
                     const vector<uint8_t>& query, Clock::time_point deadline,
                     vector<uint8_t>& response, bool& keep_alive, string& error) {
    if (connection.h2_session == nullptr) {
      error = "HTTP/2 session not initialized";
      return false;
    }
    connection.h2_body = query;
    connection.h2_body_offset = 0;
    connection.h2_response.clear();
    connection.h2_status = 0;
    connection.h2_stream_done = false;
    connection.h2_goaway = false;
    connection.h2_error.clear();
    connection.h2_deadline = deadline;

    string authority = upstream.host;
    if (upstream.port != 443) authority += ":" + to_string(upstream.port);
    vector<std::pair<string, string>> headers = {
        {":method", "POST"},
        {":scheme", "https"},
        {":authority", move(authority)},
        {":path", upstream.path},
        {"accept", "application/dns-message"},
        {"content-type", "application/dns-message"},
        {"content-length", to_string(query.size())},
        {"user-agent", "aghcore/0.1"},
    };
    vector<nghttp2_nv> nva;
    nva.reserve(headers.size());
    for (auto& header : headers) {
      nghttp2_nv nv{};
      nv.name = reinterpret_cast<uint8_t*>(header.first.data());
      nv.value = reinterpret_cast<uint8_t*>(header.second.data());
      nv.namelen = header.first.size();
      nv.valuelen = header.second.size();
      nv.flags = NGHTTP2_NV_FLAG_NONE;
      nva.push_back(nv);
    }

    nghttp2_data_provider provider{};
    provider.source.ptr = &connection;
    provider.read_callback = h2DataReadCallback;
    const int32_t stream_id = nghttp2_submit_request(connection.h2_session, nullptr, nva.data(),
                                                     nva.size(), &provider, &connection);
    if (stream_id < 0) {
      error = "HTTP/2 submit request failed: " + string(nghttp2_strerror(stream_id));
      return false;
    }
    connection.h2_stream_id = stream_id;

    auto flush = [&]() -> bool {
      connection.h2_deadline = deadline;
      const int rv = nghttp2_session_send(connection.h2_session);
      if (rv != 0) {
        if (!connection.h2_error.empty()) {
          error = connection.h2_error;
        } else {
          error = "HTTP/2 send failed: " + string(nghttp2_strerror(rv));
        }
        return false;
      }
      return true;
    };

    while (!connection.h2_stream_done) {
      if (!flush()) return false;
      if (connection.h2_goaway && !connection.h2_stream_done) {
        error = "HTTP/2 connection received GOAWAY";
        return false;
      }
      if (connection.h2_stream_done) break;
      if (!connection.h2_error.empty()) {
        error = connection.h2_error;
        return false;
      }

      uint8_t buffer[8192];
      const int n = sslReadSome(connection, buffer, sizeof buffer, deadline, false, error);
      if (n <= 0) return false;
      const ssize_t consumed =
          nghttp2_session_mem_recv(connection.h2_session, buffer, static_cast<size_t>(n));
      if (consumed < 0) {
        error = "HTTP/2 receive failed: " + string(nghttp2_strerror(static_cast<int>(consumed)));
        return false;
      }
      if (static_cast<size_t>(consumed) != static_cast<size_t>(n)) {
        error = "HTTP/2 parser did not consume response data";
        return false;
      }
    }

    if (!flush()) return false;
    if (!connection.h2_error.empty()) {
      error = connection.h2_error;
      return false;
    }
    if (connection.h2_status != 200) {
      error = "HTTP/2 status " + to_string(connection.h2_status);
      keep_alive = false;
      return false;
    }
    response = move(connection.h2_response);
    keep_alive = nghttp2_session_want_read(connection.h2_session) && !connection.h2_goaway;
    return true;
  }

  bool fetchHttpsText(const string& initial_url, size_t max_bytes, string& body, string& error) {
    string url = initial_url;
    const int timeout = std::max(15000, std::min(30000, timeout_ms_ * 3));
    const CancelToken cancel{&stopping_, nullptr};

    for (int redirects = 0; redirects <= 4; ++redirects) {
      if (cancel.requested()) {
        error = "rule download cancelled";
        return false;
      }
      HttpsUrl target;
      if (!parseHttpsUrl(url, target, error)) return false;
      const Clock::time_point deadline = Clock::now() + std::chrono::milliseconds(timeout);

      in_addr resolved{};
      if (target.ip_literal) {
        resolved = target.address.sin_addr;
      } else if (!resolveWithBootstrap(target.host, bootstrap_, deadline, resolved, error, cancel)) {
        return false;
      }

      static const char* k_alpn_http11[] = {"http/1.1", nullptr};
      unique_ptr<TlsConnection> connection;
      if (!createTlsTransport(target.host, target.port, resolved, k_alpn_http11, deadline,
                              connection, error, cancel)) {
        return false;
      }

      string host_header = target.host;
      if (target.port != 443) host_header += ":" + to_string(target.port);
      const string request = "GET " + target.path + " HTTP/1.1\r\n" + "Host: " + host_header +
                             "\r\n" + "User-Agent: aghcore/0.1\r\n" + "Accept: */*\r\n" +
                             "Accept-Encoding: identity\r\n" + "Connection: close\r\n\r\n";
      if (!sslWriteAll(*connection, reinterpret_cast<const uint8_t*>(request.data()),
                       request.size(), deadline, error)) {
        return false;
      }

      string raw;
      size_t header_end = string::npos;
      size_t body_start = 0;
      long long content_length = -1;
      bool chunked = false;
      int status = 0;
      string location;
      bool redirect = false;
      ChunkedScan chunk_scan;
      const size_t max_wire = max_bytes + 65536;

      while (true) {
        if (header_end != string::npos && body_start > 0) {
          if (content_length >= 0 &&
              raw.size() >= body_start + static_cast<size_t>(content_length)) {
            break;
          }
          if (chunked) {
            const ChunkResult cr = chunk_scan.feed(raw, body_start);
            if (cr == ChunkResult::Complete) break;
            if (cr == ChunkResult::Error) {
              error = "invalid chunked HTTP response";
              return false;
            }
          }
          if (redirect) break;
        }

        uint8_t buffer[4096];
        const int n = sslReadSome(*connection, buffer, sizeof buffer, deadline, true, error);
        if (n < 0) return false;
        if (n == 0) break;
        raw.append(reinterpret_cast<const char*>(buffer), static_cast<size_t>(n));
        if (raw.size() > max_wire) {
          error = "rule download exceeds size limit";
          return false;
        }

        if (header_end == string::npos) {
          const size_t found = raw.find("\r\n\r\n");
          if (found == string::npos) continue;
          header_end = found;
          body_start = header_end + 4;

          const size_t status_end = raw.find("\r\n");
          if (status_end == string::npos || status_end > header_end) {
            error = "invalid HTTP response";
            return false;
          }
          const string status_line = raw.substr(0, status_end);
          if (!startsWith(status_line, "HTTP/")) {
            error = "invalid HTTP status line";
            return false;
          }
          const size_t space = status_line.find(' ');
          if (space == string::npos) {
            error = "invalid HTTP status line";
            return false;
          }
          char* status_end_ptr = nullptr;
          const long parsed_status =
              std::strtol(status_line.c_str() + space + 1, &status_end_ptr, 10);
          if (status_end_ptr == status_line.c_str() + space + 1 || parsed_status < 100 ||
              parsed_status > 599) {
            error = "invalid HTTP status code";
            return false;
          }
          status = static_cast<int>(parsed_status);

          size_t pos = status_end + 2;
          while (pos < header_end) {
            size_t line_end = raw.find("\r\n", pos);
            if (line_end == string::npos || line_end > header_end) {
              line_end = header_end;
            }
            const string line = raw.substr(pos, line_end - pos);
            pos = line_end + 2;
            const size_t colon = line.find(':');
            if (colon == string::npos) continue;
            string name = line.substr(0, colon);
            for (char& c : name) {
              c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            }
            size_t value_begin = colon + 1;
            while (value_begin < line.size() &&
                   (line[value_begin] == ' ' || line[value_begin] == '\t')) {
              ++value_begin;
            }
            size_t value_end = line.size();
            while (value_end > value_begin &&
                   (line[value_end - 1] == ' ' || line[value_end - 1] == '\t')) {
              --value_end;
            }
            const string value = line.substr(value_begin, value_end - value_begin);
            if (name == "location") {
              location = value;
            } else if (name == "content-length") {
              if (!value.empty() && isDigits(value)) {
                errno = 0;
                const unsigned long long len = std::strtoull(value.c_str(), nullptr, 10);
                if (errno == 0 && len <= max_bytes) {
                  content_length = static_cast<long long>(len);
                } else {
                  error = "rule download exceeds size limit";
                  return false;
                }
              }
            } else if (name == "transfer-encoding") {
              string lowered = value;
              for (char& c : lowered) {
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
              }
              if (lowered.contains("chunked")) {
                chunked = true;
              }
            }
          }
          if (status >= 300 && status < 400 && !location.empty()) {
            redirect = true;
          }
        }
      }

      if (redirect && status >= 300 && status < 400) {
        if (redirects >= 4) {
          error = "too many HTTP redirects";
          return false;
        }
        if (startsWith(location, "https://")) {
          url = location;
          continue;
        }
        if (location[0] == '/') {
          url = "https://" + host_header + location;
          continue;
        }
        if (startsWith(location, "http://")) {
          error = "refusing redirect to insecure HTTP";
          return false;
        }
        error = "unsupported HTTP redirect location";
        return false;
      }
      if (status != 200) {
        error = "HTTP status " + to_string(status);
        return false;
      }
      if (header_end == string::npos) {
        error = "incomplete HTTP response";
        return false;
      }

      string payload = raw.substr(body_start);
      if (chunked) {
        string decoded;
        const ChunkResult cr = decodeChunkedBody(payload, decoded);
        if (cr != ChunkResult::Complete) {
          error = "incomplete chunked HTTP response";
          return false;
        }
        payload = move(decoded);
      } else if (content_length >= 0) {
        const size_t expected = static_cast<size_t>(content_length);
        if (payload.size() < expected) {
          error = "truncated HTTP response";
          return false;
        }
        if (payload.size() > expected) payload.resize(expected);
      }
      if (payload.empty()) {
        error = "empty rule download";
        return false;
      }
      if (payload.size() > max_bytes) {
        error = "rule download exceeds size limit";
        return false;
      }
      body = move(payload);
      return true;
    }
    error = "too many HTTP redirects";
    return false;
  }

  bool loadCaBundle() {
    mbedtls_x509_crt_init(&ca_chain_);
    ca_inited_ = true;
    vector<string> dirs;
    auto add_dir = [&dirs](string dir) {
      while (dir.size() > 1 && dir.back() == '/') dir.pop_back();
      if (dir.empty()) return;
      if (!std::ranges::contains(dirs, dir)) {
        dirs.push_back(move(dir));
      }
    };
    const char* env = std::getenv("SSL_CERT_DIR");
    if (env != nullptr && *env != '\0') {
      string text = env;
      size_t start = 0;
      while (start <= text.size()) {
        size_t end = text.find(':', start);
        add_dir(end == string::npos ? text.substr(start) : text.substr(start, end - start));
        if (end == string::npos) break;
        start = end + 1;
      }
    }
    add_dir("/system/etc/security/cacerts");
    add_dir("/apex/com.android.conscrypt/cacerts");

    size_t parsed = 0;
    std::unordered_set<uint64_t> seen_inodes;
    for (const string& dir : dirs) {
      DIR* handle = opendir(dir.c_str());
      if (handle == nullptr) continue;
      while (struct dirent* entry = readdir(handle)) {
        if (entry->d_name[0] == '.') continue;
        const string path = dir + "/" + entry->d_name;
        struct stat st{};
        if (stat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) continue;
        const uint64_t inode_key =
            (static_cast<uint64_t>(st.st_dev) << 32) ^
            (static_cast<uint64_t>(st.st_ino) & 0xFFFFFFFFull);
        if (!seen_inodes.insert(inode_key).second) continue;
        string data;
        if (!readFileLimited(path, data) || data.empty()) continue;
        const bool pem = data.contains("-----BEGIN");
        const size_t len = pem ? data.size() + 1 : data.size();
        vector<unsigned char> buffer(data.begin(), data.end());
        if (pem) buffer.push_back(0);
        if (mbedtls_x509_crt_parse(&ca_chain_, buffer.data(), len) >= 0) {
          ++parsed;
        }
      }
      closedir(handle);
    }
    ca_count_ = parsed;
    return parsed > 0;
  }

  vector<Upstream> upstreams_;
  vector<sockaddr_in> bootstrap_;
  int timeout_ms_ = 5000;
  bool verbose_ = false;

  mbedtls_x509_crt ca_chain_;
  bool ca_inited_ = false;
  size_t ca_count_ = 0;

  int wake_read_ = -1;
  int wake_write_ = -1;

  mutex job_mu_;
  std::condition_variable job_cv_;
  std::condition_variable fetch_cv_;
  std::deque<Job> jobs_;
  std::deque<Job> fetch_jobs_;
  atomic<bool> stopping_{false};
  bool started_ = false;
  vector<std::thread> workers_;
  std::thread fetch_worker_;

  mutex completion_mu_;
  vector<Completion> completions_;

  mutex fetch_mu_;
  vector<FetchCompletion> fetch_completions_;

  mutex pool_mu_;
  vector<vector<unique_ptr<TlsConnection>>> pool_;

  mutex resolver_mu_;
  std::condition_variable resolver_cv_;
  std::unordered_map<string, CachedAddress> resolver_cache_;
  std::unordered_map<string, ResolverFailure> resolver_failures_;
  std::unordered_set<string> resolving_;

  mutex error_log_mu_;
  std::unordered_map<string, Clock::time_point> last_error_log_;
};

bool parseUpstream(const string& spec, Upstream& out, string& error) {
  error.clear();
  out = Upstream{};
  out.display = spec;

  if (spec.empty()) {
    error = "empty upstream";
    return false;
  }

  if (startsWith(spec, "https://")) {
    string rest = spec.substr(8);
    if (rest.empty()) {
      error = "missing HTTPS host";
      return false;
    }
    const size_t slash = rest.find('/');
    const string authority = slash == string::npos ? rest : rest.substr(0, slash);
    string path = slash == string::npos ? "/dns-query" : rest.substr(slash);
    if (path.empty() || path[0] != '/') {
      error = "invalid HTTPS path";
      return false;
    }
    for (const unsigned char c : path) {
      if (c <= 0x20 || c >= 0x7F) {
        error = "invalid HTTPS path";
        return false;
      }
    }
    string host;
    uint16_t port = 443;
    bool ip_literal = false;
    sockaddr_in address{};
    if (!parseAuthority(authority, 443, host, port, ip_literal, address, error)) {
      return false;
    }
    out.kind = Upstream::Kind::Https;
    out.host = move(host);
    out.port = port;
    out.path = move(path);
    out.ip_literal = ip_literal;
    out.address = address;
    return true;
  }

  if (startsWith(spec, "tls://") || startsWith(spec, "dot://")) {
    const string rest = spec.substr(6);
    if (rest.empty() || rest.contains('/')) {
      error = "invalid TLS upstream";
      return false;
    }
    string host;
    uint16_t port = 853;
    bool ip_literal = false;
    sockaddr_in address{};
    if (!parseAuthority(rest, 853, host, port, ip_literal, address, error)) {
      return false;
    }
    out.kind = Upstream::Kind::Tls;
    out.host = move(host);
    out.port = port;
    out.ip_literal = ip_literal;
    out.address = address;
    return true;
  }

  if (startsWith(spec, "udp://") || startsWith(spec, "tcp://")) {
    const bool tcp = startsWith(spec, "tcp://");
    const string rest = spec.substr(6);
    if (!parsePlainEndpoint(rest, 53, out.address, error)) return false;
    out.kind = tcp ? Upstream::Kind::Tcp : Upstream::Kind::Udp;
    out.port = ntohs(out.address.sin_port);
    out.ip_literal = true;
    out.host = spec.substr(6, spec.rfind(':') == string::npos ? string::npos : spec.rfind(':') - 6);
    return true;
  }

  if (spec.contains("://")) {
    error = "unsupported upstream scheme";
    return false;
  }

  if (!parsePlainEndpoint(spec, 53, out.address, error)) return false;
  out.kind = Upstream::Kind::Udp;
  out.port = ntohs(out.address.sin_port);
  out.ip_literal = true;
  const size_t colon = spec.rfind(':');
  out.host = colon == string::npos ? spec : spec.substr(0, colon);
  return true;
}

TlsUpstreamClient::TlsUpstreamClient(const vector<Upstream>& upstreams,
                                     const vector<sockaddr_in>& bootstrap, int timeout_ms,
                                     bool verbose)
    : impl_(make_unique<Impl>(upstreams, bootstrap, timeout_ms, verbose)) {}

TlsUpstreamClient::~TlsUpstreamClient() = default;

bool TlsUpstreamClient::start() { return impl_->start(); }

int TlsUpstreamClient::wakeFd() const { return impl_->wakeFd(); }

void TlsUpstreamClient::submit(int query_id, uint64_t token, size_t upstream_index,
                               vector<uint8_t> query,
                               std::shared_ptr<std::atomic<bool>> cancel) {
  impl_->submit(query_id, token, upstream_index, move(query), move(cancel));
}

void TlsUpstreamClient::drainCompletions(vector<Completion>& out) { impl_->drainCompletions(out); }

bool TlsUpstreamClient::submitFetch(uint64_t token, const string& url, size_t max_bytes) {
  return impl_->submitFetch(token, url, max_bytes);
}

void TlsUpstreamClient::drainFetches(vector<FetchCompletion>& out) { impl_->drainFetches(out); }

void TlsUpstreamClient::stop() { impl_->stop(); }

void TlsUpstreamClient::pruneIdle() { impl_->pruneIdle(); }

} // namespace agh
