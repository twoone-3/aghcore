#pragma once

#include <netinet/in.h>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace agh {

struct Upstream {
  enum class Kind { Udp, Tcp, Tls, Https };

  Kind kind = Kind::Udp;
  std::string host;
  uint16_t port = 53;
  std::string path;
  bool ip_literal = false;
  sockaddr_in address{};
  std::string display;
};

// Parse:
//   IP[:PORT] / udp://IP[:PORT] / tcp://IP[:PORT]
//   tls://HOST[:PORT] / dot://HOST[:PORT]  (default 853)
//   https://HOST[:PORT][/PATH]              (default 443, /dns-query)
bool parseUpstream(const std::string& spec, Upstream& out, std::string& error);

// Bind a socket to a local port in kUpstreamBypassSportMin..Max so the
// iptables bypass rule can identify aghcore's own port-53 queries.
bool bindBypassSocket(int fd);

class TlsUpstreamClient {
public:
  struct Completion {
    int query_id = 0;
    uint64_t token = 0;
    std::vector<uint8_t> response;
    std::string error;
  };

  struct FetchCompletion {
    uint64_t token = 0;
    std::string body;
    std::string error;
  };

  TlsUpstreamClient(const std::vector<Upstream>& upstreams,
                    const std::vector<sockaddr_in>& bootstrap, int timeout_ms, bool verbose);
  ~TlsUpstreamClient();

  TlsUpstreamClient(const TlsUpstreamClient&) = delete;
  TlsUpstreamClient& operator=(const TlsUpstreamClient&) = delete;

  bool start();
  int wakeFd() const;
  void submit(int query_id, uint64_t token, size_t upstream_index, std::vector<uint8_t> query);
  void drainCompletions(std::vector<Completion>& out);

  // Download an HTTPS text document (used for automatic rule updates).
  // Redirects are followed; TLS certificate verification is mandatory.
  void submitFetch(uint64_t token, const std::string& url, size_t max_bytes);
  void drainFetches(std::vector<FetchCompletion>& out);

  void stop();

private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

} // namespace agh
