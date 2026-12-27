#pragma once

#include <fcntl.h>
#include <time.h>

#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <unistd.h>
#include <vector>

namespace agh {

inline bool startsWith(const std::string& s, const char* prefix) {
  const size_t n = std::strlen(prefix);
  return s.size() >= n && s.compare(0, n, prefix) == 0;
}

inline bool isDigits(const std::string& s) {
  if (s.empty()) return false;
  for (const unsigned char c : s) {
    if (c < '0' || c > '9') return false;
  }
  return true;
}

inline std::string trimWs(const std::string& s) {
  const size_t begin = s.find_first_not_of(" \t\r\n");
  if (begin == std::string::npos) return {};
  const size_t end = s.find_last_not_of(" \t\r\n");
  return s.substr(begin, end - begin + 1);
}

inline std::string toLowerAscii(std::string s) {
  for (char& c : s) {
    if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
  }
  return s;
}

inline bool parsePortText(const std::string& s, uint16_t& port) {
  if (!isDigits(s)) return false;
  errno = 0;
  char* end = nullptr;
  const long value = std::strtol(s.c_str(), &end, 10);
  if (errno != 0 || end == s.c_str() || *end != '\0' || value < 1 || value > 65535) {
    return false;
  }
  port = static_cast<uint16_t>(value);
  return true;
}

inline void setCloexec(int fd) {
  const int flags = fcntl(fd, F_GETFD, 0);
  if (flags >= 0) fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
}

inline bool setNonblocking(int fd) {
  const int flags = fcntl(fd, F_GETFL, 0);
  return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

inline uint16_t readU16(const uint8_t* p) {
  return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

inline uint32_t readU32(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

inline void writeU16(std::vector<uint8_t>& data, size_t offset, uint16_t value) {
  if (offset + 2 > data.size()) return;
  data[offset] = static_cast<uint8_t>(value >> 8);
  data[offset + 1] = static_cast<uint8_t>(value & 0xFF);
}

inline void writeU32(std::vector<uint8_t>& data, size_t offset, uint32_t value) {
  if (offset + 4 > data.size()) return;
  data[offset] = static_cast<uint8_t>(value >> 24);
  data[offset + 1] = static_cast<uint8_t>((value >> 16) & 0xFF);
  data[offset + 2] = static_cast<uint8_t>((value >> 8) & 0xFF);
  data[offset + 3] = static_cast<uint8_t>(value & 0xFF);
}

inline bool skipName(const uint8_t* data, size_t len, size_t& offset) {
  size_t pos = offset;
  size_t end = 0;
  int jumps = 0;
  while (true) {
    if (pos >= len) return false;
    const uint8_t b = data[pos];
    if (b == 0) {
      if (end == 0) end = pos + 1;
      break;
    }
    if ((b & 0xC0) == 0xC0) {
      if (pos + 1 >= len) return false;
      if (end == 0) end = pos + 2;
      const size_t ptr = static_cast<size_t>(((b & 0x3F) << 8) | data[pos + 1]);
      if (ptr >= len || ++jumps > 128) return false;
      pos = ptr;
      continue;
    }
    if (b & 0xC0) return false;
    pos += 1u + b;
    if (pos > len) return false;
  }
  offset = end;
  return true;
}

inline void coreLog(const char* format, ...) {
  char message[1024];
  va_list args;
  va_start(args, format);
  std::vsnprintf(message, sizeof message, format, args);
  va_end(args);

  const time_t now = std::time(nullptr);
  struct tm local{};
  localtime_r(&now, &local);
  char timestamp[32] = {0};
  std::strftime(timestamp, sizeof timestamp, "%Y-%m-%d %H:%M:%S", &local);

  char line[1280];
  const int length =
      std::snprintf(line, sizeof line, "[%s] [aghcore] %s\n", timestamp, message);
  if (length <= 0) return;
  size_t remaining = static_cast<size_t>(length);
  if (remaining >= sizeof line) remaining = sizeof line - 1;
  const char* data = line;
  while (remaining > 0) {
    const ssize_t written = ::write(STDERR_FILENO, data, remaining);
    if (written < 0) {
      if (errno == EINTR) continue;
      break;
    }
    data += written;
    remaining -= static_cast<size_t>(written);
  }
}

} // namespace agh
