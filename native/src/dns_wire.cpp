#include "core_internal.h"
#include "core_util.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

using std::array;
using std::string;
using std::string_view;
using std::to_string;
using std::vector;

namespace agh {
namespace {

constexpr uint16_t TYPE_A = 1;
constexpr uint16_t TYPE_SOA = 6;
constexpr uint16_t TYPE_AAAA = 28;
constexpr uint16_t TYPE_OPT = 41;
constexpr uint32_t BLOCKED_TTL = 10;

bool parseNameTo(const uint8_t* data, size_t len, size_t start, char* out, size_t capacity,
                 size_t& out_len, size_t& next) {
  out_len = 0;
  if (capacity == 0) return false;
  size_t pos = start;
  size_t end_pos = 0;
  int jumps = 0;
  int labels = 0;

  while (true) {
    if (pos >= len) return false;
    const uint8_t length = data[pos];
    if (length == 0) {
      if (end_pos == 0) end_pos = pos + 1;
      break;
    }

    if ((length & 0xC0) == 0xC0) {
      if (pos + 1 >= len) return false;
      if (end_pos == 0) end_pos = pos + 2;
      const uint16_t pointer = static_cast<uint16_t>(((length & 0x3F) << 8) | data[pos + 1]);
      if (pointer >= len) return false;
      if (++jumps > 128) return false;
      pos = pointer;
      continue;
    }

    if ((length & 0xC0) != 0) return false;
    const size_t label_len = length;
    if (label_len > 63 || pos + 1 + label_len > len) return false;
    if (++labels > 128) return false;
    if (out_len != 0) {
      if (out_len + 1 > 253) return false;
      out[out_len++] = '.';
    }
    if (out_len + label_len > 253 || out_len + label_len >= capacity) return false;

    for (size_t i = 0; i < label_len; ++i) {
      unsigned char c = data[pos + 1 + i];
      if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c - 'A' + 'a');
      out[out_len++] = static_cast<char>(c);
    }
    pos += 1 + label_len;
  }

  if (end_pos == 0) return false;
  out[out_len] = 0;
  next = end_pos;
  return true;
}

void appendOpt(vector<uint8_t>& response) {
  const uint16_t arcount = readU16(response.data() + 10);
  writeU16(response, 10, static_cast<uint16_t>(arcount + 1));
  static const uint8_t opt[] = {
      0x00,                   // root name
      0x00, 0x29,             // type OPT (41)
      0x04, 0xD0,             // UDP payload size 1232
      0x00, 0x00, 0x00, 0x00, // extended RCODE, version, flags
      0x00, 0x00,             // RDLENGTH
  };
  response.insert(response.end(), opt, opt + sizeof opt);
}

vector<uint8_t> buildBaseResponse(const vector<uint8_t>& request, const ParsedQuery& query,
                                  uint8_t rcode, uint16_t ancount, uint16_t arcount) {
  const size_t question_len = query.question_end > 12 ? query.question_end - 12 : 0;
  vector<uint8_t> response(12 + question_len, 0);
  if (question_len > 0 && request.size() >= query.question_end) {
    std::memcpy(response.data() + 12, request.data() + 12, question_len);
  }

  writeU16(response, 0, query.id);
  const uint16_t flags = static_cast<uint16_t>(0x8000 | (query.flags & 0x7900) | 0x0080 |
                                               (query.flags & 0x0010) | (rcode & 0x0F));
  writeU16(response, 2, flags);
  writeU16(response, 4, question_len > 0 ? 1 : 0);
  writeU16(response, 6, ancount);
  writeU16(response, 8, 0);
  writeU16(response, 10, arcount);
  return response;
}

} // namespace

bool parseQuery(const vector<uint8_t>& msg, ParsedQuery& query) {
  if (msg.size() < 12) return false;

  query.id = readU16(msg.data());
  query.flags = readU16(msg.data() + 2);
  if ((query.flags & 0x8000) != 0) return false; // not a query
  if (readU16(msg.data() + 4) != 1) return false;

  size_t offset = 12;
  size_t next = 0;
  size_t pos = offset;
  size_t labels = 0;
  query.qname_len = 0;
  while (true) {
    if (pos >= msg.size()) return false;
    const uint8_t length = msg[pos];
    if (length == 0) {
      offset = pos + 1;
      break;
    }
    if ((length & 0xC0) != 0 || length > 63) return false;
    if (++labels > 128) return false;
    if (query.qname_len != 0) {
      if (query.qname_len + 1 > 253) return false;
      query.qname[query.qname_len++] = '.';
    }
    if (query.qname_len + length > 253 || pos + 1 + length > msg.size()) return false;
    for (uint8_t i = 0; i < length; ++i) {
      unsigned char c = msg[pos + 1 + i];
      if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c - 'A' + 'a');
      query.qname[query.qname_len++] = static_cast<char>(c);
    }
    pos += 1 + length;
  }
  query.qname[query.qname_len] = '\0';
  next = offset;
  offset = next;
  if (offset + 4 > msg.size()) return false;

  query.qtype = readU16(msg.data() + offset);
  query.qclass = readU16(msg.data() + offset + 2);
  offset += 4;
  query.question_end = offset;
  query.edns = false;
  query.edns_do = false;
  query.edns_ecs = false;
  query.ecs_option.clear();
  query.udp_size = 512;

  const uint16_t ancount = readU16(msg.data() + 6);
  const uint16_t nscount = readU16(msg.data() + 8);
  const uint16_t arcount = readU16(msg.data() + 10);
  const uint32_t records = static_cast<uint32_t>(ancount) + nscount + arcount;
  if (records > 128) return false;

  for (uint32_t i = 0; i < records; ++i) {
    if (!skipName(msg.data(), msg.size(), offset)) return false;
    if (offset + 10 > msg.size()) return false;

    const uint16_t type = readU16(msg.data() + offset);
    const uint16_t cls = readU16(msg.data() + offset + 2);
    const uint16_t rdlength = readU16(msg.data() + offset + 8);
    if (offset + 10 + rdlength > msg.size()) return false;

    if (type == TYPE_OPT) {
      if (!query.edns) {
        query.edns = true;
        uint16_t size = cls;
        if (size < 512) size = 512;
        if (size > 4096) size = 4096;
        query.udp_size = size;
      }
      const uint32_t extended_ttl = readU32(msg.data() + offset + 4);
      if ((extended_ttl & 0x8000u) != 0) query.edns_do = true;
      const size_t rdata_start = offset + 10;
      const size_t rdata_end = rdata_start + rdlength;
      size_t option_pos = rdata_start;
      while (option_pos + 4 <= rdata_end) {
        const uint16_t option_code = readU16(msg.data() + option_pos);
        const uint16_t option_len = readU16(msg.data() + option_pos + 2);
        option_pos += 4;
        if (option_pos + option_len > rdata_end) break;
        if (option_code == 8 && !query.edns_ecs) {
          if (option_len > 64) return false;
          query.edns_ecs = true;
          query.ecs_option.assign(reinterpret_cast<const char*>(msg.data() + option_pos),
                                  option_len);
        }
        option_pos += option_len;
      }
    }
    offset += 10 + rdlength;
  }

  return offset == msg.size();
}

vector<uint8_t> buildHeaderError(const vector<uint8_t>& request, uint8_t rcode) {
  vector<uint8_t> response(12, 0);
  if (request.size() >= 2) {
    response[0] = request[0];
    response[1] = request[1];
  }
  const uint16_t source_flags = request.size() >= 4 ? readU16(request.data() + 2) : 0;
  const uint16_t flags =
      static_cast<uint16_t>(0x8000 | (source_flags & 0x7900) | 0x0080 | (rcode & 0x0F));
  writeU16(response, 2, flags);
  return response;
}

vector<uint8_t> buildBlockedResponse(const vector<uint8_t>& request, const ParsedQuery& query,
                                     bool nxdomain) {
  if (nxdomain) {
    vector<uint8_t> response = buildBaseResponse(request, query, 3, 0, 0);
    if (query.edns) appendOpt(response);
    return response;
  }

  const bool null_answer = query.qclass == 1 && (query.qtype == TYPE_A || query.qtype == TYPE_AAAA);
  vector<uint8_t> response = buildBaseResponse(request, query, 0, null_answer ? 1 : 0, 0);

  if (null_answer) {
    const uint16_t rdata_len = query.qtype == TYPE_A ? 4 : 16;
    const uint8_t record[12] = {
        0xC0, 0x0C,                                                      // pointer to question name
        0x00, 0x00,                                                      // type, filled below
        0x00, 0x01,                                                      // class IN
        0x00, 0x00, 0x00, static_cast<uint8_t>(BLOCKED_TTL), 0x00, 0x00, // RDLENGTH, filled below
    };
    vector<uint8_t> answer(record, record + sizeof record);
    writeU16(answer, 2, query.qtype);
    writeU16(answer, 10, rdata_len);
    response.insert(response.end(), answer.begin(), answer.end());
    response.insert(response.end(), rdata_len, 0);
  }

  if (query.edns) appendOpt(response);
  return response;
}

vector<uint8_t> buildServfail(const vector<uint8_t>& request, const ParsedQuery& query) {
  vector<uint8_t> response = buildBaseResponse(request, query, 2, 0, 0);
  if (query.edns) appendOpt(response);
  return response;
}

vector<uint8_t> buildRefused(const vector<uint8_t>& request, const ParsedQuery& query) {
  vector<uint8_t> response = buildBaseResponse(request, query, 5, 0, 0);
  if (query.edns) appendOpt(response);
  return response;
}

vector<uint8_t> truncateForUdp(const vector<uint8_t>& response, const ParsedQuery& query) {
  if (response.size() < 12) return {};
  size_t offset = 12;
  if (!skipName(response.data(), response.size(), offset)) return {};
  if (offset + 4 > response.size()) return {};
  offset += 4;

  vector<uint8_t> out(response.begin(), response.begin() + offset);
  const uint16_t flags = static_cast<uint16_t>(readU16(out.data() + 2) | 0x0200);
  writeU16(out, 2, flags);
  writeU16(out, 4, 1);
  writeU16(out, 6, 0);
  writeU16(out, 8, 0);
  writeU16(out, 10, 0);
  (void)query;
  return out;
}

bool collectCacheInfo(const vector<uint8_t>& message, vector<TtlField>& fields,
                      uint32_t& cache_ttl) {
  fields.clear();
  cache_ttl = 0;
  if (message.size() < 12) return false;

  const uint16_t flags = readU16(message.data() + 2);
  const uint16_t rcode = flags & 0x000F;
  const uint16_t qdcount = readU16(message.data() + 4);
  const uint16_t counts[3] = {
      readU16(message.data() + 6),
      readU16(message.data() + 8),
      readU16(message.data() + 10),
  };
  const uint32_t total = static_cast<uint32_t>(qdcount) + counts[0] + counts[1] + counts[2];
  if (total > 4096) return false;

  size_t offset = 12;
  for (uint16_t i = 0; i < qdcount; ++i) {
    if (!skipName(message.data(), message.size(), offset)) return false;
    if (offset + 4 > message.size()) return false;
    offset += 4;
  }

  uint32_t min_all = UINT32_MAX;
  bool have_soa = false;
  uint32_t soa_ttl = 0;
  for (uint16_t section = 0; section < 3; ++section) {
    for (uint16_t i = 0; i < counts[section]; ++i) {
      if (!skipName(message.data(), message.size(), offset)) return false;
      if (offset + 10 > message.size()) return false;

      const uint16_t type = readU16(message.data() + offset);
      const uint32_t ttl = readU32(message.data() + offset + 4);
      const uint16_t rdlength = readU16(message.data() + offset + 8);
      if (offset + 10 + rdlength > message.size()) return false;

      if (type != TYPE_OPT) {
        const uint32_t capped_ttl = std::min(ttl, static_cast<uint32_t>(3600));
        fields.push_back({offset + 4, capped_ttl});
        if (capped_ttl < min_all) min_all = capped_ttl;
      }
      if (section == 1 && type == TYPE_SOA && rdlength >= 22) {
        const size_t rdata = offset + 10;
        const size_t rdata_end = rdata + rdlength;
        size_t after_mname = rdata;
        if (skipName(message.data(), message.size(), after_mname) && after_mname < rdata_end &&
            skipName(message.data(), message.size(), after_mname) &&
            after_mname + 20 <= rdata_end) {
          const uint32_t minimum = readU32(message.data() + after_mname + 16);
          soa_ttl = std::min(std::min(ttl, minimum), static_cast<uint32_t>(3600));
          have_soa = true;
        }
      }
      offset += 10 + rdlength;
    }
  }

  if (offset != message.size()) return false;
  const bool positive = rcode == 0 && counts[0] > 0;
  const bool negative = rcode == 3 || (rcode == 0 && counts[0] == 0);
  if (positive) {
    if (min_all != UINT32_MAX) cache_ttl = min_all;
  } else if (negative && have_soa) {
    cache_ttl = soa_ttl;
    if (min_all != UINT32_MAX && min_all < cache_ttl) cache_ttl = min_all;
  }
  return true;
}

bool responseMatches(const vector<uint8_t>& response, uint16_t expected_id,
                     const ParsedQuery& query, bool& truncated) {
  if (response.size() < 12) return false;
  if (readU16(response.data()) != expected_id) return false;

  const uint16_t flags = readU16(response.data() + 2);
  if ((flags & 0x8000) == 0) return false;
  truncated = (flags & 0x0200) != 0;
  if (readU16(response.data() + 4) != 1) return false;

  size_t offset = 12;
  array<char, 256> name{};
  size_t name_len = 0;
  if (!parseNameTo(response.data(), response.size(), 12, name.data(), name.size(), name_len,
                   offset))
    return false;
  if (offset + 4 > response.size()) return false;

  return string_view(name.data(), name_len) == query.qnameView() &&
         readU16(response.data() + offset) == query.qtype &&
         readU16(response.data() + offset + 2) == query.qclass;
}

string dnsTypeText(uint16_t type) {
  switch (type) {
    case 1:
      return "A";
    case 2:
      return "NS";
    case 5:
      return "CNAME";
    case 6:
      return "SOA";
    case 12:
      return "PTR";
    case 15:
      return "MX";
    case 16:
      return "TXT";
    case 28:
      return "AAAA";
    case 33:
      return "SRV";
    case 43:
      return "DS";
    case 46:
      return "RRSIG";
    case 47:
      return "NSEC";
    case 48:
      return "DNSKEY";
    case 50:
      return "NSEC3";
    case 52:
      return "TLSA";
    case 64:
      return "SVCB";
    case 65:
      return "HTTPS";
    case 255:
      return "ANY";
    case 257:
      return "CAA";
    default:
      return "TYPE" + to_string(type);
  }
}

} // namespace agh
