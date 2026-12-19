#include "core_internal.h"
#include "core_util.h"

#include <chrono>
#include <cstdint>
#include <iterator>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using std::string;
using std::string_view;
using std::vector;

namespace agh {

Cache::Cache(size_t capacity) : capacity_(capacity) {}

bool Cache::get(string_view key, vector<uint8_t>& out, bool allow_stale, bool& stale) {
  stale = false;
  if (capacity_ == 0 || key.empty()) return false;
  auto index_it = index_.find(key);
  if (index_it == index_.end()) return false;

  auto item_it = index_it->second;
  const Clock::time_point now = Clock::now();
  const int64_t elapsed_signed =
      std::chrono::duration_cast<std::chrono::seconds>(now - item_it->second.stored).count();
  const uint64_t elapsed = elapsed_signed > 0 ? static_cast<uint64_t>(elapsed_signed) : 0;
  const CacheEntry& entry = item_it->second;
  constexpr uint64_t STALE_WINDOW_SECONDS = 3600;
  if (elapsed >= entry.min_ttl) {
    if (!allow_stale || elapsed >= entry.min_ttl + STALE_WINDOW_SECONDS) {
      index_.erase(index_it);
      items_.erase(item_it);
      return false;
    }
    stale = true;
  }

  out = entry.response;
  for (const TtlField& field : entry.fields) {
    const uint32_t remaining =
        stale || elapsed >= field.ttl ? 0 : field.ttl - static_cast<uint32_t>(elapsed);
    writeU32(out, field.offset, remaining);
  }
  items_.splice(items_.begin(), items_, item_it);
  return true;
}

void Cache::put(string_view key, const vector<uint8_t>& response, vector<TtlField> fields,
                uint32_t min_ttl) {
  if (capacity_ == 0 || key.empty() || min_ttl == 0) return;

  auto existing = index_.find(key);
  if (existing != index_.end()) {
    auto item_it = existing->second;
    index_.erase(existing);
    items_.erase(item_it);
  }

  if (items_.size() >= capacity_) {
    auto last = std::prev(items_.end());
    index_.erase(string_view(last->first));
    items_.erase(last);
  }

  items_.push_front({string(key), CacheEntry{response, std::move(fields), min_ttl, Clock::now()}});
  auto front = items_.begin();
  index_[string_view(front->first)] = front;
}

} // namespace agh
