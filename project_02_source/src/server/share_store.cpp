#include "note_share/share_store.hpp"

#include <random>
#include <stdexcept>

namespace note_share {
namespace {

std::string random_id() {
  std::random_device device;
  std::uniform_int_distribution<int> digits(0, 15);
  std::string id(32, '0');
  constexpr char hex[] = "0123456789abcdef";
  for (char& ch : id) {
    ch = hex[digits(device)];
  }
  return id;
}

}  // namespace

std::string create_share_id() { return random_id(); }

ShareRecord ShareStore::create(const std::string& note_id, const std::string& owner_id,
                               std::int64_t expires_at_unix, int max_views, bool require_auth) {
  if (note_id.empty() || owner_id.empty()) {
    throw std::invalid_argument("share is missing note_id or owner_id");
  }
  ShareRecord record;
  record.note_id = note_id;
  record.owner_id = owner_id;
  record.expires_at_unix = expires_at_unix;
  record.max_views = max_views;
  record.views_used = 0;
  record.require_auth = require_auth;
  record.revoked = false;
  do {
    record.share_id = create_share_id();
  } while (find(record.share_id).has_value());
  shares_.push_back(record);
  return record;
}

std::optional<ShareRecord> ShareStore::find(const std::string& share_id) const {
  for (const auto& share : shares_) {
    if (share.share_id == share_id) {
      return share;
    }
  }
  return std::nullopt;
}

bool ShareStore::revoke(const std::string& share_id) {
  for (auto& share : shares_) {
    if (share.share_id == share_id) {
      share.revoked = true;
      return true;
    }
  }
  return false;
}

bool ShareStore::count_view(const std::string& share_id) {
  for (auto& share : shares_) {
    if (share.share_id == share_id) {
      ++share.views_used;
      return true;
    }
  }
  return false;
}

void ShareStore::remove_for_note(const std::string& note_id) {
  std::erase_if(shares_, [&](const ShareRecord& share) { return share.note_id == note_id; });
}

bool ShareStore::remove(const std::string& share_id) {
  const auto before = shares_.size();
  std::erase_if(shares_, [&](const ShareRecord& share) { return share.share_id == share_id; });
  return shares_.size() != before;
}

std::size_t ShareStore::remove_expired(std::int64_t now_unix) {
  const auto before = shares_.size();
  std::erase_if(shares_, [&](const ShareRecord& share) { return now_unix >= share.expires_at_unix; });
  return before - shares_.size();
}

}  // namespace note_share
