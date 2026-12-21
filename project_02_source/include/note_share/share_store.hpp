#pragma once

// Person 3 goi tu HTTP handler.
// Tao link, huy link, tang luot xem. Dieu kien mo link van la access_allowed.

#include "note_share/share_link.hpp"

#include <cstddef>
#include <optional>
#include <string>
#include <vector>

namespace note_share {

class ShareStore {
 public:
  ShareRecord create(const std::string& note_id, const std::string& owner_id, std::int64_t expires_at_unix,
                     int max_views, bool require_auth);
  std::optional<ShareRecord> find(const std::string& share_id) const;
  bool revoke(const std::string& share_id);
  bool count_view(const std::string& share_id);
  void remove_for_note(const std::string& note_id);
  bool remove(const std::string& share_id);
  std::size_t remove_expired(std::int64_t now_unix);

 private:
  std::vector<ShareRecord> shares_;
};

}  // namespace note_share
