#pragma once

// Person 3.
// Server chi luu metadata cua link. Khoa giai ma nam o fragment, do person 1 tao.

#include <cstdint>
#include <string>

namespace note_share {

struct ShareRecord {
  std::string share_id;
  std::string note_id;
  std::string owner_id;
  std::int64_t expires_at_unix = 0;
  int max_views = 0;
  int views_used = 0;
  bool require_auth = false;
  bool revoked = false;
};

std::string create_share_id();
bool access_allowed(const ShareRecord& record, std::int64_t now_unix, bool caller_authenticated);

}  // namespace note_share
