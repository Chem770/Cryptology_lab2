#pragma once

// ShareRecord va create_share_id: person 3 (server tao id, luu record, tang views_used).
// access_allowed: person 1. Server chi goi ham nay, khong tu viet lai dieu kien.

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

bool rules_implemented();

std::string create_share_id();
bool access_allowed(const ShareRecord& record, std::int64_t now_unix, bool caller_authenticated);

}  // namespace note_share
