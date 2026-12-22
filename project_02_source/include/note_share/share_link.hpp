#pragma once

// access_allowed kiem tra dieu kien mo link.
// create_share_id va viec luu record nam trong ShareStore.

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
