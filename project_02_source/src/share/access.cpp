#include "note_share/share_link.hpp"

namespace note_share {

bool rules_implemented() { return true; }

bool access_allowed(const ShareRecord& record, std::int64_t now_unix, bool caller_authenticated) {
  if (record.revoked) {
    return false;
  }
  if (now_unix >= record.expires_at_unix) {
    return false;
  }
  if (record.max_views != 0 && record.views_used >= record.max_views) {
    return false;
  }
  if (record.require_auth && !caller_authenticated) {
    return false;
  }
  return true;
}

}  // namespace note_share
