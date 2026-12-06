#include "note_share/share_link.hpp"

#include <stdexcept>

namespace note_share {

bool rules_implemented() { return false; }

bool access_allowed(const ShareRecord&, std::int64_t, bool) {
  throw std::logic_error("person 1: access_allowed");
}

}  // namespace note_share
