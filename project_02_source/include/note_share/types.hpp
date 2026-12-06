#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace note_share {

struct StoredNote {
  std::string note_id;
  std::string owner_id;
  std::string filename;
  std::vector<std::uint8_t> sealed_bytes;
};

}  // namespace note_share
