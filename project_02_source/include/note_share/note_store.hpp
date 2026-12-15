#pragma once

// Person 3 goi tu HTTP handler. Kho chi luu ban ma, khong luu plaintext va khong luu khoa.

#include "note_share/types.hpp"

#include <optional>
#include <string>
#include <vector>

namespace note_share {

class NoteStore {
 public:
  std::string save(StoredNote note);
  std::optional<StoredNote> find(const std::string& note_id) const;
  std::vector<StoredNote> list_for(const std::string& owner_id) const;
  bool remove(const std::string& note_id, const std::string& owner_id);

 private:
  std::vector<StoredNote> notes_;
};

}  // namespace note_share
