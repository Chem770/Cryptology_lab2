#include "note_share/note_store.hpp"

#include "note_share/share_link.hpp"

#include <stdexcept>

namespace note_share {

std::string NoteStore::save(StoredNote note) {
  if (note.owner_id.empty() || note.filename.empty()) {
    throw std::invalid_argument("note is missing owner_id or filename");
  }
  if (note.note_id.empty()) {
    note.note_id = create_share_id();
  }
  for (auto& existing : notes_) {
    if (existing.note_id == note.note_id) {
      existing = std::move(note);
      return existing.note_id;
    }
  }
  const auto id = note.note_id;
  notes_.push_back(std::move(note));
  return id;
}

std::optional<StoredNote> NoteStore::find(const std::string& note_id) const {
  for (const auto& note : notes_) {
    if (note.note_id == note_id) {
      return note;
    }
  }
  return std::nullopt;
}

std::vector<StoredNote> NoteStore::list_for(const std::string& owner_id) const {
  std::vector<StoredNote> mine;
  for (const auto& note : notes_) {
    if (note.owner_id == owner_id) {
      mine.push_back(note);
    }
  }
  return mine;
}

bool NoteStore::remove(const std::string& note_id, const std::string& owner_id) {
  for (auto it = notes_.begin(); it != notes_.end(); ++it) {
    if (it->note_id == note_id && it->owner_id == owner_id) {
      notes_.erase(it);
      return true;
    }
  }
  return false;
}

}  // namespace note_share
