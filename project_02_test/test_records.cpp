#include "note_share/note_store.hpp"
#include "note_share/share_store.hpp"

#include <gtest/gtest.h>

namespace {

note_share::StoredNote sample_note(std::string owner, std::string filename) {
  note_share::StoredNote note;
  note.owner_id = std::move(owner);
  note.filename = std::move(filename);
  note.sealed_bytes = {1, 2, 3};
  return note;
}

}  // namespace

TEST(NoteStore, ListsOnlyTheOwnersNotes) {
  note_share::NoteStore notes;
  const auto alice_id = notes.save(sample_note("alice", "a.txt"));
  notes.save(sample_note("bob", "b.txt"));

  const auto alices = notes.list_for("alice");
  ASSERT_EQ(alices.size(), 1u);
  EXPECT_EQ(alices[0].note_id, alice_id);
  EXPECT_EQ(alices[0].sealed_bytes, (std::vector<std::uint8_t>{1, 2, 3}));
}

TEST(NoteStore, RemoveRequiresOwner) {
  note_share::NoteStore notes;
  const auto id = notes.save(sample_note("alice", "a.txt"));
  EXPECT_FALSE(notes.remove(id, "bob"));
  EXPECT_TRUE(notes.find(id).has_value());
  EXPECT_TRUE(notes.remove(id, "alice"));
  EXPECT_FALSE(notes.find(id).has_value());
}

TEST(ShareStore, CreateFindRevokeAndCountView) {
  note_share::ShareStore shares;
  const auto created = shares.create("n1", "alice", 1000, 2, false);
  EXPECT_FALSE(created.share_id.empty());
  EXPECT_EQ(created.views_used, 0);

  ASSERT_TRUE(shares.count_view(created.share_id));
  const auto found = shares.find(created.share_id);
  ASSERT_TRUE(found.has_value());
  EXPECT_EQ(found->views_used, 1);

  ASSERT_TRUE(shares.revoke(created.share_id));
  EXPECT_TRUE(shares.find(created.share_id)->revoked);
  EXPECT_FALSE(shares.revoke("missing"));
}

TEST(ShareStore, RemoveForNoteDropsOnlyThatNotesLinks) {
  note_share::ShareStore shares;
  const auto first = shares.create("n1", "alice", 1000, 0, false);
  const auto second = shares.create("n2", "alice", 1000, 0, false);
  shares.remove_for_note("n1");
  EXPECT_FALSE(shares.find(first.share_id).has_value());
  EXPECT_TRUE(shares.find(second.share_id).has_value());
}

TEST(ShareStore, RemoveExpiredDropsOnlyExpiredLinks) {
  note_share::ShareStore shares;
  const auto expired = shares.create("n1", "alice", 1000, 0, false);
  const auto live = shares.create("n2", "alice", 2000, 0, false);
  EXPECT_EQ(shares.remove_expired(1000), 1u);
  EXPECT_FALSE(shares.find(expired.share_id).has_value());
  EXPECT_TRUE(shares.find(live.share_id).has_value());
}

TEST(Records, TwoGeneratedIdsDiffer) {
  EXPECT_NE(note_share::create_share_id(), note_share::create_share_id());
}
