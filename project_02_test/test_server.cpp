// Person 3. Bon test nay lap lai dung thu tu goi cua cac handler trong
// src/server/main.cpp (NoteStore, ShareStore, access_allowed), khong mo cong mang.

#include "note_share/note_store.hpp"
#include "note_share/share_link.hpp"
#include "note_share/share_store.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <optional>
#include <vector>

namespace {

constexpr std::int64_t kNow = 1'000'000;

// nonce(12) || ciphertext || tag(16), du dai de giong mot ban ma that.
std::vector<std::uint8_t> sample_sealed() { return std::vector<std::uint8_t>(40, 0xAB); }

std::string add_note(note_share::NoteStore& notes, const std::string& owner) {
  note_share::StoredNote note;
  note.owner_id = owner;
  note.filename = "ghi-chu.txt";
  note.sealed_bytes = sample_sealed();
  return notes.save(std::move(note));
}

// Giong GET /s/{share_id}: find link, access_allowed, find ghi chu, tra ban ma, count_view.
std::optional<std::vector<std::uint8_t>> open_link(const note_share::NoteStore& notes,
                                                   note_share::ShareStore& shares,
                                                   const std::string& share_id, std::int64_t now,
                                                   bool authenticated = false) {
  const auto record = shares.find(share_id);
  if (!record || !note_share::access_allowed(*record, now, authenticated)) {
    return std::nullopt;
  }
  const auto note = notes.find(record->note_id);
  if (!note) {
    return std::nullopt;
  }
  shares.count_view(share_id);
  return note->sealed_bytes;
}

}  // namespace

TEST(Server, CreateSharePersistsRecord) {
  note_share::NoteStore notes;
  note_share::ShareStore shares;
  const auto note_id = add_note(notes, "alice");

  const auto created = shares.create(note_id, "alice", kNow + 60, 3, true);
  ASSERT_FALSE(created.share_id.empty());

  const auto found = shares.find(created.share_id);
  ASSERT_TRUE(found.has_value());
  EXPECT_EQ(found->note_id, note_id);
  EXPECT_EQ(found->owner_id, "alice");
  EXPECT_EQ(found->expires_at_unix, kNow + 60);
  EXPECT_EQ(found->max_views, 3);
  EXPECT_TRUE(found->require_auth);
  EXPECT_EQ(found->views_used, 0);
  EXPECT_FALSE(found->revoked);

  // Hai link tao ra phai co share_id khac nhau.
  EXPECT_NE(created.share_id, shares.create(note_id, "alice", kNow + 60, 0, false).share_id);
}

TEST(Server, OpenLinkReturnsCiphertextAndCountsView) {
  note_share::NoteStore notes;
  note_share::ShareStore shares;
  const auto note_id = add_note(notes, "alice");
  const auto share = shares.create(note_id, "alice", kNow + 60, 2, false);

  const auto first = open_link(notes, shares, share.share_id, kNow);
  ASSERT_TRUE(first.has_value());
  EXPECT_EQ(*first, sample_sealed());
  EXPECT_EQ(shares.find(share.share_id)->views_used, 1);

  ASSERT_TRUE(open_link(notes, shares, share.share_id, kNow).has_value());
  EXPECT_EQ(shares.find(share.share_id)->views_used, 2);

  // Het luot (max_views = 2): bi tu choi va khong dem them.
  EXPECT_FALSE(open_link(notes, shares, share.share_id, kNow).has_value());
  EXPECT_EQ(shares.find(share.share_id)->views_used, 2);
}

TEST(Server, ExpiredLinkIsRefusedAndNotCounted) {
  note_share::NoteStore notes;
  note_share::ShareStore shares;
  const auto note_id = add_note(notes, "alice");
  const auto share = shares.create(note_id, "alice", kNow + 60, 0, false);

  EXPECT_TRUE(open_link(notes, shares, share.share_id, kNow + 59).has_value());
  EXPECT_FALSE(open_link(notes, shares, share.share_id, kNow + 60).has_value());
  EXPECT_EQ(shares.find(share.share_id)->views_used, 1);
}

TEST(Server, LinkThatRequiresLoginRefusesAnonymous) {
  note_share::NoteStore notes;
  note_share::ShareStore shares;
  const auto note_id = add_note(notes, "alice");
  const auto share = shares.create(note_id, "alice", kNow + 60, 0, true);

  EXPECT_FALSE(open_link(notes, shares, share.share_id, kNow, /*authenticated=*/false).has_value());
  EXPECT_TRUE(open_link(notes, shares, share.share_id, kNow, /*authenticated=*/true).has_value());
}

TEST(Server, DeleteNoteRemovesShares) {
  note_share::NoteStore notes;
  note_share::ShareStore shares;
  const auto note_id = add_note(notes, "alice");
  const auto other_id = add_note(notes, "alice");
  const auto share = shares.create(note_id, "alice", kNow + 60, 0, false);
  const auto other_share = shares.create(other_id, "alice", kNow + 60, 0, false);

  // Giong DELETE /notes/{id}: chi chu moi xoa duoc; xoa duoc thi xoa luon link.
  EXPECT_FALSE(notes.remove(note_id, "bob"));
  ASSERT_TRUE(shares.find(share.share_id).has_value());
  ASSERT_TRUE(notes.remove(note_id, "alice"));
  shares.remove_for_note(note_id);

  EXPECT_FALSE(shares.find(share.share_id).has_value());
  EXPECT_FALSE(open_link(notes, shares, share.share_id, kNow).has_value());
  EXPECT_TRUE(shares.find(other_share.share_id).has_value());
}

TEST(Server, RevokeShare) {
  note_share::NoteStore notes;
  note_share::ShareStore shares;
  const auto note_id = add_note(notes, "alice");
  const auto share = shares.create(note_id, "alice", kNow + 60, 0, false);
  ASSERT_TRUE(open_link(notes, shares, share.share_id, kNow).has_value());

  ASSERT_TRUE(shares.revoke(share.share_id));
  EXPECT_TRUE(shares.find(share.share_id)->revoked);
  EXPECT_FALSE(open_link(notes, shares, share.share_id, kNow).has_value());
  EXPECT_FALSE(shares.revoke("khong-ton-tai"));
}
