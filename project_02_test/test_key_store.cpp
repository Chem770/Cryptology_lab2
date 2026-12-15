#include "note_share/key_store.hpp"

#include <gtest/gtest.h>

TEST(KeyStore, SavesAndFindsPublicKey) {
  note_share::KeyStore store;
  const auto alice = note_share::crypto::generate_x25519_keypair();
  store.save_public_key("alice", alice.public_key);
  const auto found = store.find_public_key("alice");
  ASSERT_TRUE(found.has_value());
  EXPECT_EQ(*found, alice.public_key);
  EXPECT_FALSE(store.find_public_key("missing").has_value());
}

TEST(KeyStore, ListsGrantsForRecipientOnly) {
  note_share::KeyStore store;
  const auto alice = note_share::crypto::generate_x25519_keypair();
  const auto bob = note_share::crypto::generate_x25519_keypair();
  const auto note_key = note_share::crypto::generate_note_key();
  const auto sealed = note_share::crypto::seal_note_key_for(alice.secret_key, alice.public_key, bob.public_key, note_key);

  note_share::KeyGrant grant;
  grant.grant_id = "g1";
  grant.note_id = "n1";
  grant.sender_id = "alice";
  grant.recipient_id = "bob";
  grant.sender_public = sealed.sender_public;
  grant.wrapped_key = sealed.wrapped_key;
  store.save_grant(grant);

  note_share::KeyGrant other = grant;
  other.grant_id = "g2";
  other.recipient_id = "carol";
  store.save_grant(other);

  const auto bobs = store.grants_for("bob");
  ASSERT_EQ(bobs.size(), 1u);
  EXPECT_EQ(bobs[0].grant_id, "g1");
  EXPECT_EQ(note_share::crypto::open_note_key(bob.secret_key, bobs[0].sender_public, bobs[0].wrapped_key), note_key);
  EXPECT_TRUE(store.grants_for("alice").empty());
}
