#include "note_share/crypto.hpp"

#include <gtest/gtest.h>

#include <stdexcept>
#include <vector>

#define REQUIRE_CRYPTO()                                                             \
  do {                                                                               \
    if (!note_share::crypto::is_implemented()) {                                     \
      GTEST_SKIP() << "Person 1: doi is_implemented() tra ve true";                  \
    }                                                                                \
  } while (0)

TEST(Crypto, RoundTrip) {
  REQUIRE_CRYPTO();
  const auto key = note_share::crypto::generate_note_key();
  const std::vector<std::uint8_t> plain{'h', 'e', 'l', 'l', 'o'};
  const auto sealed = note_share::crypto::encrypt(key, plain);
  EXPECT_EQ(sealed.ciphertext.size(), plain.size());
  EXPECT_EQ(note_share::crypto::decrypt(key, sealed), plain);
}

TEST(Crypto, EmptyPlaintext) {
  REQUIRE_CRYPTO();
  const auto key = note_share::crypto::generate_note_key();
  const std::vector<std::uint8_t> plain;
  const auto sealed = note_share::crypto::encrypt(key, plain);
  EXPECT_EQ(note_share::crypto::decrypt(key, sealed), plain);
}

TEST(Crypto, WrongKeyRejected) {
  REQUIRE_CRYPTO();
  const auto key_a = note_share::crypto::generate_note_key();
  const auto key_b = note_share::crypto::generate_note_key();
  const std::vector<std::uint8_t> plain{'x'};
  const auto sealed = note_share::crypto::encrypt(key_a, plain);
  EXPECT_THROW(note_share::crypto::decrypt(key_b, sealed), std::runtime_error);
}

TEST(Crypto, TamperRejected) {
  REQUIRE_CRYPTO();
  const auto key = note_share::crypto::generate_note_key();
  const std::vector<std::uint8_t> plain{'a', 'b', 'c'};
  auto sealed = note_share::crypto::encrypt(key, plain);
  sealed.ciphertext[0] ^= 0x01;
  EXPECT_THROW(note_share::crypto::decrypt(key, sealed), std::runtime_error);
}

TEST(Crypto, SerializeRoundTrip) {
  REQUIRE_CRYPTO();
  const auto key = note_share::crypto::generate_note_key();
  const std::vector<std::uint8_t> plain{'n', 'o', 't', 'e'};
  const auto sealed = note_share::crypto::encrypt(key, plain);
  const auto bytes = note_share::crypto::serialize(sealed);
  const auto back = note_share::crypto::deserialize(bytes);
  EXPECT_EQ(note_share::crypto::decrypt(key, back), plain);
}

TEST(Crypto, SessionKeyAgreesAndWrapsNoteKey) {
  REQUIRE_CRYPTO();
  const auto alice = note_share::crypto::generate_x25519_keypair();
  const auto bob = note_share::crypto::generate_x25519_keypair();
  const auto alice_session = note_share::crypto::derive_session_key(alice.secret_key, bob.public_key);
  const auto bob_session = note_share::crypto::derive_session_key(bob.secret_key, alice.public_key);
  EXPECT_EQ(alice_session, bob_session);

  const auto note_key = note_share::crypto::generate_note_key();
  const auto wrapped = note_share::crypto::wrap_key(alice_session, note_key);
  EXPECT_EQ(note_share::crypto::unwrap_key(bob_session, wrapped), note_key);
}

TEST(Crypto, FragmentRoundTrip) {
  REQUIRE_CRYPTO();
  const auto key = note_share::crypto::generate_note_key();
  const auto fragment = note_share::crypto::key_to_fragment(key);
  EXPECT_EQ(fragment.find('+'), std::string::npos);
  EXPECT_EQ(fragment.find('/'), std::string::npos);
  EXPECT_EQ(note_share::crypto::key_from_fragment(fragment), key);
}

TEST(Crypto, TwoNotesUseDifferentKeys) {
  REQUIRE_CRYPTO();
  const auto a = note_share::crypto::generate_note_key();
  const auto b = note_share::crypto::generate_note_key();
  EXPECT_NE(a, b);
}

TEST(Crypto, SealNoteKeyForRecipient) {
  REQUIRE_CRYPTO();
  const auto alice = note_share::crypto::generate_x25519_keypair();
  const auto bob = note_share::crypto::generate_x25519_keypair();
  const auto note_key = note_share::crypto::generate_note_key();
  const auto grant = note_share::crypto::seal_note_key_for(alice.secret_key, alice.public_key, bob.public_key, note_key);
  const auto again = note_share::crypto::seal_note_key_for(alice.secret_key, alice.public_key, bob.public_key, note_key);
  EXPECT_NE(grant.sender_public, alice.public_key);
  EXPECT_NE(grant.sender_public, again.sender_public);
  EXPECT_EQ(note_share::crypto::open_note_key(bob.secret_key, grant.sender_public, grant.wrapped_key), note_key);
  EXPECT_EQ(note_share::crypto::open_note_key(bob.secret_key, again.sender_public, again.wrapped_key), note_key);
  const auto first_session = note_share::crypto::derive_session_key(bob.secret_key, grant.sender_public);
  const auto second_session = note_share::crypto::derive_session_key(bob.secret_key, again.sender_public);
  EXPECT_NE(first_session, second_session);

  const auto encoded = note_share::crypto::to_base64url(grant.wrapped_key);
  EXPECT_EQ(note_share::crypto::from_base64url(encoded), grant.wrapped_key);
}
