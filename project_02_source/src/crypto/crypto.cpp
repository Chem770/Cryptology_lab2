#include "note_share/crypto.hpp"

#include <sodium.h>

#include <algorithm>
#include <span>
#include <stdexcept>

namespace note_share::crypto {
namespace {

class WipeOnExit {
 public:
  explicit WipeOnExit(std::span<std::uint8_t> bytes) : bytes_(bytes) {}
  WipeOnExit(const WipeOnExit&) = delete;
  WipeOnExit& operator=(const WipeOnExit&) = delete;
  ~WipeOnExit() { wipe(bytes_); }

 private:
  std::span<std::uint8_t> bytes_;
};

void ensure_ready() {
  if (sodium_init() < 0) {
    throw std::runtime_error("sodium_init failed");
  }
  if (crypto_aead_aes256gcm_is_available() == 0) {
    throw std::runtime_error("AES-256-GCM is not available on this CPU");
  }
}

[[noreturn]] void auth_failed() {
  throw std::runtime_error("AES-256-GCM authentication failed");
}

}  // namespace

bool is_implemented() { return true; }

KeyBytes generate_note_key() {
  ensure_ready();
  KeyBytes key{};
  randombytes_buf(key.data(), key.size());
  return key;
}

SealedBlob encrypt(const KeyBytes& key, std::span<const std::uint8_t> plaintext) {
  ensure_ready();
  SealedBlob blob;
  randombytes_buf(blob.nonce.data(), blob.nonce.size());

  std::vector<std::uint8_t> combined(plaintext.size() + crypto_aead_aes256gcm_ABYTES);
  unsigned long long combined_len = 0;
  const unsigned char* message = plaintext.empty() ? nullptr : plaintext.data();
  const int rc = crypto_aead_aes256gcm_encrypt(
      combined.data(), &combined_len, message, plaintext.size(), nullptr, 0, nullptr,
      blob.nonce.data(), key.data());
  if (rc != 0 || combined_len < kTagSize) {
    sodium_memzero(combined.data(), combined.size());
    throw std::runtime_error("AES-256-GCM encrypt failed");
  }

  const auto cipher_len = static_cast<std::size_t>(combined_len) - kTagSize;
  blob.ciphertext.assign(combined.begin(), combined.begin() + static_cast<std::ptrdiff_t>(cipher_len));
  std::copy_n(combined.begin() + static_cast<std::ptrdiff_t>(cipher_len), kTagSize, blob.tag.begin());
  sodium_memzero(combined.data(), combined.size());
  return blob;
}

std::vector<std::uint8_t> decrypt(const KeyBytes& key, const SealedBlob& blob) {
  ensure_ready();
  std::vector<std::uint8_t> combined;
  combined.reserve(blob.ciphertext.size() + kTagSize);
  combined.insert(combined.end(), blob.ciphertext.begin(), blob.ciphertext.end());
  combined.insert(combined.end(), blob.tag.begin(), blob.tag.end());

  std::vector<std::uint8_t> plain(std::max<std::size_t>(blob.ciphertext.size(), 1));
  unsigned long long plain_len = 0;
  const int rc = crypto_aead_aes256gcm_decrypt(
      plain.data(), &plain_len, nullptr, combined.data(), combined.size(), nullptr, 0,
      blob.nonce.data(), key.data());
  sodium_memzero(combined.data(), combined.size());
  if (rc != 0) {
    sodium_memzero(plain.data(), plain.size());
    auth_failed();
  }
  plain.resize(static_cast<std::size_t>(plain_len));
  return plain;
}

std::vector<std::uint8_t> serialize(const SealedBlob& blob) {
  std::vector<std::uint8_t> bytes;
  bytes.reserve(kNonceSize + blob.ciphertext.size() + kTagSize);
  bytes.insert(bytes.end(), blob.nonce.begin(), blob.nonce.end());
  bytes.insert(bytes.end(), blob.ciphertext.begin(), blob.ciphertext.end());
  bytes.insert(bytes.end(), blob.tag.begin(), blob.tag.end());
  return bytes;
}

SealedBlob deserialize(std::span<const std::uint8_t> bytes) {
  if (bytes.size() < kNonceSize + kTagSize) {
    throw std::runtime_error("sealed blob is too short");
  }
  SealedBlob blob;
  std::copy_n(bytes.begin(), kNonceSize, blob.nonce.begin());
  const auto cipher_len = bytes.size() - kNonceSize - kTagSize;
  blob.ciphertext.assign(bytes.begin() + static_cast<std::ptrdiff_t>(kNonceSize),
                         bytes.begin() + static_cast<std::ptrdiff_t>(kNonceSize + cipher_len));
  std::copy_n(bytes.end() - static_cast<std::ptrdiff_t>(kTagSize), kTagSize, blob.tag.begin());
  return blob;
}

KeyPair generate_x25519_keypair() {
  ensure_ready();
  KeyPair pair;
  randombytes_buf(pair.secret_key.data(), pair.secret_key.size());
  if (crypto_scalarmult_base(pair.public_key.data(), pair.secret_key.data()) != 0) {
    wipe(pair.secret_key);
    throw std::runtime_error("X25519 key generation failed");
  }
  return pair;
}

KeyBytes derive_session_key(const X25519Secret& my_secret, const X25519Public& peer_public) {
  ensure_ready();
  unsigned char shared[crypto_scalarmult_BYTES];
  if (crypto_scalarmult(shared, my_secret.data(), peer_public.data()) != 0) {
    throw std::runtime_error("X25519 key agreement failed");
  }
  KeyBytes session{};
  crypto_generichash(session.data(), session.size(), shared, sizeof shared, nullptr, 0);
  sodium_memzero(shared, sizeof shared);
  return session;
}

SealedBlob wrap_key(const KeyBytes& session_key, const KeyBytes& note_key) {
  return encrypt(session_key, note_key);
}

KeyBytes unwrap_key(const KeyBytes& session_key, const SealedBlob& wrapped) {
  auto raw = decrypt(session_key, wrapped);
  if (raw.size() != kKeySize) {
    sodium_memzero(raw.data(), raw.size());
    throw std::runtime_error("wrapped note key has the wrong length");
  }
  KeyBytes note_key{};
  std::copy(raw.begin(), raw.end(), note_key.begin());
  sodium_memzero(raw.data(), raw.size());
  return note_key;
}

std::string to_base64url(std::span<const std::uint8_t> bytes) {
  ensure_ready();
  const auto variant = sodium_base64_VARIANT_URLSAFE_NO_PADDING;
  std::vector<char> encoded(sodium_base64_encoded_len(bytes.size(), variant));
  sodium_bin2base64(encoded.data(), encoded.size(), bytes.data(), bytes.size(), variant);
  return std::string(encoded.data());
}

std::vector<std::uint8_t> from_base64url(std::string_view text) {
  ensure_ready();
  std::vector<std::uint8_t> bytes((text.size() * 3) / 4 + 2);
  std::size_t written = 0;
  const int rc = sodium_base642bin(bytes.data(), bytes.size(), text.data(), text.size(), nullptr, &written,
                                   nullptr, sodium_base64_VARIANT_URLSAFE_NO_PADDING);
  if (rc != 0) {
    throw std::runtime_error("invalid base64url");
  }
  bytes.resize(written);
  return bytes;
}

std::string key_to_fragment(const KeyBytes& key) { return to_base64url(key); }

KeyBytes key_from_fragment(std::string_view fragment) {
  const auto bytes = from_base64url(fragment);
  if (bytes.size() != kKeySize) {
    throw std::runtime_error("invalid key fragment");
  }
  KeyBytes key{};
  std::copy(bytes.begin(), bytes.end(), key.begin());
  return key;
}

WrappedNoteKey seal_note_key_for(const X25519Secret& my_secret, const X25519Public& my_public,
                                 const X25519Public& recipient_public, const KeyBytes& note_key) {
  // Long-term identity keys stay in the vault. Each share uses a fresh ephemeral
  // key so the session key is unique, then both secrets are wiped.
  (void)my_secret;
  (void)my_public;
  auto ephemeral = generate_x25519_keypair();
  const WipeOnExit wipe_secret(ephemeral.secret_key);
  auto session = derive_session_key(ephemeral.secret_key, recipient_public);
  const WipeOnExit wipe_session(session);
  const auto sealed = wrap_key(session, note_key);
  WrappedNoteKey grant;
  grant.sender_public = ephemeral.public_key;
  grant.wrapped_key = serialize(sealed);
  return grant;
}

KeyBytes open_note_key(const X25519Secret& my_secret, const X25519Public& sender_public,
                       std::span<const std::uint8_t> wrapped_key) {
  auto session = derive_session_key(my_secret, sender_public);
  const WipeOnExit wipe_session(session);
  return unwrap_key(session, deserialize(wrapped_key));
}

void wipe(std::span<std::uint8_t> bytes) {
  if (!bytes.empty()) {
    sodium_memzero(bytes.data(), bytes.size());
  }
}

}  // namespace note_share::crypto
