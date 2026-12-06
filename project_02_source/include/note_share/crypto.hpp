#pragma once

// Person 1.
// AES-256-GCM cho tung ghi chu, X25519 de tao khoa phien khi chia se.
// Dung libsodium: crypto_aead_aes256gcm_* va crypto_scalarmult + crypto_generichash.
// Khoa ghi chu khong bao gio nam trong body HTTP. Client dat khoa o fragment URL.

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace note_share::crypto {

inline constexpr std::size_t kKeySize = 32;
inline constexpr std::size_t kNonceSize = 12;
inline constexpr std::size_t kTagSize = 16;
inline constexpr std::size_t kX25519Size = 32;

using KeyBytes = std::array<std::uint8_t, kKeySize>;
using Nonce = std::array<std::uint8_t, kNonceSize>;
using Tag = std::array<std::uint8_t, kTagSize>;
using X25519Public = std::array<std::uint8_t, kX25519Size>;
using X25519Secret = std::array<std::uint8_t, kX25519Size>;

struct KeyPair {
  X25519Public public_key{};
  X25519Secret secret_key{};
};

struct SealedBlob {
  Nonce nonce{};
  std::vector<std::uint8_t> ciphertext;
  Tag tag{};
};

bool is_implemented();

KeyBytes generate_note_key();

SealedBlob encrypt(const KeyBytes& key, std::span<const std::uint8_t> plaintext);
std::vector<std::uint8_t> decrypt(const KeyBytes& key, const SealedBlob& blob);

std::vector<std::uint8_t> serialize(const SealedBlob& blob);
SealedBlob deserialize(std::span<const std::uint8_t> bytes);

KeyPair generate_x25519_keypair();
KeyBytes derive_session_key(const X25519Secret& my_secret, const X25519Public& peer_public);
SealedBlob wrap_key(const KeyBytes& session_key, const KeyBytes& note_key);
KeyBytes unwrap_key(const KeyBytes& session_key, const SealedBlob& wrapped);

std::string key_to_fragment(const KeyBytes& key);
KeyBytes key_from_fragment(std::string_view fragment);

void wipe(KeyBytes& key);
void wipe(X25519Secret& secret);

}  // namespace note_share::crypto
