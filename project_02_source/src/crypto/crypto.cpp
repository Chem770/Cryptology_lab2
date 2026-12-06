#include "note_share/crypto.hpp"

#include <stdexcept>

namespace note_share::crypto {
namespace {

[[noreturn]] void todo(const char* name) {
  throw std::logic_error(std::string("person 1: ") + name);
}

}  // namespace

bool is_implemented() { return false; }

KeyBytes generate_note_key() { todo("generate_note_key"); }

SealedBlob encrypt(const KeyBytes&, std::span<const std::uint8_t>) { todo("encrypt"); }

std::vector<std::uint8_t> decrypt(const KeyBytes&, const SealedBlob&) { todo("decrypt"); }

std::vector<std::uint8_t> serialize(const SealedBlob&) { todo("serialize"); }

SealedBlob deserialize(std::span<const std::uint8_t>) { todo("deserialize"); }

KeyPair generate_x25519_keypair() { todo("generate_x25519_keypair"); }

KeyBytes derive_session_key(const X25519Secret&, const X25519Public&) {
  todo("derive_session_key");
}

SealedBlob wrap_key(const KeyBytes&, const KeyBytes&) { todo("wrap_key"); }

KeyBytes unwrap_key(const KeyBytes&, const SealedBlob&) { todo("unwrap_key"); }

std::string key_to_fragment(const KeyBytes&) { todo("key_to_fragment"); }

KeyBytes key_from_fragment(std::string_view) { todo("key_from_fragment"); }

void wipe(KeyBytes&) { todo("wipe key"); }

void wipe(X25519Secret&) { todo("wipe secret"); }

}  // namespace note_share::crypto
