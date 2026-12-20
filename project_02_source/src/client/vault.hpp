#pragma once

#include "note_share/crypto.hpp"

#include <filesystem>
#include <memory>
#include <string_view>

namespace note_share::client {

struct PendingUpload {
  crypto::KeyBytes key;
  std::array<std::uint8_t, 32> ciphertext_hash;
};

std::filesystem::path default_vault_directory();

// One open vault holds the exclusive writer lock for its local profile.
class Vault {
 public:
  // Pass the API client's canonical origin when selecting a profile.
  static std::filesystem::path profile_path(const std::filesystem::path& directory,
                                            std::string_view origin, std::string_view account);
  static std::unique_ptr<Vault> create(const std::filesystem::path& path, std::string_view password);
  // Returns null for a missing vault. Authentication, format and I/O errors throw.
  static std::unique_ptr<Vault> open(const std::filesystem::path& path, std::string_view password);

  ~Vault();
  Vault(const Vault&) = delete;
  Vault& operator=(const Vault&) = delete;

  const crypto::KeyPair& key_pair() const;
  bool public_key_registered() const;
  void mark_public_key_registered();

  // Pointers remain valid until the next successful update or close.
  const crypto::KeyBytes* find_note_key(std::string_view note_id) const;
  const PendingUpload* find_pending_upload(std::string_view pending_id) const;
  void add_pending_upload(std::string_view pending_id, const PendingUpload& upload);
  void attach_note_key(std::string_view pending_id, std::string_view note_id);
  void remove_note_key(std::string_view note_id);

 private:
  struct Data;
  struct State;
  explicit Vault(std::unique_ptr<State> state);
  void update(std::unique_ptr<Data> data);

  std::unique_ptr<State> state_;
};

}  // namespace note_share::client
