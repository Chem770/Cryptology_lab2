#pragma once

// Person 3 goi cac ham nay tu HTTP handler.
// Kho nay chi luu khoa public va ban boc khoa. Khong luu plaintext, khong luu secret.

#include "note_share/crypto.hpp"

#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace note_share {

struct KeyGrant {
  std::string grant_id;
  std::string note_id;
  std::string sender_id;
  std::string recipient_id;
  crypto::X25519Public sender_public{};
  std::vector<std::uint8_t> wrapped_key;
};

class KeyStore {
 public:
  void save_public_key(const std::string& user_id, const crypto::X25519Public& public_key);
  std::optional<crypto::X25519Public> find_public_key(const std::string& user_id) const;

  void save_grant(KeyGrant grant);
  std::vector<KeyGrant> grants_for(const std::string& recipient_id) const;

 private:
  std::unordered_map<std::string, crypto::X25519Public> public_keys_;
  std::vector<KeyGrant> grants_;
};

}  // namespace note_share
