#include "note_share/key_store.hpp"

#include <stdexcept>

namespace note_share {

void KeyStore::save_public_key(const std::string& user_id, const crypto::X25519Public& public_key) {
  if (user_id.empty()) {
    throw std::invalid_argument("user_id is empty");
  }
  public_keys_[user_id] = public_key;
}

std::optional<crypto::X25519Public> KeyStore::find_public_key(const std::string& user_id) const {
  const auto found = public_keys_.find(user_id);
  if (found == public_keys_.end()) {
    return std::nullopt;
  }
  return found->second;
}

void KeyStore::save_grant(KeyGrant grant) {
  if (grant.grant_id.empty() || grant.note_id.empty() || grant.sender_id.empty() ||
      grant.recipient_id.empty() || grant.wrapped_key.empty()) {
    throw std::invalid_argument("grant is missing a required field");
  }
  for (auto& existing : grants_) {
    if (existing.grant_id == grant.grant_id) {
      existing = std::move(grant);
      return;
    }
  }
  grants_.push_back(std::move(grant));
}

std::vector<KeyGrant> KeyStore::grants_for(const std::string& recipient_id) const {
  std::vector<KeyGrant> mine;
  for (const auto& grant : grants_) {
    if (grant.recipient_id == recipient_id) {
      mine.push_back(grant);
    }
  }
  return mine;
}

}  // namespace note_share
