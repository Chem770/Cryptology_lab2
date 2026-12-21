#include "note_share/auth.hpp"

#include <nlohmann/json.hpp>
#include <sodium.h>

#include <chrono>
#include <stdexcept>
#include <string>

namespace note_share::auth {
namespace {

std::string password_pepper;

std::string peppered_password(std::string_view password) {
  if (password_pepper.empty()) {
    return std::string(password);
  }
  unsigned char mac[crypto_auth_hmacsha256_BYTES];
  crypto_auth_hmacsha256_state state;
  crypto_auth_hmacsha256_init(&state, reinterpret_cast<const unsigned char*>(password_pepper.data()),
                              password_pepper.size());
  crypto_auth_hmacsha256_update(&state, reinterpret_cast<const unsigned char*>(password.data()),
                                password.size());
  crypto_auth_hmacsha256_final(&state, mac);
  sodium_memzero(&state, sizeof state);
  std::string mixed(reinterpret_cast<const char*>(mac), sizeof mac);
  sodium_memzero(mac, sizeof mac);
  return mixed;
}

}  // namespace

void set_password_pepper(std::string_view pepper) { password_pepper.assign(pepper); }

PasswordHash hash_password(std::string_view password) {
  // Pepper first, then Argon2id. The encoded string includes a fresh random salt.
  auto mixed = peppered_password(password);
  char encoded[crypto_pwhash_STRBYTES];
  const int rc = sodium_init() < 0
                     ? -1
                     : crypto_pwhash_str_alg(encoded, mixed.data(), mixed.size(),
                                             crypto_pwhash_OPSLIMIT_INTERACTIVE,
                                             crypto_pwhash_MEMLIMIT_INTERACTIVE,
                                             crypto_pwhash_ALG_ARGON2ID13);
  sodium_memzero(mixed.data(), mixed.size());
  if (rc != 0) {
    throw std::runtime_error("Password hashing failed");
  }
  return {encoded};
}

bool verify_password(std::string_view password, const PasswordHash& stored) {
  if (sodium_init() < 0) throw std::runtime_error("Sodium initialization failed");
  if (!stored.encoded.starts_with("$argon2id$") || stored.encoded.size() >= crypto_pwhash_STRBYTES ||
      stored.encoded.find('\0') != std::string::npos) {
    return false;
  }
  auto mixed = peppered_password(password);
  const bool ok = crypto_pwhash_str_verify(stored.encoded.c_str(), mixed.data(), mixed.size()) == 0;
  sodium_memzero(mixed.data(), mixed.size());
  return ok;
}

namespace {
constexpr int variant = sodium_base64_VARIANT_URLSAFE_NO_PADDING;
// Fixed Base64URL encoding of {"alg":"HS256","typ":"JWT"}.
constexpr std::string_view prefix = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.";

std::string encode(std::string_view input) {
  std::string out(sodium_base64_encoded_len(input.size(), variant), '\0');
  sodium_bin2base64(out.data(), out.size(), reinterpret_cast<const unsigned char*>(input.data()),
                    input.size(), variant);
  out.pop_back();
  return out;
}

std::string signature(std::string_view data, std::string_view key) {
  if (key.empty() || sodium_init() < 0) throw std::runtime_error("Invalid signing configuration");
  crypto_auth_hmacsha256_state state;
  unsigned char mac[crypto_auth_hmacsha256_BYTES];
  crypto_auth_hmacsha256_init(&state, reinterpret_cast<const unsigned char*>(key.data()), key.size());
  crypto_auth_hmacsha256_update(&state, reinterpret_cast<const unsigned char*>(data.data()), data.size());
  crypto_auth_hmacsha256_final(&state, mac);
  sodium_memzero(&state, sizeof state);
  return encode({reinterpret_cast<const char*>(mac), sizeof mac});
}
}  // namespace

std::string issue_token(const TokenClaims& claims, std::string_view hmac_secret) {
  if (claims.user_id.empty()) throw std::runtime_error("Missing user ID");
  const nlohmann::json payload = {{"user_id", claims.user_id},
                                  {"expires_at_unix", claims.expires_at_unix},
                                  {"exp", claims.expires_at_unix}};
  const auto data = std::string(prefix) + encode(payload.dump());
  return data + "." + signature(data, hmac_secret);
}

TokenClaims verify_token(std::string_view token, std::string_view hmac_secret) {
  const auto dot = token.find('.', prefix.size());
  if (!token.starts_with(prefix) || dot == token.npos || dot == prefix.size())
    throw std::runtime_error("Invalid JWT format");
  const auto actual = token.substr(dot + 1);
  const auto expected = signature(token.substr(0, dot), hmac_secret);
  if (actual.size() != expected.size() ||
      sodium_memcmp(actual.data(), expected.data(), expected.size()) != 0)
    throw std::runtime_error("Invalid JWT signature");

  const auto body = token.substr(prefix.size(), dot - prefix.size());
  std::string decoded(body.size(), '\0');
  size_t len = 0;
  if (sodium_base642bin(reinterpret_cast<unsigned char*>(decoded.data()), decoded.size(),
                        body.data(), body.size(), nullptr, &len, nullptr, variant) != 0)
    throw std::runtime_error("Invalid JWT encoding");
  decoded.resize(len);
  const auto payload = nlohmann::json::parse(decoded, nullptr, false);
  if (!payload.contains("user_id") || !payload["user_id"].is_string() ||
      !payload.contains("expires_at_unix") || !payload["expires_at_unix"].is_number_integer() ||
      !payload.contains("exp") || !payload["exp"].is_number_integer() ||
      payload["exp"] != payload["expires_at_unix"])
    throw std::runtime_error("Invalid JWT claims");
  TokenClaims claims{payload["user_id"].get<std::string>(), payload["exp"].get<std::int64_t>()};
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  if (claims.user_id.empty() || claims.expires_at_unix <= std::chrono::duration_cast<std::chrono::seconds>(now).count())
    throw std::runtime_error("Invalid or expired JWT");
  return claims;
}

TokenClaims authenticate_header(std::string_view authorization, std::string_view hmac_secret) {
  constexpr std::string_view bearer = "Bearer ";
  if (!authorization.starts_with(bearer)) throw std::runtime_error("Expected Bearer token");
  return verify_token(authorization.substr(bearer.size()), hmac_secret);
}

}  // namespace note_share::auth
