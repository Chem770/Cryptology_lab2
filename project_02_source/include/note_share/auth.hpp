#pragma once

// Person 2.
// Mat khau: HMAC voi pepper cua server, roi Argon2id (moi user mot salt).
// Phien: JWT ky bang HMAC, server giu secret.

#include <cstdint>
#include <string>
#include <string_view>

namespace note_share::auth {

struct PasswordHash {
  std::string encoded;
};

struct TokenClaims {
  std::string user_id;
  std::int64_t expires_at_unix = 0;
};

// Pepper nam ngoai kho hash. De trong thi chi dung Argon2id, dung cho test cu.
void set_password_pepper(std::string_view pepper);
PasswordHash hash_password(std::string_view password);
bool verify_password(std::string_view password, const PasswordHash& stored);

std::string issue_token(const TokenClaims& claims, std::string_view hmac_secret);
TokenClaims verify_token(std::string_view token, std::string_view hmac_secret);

// Header dang "Bearer <jwt>". Thieu header, sai dinh dang, token gia hoac het han -> throw std::runtime_error.
// Server goi ham nay, khong tu tach JWT.
TokenClaims authenticate_header(std::string_view authorization, std::string_view hmac_secret);

}  // namespace note_share::auth
