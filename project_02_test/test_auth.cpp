#include "note_share/auth.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <stdexcept>
#include <unordered_map>

namespace {
using namespace note_share::auth;
constexpr std::string_view key = "0123456789abcdef0123456789abcdef";  // Test only.

std::int64_t now_unix() {
  using namespace std::chrono;
  return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

TEST(Auth, RegisterAndLogin) {
  const auto stored = hash_password("password");
  ASSERT_TRUE(stored.encoded.starts_with("$argon2id$"));
  EXPECT_NE(stored.encoded, hash_password("password").encoded);
  ASSERT_TRUE(verify_password("password", stored));
  const TokenClaims user{"bao", now_unix() + 600};
  const auto token = issue_token(user, key);
  const auto result = authenticate_header("Bearer " + token, key);
  EXPECT_EQ(result.user_id, user.user_id);
  EXPECT_EQ(result.expires_at_unix, user.expires_at_unix);
}

TEST(Auth, DuplicateRegisterRejected) {
  // Model the server's try_emplace policy. The auth API has no user registry.
  std::unordered_map<std::string, PasswordHash> users;
  ASSERT_TRUE(users.try_emplace("bao", hash_password("first")).second);
  EXPECT_FALSE(users.try_emplace("bao", hash_password("second")).second);
  EXPECT_TRUE(verify_password("first", users.at("bao")));
  EXPECT_FALSE(verify_password("second", users.at("bao")));
}

TEST(Auth, WrongPasswordRejected) {
  EXPECT_FALSE(verify_password("wrong", hash_password("correct")));
  EXPECT_FALSE(verify_password("correct", PasswordHash{"invalid"}));
}

TEST(Auth, PepperIsRequiredToVerifyTheStoredHash) {
  set_password_pepper("server-pepper-a");
  const auto stored = hash_password("password");
  EXPECT_TRUE(verify_password("password", stored));
  set_password_pepper("server-pepper-b");
  EXPECT_FALSE(verify_password("password", stored));
  set_password_pepper("server-pepper-a");
  EXPECT_TRUE(verify_password("password", stored));
  set_password_pepper("");
}

TEST(Auth, ForgedTokenRejected) {
  auto token = issue_token({"bao", now_unix() + 600}, key);
  EXPECT_THROW(verify_token(token, "another-secret"), std::runtime_error);
  auto& c = token.at(token.find('.') + 1);
  c = c == 'A' ? 'B' : 'A';
  EXPECT_THROW(verify_token(token, key), std::runtime_error);
  EXPECT_THROW(authenticate_header("Bearer " + token, key), std::runtime_error);
}

TEST(Auth, ExpiredTokenRejected) {
  const auto token = issue_token({"bao", now_unix()}, key);
  EXPECT_THROW(verify_token(token, key), std::runtime_error);
  EXPECT_THROW(authenticate_header("Bearer " + token, key), std::runtime_error);
}

TEST(Auth, MissingOrInvalidHeaderRejected) {
  const auto token = issue_token({"bao", now_unix() + 600}, key);
  EXPECT_THROW(authenticate_header("", key), std::runtime_error);
  EXPECT_THROW(authenticate_header("Bearer ", key), std::runtime_error);
  EXPECT_THROW(authenticate_header("Basic " + token, key), std::runtime_error);
  EXPECT_THROW(authenticate_header("Bearer  " + token, key), std::runtime_error);
  EXPECT_THROW(authenticate_header("Bearer broken", key), std::runtime_error);
}
}  // namespace
