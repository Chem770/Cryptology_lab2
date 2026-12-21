#include "client/vault.hpp"

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <iterator>
#include <random>
#include <stdexcept>

namespace {

namespace fs = std::filesystem;
using note_share::client::PendingUpload;
using note_share::client::Vault;

class VaultTest : public ::testing::Test {
 protected:
  void SetUp() override {
    const auto root = fs::temp_directory_path();
    std::random_device random;
    for (int attempt = 0; attempt < 10; ++attempt) {
      const auto path = root / ("note-share-vault-test-" + std::to_string(random()));
      if (fs::create_directory(path)) {
        directory = path;
        return;
      }
    }
    FAIL() << "Could not create the vault test directory";
  }

  void TearDown() override {
    if (!directory.empty()) {
      std::error_code ignored;
      fs::remove_all(directory, ignored);
    }
  }

  fs::path directory;
  const std::string_view password = "vault-test-password";
};

std::string read_bytes(const fs::path& path) {
  std::ifstream file(path, std::ios::binary);
  EXPECT_TRUE(file.is_open());
  return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

TEST_F(VaultTest, ReopensKeysRegistrationAndPendingUploads) {
  const auto path = Vault::profile_path(directory, "http://127.0.0.1:8080", "alice");
  EXPECT_FALSE(Vault::open(path, password));
  auto vault = Vault::create(path, password);
  const auto public_key = vault->key_pair().public_key;
  EXPECT_FALSE(vault->public_key_registered());
  vault->mark_public_key_registered();
  PendingUpload upload{};
  upload.key.fill(0x38);
  upload.ciphertext_hash.fill(0x81);
  vault->add_pending_upload("pending-a", upload);
  vault->add_pending_upload("pending-b", upload);
  vault->attach_note_key("pending-a", "note-a");
  vault.reset();

  const auto stored = read_bytes(path);
  EXPECT_EQ(stored.find(std::string(32, 0x38)), std::string::npos);
  EXPECT_EQ(stored.find("pending-b"), std::string::npos);
  vault = Vault::open(path, password);
  ASSERT_TRUE(vault);
  EXPECT_EQ(vault->key_pair().public_key, public_key);
  EXPECT_TRUE(vault->public_key_registered());
  ASSERT_NE(vault->find_note_key("note-a"), nullptr);
  EXPECT_EQ(*vault->find_note_key("note-a"), upload.key);
  EXPECT_EQ(vault->find_pending_upload("pending-a"), nullptr);
  ASSERT_NE(vault->find_pending_upload("pending-b"), nullptr);
  EXPECT_EQ(vault->find_pending_upload("pending-b")->key, upload.key);
  EXPECT_EQ(vault->find_pending_upload("pending-b")->ciphertext_hash, upload.ciphertext_hash);
  vault->remove_note_key("note-a");
  vault.reset();
  EXPECT_EQ(Vault::open(path, password)->find_note_key("note-a"), nullptr);
}

TEST_F(VaultTest, AccountsAndServerOriginsHaveSeparateProfiles) {
  const auto alice = Vault::profile_path(directory, "http://127.0.0.1:8080", "../alice");
  const auto bob = Vault::profile_path(directory, "http://127.0.0.1:8080", "bob");
  const auto another_server = Vault::profile_path(directory, "http://127.0.0.1:8090", "../alice");
  EXPECT_EQ(alice.parent_path(), directory);
  EXPECT_NE(alice, bob);
  EXPECT_NE(alice, another_server);
  const auto a = Vault::create(alice, password);
  const auto b = Vault::create(bob, password);
  EXPECT_NE(a->key_pair().public_key, b->key_pair().public_key);
  EXPECT_FALSE(Vault::open(another_server, password));
}

TEST_F(VaultTest, WrongPasswordDamagedVaultAndSecondWriterLeaveDataIntact) {
  const auto path = directory / "profile.vault";
  auto vault = Vault::create(path, password);
  EXPECT_THROW(Vault::open(path, password), std::runtime_error);
  EXPECT_THROW(Vault::create(path, password), std::runtime_error);
  const auto original = read_bytes(path);
  vault.reset();
  EXPECT_THROW(Vault::open(path, "wrong-password"), std::runtime_error);
  EXPECT_EQ(read_bytes(path), original);

  auto damaged = original;
  damaged.back() ^= 1;
  std::ofstream(path, std::ios::binary).write(damaged.data(), static_cast<std::streamsize>(damaged.size()));
  EXPECT_THROW(Vault::open(path, password), std::runtime_error);
  EXPECT_THROW(Vault::create(path, password), std::runtime_error);
  EXPECT_EQ(read_bytes(path), damaged);
}

TEST_F(VaultTest, FailedSaveDoesNotDiscardPendingUpload) {
  const auto path = directory / "profile.vault";
  const auto backup = directory / "original.vault";
  auto vault = Vault::create(path, password);
  PendingUpload upload{};
  vault->add_pending_upload("pending", upload);
  fs::rename(path, backup);
  fs::create_directory(path);

  EXPECT_THROW(vault->attach_note_key("pending", "note"), std::runtime_error);
  EXPECT_NE(vault->find_pending_upload("pending"), nullptr);
  EXPECT_EQ(vault->find_note_key("note"), nullptr);

  fs::remove(path);
  fs::rename(backup, path);
  vault.reset();
  vault = Vault::open(path, password);
  ASSERT_TRUE(vault);
  EXPECT_NE(vault->find_pending_upload("pending"), nullptr);
  EXPECT_EQ(vault->find_note_key("note"), nullptr);
}

}  // namespace
