#include "client/api_client.hpp"
#include "client/cli.hpp"
#include "client/vault.hpp"
#include "client_test_support.hpp"

#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <sstream>
#include <thread>

namespace note_share::client {
namespace {

namespace fs = std::filesystem;

constexpr std::string_view kPassword = "note-share integration password";
const std::string kFixture("\x00\x01\xff" "test\r\n", 9);

struct Profile {
  std::string account;
  fs::path storage;
};

std::string quoted_path(const fs::path& path) {
  const auto utf8 = path.generic_u8string();
  return "\"" + std::string(utf8.begin(), utf8.end()) + "\"";
}

void write_fixture(const fs::path& path) {
  std::ofstream file(path, std::ios::binary);
  ASSERT_TRUE(file.write(kFixture.data(), static_cast<std::streamsize>(kFixture.size())));
}

std::string read_file(const fs::path& path) {
  std::ifstream file(path, std::ios::binary);
  EXPECT_TRUE(file.is_open());
  return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

std::vector<std::string> values_after(std::string_view output, std::string_view marker) {
  std::vector<std::string> values;
  std::size_t position = 0;
  while ((position = output.find(marker, position)) != output.npos) {
    position += marker.size();
    const auto end = output.find('\n', position);
    values.emplace_back(output.substr(position, end - position));
    position = end;
  }
  return values;
}

std::string share_id(std::string_view link) {
  const auto begin = link.find("/s/");
  const auto end = link.find("#k=");
  if (begin == link.npos || end == link.npos || end <= begin + 3) {
    return {};
  }
  return std::string(link.substr(begin + 3, end - begin - 3));
}

class E2E : public test::LocalProfileTest {
 protected:
  void SetUp() override {
    test::LocalProfileTest::SetUp();
    if (HasFatalFailure()) {
      return;
    }
    const char* origin = std::getenv("NOTE_SHARE_E2E_ORIGIN");
    ASSERT_NE(origin, nullptr) << "Run this test through run_e2e.py with a real note_server.";
    api.emplace(origin);
  }

  Profile profile(std::string_view role) const {
    const std::string name(role);
    return {directory.filename().string() + "-" + name, directory / name};
  }

  std::string login(const Profile& user) const { return "login " + user.account + "\n" + std::string(kPassword) + "\n"; }

  std::string execute(const Profile& user, std::string commands) {
    std::istringstream input(std::move(commands) + "exit\n");
    std::ostringstream output;
    Session session;
    EXPECT_EQ(run_cli(input, output, session, *api, user.storage), 0);
    EXPECT_TRUE(session.token().empty());
    EXPECT_EQ(session.vault(), nullptr);
    const auto text = output.str();
    EXPECT_EQ(text.find(kPassword), text.npos);
    return text;
  }

  void register_profile(const Profile& user, bool with_vault) {
    auto script = "register " + user.account + "\n" + std::string(kPassword) + "\n" + login(user);
    if (with_vault) {
      script += "vault init\n" + std::string(kPassword) + "\n";
    }
    const auto output = execute(user, std::move(script));
    ASSERT_NE(output.find("Account registered."), output.npos);
    ASSERT_NE(output.find("Signed in."), output.npos);
    if (with_vault) {
      ASSERT_NE(output.find("Ready to receive shared notes."), output.npos);
    }
  }

  fs::path vault_path(const Profile& user) const {
    return Vault::profile_path(user.storage, api->origin(), user.account);
  }

  std::optional<ApiClient> api;
};

TEST_F(E2E, RecipientDecryptsSharedNoteAndOwnerReopensVault) {
  const auto alice = profile("alice");
  const auto bob = profile("bob");
  ASSERT_NO_FATAL_FAILURE(register_profile(alice, true));
  ASSERT_NO_FATAL_FAILURE(register_profile(bob, true));
  ASSERT_NE(vault_path(alice).parent_path(), vault_path(bob).parent_path());

  const auto original = directory / "original note.bin";
  ASSERT_NO_FATAL_FAILURE(write_fixture(original));
  const auto uploaded = values_after(execute(alice, login(alice) + "upload " + quoted_path(original) + "\n"),
                                     "Uploaded note: ");
  ASSERT_EQ(uploaded.size(), 1u);

  const auto owner_copy = directory / "owner copy.bin";
  const auto after_restart = execute(alice, login(alice) +
      "download " + uploaded.front() + " " + quoted_path(owner_copy) + "\n" +
      "share-user " + uploaded.front() + " " + bob.account + "\n");
  EXPECT_NE(after_restart.find("Local vault opened."), after_restart.npos);
  ASSERT_EQ(read_file(owner_copy), kFixture);
  const auto grants = values_after(after_restart, "Shared note. Grant ID: ");
  ASSERT_EQ(grants.size(), 1u);

  const auto bob_copy = directory / "recipient copy.bin";
  const auto received = execute(bob, login(bob) + "inbox\nreceive " + grants.front() + " " +
                                                quoted_path(bob_copy) + "\n");
  EXPECT_NE(received.find(grants.front() + "\t" + alice.account + "\toriginal note.bin"), received.npos);
  EXPECT_NE(received.find("Received grant: " + grants.front()), received.npos);
  EXPECT_EQ(read_file(bob_copy), kFixture);
}

TEST_F(E2E, MissingVaultStillListsNotesAndBlocksCommandsThatNeedKeys) {
  const auto alice = profile("alice");
  ASSERT_NO_FATAL_FAILURE(register_profile(alice, true));
  const auto original = directory / "original.bin";
  ASSERT_NO_FATAL_FAILURE(write_fixture(original));
  const auto uploaded = values_after(execute(alice, login(alice) + "upload " + quoted_path(original) + "\n"),
                                     "Uploaded note: ");
  ASSERT_EQ(uploaded.size(), 1u);
  fs::rename(vault_path(alice), alice.storage / "stored-away.vault");

  const auto blocked_copy = directory / "blocked.bin";
  const auto output = execute(alice, login(alice) +
      "upload " + quoted_path(original) + "\n" +
      "download " + uploaded.front() + " " + quoted_path(blocked_copy) + "\nlist\n");
  EXPECT_NE(output.find("Signed in."), output.npos);
  EXPECT_NE(output.find(uploaded.front() + "\toriginal.bin"), output.npos);
  EXPECT_EQ(values_after(output, "Local vault is missing. Use vault init to create one.").size(), 2u);
  EXPECT_FALSE(fs::exists(blocked_copy));
}

TEST_F(E2E, TemporaryLinksEnforceAllAccessRules) {
  const auto alice = profile("alice");
  const auto bob = profile("bob");
  const auto anonymous = profile("anonymous");
  ASSERT_NO_FATAL_FAILURE(register_profile(alice, true));
  ASSERT_NO_FATAL_FAILURE(register_profile(bob, false));
  const auto original = directory / "link note.bin";
  ASSERT_NO_FATAL_FAILURE(write_fixture(original));
  const auto uploaded = values_after(execute(alice, login(alice) + "upload " + quoted_path(original) + "\n"),
                                     "Uploaded note: ");
  ASSERT_EQ(uploaded.size(), 1u);
  const auto share = "share-link " + uploaded.front() + " ";
  const auto links = values_after(execute(alice, login(alice) +
      share + "120 1\n" + share + "120 --require-auth\n" + share + "120\n" + share + "1\n"), "Share link: ");
  ASSERT_EQ(links.size(), 4u);
  const auto revoked = share_id(links[2]);
  ASSERT_FALSE(revoked.empty());
  EXPECT_NE(execute(alice, login(alice) + "revoke-link " + revoked + "\n").find("Revoked link: " + revoked),
            std::string::npos);
  std::this_thread::sleep_for(std::chrono::milliseconds(1200));

  const auto open = [](const std::string& link, const fs::path& output) {
    return "open-link " + link + " " + quoted_path(output) + "\n";
  };
  const auto first = directory / "first.bin";
  const auto second = directory / "second.bin";
  const auto not_signed_in = directory / "anonymous.bin";
  const auto after_revocation = directory / "revoked.bin";
  const auto after_expiration = directory / "expired.bin";
  const auto anonymous_output = execute(anonymous, open(links[0], first) + open(links[0], second) +
      open(links[1], not_signed_in) + open(links[2], after_revocation) + open(links[3], after_expiration));
  EXPECT_EQ(read_file(first), kFixture);
  EXPECT_EQ(values_after(anonymous_output, "Link access denied by the server (HTTP 403).").size(), 4u);
  for (const auto& output : {second, not_signed_in, after_revocation, after_expiration}) {
    EXPECT_FALSE(fs::exists(output));
  }
  const auto signed_in = directory / "authenticated.bin";
  const auto bob_output = execute(bob, login(bob) + open(links[1], signed_in));
  EXPECT_NE(bob_output.find("Local vault is missing."), bob_output.npos);
  EXPECT_NE(bob_output.find("Opened link:"), bob_output.npos);
  EXPECT_EQ(read_file(signed_in), kFixture);
}

TEST_F(E2E, CorruptedCiphertextFromRealServerCreatesNoOutput) {
  const auto alice = profile("alice");
  ASSERT_NO_FATAL_FAILURE(register_profile(alice, true));
  const auto authenticated = api->post("/login", {{"username", alice.account}, {"password", kPassword}});
  ASSERT_TRUE(authenticated);
  ASSERT_TRUE(authenticated.body.contains("token"));

  const auto key = crypto::generate_note_key();
  auto tampered = crypto::serialize(crypto::encrypt(key, {}));
  tampered.back() ^= 1;
  const auto stored = api->post("/notes", {{"filename", "corrupted.bin"},
                                          {"sealed_bytes", crypto::to_base64url(tampered)}},
                                authenticated.body.at("token").get<std::string>());
  ASSERT_TRUE(stored);
  ASSERT_TRUE(stored.body.contains("note_id"));
  const auto id = stored.body.at("note_id").get<std::string>();
  {
    const auto vault = Vault::open(vault_path(alice), kPassword);
    ASSERT_TRUE(vault);
    vault->add_pending_upload("tampered-fixture", {key, {}});
    vault->attach_note_key("tampered-fixture", id);
  }

  const auto destination = directory / "corrupted output.bin";
  const auto output = execute(alice, login(alice) + "download " + id + " " + quoted_path(destination) + "\n");
  EXPECT_NE(output.find("Could not verify or save the downloaded note."), output.npos);
  EXPECT_FALSE(fs::exists(destination));
}

}  // namespace
}  // namespace note_share::client
