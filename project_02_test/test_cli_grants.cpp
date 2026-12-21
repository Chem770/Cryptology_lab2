#include "client/cli_commands.hpp"
#include "client/vault.hpp"
#include "client_test_support.hpp"

#include <algorithm>
#include <atomic>
#include <fstream>
#include <iterator>
#include <mutex>
#include <sstream>

namespace note_share::client {
namespace {

constexpr std::string_view kPassword = "demo grant password";
using test::LoopbackServer;
namespace fs = std::filesystem;

std::string quoted_path(const fs::path& path) { return "\"" + path.generic_string() + "\""; }

class CliGrant : public test::LocalProfileTest {
 protected:
  void login_route(LoopbackServer& host) {
    host.server.Post("/login", [](const httplib::Request& request, httplib::Response& response) {
      EXPECT_FALSE(request.has_header("Authorization"));
      const auto body = nlohmann::json::parse(request.body);
      const auto account = body.at("username").get<std::string>();
      EXPECT_EQ(body.at("password").get<std::string>(), kPassword);
      response.set_content(nlohmann::json{{"token", account + "-token"}}.dump(), "application/json");
    });
  }

  std::string execute(const ApiClient& api, std::string_view account, std::string_view commands) {
    std::istringstream input("login " + std::string(account) + "\n" + std::string(kPassword) + "\n" +
                             std::string(commands) + "exit\n");
    std::ostringstream output;
    Session session;
    EXPECT_EQ(run_cli(input, output, session, api, directory), 0);
    EXPECT_TRUE(session.token().empty());
    return output.str();
  }

  std::unique_ptr<Vault> create_vault(const ApiClient& api, std::string_view account) {
    return Vault::create(Vault::profile_path(directory, api.origin(), account), kPassword);
  }
};

TEST_F(CliGrant, SharesWrappedKeyForRecipientWithoutSendingSecrets) {
  const auto note_key = crypto::generate_note_key();
  const auto bob = crypto::generate_x25519_keypair();
  crypto::KeyPair alice{};
  std::atomic<bool> alice_ready{false};
  std::atomic<int> lookups{0};
  std::atomic<int> grants{0};
  LoopbackServer host;
  login_route(host);
  host.server.Get("/users/bob/public-key", [&](const httplib::Request& req, httplib::Response& res) {
    EXPECT_EQ(req.get_header_value("Authorization"), "Bearer alice-token");
    ++lookups;
    res.set_content(nlohmann::json{{"public_key", crypto::to_base64url(bob.public_key)}}.dump(), "application/json");
  });
  host.server.Post("/notes/note-1/grants", [&](const httplib::Request& req, httplib::Response& res) {
    EXPECT_EQ(req.get_header_value("Authorization"), "Bearer alice-token");
    ++grants;
    ASSERT_TRUE(alice_ready.load());
    const auto body = nlohmann::json::parse(req.body);
    ASSERT_EQ(body.size(), 3u);
    EXPECT_EQ(body.at("recipient_id").get<std::string>(), "bob");
    const auto encoded_sender = body.at("sender_public").get<std::string>();
    EXPECT_NE(encoded_sender, crypto::to_base64url(alice.public_key));
    EXPECT_EQ(req.body.find(crypto::to_base64url(alice.secret_key)), std::string::npos);
    EXPECT_EQ(req.body.find(crypto::to_base64url(note_key)), std::string::npos);
    const auto sender_bytes = crypto::from_base64url(encoded_sender);
    ASSERT_EQ(sender_bytes.size(), bob.public_key.size());
    crypto::X25519Public sender_public{};
    std::copy(sender_bytes.begin(), sender_bytes.end(), sender_public.begin());
    const auto wrapped = crypto::from_base64url(body.at("wrapped_key").get<std::string>());
    EXPECT_EQ(crypto::open_note_key(bob.secret_key, sender_public, wrapped), note_key);
    res.set_content(R"({"grant_id":"grant-1"})", "application/json");
  });
  host.start();
  const ApiClient api(host.origin());
  {
    const auto vault = create_vault(api, "alice");
    alice = vault->key_pair();
    vault->add_pending_upload("pending", {note_key, {}});
    vault->attach_note_key("pending", "note-1");
  }
  alice_ready = true;
  const auto output = execute(api, "alice", "share-user note-1 bob\n");
  EXPECT_NE(output.find("Shared note. Grant ID: grant-1"), output.npos);
  EXPECT_EQ(lookups.load(), 1);
  EXPECT_EQ(grants.load(), 1);
}

TEST_F(CliGrant, DoesNotPostGrantWithoutBothLocalAndRecipientKeys) {
  std::atomic<int> lookups{0};
  std::atomic<int> grants{0};
  LoopbackServer host;
  login_route(host);
  host.server.Get(R"(/users/([^/]+)/public-key)", [&](const httplib::Request& req, httplib::Response& res) {
    ++lookups;
    if (req.matches[1] == "missing") {
      res.status = 404;
      res.set_content("{}", "application/json");
    } else {
      res.set_content(R"({"public_key":"not-a-valid-key"})", "application/json");
    }
  });
  host.server.Post("/notes/note-1/grants", [&](const httplib::Request&, httplib::Response&) { ++grants; });
  host.start();
  const ApiClient api(host.origin());
  {
    const auto vault = create_vault(api, "alice");
    vault->add_pending_upload("pending", {});
    vault->attach_note_key("pending", "note-1");
  }
  const auto output = execute(api, "alice",
      "share-user absent bob\nshare-user note-1 missing\nshare-user note-1 malformed\n");
  EXPECT_NE(output.find("local key for this note is missing"), output.npos);
  EXPECT_NE(output.find("recipient has no registered public key"), output.npos);
  EXPECT_NE(output.find("Invalid recipient public key"), output.npos);
  EXPECT_EQ(lookups.load(), 2);
  EXPECT_EQ(grants.load(), 0);
}

TEST_F(CliGrant, RecipientListsAndOpensShareFromAnotherLocalProfile) {
  const std::vector<std::uint8_t> original{0, 42, 255, 0, '\n'};
  const auto note_key = crypto::generate_note_key();
  const auto sealed = crypto::to_base64url(crypto::serialize(crypto::encrypt(note_key, original)));
  std::mutex state_lock;
  std::string bob_public;
  nlohmann::json grant;
  std::atomic<int> bob_reads{0};
  LoopbackServer host;
  login_route(host);
  host.server.Get("/users/bob/public-key", [&](const httplib::Request& req, httplib::Response& res) {
    EXPECT_EQ(req.get_header_value("Authorization"), "Bearer alice-token");
    std::lock_guard guard(state_lock);
    res.set_content(nlohmann::json{{"public_key", bob_public}}.dump(), "application/json");
  });
  host.server.Post("/notes/note-1/grants", [&](const httplib::Request& req, httplib::Response& res) {
    EXPECT_EQ(req.get_header_value("Authorization"), "Bearer alice-token");
    const auto body = nlohmann::json::parse(req.body);
    EXPECT_EQ(body.at("recipient_id").get<std::string>(), "bob");
    std::lock_guard guard(state_lock);
    grant = {{"grant_id", "grant-1"}, {"sender_id", "alice"}, {"filename", "shared.bin"},
             {"sender_public", body.at("sender_public")}, {"wrapped_key", body.at("wrapped_key")},
             {"sealed_bytes", sealed}};
    res.set_content(R"({"grant_id":"grant-1"})", "application/json");
  });
  host.server.Get("/grants", [&](const httplib::Request& req, httplib::Response& res) {
    auto rows = nlohmann::json::array();
    if (req.get_header_value("Authorization") == "Bearer bob-token") {
      ++bob_reads;
      std::lock_guard guard(state_lock);
      if (!grant.is_null()) {
        rows.push_back(grant);
      }
    }
    res.set_content(nlohmann::json{{"grants", rows}}.dump(), "application/json");
  });
  host.start();
  const ApiClient api(host.origin());
  {
    const auto bob = create_vault(api, "bob");
    std::lock_guard guard(state_lock);
    bob_public = crypto::to_base64url(bob->key_pair().public_key);
  }
  {
    const auto alice = create_vault(api, "alice");
    alice->add_pending_upload("pending", {note_key, {}});
    alice->attach_note_key("pending", "note-1");
  }

  const auto sent = execute(api, "alice", "share-user note-1 bob\n");
  ASSERT_NE(sent.find("Shared note. Grant ID: grant-1"), sent.npos);
  const auto destination = directory / "received copy.bin";
  const auto command = "receive grant-1 " + quoted_path(destination) + "\n";
  const auto received = execute(api, "bob", "inbox\n" + command + command);
  EXPECT_NE(received.find("grant-1\talice\tshared.bin"), received.npos);
  EXPECT_NE(received.find("Received grant: grant-1"), received.npos);
  EXPECT_NE(received.find("Output file already exists"), received.npos);
  EXPECT_EQ(bob_reads.load(), 2);
  std::ifstream file(destination, std::ios::binary);
  ASSERT_TRUE(file.is_open());
  const std::vector<std::uint8_t> bytes{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
  EXPECT_EQ(bytes, original);

  const auto unrelated = directory / "unrelated.bin";
  const auto eve = execute(api, "eve", "inbox\nreceive grant-1 " + quoted_path(unrelated) + "\n");
  EXPECT_NE(eve.find("No shared notes."), eve.npos);
  EXPECT_NE(eve.find("Use vault init to create one."), eve.npos);
  EXPECT_EQ(eve.find("grant-1"), eve.npos);
  (void) create_vault(api, "eve");
  const auto inaccessible = execute(api, "eve", "receive grant-1 " + quoted_path(unrelated) + "\n");
  EXPECT_NE(inaccessible.find("Grant not found in this inbox"), inaccessible.npos);
  EXPECT_FALSE(fs::exists(unrelated));
}

TEST_F(CliGrant, MissingOrDamagedGrantsDoNotCreateOutput) {
  const auto alice = crypto::generate_x25519_keypair();
  const auto other = crypto::generate_x25519_keypair();
  const auto note_key = crypto::generate_note_key();
  auto sealed = crypto::serialize(crypto::encrypt(note_key, {}));
  sealed.back() ^= 1;
  const auto wrong = crypto::seal_note_key_for(alice.secret_key, alice.public_key, other.public_key, note_key);
  std::mutex state_lock;
  nlohmann::json rows;
  LoopbackServer host;
  login_route(host);
  host.server.Get("/grants", [&](const httplib::Request& req, httplib::Response& res) {
    EXPECT_EQ(req.get_header_value("Authorization"), "Bearer bob-token");
    std::lock_guard guard(state_lock);
    res.set_content(nlohmann::json{{"grants", rows}}.dump(), "application/json");
  });
  host.start();
  const ApiClient api(host.origin());
  {
    const auto bob = create_vault(api, "bob");
    const auto wrapped = crypto::seal_note_key_for(alice.secret_key, alice.public_key,
                                                   bob->key_pair().public_key, note_key);
    const auto encoded_sender = crypto::to_base64url(wrapped.sender_public);
    const auto encoded_sealed = crypto::to_base64url(sealed);
    std::lock_guard guard(state_lock);
    rows = nlohmann::json::array({
        {{"grant_id", "bad-package"}, {"sender_public", encoded_sender}, {"wrapped_key", "?"},
         {"sealed_bytes", encoded_sealed}},
        {{"grant_id", "wrong-recipient"}, {"sender_public", encoded_sender},
         {"wrapped_key", crypto::to_base64url(wrong.wrapped_key)}, {"sealed_bytes", encoded_sealed}},
        {{"grant_id", "bad-ciphertext"}, {"sender_public", encoded_sender},
         {"wrapped_key", crypto::to_base64url(wrapped.wrapped_key)}, {"sealed_bytes", encoded_sealed}},
    });
  }
  std::string commands;
  for (const auto name : {"bad-package", "wrong-recipient", "bad-ciphertext", "missing"}) {
    commands += "receive " + std::string(name) + " " + quoted_path(directory / name) + "\n";
  }
  const auto output = execute(api, "bob", commands);
  EXPECT_NE(output.find("Invalid shared key package"), output.npos);
  EXPECT_NE(output.find("Could not open the wrapped note key"), output.npos);
  EXPECT_NE(output.find("Could not verify or save the shared note"), output.npos);
  EXPECT_NE(output.find("Grant not found in this inbox"), output.npos);
  EXPECT_EQ(output.find("Received grant:"), output.npos);
  for (const auto name : {"bad-package", "wrong-recipient", "bad-ciphertext", "missing"}) {
    EXPECT_FALSE(fs::exists(directory / name));
  }
}

}  // namespace
}  // namespace note_share::client
