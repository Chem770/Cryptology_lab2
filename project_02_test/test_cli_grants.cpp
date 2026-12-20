#include "client/cli_commands.hpp"
#include "client/vault.hpp"
#include "client_test_support.hpp"

#include <algorithm>
#include <atomic>
#include <sstream>

namespace note_share::client {
namespace {

constexpr std::string_view kPassword = "demo grant password";
using test::LoopbackServer;

class CliGrant : public test::LocalProfileTest {
 protected:
  void login_route(LoopbackServer& host) {
    host.server.Post("/login", [](const httplib::Request& request, httplib::Response& response) {
      EXPECT_FALSE(request.has_header("Authorization"));
      const auto body = nlohmann::json::parse(request.body);
      const auto account = body.at("username").get<std::string>();
      EXPECT_EQ(body.at("password"), kPassword);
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
    EXPECT_EQ(body.at("recipient_id"), "bob");
    EXPECT_EQ(body.at("sender_public"), crypto::to_base64url(alice.public_key));
    EXPECT_EQ(req.body.find(crypto::to_base64url(alice.secret_key)), std::string::npos);
    EXPECT_EQ(req.body.find(crypto::to_base64url(note_key)), std::string::npos);
    const auto wrapped = crypto::from_base64url(body.at("wrapped_key").get<std::string>());
    EXPECT_EQ(crypto::open_note_key(bob.secret_key, alice.public_key, wrapped), note_key);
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

}  // namespace
}  // namespace note_share::client
