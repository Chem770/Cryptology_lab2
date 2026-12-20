#include "client/cli_commands.hpp"
#include "client/vault.hpp"
#include "client_test_support.hpp"

#include <atomic>
#include <mutex>
#include <sstream>

namespace note_share::client {
namespace {

constexpr std::string_view kPassword = "demo workflow password";
constexpr std::string_view kToken = "demo-workflow-token";
using test::LoopbackServer;

class CliWorkflow : public test::LocalProfileTest {
 protected:
  void login_route(LoopbackServer& host) {
    host.server.Post("/login", [](const httplib::Request& request, httplib::Response& response) {
      EXPECT_FALSE(request.has_header("Authorization"));
      const auto body = nlohmann::json::parse(request.body);
      EXPECT_EQ(body.at("username"), "alice");
      if (body.at("password") != kPassword) {
        response.status = 401;
        response.set_content(R"({"error":"wrong credentials"})", "application/json");
      } else {
        response.set_content(nlohmann::json{{"token", kToken}}.dump(), "application/json");
      }
    });
  }

  std::string execute(const ApiClient& api, std::string_view commands) {
    std::istringstream input{std::string(commands)};
    std::ostringstream output;
    Session session;
    EXPECT_EQ(run_cli(input, output, session, api, directory), 0);
    EXPECT_TRUE(session.token().empty());
    EXPECT_EQ(session.vault(), nullptr);
    return output.str();
  }

  static std::string sign_in() { return "login alice\n" + std::string(kPassword) + "\n"; }
};

TEST_F(CliWorkflow, RegistersAndSignsInWithoutLoggingCredentials) {
  LoopbackServer host;
  host.server.Post("/register", [](const httplib::Request& request, httplib::Response& response) {
    EXPECT_FALSE(request.has_header("Authorization"));
    EXPECT_EQ(nlohmann::json::parse(request.body),
              (nlohmann::json{{"username", "alice"}, {"password", kPassword}}));
    response.status = 201;
    response.set_content(R"({"username":"alice"})", "application/json");
  });
  login_route(host);
  host.start();
  const ApiClient api(host.origin());
  const auto output = execute(api, "register alice\n" + std::string(kPassword) + "\n" +
                                       sign_in() + "status\nlogout\nexit\n");
  EXPECT_NE(output.find("Account registered."), output.npos);
  EXPECT_NE(output.find("Signed in."), output.npos);
  EXPECT_NE(output.find("Local vault is missing."), output.npos);
  EXPECT_NE(output.find("Signed out."), output.npos);
  EXPECT_EQ(output.find(kPassword), output.npos);
  EXPECT_EQ(output.find(kToken), output.npos);
  EXPECT_FALSE(std::filesystem::exists(Vault::profile_path(directory, api.origin(), "alice")));
}

TEST_F(CliWorkflow, DistinguishesWrongPasswordOpenedVaultAndUnavailableVault) {
  LoopbackServer host;
  login_route(host);
  host.start();
  const ApiClient api(host.origin());
  EXPECT_NE(execute(api, "login alice\nwrong\nexit\n").find("Invalid account name or password."),
            std::string::npos);

  const auto path = Vault::profile_path(directory, api.origin(), "alice");
  const auto key = Vault::create(path, kPassword)->key_pair().public_key;
  EXPECT_NE(execute(api, sign_in() + "exit\n").find("Local vault opened."), std::string::npos);
  const auto locked = Vault::open(path, kPassword);
  const auto output = execute(api, sign_in() + "status\nexit\n");
  EXPECT_NE(output.find("The local vault could not be opened."), output.npos);
  EXPECT_NE(output.find("Signed in."), output.npos);
  EXPECT_EQ(locked->key_pair().public_key, key);
}

TEST_F(CliWorkflow, UnauthorizedResponseClearsCredentialsAndPasswordCheck) {
  Session session;
  session.begin(kToken);
  const ApiClient api;
  session.load_profile("alice", directory, api.origin(), kPassword);
  ASSERT_EQ(session.vault_status(), VaultStatus::missing);
  EXPECT_TRUE(session.matches_password(kPassword));
  EXPECT_FALSE(session.matches_password("incorrect"));
  std::istringstream input;
  std::ostringstream output;
  CommandContext context{api, session, input, output, directory};
  EXPECT_FALSE(context.accept({ApiError::http, 401, {}}));
  EXPECT_TRUE(session.token().empty());
  EXPECT_FALSE(session.matches_password(kPassword));
  EXPECT_NE(output.str().find("Sign in again."), std::string::npos);
}

TEST_F(CliWorkflow, VaultInitializationChecksPasswordAndRetriesTheSameKeyAfterRestart) {
  std::mutex request_lock;
  std::string attempted_key;
  int put_count = 0;
  LoopbackServer host;
  login_route(host);
  host.server.Get("/users/alice/public-key", [](const httplib::Request&, httplib::Response& response) {
    response.status = 404;
    response.set_content(R"({"error":"public key not found"})", "application/json");
  });
  host.server.Put("/me/public-key", [&](const httplib::Request& request, httplib::Response& response) {
    EXPECT_EQ(request.get_header_value("Authorization"), "Bearer " + std::string(kToken));
    const auto body = nlohmann::json::parse(request.body);
    ASSERT_EQ(body.size(), 1u);
    const auto key = body.at("public_key").get<std::string>();
    std::lock_guard guard(request_lock);
    if (++put_count == 1) {
      attempted_key = key;
      response.status = 503;
      response.set_content("{}", "application/json");
    } else {
      EXPECT_EQ(key, attempted_key);
      response.set_content(R"({"saved":true})", "application/json");
    }
  });
  host.start();
  const ApiClient api(host.origin());
  const auto path = Vault::profile_path(directory, api.origin(), "alice");

  const auto wrong = execute(api, sign_in() + "vault init\nwrong\nexit\n");
  EXPECT_NE(wrong.find("Password does not match"), wrong.npos);
  EXPECT_FALSE(std::filesystem::exists(path));

  const auto first = execute(api, sign_in() + "vault init\n" + std::string(kPassword) + "\nexit\n");
  EXPECT_NE(first.find("registration was not confirmed"), first.npos);
  EXPECT_EQ(first.find("Ready to receive"), first.npos);
  auto vault = Vault::open(path, kPassword);
  ASSERT_TRUE(vault);
  EXPECT_FALSE(vault->public_key_registered());
  vault.reset();

  const auto retry = execute(api, sign_in() + "vault init\nexit\n");
  EXPECT_NE(retry.find("Ready to receive"), retry.npos);
  EXPECT_TRUE(Vault::open(path, kPassword)->public_key_registered());
  std::lock_guard guard(request_lock);
  EXPECT_EQ(put_count, 2);
}

TEST_F(CliWorkflow, VaultInitializationRequiresConfirmationBeforeReplacingPublicKey) {
  std::atomic<int> writes{0};
  const auto other_key = crypto::to_base64url(crypto::generate_x25519_keypair().public_key);
  LoopbackServer host;
  login_route(host);
  host.server.Get("/users/alice/public-key", [&](const httplib::Request&, httplib::Response& response) {
    response.set_content(nlohmann::json{{"public_key", other_key}}.dump(), "application/json");
  });
  host.server.Put("/me/public-key", [&](const httplib::Request&, httplib::Response& response) {
    ++writes;
    response.set_content(R"({"saved":true})", "application/json");
  });
  host.start();
  const ApiClient api(host.origin());
  const auto path = Vault::profile_path(directory, api.origin(), "alice");
  const auto local_key = Vault::create(path, kPassword)->key_pair().public_key;

  const auto declined = execute(api, sign_in() + "vault init\nno\nexit\n");
  EXPECT_NE(declined.find("replacement canceled"), declined.npos);
  EXPECT_EQ(writes.load(), 0);
  const auto confirmed = execute(api, sign_in() + "vault init\nyes\nexit\n");
  EXPECT_NE(confirmed.find("Ready to receive"), confirmed.npos);
  EXPECT_EQ(writes.load(), 1);
  EXPECT_EQ(Vault::open(path, kPassword)->key_pair().public_key, local_key);
}

TEST_F(CliWorkflow, ListsAndDeletesNotesWithNoLocalVault) {
  std::atomic<bool> deleted{false};
  LoopbackServer host;
  login_route(host);
  host.server.Get("/notes", [&](const httplib::Request& request, httplib::Response& response) {
    EXPECT_EQ(request.get_header_value("Authorization"), "Bearer " + std::string(kToken));
    response.set_content(deleted ? R"({"notes":[]})" :
                         R"({"notes":[{"note_id":"note-1","filename":"a note.txt"}]})", "application/json");
  });
  host.server.Delete("/notes/note-1", [&](const httplib::Request& request, httplib::Response& response) {
    EXPECT_EQ(request.get_header_value("Authorization"), "Bearer " + std::string(kToken));
    deleted = true;
    response.set_content(R"({"deleted":true})", "application/json");
  });
  host.start();
  const ApiClient api(host.origin());
  const auto output = execute(api, sign_in() + "list\ndelete note-1\nlist\nexit\n");
  EXPECT_NE(output.find("note-1\ta note.txt"), output.npos);
  EXPECT_NE(output.find("Deleted note: note-1"), output.npos);
  EXPECT_NE(output.find("No notes."), output.npos);
  EXPECT_FALSE(std::filesystem::exists(Vault::profile_path(directory, api.origin(), "alice")));
}

TEST_F(CliWorkflow, PreservesKeysWhenDeletionIsRefusedOrUnconfirmed) {
  LoopbackServer host;
  login_route(host);
  host.server.Delete("/notes/refused", [](const httplib::Request&, httplib::Response& response) {
    response.status = 403;
    response.set_content(R"({"error":"refused"})", "application/json");
  });
  host.server.Delete("/notes/unclear", [](const httplib::Request&, httplib::Response& response) {
    response.set_content("{}", "application/json");
  });
  host.server.Delete("/notes/confirmed", [](const httplib::Request&, httplib::Response& response) {
    response.set_content(R"({"deleted":true})", "application/json");
  });
  host.start();
  const ApiClient api(host.origin());
  const auto path = Vault::profile_path(directory, api.origin(), "alice");
  auto vault = Vault::create(path, kPassword);
  for (const auto id : {"refused", "unclear", "confirmed"}) {
    vault->add_pending_upload(id, {});
    vault->attach_note_key(id, id);
  }
  vault.reset();

  const auto output = execute(api, sign_in() + "delete refused\ndelete unclear\ndelete confirmed\nexit\n");
  EXPECT_NE(output.find("HTTP 403"), output.npos);
  EXPECT_NE(output.find("did not confirm deletion"), output.npos);
  EXPECT_NE(output.find("Deleted note: confirmed"), output.npos);
  vault = Vault::open(path, kPassword);
  ASSERT_TRUE(vault);
  EXPECT_NE(vault->find_note_key("refused"), nullptr);
  EXPECT_NE(vault->find_note_key("unclear"), nullptr);
  EXPECT_EQ(vault->find_note_key("confirmed"), nullptr);
}

TEST_F(CliWorkflow, ExpiredSessionDoesNotRetryProtectedCommands) {
  std::atomic<int> calls{0};
  LoopbackServer host;
  login_route(host);
  host.server.Get("/notes", [&](const httplib::Request&, httplib::Response& response) {
    ++calls;
    response.status = 401;
    response.set_content("{}", "application/json");
  });
  host.start();
  const auto output = execute(ApiClient(host.origin()), sign_in() + "list\nlist\nexit\n");
  EXPECT_NE(output.find("Sign in again."), output.npos);
  EXPECT_NE(output.find("Sign in first"), output.npos);
  EXPECT_EQ(calls.load(), 1);
}

}  // namespace
}  // namespace note_share::client
