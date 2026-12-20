#include "client/cli_commands.hpp"
#include "client/vault.hpp"
#include "client_test_support.hpp"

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

}  // namespace
}  // namespace note_share::client
