#include "client/cli_commands.hpp"
#include "client/vault.hpp"
#include "client_test_support.hpp"

#include <atomic>
#include <chrono>
#include <fstream>
#include <iterator>
#include <map>
#include <mutex>
#include <sstream>

namespace note_share::client {
namespace {

constexpr std::string_view kPassword = "demo workflow password";
constexpr std::string_view kToken = "demo-workflow-token";
namespace fs = std::filesystem;
using test::LoopbackServer;

void write_bytes(const fs::path& path, std::string_view bytes) {
  std::ofstream output(path, std::ios::binary);
  ASSERT_TRUE(output.write(bytes.data(), static_cast<std::streamsize>(bytes.size())));
}

std::string read_bytes(const fs::path& path) {
  std::ifstream input(path, std::ios::binary);
  EXPECT_TRUE(input.is_open());
  return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

class CliWorkflow : public test::LocalProfileTest {
 protected:
  void login_route(LoopbackServer& host) {
    host.server.Post("/login", [](const httplib::Request& request, httplib::Response& response) {
      EXPECT_FALSE(request.has_header("Authorization"));
      const auto body = nlohmann::json::parse(request.body);
      EXPECT_EQ(body.at("username").get<std::string>(), "alice");
      if (body.at("password").get<std::string>() != kPassword) {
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

TEST_F(CliWorkflow, DistinguishesWrongPasswordOpenVaultLockedVaultAndDamagedVault) {
  LoopbackServer host;
  login_route(host);
  host.server.Get("/notes", [](const httplib::Request&, httplib::Response& response) {
    response.set_content(R"({"notes":[]})", "application/json");
  });
  host.start();
  const ApiClient api(host.origin());
  EXPECT_NE(execute(api, "login alice\nwrong\nexit\n").find("Invalid account name or password."),
            std::string::npos);

  const auto path = Vault::profile_path(directory, api.origin(), "alice");
  const auto key = Vault::create(path, kPassword)->key_pair().public_key;
  EXPECT_NE(execute(api, sign_in() + "exit\n").find("Local vault opened."), std::string::npos);
  {
    const auto locked = Vault::open(path, kPassword);
    const auto output = execute(api, sign_in() + "status\nlist\nvault init\ndownload note out.bin\nexit\n");
    EXPECT_NE(output.find("Signed in.\nThe local vault is already open in another CLI session."), output.npos);
    EXPECT_NE(output.find("Signed in as alice."), output.npos);
    EXPECT_NE(output.find("No notes."), output.npos);
    const auto first = output.find("note-share> The local vault is already open in another CLI session.");
    ASSERT_NE(first, output.npos);
    EXPECT_NE(output.find("note-share> The local vault is already open in another CLI session.", first + 1),
              output.npos);
    EXPECT_EQ(locked->key_pair().public_key, key);
  }
  EXPECT_NE(execute(api, sign_in() + "exit\n").find("Local vault opened."), std::string::npos);

  write_bytes(path, "damaged vault");
  const auto damaged = execute(api, sign_in() + "exit\n");
  EXPECT_NE(damaged.find("The local vault could not be opened. Existing files were left intact."), damaged.npos);
  EXPECT_EQ(damaged.find("already open"), damaged.npos);
  EXPECT_EQ(read_bytes(path), "damaged vault");
}

TEST_F(CliWorkflow, FailedAccountSwitchReportsAndKeepsTheCurrentSession) {
  LoopbackServer host;
  host.server.Post("/login", [](const httplib::Request& request, httplib::Response& response) {
    const auto body = nlohmann::json::parse(request.body);
    if (body.at("username").get<std::string>() == "alice") {
      response.set_content(nlohmann::json{{"token", kToken}}.dump(), "application/json");
    } else if (body.at("password").get<std::string>() == kPassword) {
      response.set_content(R"({"token":"bob-token"})", "application/json");
    } else {
      response.status = 401;
      response.set_content(R"({"error":"wrong credentials"})", "application/json");
    }
  });
  host.server.Get("/notes", [](const httplib::Request& request, httplib::Response& response) {
    EXPECT_EQ(request.get_header_value("Authorization"), "Bearer " + std::string(kToken));
    response.set_content(R"({"notes":[]})", "application/json");
  });
  host.start();

  const auto output = execute(ApiClient(host.origin()), sign_in() +
      "login bob\nwrong\nstatus\nlist\nlogin bob\n" + std::string(kPassword) + "\nstatus\nlogout\nstatus\n");
  EXPECT_NE(output.find("Invalid account name or password.\nStill signed in as alice."), output.npos);
  EXPECT_NE(output.find("note-share> Signed in as alice."), output.npos);
  EXPECT_NE(output.find("note-share> No notes."), output.npos);
  EXPECT_NE(output.find("note-share> Signed in as bob.\nnote-share> Signed out.\nnote-share> Signed out."), output.npos);
}

TEST_F(CliWorkflow, UnauthorizedResponseClearsCredentialsAndPasswordCheck) {
  Session session;
  session.begin(kToken, "alice");
  const ApiClient api;
  session.load_profile(directory, api.origin(), kPassword);
  ASSERT_EQ(session.vault_status(), VaultStatus::missing);
  EXPECT_TRUE(session.matches_password(kPassword));
  EXPECT_FALSE(session.matches_password("incorrect"));
  std::istringstream input;
  std::ostringstream output;
  CommandContext context{api, session, input, output, directory};
  EXPECT_FALSE(context.accept({ApiError::http, 401, {}}));
  EXPECT_TRUE(session.token().empty());
  EXPECT_TRUE(session.account().empty());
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

TEST_F(CliWorkflow, UploadsBinaryAndEmptyFilesAndDownloadsAfterRestart) {
  const std::string binary("\0\x01\xff\r\nfile\0", 10);
  write_bytes(directory / "binary file.bin", binary);
  write_bytes(directory / "empty file.bin", "");
  std::mutex note_lock;
  std::map<std::string, std::string> sealed_notes;
  std::atomic<int> download_requests = 0;
  LoopbackServer host;
  login_route(host);
  host.server.Post("/notes", [&](const httplib::Request& request, httplib::Response& response) {
    EXPECT_EQ(request.get_header_value("Authorization"), "Bearer " + std::string(kToken));
    const auto body = nlohmann::json::parse(request.body);
    EXPECT_EQ(body.size(), 2u);
    const auto filename = body.at("filename").get<std::string>();
    EXPECT_TRUE(filename == "binary file.bin" || filename == "empty file.bin");
    const auto note_id = filename.starts_with("binary") ? "binary-note" : "empty-note";
    const auto sealed = body.at("sealed_bytes").get<std::string>();
    EXPECT_NE(sealed, crypto::to_base64url(
                          {reinterpret_cast<const std::uint8_t*>(binary.data()), binary.size()}));
    std::lock_guard guard(note_lock);
    sealed_notes.emplace(note_id, sealed);
    response.set_content(nlohmann::json{{"note_id", note_id}}.dump(), "application/json");
  });
  host.server.Get(R"(/notes/([^/]+))", [&](const httplib::Request& request, httplib::Response& response) {
    ++download_requests;
    std::lock_guard guard(note_lock);
    const auto id = request.matches[1].str();
    auto sealed = sealed_notes.at(id == "damaged-note" ? "binary-note" : id);
    if (id == "damaged-note") {
      auto bytes = crypto::from_base64url(sealed);
      bytes.back() ^= 1;
      sealed = crypto::to_base64url(bytes);
    }
    response.set_content(nlohmann::json{{"note_id", id}, {"sealed_bytes", sealed}}.dump(), "application/json");
  });
  host.start();
  const ApiClient api(host.origin());
  const auto vault_path = Vault::profile_path(directory, api.origin(), "alice");
  (void) Vault::create(vault_path, kPassword);

  const auto command_path = [](const fs::path& path) { return "\"" + path.generic_string() + "\""; };
  const auto uploaded = execute(api, sign_in() + "upload " + command_path(directory / "binary file.bin") + "\n" +
                                        "upload " + command_path(directory / "empty file.bin") + "\nexit\n");
  EXPECT_NE(uploaded.find("Uploaded note: binary-note"), uploaded.npos);
  EXPECT_NE(uploaded.find("Uploaded note: empty-note"), uploaded.npos);
  {
    const auto vault = Vault::open(vault_path, kPassword);
    ASSERT_TRUE(vault);
    ASSERT_NE(vault->find_note_key("binary-note"), nullptr);
    ASSERT_NE(vault->find_note_key("empty-note"), nullptr);
    EXPECT_NE(*vault->find_note_key("binary-note"), *vault->find_note_key("empty-note"));
    {
      std::lock_guard guard(note_lock);
      for (const auto* id : {"binary-note", "empty-note"}) {
        const auto encoded_key = crypto::to_base64url(*vault->find_note_key(id));
        EXPECT_EQ(sealed_notes.at(id).find(encoded_key), std::string::npos);
      }
    }
    vault->add_pending_upload("fixture", {*vault->find_note_key("binary-note"), {}});
    vault->attach_note_key("fixture", "damaged-note");
  }
  const auto binary_copy = directory / "binary copy.bin";
  const auto empty_copy = directory / "empty copy.bin";
  const auto damaged_copy = directory / "damaged copy.bin";
  const auto missing_directory = directory / "not created";
  const auto downloaded = execute(api, sign_in() + "download binary-note " + command_path(binary_copy) + "\n" +
                                          "download empty-note " + command_path(empty_copy) + "\n" +
                                          "download damaged-note " + command_path(damaged_copy) + "\n" +
                                          "download empty-note " + command_path(binary_copy) + "\n" +
                                          "download binary-note " + command_path(missing_directory / "copy.bin") +
                                          "\nexit\n");
  EXPECT_NE(downloaded.find("Downloaded note: binary-note"), downloaded.npos);
  EXPECT_NE(downloaded.find("Downloaded note: empty-note"), downloaded.npos);
  EXPECT_NE(downloaded.find("Could not verify or save"), downloaded.npos);
  EXPECT_NE(downloaded.find("Output file already exists"), downloaded.npos);
  EXPECT_NE(downloaded.find("Output directory does not exist."), downloaded.npos);
  EXPECT_EQ(download_requests.load(), 3);
  EXPECT_EQ(read_bytes(binary_copy), binary);
  EXPECT_TRUE(read_bytes(empty_copy).empty());
  EXPECT_FALSE(fs::exists(damaged_copy));
  EXPECT_FALSE(fs::exists(missing_directory));
}

TEST_F(CliWorkflow, AttachesPendingUploadAfterLocalSaveFailureWithoutReuploading) {
  const auto input_path = directory / "original.bin";
  const auto copied_path = directory / "copy.bin";
  const auto backup = directory / "vault-backup";
  write_bytes(input_path, "original bytes");
  fs::path vault_path;
  std::mutex note_lock;
  std::string sealed;
  std::atomic<int> uploads{0};
  LoopbackServer host;
  login_route(host);
  host.server.Post("/notes", [&](const httplib::Request& request, httplib::Response& response) {
    ++uploads;
    std::lock_guard guard(note_lock);
    sealed = nlohmann::json::parse(request.body).at("sealed_bytes").get<std::string>();
    fs::rename(vault_path, backup);
    fs::create_directory(vault_path);
    response.set_content(R"({"note_id":"correct-note"})", "application/json");
  });
  host.server.Get(R"(/notes/([^/]+))", [&](const httplib::Request& request, httplib::Response& response) {
    std::lock_guard guard(note_lock);
    auto bytes = crypto::from_base64url(sealed);
    if (request.matches[1] != "correct-note") {
      bytes.back() ^= 1;
    }
    response.set_content(nlohmann::json{{"sealed_bytes", crypto::to_base64url(bytes)}}.dump(), "application/json");
  });
  host.start();
  const ApiClient api(host.origin());
  {
    std::lock_guard guard(note_lock);
    vault_path = Vault::profile_path(directory, api.origin(), "alice");
  }
  (void) Vault::create(vault_path, kPassword);
  const auto failed = execute(api, sign_in() + "upload \"" + input_path.generic_string() + "\"\nexit\n");
  constexpr std::string_view retry = "Retry local save: upload attach ";
  const auto retry_at = failed.find(retry);
  ASSERT_NE(retry_at, failed.npos);
  EXPECT_EQ(failed.find("Uploaded note:"), failed.npos);
  const auto pending_start = retry_at + retry.size();
  const auto pending_id = failed.substr(pending_start, failed.find(' ', pending_start) - pending_start);
  ASSERT_EQ(pending_id.size(), 32u);
  fs::remove(vault_path);
  fs::rename(backup, vault_path);
  {
    const auto vault = Vault::open(vault_path, kPassword);
    ASSERT_TRUE(vault);
    EXPECT_NE(vault->find_pending_upload(pending_id), nullptr);
    EXPECT_EQ(vault->find_note_key("correct-note"), nullptr);
  }
  const auto recovered = execute(api, sign_in() + "upload attach " + pending_id + " wrong-note\n" +
                                          "upload attach " + pending_id + " correct-note\n" +
                                          "download correct-note \"" + copied_path.generic_string() + "\"\nexit\n");
  EXPECT_NE(recovered.find("Ciphertext does not match"), recovered.npos);
  EXPECT_NE(recovered.find("Local key attached: correct-note"), recovered.npos);
  EXPECT_EQ(read_bytes(copied_path), "original bytes");
  EXPECT_EQ(uploads.load(), 1);
}

TEST_F(CliWorkflow, InterruptedUploadResponseKeepsPendingKeyWithoutRetrying) {
  write_bytes(directory / "original.bin", "original bytes");
  std::atomic<int> uploads{0};
  LoopbackServer host;
  login_route(host);
  host.server.Post("/notes", [&](const httplib::Request&, httplib::Response& response) {
    ++uploads;
    response.set_content_provider(64, "application/json",
                                  [](std::size_t, std::size_t, httplib::DataSink&) { return false; });
  });
  host.start();
  const ApiClient api(host.origin());
  const auto vault_path = Vault::profile_path(directory, api.origin(), "alice");
  (void) Vault::create(vault_path, kPassword);
  const auto output = execute(api, sign_in() + "upload \"" + (directory / "original.bin").generic_string() +
                                       "\"\nexit\n");
  constexpr std::string_view prefix = "Upload result is unknown. Pending upload kept: ";
  const auto start = output.find(prefix);
  ASSERT_NE(start, output.npos) << output;
  EXPECT_NE(output.find("Could not reach the server or receive its response."), output.npos);
  const auto pending_id = output.substr(start + prefix.size(), 32);
  EXPECT_NE(Vault::open(vault_path, kPassword)->find_pending_upload(pending_id), nullptr);
  EXPECT_EQ(uploads.load(), 1);
}

TEST_F(CliWorkflow, RepeatsVaultHintAndStillListsWhenVaultIsMissing) {
  LoopbackServer host;
  login_route(host);
  host.server.Get("/notes", [](const httplib::Request&, httplib::Response& response) {
    response.set_content(R"({"notes":[]})", "application/json");
  });
  host.start();
  const auto output = execute(ApiClient(host.origin()), sign_in() + "upload no-file\ndownload n1 copy\nlist\nexit\n");
  constexpr std::string_view hint = "Local vault is missing. Use vault init to create one.";
  const auto first = output.find(hint);
  ASSERT_NE(first, output.npos);
  EXPECT_NE(output.find(hint, first + hint.size()), output.npos);
  EXPECT_NE(output.find("No notes."), output.npos);
}

TEST_F(CliWorkflow, CreatesShareLinkWithServerRulesAndKeepsKeyOutOfRequest) {
  std::atomic<int> requests{0};
  LoopbackServer host;
  login_route(host);
  host.server.Post("/notes/note-1/shares", [&](const httplib::Request& request, httplib::Response& response) {
    EXPECT_EQ(request.get_header_value("Authorization"), "Bearer " + std::string(kToken));
    const auto body = nlohmann::json::parse(request.body);
    EXPECT_EQ(body.size(), 3u);
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    EXPECT_GE(body.at("expires_at_unix").get<std::int64_t>(), now + 115);
    EXPECT_LE(body.at("expires_at_unix").get<std::int64_t>(), now + 120);
    const bool default_limit = ++requests == 2;
    EXPECT_EQ(body.at("max_views"), default_limit ? 0 : 3);
    EXPECT_EQ(body.at("require_auth"), default_limit);
    response.set_content(R"({"share_id":"share-1"})", "application/json");
  });
  host.start();
  const ApiClient api(host.origin());
  const auto key = crypto::generate_note_key();
  {
    const auto vault = Vault::create(Vault::profile_path(directory, api.origin(), "alice"), kPassword);
    vault->add_pending_upload("pending", {key, {}});
    vault->attach_note_key("pending", "note-1");
  }
  const auto output = execute(api, sign_in() + "share-link note-1 0\nshare-link note-1 120 -1\n"
      "share-link note-1 9223372036854775807\nshare-link other 120\n"
      "share-link note-1 120 3\nshare-link note-1 120 --require-auth\nexit\n");
  EXPECT_EQ(requests.load(), 2);
  EXPECT_NE(output.find("positive number of seconds"), output.npos);
  EXPECT_NE(output.find("View limit"), output.npos);
  EXPECT_NE(output.find("local key for this note is missing"), output.npos);
  EXPECT_NE(output.find("Share link: " + api.origin() + "/s/share-1#k=" + crypto::key_to_fragment(key)), output.npos);
}

TEST_F(CliWorkflow, RevokesLinksOnlyWhenTheServerConfirms) {
  std::atomic<int> requests{0};
  LoopbackServer host;
  login_route(host);
  host.server.Delete(R"(/shares/([^/]+))", [&](const httplib::Request& request, httplib::Response& response) {
    EXPECT_EQ(request.get_header_value("Authorization"), "Bearer " + std::string(kToken));
    ++requests;
    const auto share = request.matches[1].str();
    if (share == "missing") {
      response.status = 404;
      response.set_content("{}", "application/json");
    } else {
      response.set_content(share == "confirmed" ? R"({"revoked":true})" : "{}", "application/json");
    }
  });
  host.start();
  const auto output = execute(ApiClient(host.origin()), sign_in() +
      "revoke-link missing\nrevoke-link unconfirmed\nrevoke-link confirmed\nrevoke-link /other\nexit\n");
  EXPECT_EQ(requests.load(), 3);
  EXPECT_NE(output.find("HTTP 404"), output.npos);
  EXPECT_NE(output.find("did not confirm link revocation"), output.npos);
  EXPECT_NE(output.find("Revoked link: confirmed"), output.npos);
  EXPECT_EQ(output.find("Revoked link: unconfirmed"), output.npos);
}

TEST_F(CliWorkflow, OpensLinkWithoutVaultAndKeepsFragmentOnTheClient) {
  const std::vector<std::uint8_t> original{0, 1, 255, '\n'};
  const auto key = crypto::generate_note_key();
  const auto fragment = crypto::key_to_fragment(key);
  const auto sealed = crypto::to_base64url(crypto::serialize(crypto::encrypt(key, original)));
  std::atomic<int> requests{0};
  LoopbackServer host;
  login_route(host);
  host.server.Get("/s/share-1", [&](const httplib::Request& request, httplib::Response& response) {
    EXPECT_EQ(request.target, "/s/share-1");
    EXPECT_TRUE(request.body.empty());
    EXPECT_EQ(request.get_header_value("Authorization"), ++requests == 1 ? "" : "Bearer " + std::string(kToken));
    response.set_content(nlohmann::json{{"sealed_bytes", sealed}}.dump(), "application/json");
  });
  host.start();
  const ApiClient api(host.origin());
  const auto relative = "/s/share-1#k=" + fragment;
  const auto anonymous = directory / "anonymous copy.bin";
  const auto authenticated = directory / "signed-in copy.bin";
  const auto output = execute(api, "open-link " + api.origin() + relative + " \"" +
      anonymous.generic_string() + "\"\n" + sign_in() + "open-link " + relative + " \"" +
      authenticated.generic_string() + "\"\nexit\n");
  const std::string expected(original.begin(), original.end());
  EXPECT_EQ(read_bytes(anonymous), expected);
  EXPECT_EQ(read_bytes(authenticated), expected);
  EXPECT_NE(output.find("Local vault is missing"), output.npos);
  EXPECT_NE(output.find("Opened link: share-1"), output.npos);
  EXPECT_EQ(output.find(fragment), output.npos);
  EXPECT_EQ(requests.load(), 2);
}

TEST_F(CliWorkflow, RejectsInvalidLinksAndExistingOutputsBeforeRequestingAView) {
  const auto key = crypto::generate_note_key();
  const auto fragment = crypto::key_to_fragment(key);
  const auto relative = "/s/share-1#k=" + fragment;
  std::atomic<int> requests{0};
  LoopbackServer host;
  host.server.Get("/s/share-1", [&](const httplib::Request&, httplib::Response&) { ++requests; });
  host.start();
  const ApiClient api(host.origin());
  const auto copy = directory / "copy.bin";
  const auto occupied = directory / "occupied.bin";
  write_bytes(occupied, "keep me");
  const auto output = execute(api,
      "open-link " + api.origin() + "/s/share-1 \"" + copy.generic_string() + "\"\n" +
      "open-link /s/share-1#k=short \"" + copy.generic_string() + "\"\n" +
      "open-link " + api.origin() + "/s/share-1?query=true#k=" + fragment + " \"" + copy.generic_string() + "\"\n" +
      "open-link http://192.0.2.1" + relative + " \"" + copy.generic_string() + "\"\n" +
      "open-link " + relative + " \"\"\n" +
      "open-link " + relative + " \"" + occupied.generic_string() + "\"\nexit\n");
  EXPECT_NE(output.find("Invalid share link format"), output.npos);
  EXPECT_NE(output.find("different server"), output.npos);
  EXPECT_NE(output.find("An output file name is required"), output.npos);
  EXPECT_NE(output.find("Output file already exists"), output.npos);
  EXPECT_EQ(output.find(fragment), output.npos);
  EXPECT_EQ(requests.load(), 0);
  EXPECT_FALSE(fs::exists(copy));
  EXPECT_EQ(read_bytes(occupied), "keep me");
}

TEST_F(CliWorkflow, DeniedLinksAndDamagedCiphertextDoNotCreateOutput) {
  const auto key = crypto::generate_note_key();
  const auto fragment = crypto::key_to_fragment(key);
  auto sealed = crypto::serialize(crypto::encrypt(key, {}));
  sealed.back() ^= 1;
  const auto corrupt = crypto::to_base64url(sealed);
  std::atomic<int> requests{0};
  LoopbackServer host;
  login_route(host);
  host.server.Get("/s/denied", [&](const httplib::Request&, httplib::Response& response) {
    ++requests;
    response.status = 403;
    response.set_content(R"({"error":"some refusal reason"})", "application/json");
  });
  host.server.Get("/s/damaged", [&](const httplib::Request&, httplib::Response& response) {
    ++requests;
    response.set_content(nlohmann::json{{"sealed_bytes", corrupt}}.dump(), "application/json");
  });
  host.start();
  const ApiClient api(host.origin());
  const auto denied = directory / "denied.bin";
  const auto damaged = directory / "damaged.bin";
  const auto output = execute(api, sign_in() +
      "open-link /s/denied#k=" + fragment + " \"" + denied.generic_string() + "\"\nstatus\n" +
      "open-link /s/damaged#k=" + fragment + " \"" + damaged.generic_string() + "\"\nexit\n");
  EXPECT_NE(output.find("Link access denied by the server (HTTP 403).\nnote-share> Signed in as alice."), output.npos);
  EXPECT_EQ(output.find("some refusal reason"), output.npos);
  EXPECT_NE(output.find("Could not verify or save the shared note"), output.npos);
  EXPECT_EQ(requests.load(), 2);
  EXPECT_FALSE(fs::exists(denied));
  EXPECT_FALSE(fs::exists(damaged));
}

}  // namespace
}  // namespace note_share::client
