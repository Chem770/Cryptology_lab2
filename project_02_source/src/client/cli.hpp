#pragma once

#include <iosfwd>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace note_share::client {

class Vault;
class ApiClient;

enum class VaultStatus { ready, missing, locked, unavailable };

class Session {
 public:
  Session();
  ~Session();

  void begin(std::string_view token, std::string_view account);
  void load_profile(const std::filesystem::path& directory, std::string_view origin, std::string_view password);
  void set_vault(std::unique_ptr<Vault> vault);
  void clear() noexcept;
  std::string_view token() const;
  std::string_view account() const;
  Vault* vault() const;
  VaultStatus vault_status() const;
  const std::filesystem::path& vault_path() const;
  bool matches_password(std::string_view password) const;

 private:
  struct Profile;
  std::vector<char> token_;
  std::string account_;
  std::unique_ptr<Profile> profile_;
  std::unique_ptr<Vault> vault_;
};

class Password {
 public:
  Password(Password&& other) noexcept;
  ~Password();
  std::string_view view() const;

 private:
  Password();
  friend std::optional<Password> read_password(std::istream&, std::ostream&);

  std::vector<char> bytes_;
  std::size_t size_ = 0;
};

std::optional<Password> read_password(std::istream& input, std::ostream& output);
std::optional<std::vector<std::string>> parse_command_line(std::string_view line);
int run_cli(std::istream& input, std::ostream& output, Session& session);
int run_cli(std::istream& input, std::ostream& output, Session& session, const ApiClient& api,
            const std::filesystem::path& vault_directory = {});
int run(int argc, char* argv[]);

}  // namespace note_share::client
