#pragma once

#include <iosfwd>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace note_share::client {

class Vault;

class Session {
 public:
  Session();
  ~Session();

  void begin(std::string_view token);
  void set_vault(std::unique_ptr<Vault> vault);
  void clear() noexcept;
  std::string_view token() const;
  Vault* vault() const;

 private:
  std::vector<char> token_;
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
int run();

}  // namespace note_share::client
