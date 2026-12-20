#include "cli.hpp"

#include "note_share/crypto.hpp"
#include "note_share/share_link.hpp"
#include "vault.hpp"

#include <sodium.h>

#include <iostream>
#include <limits>
#include <stdexcept>
#include <utility>

#ifdef _WIN32
#include <windows.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

namespace note_share::client {
namespace {

constexpr std::size_t kPasswordLimit = 4096;

class HiddenInput {
 public:
  explicit HiddenInput(std::istream& input) {
    if (&input != &std::cin) {
      return;
    }
#ifdef _WIN32
    handle_ = GetStdHandle(STD_INPUT_HANDLE);
    if (!GetConsoleMode(handle_, &original_)) {
      return;  // Redirected input already has no console echo.
    }
    if (!SetConsoleMode(handle_, original_ & ~ENABLE_ECHO_INPUT)) {
      throw std::runtime_error("Could not hide password input.");
    }
#else
    if (!isatty(STDIN_FILENO)) {
      return;
    }
    if (tcgetattr(STDIN_FILENO, &original_) != 0) {
      throw std::runtime_error("Could not read terminal settings.");
    }
    auto hidden = original_;
    hidden.c_lflag &= ~(ECHO | ECHONL);
    if (tcsetattr(STDIN_FILENO, TCSANOW, &hidden) != 0) {
      throw std::runtime_error("Could not hide password input.");
    }
#endif
    changed_ = true;
  }

  ~HiddenInput() {
    if (changed_) {
#ifdef _WIN32
      (void) SetConsoleMode(handle_, original_);
#else
      (void) tcsetattr(STDIN_FILENO, TCSANOW, &original_);
#endif
    }
  }

  HiddenInput(const HiddenInput&) = delete;
  HiddenInput& operator=(const HiddenInput&) = delete;

 private:
  bool changed_ = false;
#ifdef _WIN32
  HANDLE handle_ = INVALID_HANDLE_VALUE;
  DWORD original_{};
#else
  termios original_{};
#endif
};

}  // namespace

Session::Session() = default;
Session::~Session() { clear(); }

void Session::begin(std::string_view token) {
  std::vector<char> next(token.begin(), token.end());
  clear();
  token_ = std::move(next);
}

void Session::set_vault(std::unique_ptr<Vault> vault) { vault_ = std::move(vault); }

void Session::clear() noexcept {
  vault_.reset();
  if (!token_.empty()) {
    sodium_memzero(token_.data(), token_.size());
    token_.clear();
  }
}

std::string_view Session::token() const { return {token_.data(), token_.size()}; }
Vault* Session::vault() const { return vault_.get(); }

Password::Password() : bytes_(kPasswordLimit) {}
Password::Password(Password&& other) noexcept
    : bytes_(std::move(other.bytes_)), size_(std::exchange(other.size_, 0)) {}
Password::~Password() {
  if (!bytes_.empty()) {
    sodium_memzero(bytes_.data(), bytes_.size());
  }
}
std::string_view Password::view() const { return {bytes_.data(), size_}; }

std::optional<Password> read_password(std::istream& input, std::ostream& output) {
  HiddenInput hidden(input);
  output << "Password: " << std::flush;
  Password password;
  for (char ch; input.get(ch);) {
    if (ch == '\n') {
      break;
    }
    if (password.size_ == kPasswordLimit) {
      input.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
      output << '\n';
      throw std::runtime_error("Password exceeds the input limit.");
    }
    password.bytes_[password.size_++] = ch;
  }
  output << '\n';
  if (input.bad() || (input.fail() && password.size_ == 0)) {
    return std::nullopt;
  }
  return password;
}

std::optional<std::vector<std::string>> parse_command_line(std::string_view line) {
  std::vector<std::string> args;
  std::string token;
  char quote = '\0';
  bool started = false;
  for (const char ch : line) {
    if (quote) {
      if (ch == quote) {
        quote = '\0';
      } else {
        token += ch;
      }
    } else if (ch == '"' || ch == '\'') {
      quote = ch;
      started = true;
    } else if (ch == ' ' || ch == '\t' || ch == '\r') {
      if (started) {
        args.push_back(std::exchange(token, {}));
        started = false;
      }
    } else {
      token += ch;
      started = true;
    }
  }
  if (quote) {
    return std::nullopt;
  }
  if (started) {
    args.push_back(std::move(token));
  }
  return args;
}

int run_cli(std::istream& input, std::ostream& output, Session& session) {
  output << "MMH Lab 02 — note share\n";
  output << "crypto ready: " << std::boolalpha << crypto::is_implemented() << '\n';
  output << "share rules ready: " << rules_implemented() << '\n';

  std::string line;
  for (;;) {
    output << "note-share> " << std::flush;
    if (!std::getline(input, line)) {
      break;
    }
    const auto args = parse_command_line(line);
    if (!args) {
      output << "Unclosed quotation mark.\n";
      continue;
    }
    if (args->empty()) {
      continue;
    }
    const auto& command = args->front();
    if (command != "help" && command != "status" && command != "logout" && command != "exit") {
      output << "Unknown command. Type help.\n";
      continue;
    }
    if (args->size() != 1) {
      output << "This command does not take arguments.\n";
      continue;
    }
    if (command == "exit") {
      break;
    }
    if (command == "logout") {
      session.clear();
      output << "Signed out.\n";
    } else if (command == "status") {
      output << (session.token().empty() ? "Signed out.\n" : "Signed in.\n");
    } else {
      output << "Commands: help, status, logout, exit\n";
    }
  }
  session.clear();
  output << '\n';
  return input.bad() ? 1 : 0;
}

int run() {
  Session session;
  return run_cli(std::cin, std::cout, session);
}

}  // namespace note_share::client
