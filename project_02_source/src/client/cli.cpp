#include "cli.hpp"

#include "cli_commands.hpp"
#include "local_file.hpp"
#include "note_share/crypto.hpp"
#include "note_share/share_link.hpp"
#include "vault.hpp"

#include <sodium.h>

#include <algorithm>
#include <array>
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

struct WipeString {
  std::string& value;
  ~WipeString() { sodium_memzero(value.data(), value.size()); }
};

void show_api_failure(const ApiResponse& response, std::ostream& output) {
  if (response.error == ApiError::network) {
    output << "Could not reach the server or receive its response.\n";
  } else if (response.error == ApiError::invalid_json) {
    output << "Invalid response from server.\n";
  } else {
    output << "Server rejected the request (HTTP " << response.status << ").\n";
  }
}

bool authenticate(CommandContext& context, std::string_view command, std::string_view account) {
  if (account.empty() || account.find('\0') != account.npos) {
    context.output << "An account name is required.\n";
    return false;
  }
  const auto password = read_password(context.input, context.output);
  if (!password) {
    return false;
  }
  if (password->view().empty()) {
    context.output << "A password is required.\n";
    return false;
  }

  const bool registering = command == "register";
  auto response = [&] {
    nlohmann::json body{{"username", account}, {"password", password->view()}};
    const WipeString wipe_password{body["password"].get_ref<std::string&>()};
    return context.api.post(registering ? "/register" : "/login", body);
  }();
  if (!response) {
    if (!registering && response.status == 401) {
      context.output << "Invalid account name or password.\n";
    } else if (registering && response.status == 409) {
      context.output << "Account already exists.\n";
    } else {
      show_api_failure(response, context.output);
    }
    return false;
  }
  if (registering) {
    context.output << "Account registered. Use login to sign in.\n";
    return true;
  }

  auto token_field = response.body.find("token");
  if (token_field == response.body.end() || !token_field->is_string()) {
    context.output << "Invalid login response from server.\n";
    return false;
  }
  auto& token = token_field->get_ref<std::string&>();
  const WipeString wipe_token{token};
  if (token.empty() || std::ranges::any_of(token, [](unsigned char ch) { return ch <= 0x20 || ch >= 0x7f; })) {
    context.output << "Invalid login response from server.\n";
    return false;
  }
  context.session.begin(token, account);
  context.output << "Signed in.\n";
  try {
    const auto directory = context.vault_directory.empty() ? default_vault_directory() : context.vault_directory;
    context.session.load_profile(directory, context.api.origin(), password->view());
  } catch (const std::runtime_error&) {
    context.output << "The local vault could not be opened. Existing files were left intact.\n";
    return true;
  }
  const auto vault_status = context.session.vault_status();
  if (vault_status == VaultStatus::missing) {
    context.output << "Local vault is missing. Use vault init when you need a vault.\n";
  } else if (vault_status == VaultStatus::locked) {
    context.output << kVaultLockedMessage << '\n';
  } else {
    context.output << "Local vault opened.\n";
  }
  return true;
}

}  // namespace

struct Session::Profile {
  std::filesystem::path path;
  std::array<char, crypto_pwhash_STRBYTES> password_check{};
  bool vault_locked = false;

  ~Profile() { sodium_memzero(password_check.data(), password_check.size()); }
};

Session::Session() = default;
Session::~Session() { clear(); }

void Session::begin(std::string_view token, std::string_view account) {
  std::string next_account(account);
  std::vector<char> next_token(token.begin(), token.end());
  clear();
  token_ = std::move(next_token);
  account_ = std::move(next_account);
}

void Session::load_profile(const std::filesystem::path& directory, std::string_view origin,
                           std::string_view password) {
  vault_.reset();
  profile_ = std::make_unique<Profile>();
  profile_->path = Vault::profile_path(directory, origin, account_);
  try {
    vault_ = Vault::open(profile_->path, password);
  } catch (const LocalFileInUse&) {
    profile_->vault_locked = true;
    return;
  }
  if (!vault_ &&
      crypto_pwhash_str_alg(profile_->password_check.data(), password.data(), password.size(),
                            crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE,
                            crypto_pwhash_ALG_ARGON2ID13) != 0) {
    sodium_memzero(profile_->password_check.data(), profile_->password_check.size());
    throw std::runtime_error("Could not prepare the local password check.");
  }
}

void Session::set_vault(std::unique_ptr<Vault> vault) {
  vault_ = std::move(vault);
  if (profile_ && vault_) {
    sodium_memzero(profile_->password_check.data(), profile_->password_check.size());
  }
}

void Session::clear() noexcept {
  vault_.reset();
  profile_.reset();
  account_.clear();
  if (!token_.empty()) {
    sodium_memzero(token_.data(), token_.size());
    token_.clear();
  }
}

std::string_view Session::token() const { return {token_.data(), token_.size()}; }
std::string_view Session::account() const { return account_; }
Vault* Session::vault() const { return vault_.get(); }
VaultStatus Session::vault_status() const {
  if (vault_) {
    return VaultStatus::ready;
  }
  if (profile_ && profile_->vault_locked) {
    return VaultStatus::locked;
  }
  return profile_ && profile_->password_check.front() ? VaultStatus::missing : VaultStatus::unavailable;
}

const std::filesystem::path& Session::vault_path() const {
  if (!profile_) {
    throw std::logic_error("No vault profile is selected.");
  }
  return profile_->path;
}

bool Session::matches_password(std::string_view password) const {
  return vault_status() == VaultStatus::missing &&
         crypto_pwhash_str_verify(profile_->password_check.data(), password.data(), password.size()) == 0;
}

bool CommandContext::require_login() const {
  if (session.token().empty()) {
    output << "Sign in first using login <account>.\n";
    return false;
  }
  return true;
}

bool is_base64url(std::string_view value) {
  return !value.empty() && std::ranges::all_of(value, [](unsigned char ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
           (ch >= '0' && ch <= '9') || ch == '-' || ch == '_';
  });
}

std::string display_text(std::string_view value) {
  std::string text(value);
  for (auto& ch : text) {
    const auto byte = static_cast<unsigned char>(ch);
    if (byte < 0x20 || byte == 0x7f) {
      ch = '?';
    }
  }
  return text;
}

bool CommandContext::accept(const ApiResponse& response) const {
  if (response) {
    return true;
  }
  if (response.status == 401) {
    session.clear();
    output << "Session is no longer valid. Sign in again.\n";
  } else {
    show_api_failure(response, output);
  }
  return false;
}

bool CommandContext::can_create_output(const std::filesystem::path& path) const {
  if (path.filename().empty()) {
    output << "An output file name is required.\n";
    return false;
  }
  if (std::filesystem::exists(path)) {
    output << "Output file already exists. Choose a different path.\n";
    return false;
  }
  if (!path.parent_path().empty() && !std::filesystem::is_directory(path.parent_path())) {
    output << "Output directory does not exist.\n";
    return false;
  }
  return true;
}

std::optional<std::vector<std::uint8_t>> CommandContext::sealed_bytes(const ApiResponse& response) const {
  return accept(response) ? sealed_bytes(response.body) : std::nullopt;
}

std::optional<std::vector<std::uint8_t>> CommandContext::sealed_bytes(const nlohmann::json& object) const {
  const auto field = object.find("sealed_bytes");
  if (field == object.end() || !field->is_string()) {
    output << "Invalid encrypted note response from server.\n";
    return std::nullopt;
  }
  return crypto::from_base64url(field->get_ref<const std::string&>());
}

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
  return run_cli(input, output, session, ApiClient{});
}

int run_cli(std::istream& input, std::ostream& output, Session& session, const ApiClient& api,
            const std::filesystem::path& vault_directory) {
  CommandContext context{api, session, input, output, vault_directory};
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
    if (command == "register" || command == "login") {
      bool authenticated = false;
      if (args->size() != 2) {
        output << "Usage: " << command << " <account>\n";
      } else {
        try {
          authenticated = authenticate(context, command, (*args)[1]);
        } catch (const std::exception&) {
          output << "Could not complete the authentication request.\n";
        }
      }
      if (command == "login" && !authenticated && !session.token().empty()) {
        output << "Still signed in as " << display_text(session.account()) << ".\n";
      }
      continue;
    }
    if (command == "vault") {
      if (args->size() != 2 || (*args)[1] != "init") {
        output << "Usage: vault init\n";
      } else {
        try {
          initialize_vault(context);
        } catch (const LocalFileInUse&) {
          output << kVaultLockedMessage << '\n';
        } catch (const std::exception&) {
          output << "Could not initialize the local vault or confirm its public key.\n";
        }
      }
      continue;
    }
    try {
      if (handle_note_command(context, *args)) {
        continue;
      }
    } catch (const std::exception&) {
      output << "Could not complete the note operation.\n";
      continue;
    }
    try {
      if (handle_link_command(context, *args)) {
        continue;
      }
    } catch (const std::exception&) {
      output << "Could not complete the link operation.\n";
      continue;
    }
    try {
      if (handle_grant_command(context, *args)) {
        continue;
      }
    } catch (const std::exception&) {
      output << "Could not complete the account sharing operation.\n";
      continue;
    }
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
      if (session.token().empty()) {
        output << "Signed out.\n";
      } else {
        output << "Signed in as " << display_text(session.account()) << ".\n";
      }
    } else {
      output << "Commands: register <account>, login <account>, vault init, list, delete <note_id>, "
                "upload <path>, upload attach <pending_id> <note_id>, download <note_id> <output>, "
                "share-link <note_id> <ttl_seconds> [max_views] [--require-auth], revoke-link <share_id>, "
                "open-link <url> <output>, "
                "share-user <note_id> <recipient>, inbox, receive <grant_id> <output>, "
                "status, logout, help, exit\n";
    }
  }
  session.clear();
  output << '\n';
  return input.bad() ? 1 : 0;
}

int run(int argc, char* argv[]) {
  if (argc != 1 && !(argc == 3 && std::string_view(argv[1]) == "--server")) {
    std::cerr << "Usage: note_share [--server http://127.0.0.1:8080]\n";
    return 2;
  }
  try {
    const auto api = argc == 3 ? ApiClient(argv[2]) : ApiClient();
    Session session;
    return run_cli(std::cin, std::cout, session, api);
  } catch (const std::invalid_argument& error) {
    std::cerr << error.what() << '\n';
    return 2;
  }
}

}  // namespace note_share::client
