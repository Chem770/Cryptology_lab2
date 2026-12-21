#pragma once

#include "api_client.hpp"
#include "cli.hpp"

namespace note_share::client {

inline constexpr std::string_view kVaultLockedMessage =
    "The local vault is already open in another CLI session. Close that session and sign in again.";

struct CommandContext {
  const ApiClient& api;
  Session& session;
  std::istream& input;
  std::ostream& output;
  const std::filesystem::path& vault_directory;

  bool require_login() const;
  bool accept(const ApiResponse& response) const;
  bool can_create_output(const std::filesystem::path& path) const;
  std::optional<std::vector<std::uint8_t>> sealed_bytes(const ApiResponse& response) const;
  std::optional<std::vector<std::uint8_t>> sealed_bytes(const nlohmann::json& object) const;
  Vault* require_vault() const;
};

void initialize_vault(CommandContext& context);
bool is_base64url(std::string_view value);
std::string display_text(std::string_view value);
bool handle_note_command(CommandContext& context, const std::vector<std::string>& args);
bool handle_link_command(CommandContext& context, const std::vector<std::string>& args);
bool handle_grant_command(CommandContext& context, const std::vector<std::string>& args);

}  // namespace note_share::client
