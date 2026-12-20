#pragma once

#include "api_client.hpp"
#include "cli.hpp"

namespace note_share::client {

struct CommandContext {
  const ApiClient& api;
  Session& session;
  std::istream& input;
  std::ostream& output;
  const std::filesystem::path& vault_directory;

  bool require_login() const;
  bool accept(const ApiResponse& response) const;
};

}  // namespace note_share::client
