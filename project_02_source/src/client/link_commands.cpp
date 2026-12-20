#include "cli_commands.hpp"

#include "vault.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <iostream>
#include <limits>

namespace note_share::client {
namespace {

constexpr std::int64_t kMaxViews = 1'000'000'000;

bool is_base64url(std::string_view value) {
  return !value.empty() && std::ranges::all_of(value, [](unsigned char ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
           (ch >= '0' && ch <= '9') || ch == '-' || ch == '_';
  });
}

std::optional<std::int64_t> parse_integer(std::string_view text) {
  std::int64_t value = 0;
  const auto end = text.data() + text.size();
  const auto result = std::from_chars(text.data(), end, value);
  if (result.ec == std::errc{} && result.ptr == end) {
    return value;
  }
  return std::nullopt;
}

void share_link(CommandContext& context, const std::vector<std::string>& args) {
  const bool require_auth = args.back() == "--require-auth";
  const auto positional = args.size() - require_auth;
  if (positional < 3 || positional > 4) {
    context.output << "Usage: share-link <note_id> <ttl_seconds> [max_views] [--require-auth]\n";
    return;
  }
  const auto ttl = parse_integer(args[2]);
  const auto views = positional == 4 ? parse_integer(args[3]) : std::optional<std::int64_t>(0);
  const auto now = std::chrono::duration_cast<std::chrono::seconds>(
      std::chrono::system_clock::now().time_since_epoch()).count();
  if (!ttl || *ttl <= 0 || now > std::numeric_limits<std::int64_t>::max() - *ttl) {
    context.output << "Link lifetime must be a positive number of seconds.\n";
    return;
  }
  if (!views || *views < 0 || *views > kMaxViews) {
    context.output << "View limit must be between 0 and 1000000000 (0 means unlimited).\n";
    return;
  }
  const auto* vault = context.require_vault();
  if (!vault) {
    return;
  }
  const auto* key = vault->find_note_key(args[1]);
  if (!key) {
    context.output << "The local key for this note is missing.\n";
    return;
  }

  const auto fragment = crypto::key_to_fragment(*key);
  const auto response = context.api.post("/notes/" + encode_path_segment(args[1]) + "/shares",
      {{"expires_at_unix", now + *ttl}, {"max_views", *views}, {"require_auth", require_auth}},
      context.session.token());
  if (!context.accept(response)) {
    return;
  }
  const auto share = response.body.find("share_id");
  if (share == response.body.end() || !share->is_string() ||
      !is_base64url(share->get_ref<const std::string&>())) {
    context.output << "Invalid share ID from server.\n";
    return;
  }
  context.output << "Share link: " << context.api.origin() << "/s/"
                 << share->get_ref<const std::string&>() << "#k=" << fragment << '\n';
}

void revoke_link(CommandContext& context, std::string_view share_id) {
  if (!context.require_login()) {
    return;
  }
  if (!is_base64url(share_id)) {
    context.output << "Invalid share ID.\n";
    return;
  }
  const auto response = context.api.remove("/shares/" + std::string(share_id), context.session.token());
  if (!context.accept(response)) {
    return;
  }
  const auto revoked = response.body.find("revoked");
  if (response.status != 204 && (revoked == response.body.end() || *revoked != true)) {
    context.output << "The server did not confirm link revocation.\n";
    return;
  }
  context.output << "Revoked link: " << share_id << '\n';
}

}  // namespace

bool handle_link_command(CommandContext& context, const std::vector<std::string>& args) {
  if (args.front() == "share-link") {
    share_link(context, args);
  } else if (args.front() == "revoke-link") {
    if (args.size() == 2) {
      revoke_link(context, args[1]);
    } else {
      context.output << "Usage: revoke-link <share_id>\n";
    }
  } else {
    return false;
  }
  return true;
}

}  // namespace note_share::client
