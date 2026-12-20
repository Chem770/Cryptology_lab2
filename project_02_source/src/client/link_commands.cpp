#include "cli_commands.hpp"

#include "local_file.hpp"
#include "vault.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <iostream>
#include <limits>
#include <stdexcept>

namespace note_share::client {
namespace {

constexpr std::int64_t kMaxViews = 1'000'000'000;
constexpr std::size_t kFragmentLength = (crypto::kKeySize * 8 + 5) / 6;

struct LinkKey {
  crypto::KeyBytes value{};
  ~LinkKey() { crypto::wipe(value); }
};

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

std::optional<std::string_view> relative_link(CommandContext& context, std::string_view link) {
  if (link.starts_with('/')) {
    return link;
  }
  const auto scheme = link.find("://");
  const auto path = scheme == link.npos ? link.npos : link.find('/', scheme + 3);
  if (path == link.npos) {
    context.output << "Invalid share link format.\n";
    return std::nullopt;
  }
  try {
    if (ApiClient(link.substr(0, path)).origin() == context.api.origin()) {
      return link.substr(path);
    }
  } catch (const std::invalid_argument&) {
    // Absolute share URLs must use an address supported by the API client.
  }
  context.output << "Share link belongs to a different server.\n";
  return std::nullopt;
}

void open_link(CommandContext& context, std::string_view link, const std::filesystem::path& destination) {
  const auto relative = relative_link(context, link);
  if (!relative) {
    return;
  }
  constexpr std::string_view route = "/s/";
  constexpr std::string_view marker = "#k=";
  const auto separator = relative->find(marker, route.size());
  if (!relative->starts_with(route) || separator == relative->npos) {
    context.output << "Invalid share link format.\n";
    return;
  }
  const auto id = relative->substr(route.size(), separator - route.size());
  const auto fragment = relative->substr(separator + marker.size());
  if (!is_base64url(id) || fragment.size() != kFragmentLength || !is_base64url(fragment)) {
    context.output << "Invalid share link format.\n";
    return;
  }
  if (destination.filename().empty()) {
    context.output << "An output file name is required.\n";
    return;
  }
  if (std::filesystem::exists(destination)) {
    context.output << "Output file already exists. Choose a different path.\n";
    return;
  }
  if (!destination.parent_path().empty() && !std::filesystem::is_directory(destination.parent_path())) {
    context.output << "Output directory does not exist.\n";
    return;
  }
  LinkKey key;
  try {
    key.value = crypto::key_from_fragment(fragment);
  } catch (const std::runtime_error&) {
    context.output << "Could not decode the share link key.\n";
    return;
  }

  const auto response = context.api.get(relative->substr(0, separator), context.session.token());
  if (response.status == 403) {
    context.output << "Link access denied by the server (HTTP 403).\n";
    return;
  }
  try {
    const auto sealed = context.sealed_bytes(response);
    if (!sealed) {
      return;
    }
    write_decrypted_note(destination, key.value, *sealed);
  } catch (const std::runtime_error&) {
    context.output << "Could not verify or save the shared note.\n";
    return;
  }
  context.output << "Opened link: " << id << '\n';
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
  } else if (args.front() == "open-link") {
    if (args.size() == 3) {
      open_link(context, args[1], local_path(args[2]));
    } else {
      context.output << "Usage: open-link <url> <output>\n";
    }
  } else {
    return false;
  }
  return true;
}

}  // namespace note_share::client
