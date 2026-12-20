#include "cli_commands.hpp"

#include "vault.hpp"

#include <algorithm>
#include <ostream>
#include <stdexcept>

namespace note_share::client {
namespace {

const std::string* text_field(const nlohmann::json& object, std::string_view name) {
  const auto field = object.find(name);
  return field != object.end() && field->is_string() ? &field->get_ref<const std::string&>() : nullptr;
}

std::optional<crypto::X25519Public> public_key(const nlohmann::json& object, std::string_view name) {
  const auto* text = text_field(object, name);
  crypto::X25519Public key{};
  if (!text || !is_base64url(*text) || text->size() != (key.size() * 8 + 5) / 6) {
    return std::nullopt;
  }
  try {
    const auto bytes = crypto::from_base64url(*text);
    if (bytes.size() == key.size()) {
      std::ranges::copy(bytes, key.begin());
      return key;
    }
  } catch (const std::runtime_error&) {
    return std::nullopt;
  }
  return std::nullopt;
}

void share_user(CommandContext& context, std::string_view note_id, const std::string& recipient) {
  const auto* vault = context.require_vault();
  if (!vault) {
    return;
  }
  const auto* note_key = vault->find_note_key(note_id);
  if (!note_key) {
    context.output << "The local key for this note is missing.\n";
    return;
  }

  const auto recipient_path = "/users/" + encode_path_segment(recipient) + "/public-key";
  const auto lookup = context.api.get(recipient_path, context.session.token());
  if (lookup.status == 404) {
    context.output << "The recipient has no registered public key. Ask them to run vault init.\n";
    return;
  }
  if (!context.accept(lookup)) {
    return;
  }
  const auto recipient_key = public_key(lookup.body, "public_key");
  if (!recipient_key) {
    context.output << "Invalid recipient public key from server.\n";
    return;
  }

  crypto::WrappedNoteKey wrapped;
  try {
    const auto& sender = vault->key_pair();
    wrapped = crypto::seal_note_key_for(sender.secret_key, sender.public_key, *recipient_key, *note_key);
  } catch (const std::runtime_error&) {
    context.output << "Could not wrap the note key for this recipient.\n";
    return;
  }
  const auto response = context.api.post("/notes/" + encode_path_segment(note_id) + "/grants",
      {{"recipient_id", recipient},
       {"sender_public", crypto::to_base64url(wrapped.sender_public)},
       {"wrapped_key", crypto::to_base64url(wrapped.wrapped_key)}},
      context.session.token());
  if (!context.accept(response)) {
    return;
  }
  const auto* grant = text_field(response.body, "grant_id");
  if (!grant || !is_base64url(*grant)) {
    context.output << "The server did not confirm a valid grant ID.\n";
    return;
  }
  context.output << "Shared note. Grant ID: " << *grant << '\n';
}

}  // namespace

bool handle_grant_command(CommandContext& context, const std::vector<std::string>& args) {
  if (args.front() != "share-user") {
    return false;
  }
  if (args.size() == 3) {
    share_user(context, args[1], args[2]);
  } else {
    context.output << "Usage: share-user <note_id> <recipient>\n";
  }
  return true;
}

}  // namespace note_share::client
