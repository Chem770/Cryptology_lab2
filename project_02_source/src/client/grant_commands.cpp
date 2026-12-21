#include "cli_commands.hpp"

#include "local_file.hpp"
#include "vault.hpp"

#include <algorithm>
#include <ostream>
#include <stdexcept>

namespace note_share::client {
namespace {

constexpr auto kWrappedKeySize = crypto::kNonceSize + crypto::kKeySize + crypto::kTagSize;

struct ReceivedKey {
  crypto::KeyBytes value{};
  ~ReceivedKey() { crypto::wipe(value); }
};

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

const nlohmann::json* grant_rows(CommandContext& context, const ApiResponse& response) {
  if (!context.accept(response)) {
    return nullptr;
  }
  const auto rows = response.body.find("grants");
  if (rows == response.body.end() || !rows->is_array()) {
    context.output << "Invalid inbox response from server.\n";
    return nullptr;
  }
  return &*rows;
}

void list_inbox(CommandContext& context) {
  if (!context.require_login()) {
    return;
  }
  const auto response = context.api.get("/grants", context.session.token());
  const auto* rows = grant_rows(context, response);
  if (!rows) {
    return;
  }
  if (rows->empty()) {
    context.output << "No shared notes.\n";
    return;
  }
  for (const auto& row : *rows) {
    const auto* id = text_field(row, "grant_id");
    if (!id || !is_base64url(*id)) {
      context.output << "Invalid grant entry from server.\n";
      continue;
    }
    context.output << *id;
    if (const auto* sender = text_field(row, "sender_id")) {
      context.output << '\t' << display_text(*sender);
    }
    if (const auto* filename = text_field(row, "filename")) {
      context.output << '\t' << display_text(*filename);
    }
    context.output << '\n';
  }
}

void receive_grant(CommandContext& context, std::string_view grant_id, const std::filesystem::path& destination) {
  const auto* vault = context.require_vault();
  if (!vault) {
    return;
  }
  if (!is_base64url(grant_id)) {
    context.output << "Invalid grant ID.\n";
    return;
  }
  if (!context.can_create_output(destination)) {
    return;
  }

  const auto response = context.api.get("/grants", context.session.token());
  const auto* rows = grant_rows(context, response);
  if (!rows) {
    return;
  }
  const auto row = std::ranges::find_if(*rows, [grant_id](const auto& grant) {
    const auto* id = text_field(grant, "grant_id");
    return id && *id == grant_id;
  });
  if (row == rows->end()) {
    context.output << "Grant not found in this inbox.\n";
    return;
  }
  const auto sender = public_key(*row, "sender_public");
  const auto* wrapped = text_field(*row, "wrapped_key");
  if (!sender || !wrapped || wrapped->size() != (kWrappedKeySize * 8 + 5) / 6 ||
      !is_base64url(*wrapped)) {
    context.output << "Invalid shared key package from server.\n";
    return;
  }

  ReceivedKey key;
  try {
    key.value = crypto::open_note_key(vault->key_pair().secret_key, *sender, crypto::from_base64url(*wrapped));
  } catch (const std::runtime_error&) {
    context.output << "Could not open the wrapped note key with this vault.\n";
    return;
  }
  try {
    const auto sealed = context.sealed_bytes(*row);
    if (!sealed) {
      return;
    }
    write_decrypted_note(destination, key.value, *sealed);
  } catch (const std::runtime_error&) {
    context.output << "Could not verify or save the shared note.\n";
    return;
  }
  context.output << "Received grant: " << grant_id << '\n';
}

}  // namespace

bool handle_grant_command(CommandContext& context, const std::vector<std::string>& args) {
  if (args.front() == "share-user") {
    if (args.size() == 3) {
      share_user(context, args[1], args[2]);
    } else {
      context.output << "Usage: share-user <note_id> <recipient>\n";
    }
  } else if (args.front() == "inbox") {
    if (args.size() == 1) {
      list_inbox(context);
    } else {
      context.output << "Usage: inbox\n";
    }
  } else if (args.front() == "receive") {
    if (args.size() == 3) {
      receive_grant(context, args[1], local_path(args[2]));
    } else {
      context.output << "Usage: receive <grant_id> <output>\n";
    }
  } else {
    return false;
  }
  return true;
}

}  // namespace note_share::client
