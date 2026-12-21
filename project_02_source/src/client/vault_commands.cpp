#include "cli_commands.hpp"

#include "vault.hpp"

#include <algorithm>
#include <iostream>

namespace note_share::client {

Vault* CommandContext::require_vault() const {
  if (!require_login()) {
    return nullptr;
  }
  const auto vault_status = session.vault_status();
  if (vault_status == VaultStatus::missing) {
    output << "Local vault is missing. Use vault init to create one.\n";
  } else if (vault_status == VaultStatus::locked) {
    output << kVaultLockedMessage << '\n';
  } else if (vault_status == VaultStatus::unavailable) {
    output << "The local vault could not be opened. Sign in again after checking it.\n";
  }
  return session.vault();
}

void initialize_vault(CommandContext& context) {
  if (!context.require_login()) {
    return;
  }
  if (context.session.vault_status() == VaultStatus::missing) {
    const auto password = read_password(context.input, context.output);
    if (!password) {
      return;
    }
    if (!context.session.matches_password(password->view())) {
      context.output << "Password does not match the current session.\n";
      return;
    }
    context.session.set_vault(Vault::create(context.session.vault_path(), password->view()));
    context.output << "Local vault created. Public key registration is pending.\n";
  }

  auto* vault = context.require_vault();
  if (!vault) {
    return;
  }
  const auto path = "/users/" + encode_path_segment(context.session.account()) + "/public-key";
  const auto lookup = context.api.get(path, context.session.token());
  const auto& key = vault->key_pair().public_key;
  bool publish = true;
  if (lookup) {
    const auto field = lookup.body.find("public_key");
    if (field == lookup.body.end() || !field->is_string()) {
      context.output << "Invalid public key response from server.\n";
      return;
    }
    const auto registered = crypto::from_base64url(field->get_ref<const std::string&>());
    if (registered.size() != key.size()) {
      context.output << "Invalid public key response from server.\n";
      return;
    }
    publish = !std::ranges::equal(registered, key);
    if (publish) {
      context.output << "The server has a different public key. Old shares still require the old key.\n"
                     << "Type yes to replace the server key: " << std::flush;
      std::string confirmation;
      if (!std::getline(context.input, confirmation) || confirmation != "yes") {
        context.output << "Public key replacement canceled.\n";
        return;
      }
    }
  } else {
    const auto error = lookup.body.find("error");
    if (lookup.status != 404 || error == lookup.body.end() || *error != "public key not found") {
      context.accept(lookup);
      context.output << "Could not check the existing public key. Retry with vault init.\n";
      return;
    }
  }

  if (publish) {
    const auto response = context.api.put("/me/public-key", {{"public_key", crypto::to_base64url(key)}},
                                          context.session.token());
    if (!context.accept(response) || !response.body.is_object() ||
        !response.body.contains("saved") || response.body["saved"] != true) {
      context.output << "Public key registration was not confirmed. Retry with vault init.\n";
      return;
    }
  }
  vault->mark_public_key_registered();
  context.output << "Public key registered. Ready to receive shared notes.\n";
}

}  // namespace note_share::client
