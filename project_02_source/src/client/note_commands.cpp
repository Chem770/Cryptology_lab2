#include "cli_commands.hpp"

#include "vault.hpp"

#include <iostream>

namespace note_share::client {
namespace {

std::string display_text(std::string value) {
  for (auto& ch : value) {
    const auto byte = static_cast<unsigned char>(ch);
    if (byte < 0x20 || byte == 0x7f) {
      ch = '?';
    }
  }
  return value;
}

std::string note_path(std::string_view note_id) {
  return "/notes/" + encode_path_segment(note_id);
}

void list_notes(CommandContext& context) {
  if (!context.require_login()) {
    return;
  }
  const auto response = context.api.get("/notes", context.session.token());
  if (!context.accept(response)) {
    return;
  }
  const auto notes = response.body.find("notes");
  if (notes == response.body.end() || !notes->is_array()) {
    context.output << "Invalid note list from server.\n";
    return;
  }
  if (notes->empty()) {
    context.output << "No notes.\n";
    return;
  }
  for (const auto& note : *notes) {
    const auto id = note.find("note_id");
    const auto name = note.find("filename");
    if (id == note.end() || !id->is_string() || name == note.end() || !name->is_string()) {
      context.output << "Invalid note entry from server.\n";
      return;
    }
    context.output << display_text(id->get<std::string>()) << '\t'
                   << display_text(name->get<std::string>()) << '\n';
  }
}

void delete_note(CommandContext& context, std::string_view note_id) {
  if (!context.require_login()) {
    return;
  }
  const auto response = context.api.remove(note_path(note_id), context.session.token());
  if (!context.accept(response)) {
    return;
  }
  const auto deleted = response.body.find("deleted");
  if (response.status != 204 && (deleted == response.body.end() || *deleted != true)) {
    context.output << "The server did not confirm deletion.\n";
    return;
  }
  context.output << "Deleted note: " << display_text(std::string(note_id)) << '\n';
  if (auto* vault = context.session.vault()) {
    try {
      vault->remove_note_key(note_id);
    } catch (const std::runtime_error&) {
      context.output << "The server deleted the note, but its local key could not be removed.\n";
    }
  }
}

}  // namespace

bool handle_note_command(CommandContext& context, const std::vector<std::string>& args) {
  const auto& command = args.front();
  if (command == "list") {
    if (args.size() == 1) {
      list_notes(context);
    } else {
      context.output << "Usage: list\n";
    }
  } else if (command == "delete") {
    if (args.size() == 2) {
      delete_note(context, args[1]);
    } else {
      context.output << "Usage: delete <note_id>\n";
    }
  } else {
    return false;
  }
  return true;
}

}  // namespace note_share::client
