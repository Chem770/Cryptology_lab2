#include "cli_commands.hpp"

#include "local_file.hpp"
#include "vault.hpp"

#include <sodium.h>

#include <algorithm>
#include <fstream>
#include <iostream>
#include <stdexcept>

namespace note_share::client {
namespace {

namespace fs = std::filesystem;

// The HTTP server caps the complete JSON request, including base64url overhead.
constexpr std::size_t kMaxUploadBody = 32 * 1024 * 1024;
constexpr std::size_t kMaxInputBytes = kMaxUploadBody / 4 * 3;

struct PlainBytes {
  std::vector<std::uint8_t> data;
  ~PlainBytes() { crypto::wipe(data); }
};

struct LocalUpload {
  PendingUpload pending{};
  ~LocalUpload() { crypto::wipe(pending.key); }
};

std::string display_text(std::string value) {
  for (auto& ch : value) {
    const auto byte = static_cast<unsigned char>(ch);
    if (byte < 0x20 || byte == 0x7f) {
      ch = '?';
    }
  }
  return value;
}

bool is_note_id(std::string_view id) {
  return !id.empty() && std::ranges::all_of(id, [](unsigned char ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
           (ch >= '0' && ch <= '9') || ch == '-' || ch == '_';
  });
}

std::string note_path(std::string_view note_id) {
  return "/notes/" + encode_path_segment(note_id);
}

fs::path local_path(std::string_view utf8) {
  return fs::path(std::u8string(utf8.begin(), utf8.end()));
}

std::array<std::uint8_t, 32> hash_ciphertext(std::span<const std::uint8_t> bytes) {
  std::array<std::uint8_t, 32> hash{};
  crypto_generichash(hash.data(), hash.size(), bytes.data(), bytes.size(), nullptr, 0);
  return hash;
}

std::string new_pending_id() {
  std::array<unsigned char, 16> random{};
  randombytes_buf(random.data(), random.size());
  std::array<char, 33> hex{};
  sodium_bin2hex(hex.data(), hex.size(), random.data(), random.size());
  return hex.data();
}

std::optional<std::vector<std::uint8_t>> fetch_ciphertext(CommandContext& context, std::string_view note_id) {
  const auto response = context.api.get(note_path(note_id), context.session.token());
  if (!context.accept(response)) {
    return std::nullopt;
  }
  const auto field = response.body.find("sealed_bytes");
  if (field == response.body.end() || !field->is_string()) {
    context.output << "Invalid encrypted note response from server.\n";
    return std::nullopt;
  }
  return crypto::from_base64url(field->get_ref<const std::string&>());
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

void upload_note(CommandContext& context, const fs::path& path) {
  auto* vault = context.require_vault();
  if (!vault) {
    return;
  }
  std::ifstream file(path, std::ios::binary | std::ios::ate);
  const auto size = file.tellg();
  if (size < 0) {
    context.output << "Could not open the input file.\n";
    return;
  }
  if (size > static_cast<std::streamoff>(kMaxInputBytes)) {
    context.output << "File exceeds the server upload limit.\n";
    return;
  }
  const auto filename = path.filename().u8string();
  if (filename.empty()) {
    context.output << "A file name is required.\n";
    return;
  }

  LocalUpload upload;
  std::vector<std::uint8_t> sealed;
  {
    PlainBytes plaintext;
    plaintext.data.resize(static_cast<std::size_t>(size));
    if (!file.seekg(0) ||
        (size != 0 && !file.read(reinterpret_cast<char*>(plaintext.data.data()),
                                static_cast<std::streamsize>(size)))) {
      context.output << "Could not read the input file.\n";
      return;
    }
    upload.pending.key = crypto::generate_note_key();
    sealed = crypto::serialize(crypto::encrypt(upload.pending.key, plaintext.data));
  }
  const nlohmann::json body{{"filename", std::string(filename.begin(), filename.end())},
                            {"sealed_bytes", crypto::to_base64url(sealed)}};
  if (body.dump().size() > kMaxUploadBody) {
    context.output << "File exceeds the server upload limit after encoding.\n";
    return;
  }
  upload.pending.ciphertext_hash = hash_ciphertext(sealed);
  const auto pending_id = new_pending_id();
  vault->add_pending_upload(pending_id, upload.pending);

  const auto response = context.api.post("/notes", body, context.session.token());
  if (!context.accept(response)) {
    if (response.error == ApiError::network || response.error == ApiError::invalid_json ||
        response.status == 408 || response.status >= 500) {
      context.output << "Upload result is unknown. ";
    }
    context.output << "Pending upload kept: " << pending_id << '\n';
    return;
  }
  const auto id = response.body.find("note_id");
  if (id == response.body.end() || !id->is_string() || !is_note_id(id->get_ref<const std::string&>())) {
    context.output << "Upload result is unknown. Pending upload kept: " << pending_id << '\n';
    return;
  }
  const auto& note_id = id->get_ref<const std::string&>();
  try {
    vault->attach_note_key(pending_id, note_id);
  } catch (const std::exception&) {
    context.output << "The server saved note " << note_id << ", but the local key is still pending.\n"
                   << "Retry local save: upload attach " << pending_id << ' ' << note_id << '\n';
    return;
  }
  context.output << "Uploaded note: " << note_id << '\n';
}

void attach_upload(CommandContext& context, std::string_view pending_id, std::string_view note_id) {
  auto* vault = context.require_vault();
  if (!vault) {
    return;
  }
  const auto* pending = vault->find_pending_upload(pending_id);
  if (!pending) {
    context.output << "Pending upload not found.\n";
    return;
  }
  const auto sealed = fetch_ciphertext(context, note_id);
  if (!sealed) {
    return;
  }
  if (pending->ciphertext_hash != hash_ciphertext(*sealed)) {
    context.output << "Ciphertext does not match this pending upload.\n";
    return;
  }
  vault->attach_note_key(pending_id, note_id);
  context.output << "Local key attached: " << display_text(std::string(note_id)) << '\n';
}

void download_note(CommandContext& context, std::string_view note_id, const fs::path& destination) {
  auto* vault = context.require_vault();
  if (!vault) {
    return;
  }
  const auto* key = vault->find_note_key(note_id);
  if (!key) {
    context.output << "The local key for this note is missing.\n";
    return;
  }
  if (fs::exists(destination)) {
    context.output << "Output file already exists. Choose a different path.\n";
    return;
  }
  try {
    const auto sealed = fetch_ciphertext(context, note_id);
    if (!sealed) {
      return;
    }
    const PlainBytes plaintext{crypto::decrypt(*key, crypto::deserialize(*sealed))};
    write_local_file(destination, plaintext.data, FileWriteMode::create);
  } catch (const std::runtime_error&) {
    context.output << "Could not verify or save the downloaded note.\n";
    return;
  }
  context.output << "Downloaded note: " << display_text(std::string(note_id)) << '\n';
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
  } else if (command == "upload") {
    if (args.size() == 2) {
      upload_note(context, local_path(args[1]));
    } else if (args.size() == 4 && args[1] == "attach") {
      attach_upload(context, args[2], args[3]);
    } else {
      context.output << "Usage: upload <path> | upload attach <pending_id> <note_id>\n";
    }
  } else if (command == "download") {
    if (args.size() == 3) {
      download_note(context, args[1], local_path(args[2]));
    } else {
      context.output << "Usage: download <note_id> <output>\n";
    }
  } else {
    return false;
  }
  return true;
}

}  // namespace note_share::client
