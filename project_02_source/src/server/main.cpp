
#include "note_share/auth.hpp"
#include "note_share/crypto.hpp"
#include "note_share/key_store.hpp"
#include "note_share/note_store.hpp"
#include "note_share/share_link.hpp"
#include "note_share/share_store.hpp"
#include "note_share/types.hpp"

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <mutex>
#include <optional>
#include <random>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

using json = nlohmann::json;
namespace crypto = note_share::crypto;

constexpr std::int64_t kTokenLifetimeSeconds = 3600;
constexpr std::size_t kMaxBodyBytes = 32u * 1024u * 1024u;
// nonce (12) + tag (16): ban ma rong van hop le nhung khong the ngan hon.
constexpr std::size_t kMinSealedBytes = crypto::kNonceSize + crypto::kTagSize;

std::int64_t now_unix() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

// Toan bo trang thai cua server. Cac kho khong an toan da luong, nen moi handler
// giu `mutex` khi cham vao kho. Viec bam mat khau (cham) lam ngoai khoa.
struct App {
  std::mutex mutex;
  std::unordered_map<std::string, note_share::auth::PasswordHash> users;  // username -> hash
  note_share::NoteStore notes;
  note_share::ShareStore shares;
  note_share::KeyStore keys;
  std::string hmac_secret;
};

// ---------- tien ich tra loi ----------

void reply(httplib::Response& res, int status, const json& body) {
  res.status = status;
  res.set_content(body.dump(), "application/json");
}

void reply_error(httplib::Response& res, int status, const std::string& message) {
  reply(res, status, json{{"error", message}});
}

// ---------- tien ich doc request ----------

std::optional<json> parse_object(const httplib::Request& req) {
  json body = json::parse(req.body, nullptr, /*allow_exceptions=*/false);
  if (body.is_discarded() || !body.is_object()) {
    return std::nullopt;
  }
  return body;
}

std::optional<std::string> get_string(const json& body, const char* key, bool allow_empty = false) {
  const auto it = body.find(key);
  if (it == body.end() || !it->is_string()) {
    return std::nullopt;
  }
  auto value = it->get<std::string>();
  if (value.empty() && !allow_empty) {
    return std::nullopt;
  }
  return value;
}

// base64url -> bytes. Sai dinh dang thi tra nullopt.
std::optional<std::vector<std::uint8_t>> get_bytes(const json& body, const char* key) {
  const auto text = get_string(body, key);
  if (!text) {
    return std::nullopt;
  }
  try {
    return crypto::from_base64url(*text);
  } catch (const std::exception&) {
    return std::nullopt;
  }
}

std::optional<crypto::X25519Public> get_public_key(const json& body, const char* key) {
  const auto bytes = get_bytes(body, key);
  if (!bytes || bytes->size() != crypto::kX25519Size) {
    return std::nullopt;
  }
  crypto::X25519Public out{};
  std::copy(bytes->begin(), bytes->end(), out.begin());
  return out;
}

std::string b64(const std::vector<std::uint8_t>& bytes) { return crypto::to_base64url(bytes); }

std::string b64(const crypto::X25519Public& bytes) { return crypto::to_base64url(bytes); }

// ---------- xac thuc ----------

// Tra user_id neu header Authorization hop le, nguoc lai nullopt.
std::optional<std::string> try_authenticate(const App& app, const httplib::Request& req) {
  const auto header = req.get_header_value("Authorization");
  try {
    return note_share::auth::authenticate_header(header, app.hmac_secret).user_id;
  } catch (const std::exception&) {
    return std::nullopt;
  }
}

// Dung cho moi route can dang nhap: loi thi tra 401 va nullopt.
std::optional<std::string> require_user(const App& app, const httplib::Request& req,
                                        httplib::Response& res) {
  auto user = try_authenticate(app, req);
  if (!user) {
    reply_error(res, 401, "unauthorized");
  }
  return user;
}

// ---------- dang ky, dang nhap ----------

void handle_register(App& app, const httplib::Request& req, httplib::Response& res) {
  const auto body = parse_object(req);
  const auto username = body ? get_string(*body, "username") : std::nullopt;
  const auto password = body ? get_string(*body, "password") : std::nullopt;
  if (!username || !password) {
    return reply_error(res, 400, "username and password are required");
  }
  {
    std::lock_guard lock(app.mutex);
    if (app.users.contains(*username)) {
      return reply_error(res, 409, "username already exists");
    }
  }
  // Argon2id cham nen bam ngoai khoa; kiem tra trung lan nua luc luu.
  auto hashed = note_share::auth::hash_password(*password);
  std::lock_guard lock(app.mutex);
  if (!app.users.try_emplace(*username, std::move(hashed)).second) {
    return reply_error(res, 409, "username already exists");
  }
  reply(res, 201, json{{"username", *username}});
}

void handle_login(App& app, const httplib::Request& req, httplib::Response& res) {
  const auto body = parse_object(req);
  const auto username = body ? get_string(*body, "username") : std::nullopt;
  const auto password = body ? get_string(*body, "password") : std::nullopt;
  if (!username || !password) {
    return reply_error(res, 400, "username and password are required");
  }
  std::optional<note_share::auth::PasswordHash> stored;
  {
    std::lock_guard lock(app.mutex);
    if (const auto it = app.users.find(*username); it != app.users.end()) {
      stored = it->second;
    }
  }
  // Sai username hay sai mat khau deu tra cung mot loi.
  if (!stored || !note_share::auth::verify_password(*password, *stored)) {
    return reply_error(res, 401, "invalid username or password");
  }
  const auto token = note_share::auth::issue_token(
      note_share::auth::TokenClaims{*username, now_unix() + kTokenLifetimeSeconds}, app.hmac_secret);
  reply(res, 200, json{{"token", token}});
}

// ---------- ghi chu ----------

void handle_create_note(App& app, const httplib::Request& req, httplib::Response& res) {
  const auto user = require_user(app, req, res);
  if (!user) return;
  const auto body = parse_object(req);
  const auto filename = body ? get_string(*body, "filename") : std::nullopt;
  const auto sealed = body ? get_bytes(*body, "sealed_bytes") : std::nullopt;
  if (!filename || !sealed) {
    return reply_error(res, 400, "filename and sealed_bytes (base64url) are required");
  }
  if (sealed->size() < kMinSealedBytes) {
    return reply_error(res, 400, "sealed_bytes is too short to be nonce||ciphertext||tag");
  }
  note_share::StoredNote note;
  note.owner_id = *user;
  note.filename = *filename;
  note.sealed_bytes = *sealed;
  std::string note_id;
  {
    std::lock_guard lock(app.mutex);
    note_id = app.notes.save(std::move(note));
  }
  reply(res, 200, json{{"note_id", note_id}});
}

void handle_list_notes(App& app, const httplib::Request& req, httplib::Response& res) {
  const auto user = require_user(app, req, res);
  if (!user) return;
  json items = json::array();
  {
    std::lock_guard lock(app.mutex);
    for (const auto& note : app.notes.list_for(*user)) {
      items.push_back({{"note_id", note.note_id},
                       {"filename", note.filename},
                       {"size", note.sealed_bytes.size()}});
    }
  }
  reply(res, 200, json{{"notes", items}});
}

void handle_get_note(App& app, const httplib::Request& req, httplib::Response& res) {
  const auto user = require_user(app, req, res);
  if (!user) return;
  const std::string note_id = req.matches[1];
  std::lock_guard lock(app.mutex);
  const auto note = app.notes.find(note_id);
  // Khong phai chu thi tra 404 nhu khong ton tai, de khong lo id nao co that.
  if (!note || note->owner_id != *user) {
    return reply_error(res, 404, "note not found");
  }
  reply(res, 200,
        json{{"note_id", note->note_id},
             {"filename", note->filename},
             {"sealed_bytes", b64(note->sealed_bytes)}});
}

void handle_delete_note(App& app, const httplib::Request& req, httplib::Response& res) {
  const auto user = require_user(app, req, res);
  if (!user) return;
  const std::string note_id = req.matches[1];
  std::lock_guard lock(app.mutex);
  if (!app.notes.remove(note_id, *user)) {
    return reply_error(res, 404, "note not found");
  }
  app.shares.remove_for_note(note_id);
  reply(res, 200, json{{"deleted", true}});
}

// ---------- link tam ----------

void handle_create_share(App& app, const httplib::Request& req, httplib::Response& res) {
  const auto user = require_user(app, req, res);
  if (!user) return;
  const std::string note_id = req.matches[1];
  const auto body = parse_object(req);
  if (!body) {
    return reply_error(res, 400, "invalid JSON body");
  }
  const auto expires = body->find("expires_at_unix");
  if (expires == body->end() || !expires->is_number_integer()) {
    return reply_error(res, 400, "expires_at_unix (integer) is required");
  }
  std::int64_t max_views = 0;  // 0 = khong gioi han
  if (const auto it = body->find("max_views"); it != body->end()) {
    if (!it->is_number_integer() || it->get<std::int64_t>() < 0 ||
        it->get<std::int64_t>() > 1'000'000'000) {
      return reply_error(res, 400, "max_views must be an integer >= 0");
    }
    max_views = it->get<std::int64_t>();
  }
  bool require_auth = false;
  if (const auto it = body->find("require_auth"); it != body->end()) {
    if (!it->is_boolean()) {
      return reply_error(res, 400, "require_auth must be a boolean");
    }
    require_auth = it->get<bool>();
  }

  std::lock_guard lock(app.mutex);
  app.shares.remove_expired(now_unix());
  const auto note = app.notes.find(note_id);
  if (!note || note->owner_id != *user) {
    return reply_error(res, 404, "note not found");
  }
  const auto record = app.shares.create(note_id, *user, expires->get<std::int64_t>(),
                                        static_cast<int>(max_views), require_auth);
  reply(res, 200, json{{"share_id", record.share_id}});
}

void handle_revoke_share(App& app, const httplib::Request& req, httplib::Response& res) {
  const auto user = require_user(app, req, res);
  if (!user) return;
  const std::string share_id = req.matches[1];
  std::lock_guard lock(app.mutex);
  const auto record = app.shares.find(share_id);
  if (!record || record->owner_id != *user || !app.shares.revoke(share_id)) {
    return reply_error(res, 404, "share not found");
  }
  reply(res, 200, json{{"revoked", true}});
}

// Link cong khai: khong can dang nhap, tru khi link co require_auth.
void handle_open_share(App& app, const httplib::Request& req, httplib::Response& res) {
  const std::string share_id = req.matches[1];
  const bool authenticated = try_authenticate(app, req).has_value();

  // Giu khoa tu luc kiem tra den luc dem luot xem, de hai nguoi mo cung luc
  // khong cung vuot qua max_views.
  std::lock_guard lock(app.mutex);
  const auto now = now_unix();
  const auto record = app.shares.find(share_id);
  if (!record) {
    return reply_error(res, 404, "share not found");
  }
  if (now >= record->expires_at_unix) {
    app.shares.remove(share_id);
    return reply_error(res, 403, "link is expired, revoked, used up, or requires login");
  }
  if (!note_share::access_allowed(*record, now, authenticated)) {
    return reply_error(res, 403, "link is expired, revoked, used up, or requires login");
  }
  const auto note = app.notes.find(record->note_id);
  if (!note) {
    return reply_error(res, 404, "note not found");
  }
  app.shares.count_view(share_id);
  reply(res, 200, json{{"filename", note->filename}, {"sealed_bytes", b64(note->sealed_bytes)}});
}

// ---------- khoa ----------

void handle_put_public_key(App& app, const httplib::Request& req, httplib::Response& res) {
  const auto user = require_user(app, req, res);
  if (!user) return;
  const auto body = parse_object(req);
  const auto key = body ? get_public_key(*body, "public_key") : std::nullopt;
  if (!key) {
    return reply_error(res, 400, "public_key must be 32 bytes in base64url");
  }
  std::lock_guard lock(app.mutex);
  app.keys.save_public_key(*user, *key);
  reply(res, 200, json{{"saved", true}});
}

void handle_get_public_key(App& app, const httplib::Request& req, httplib::Response& res) {
  const auto user = require_user(app, req, res);
  if (!user) return;
  const std::string user_id = req.matches[1];
  std::lock_guard lock(app.mutex);
  const auto key = app.keys.find_public_key(user_id);
  if (!key) {
    return reply_error(res, 404, "public key not found");
  }
  reply(res, 200, json{{"public_key", b64(*key)}});
}

void handle_create_grant(App& app, const httplib::Request& req, httplib::Response& res) {
  const auto user = require_user(app, req, res);
  if (!user) return;
  const std::string note_id = req.matches[1];
  const auto body = parse_object(req);
  const auto recipient = body ? get_string(*body, "recipient_id") : std::nullopt;
  const auto sender_public = body ? get_public_key(*body, "sender_public") : std::nullopt;
  const auto wrapped = body ? get_bytes(*body, "wrapped_key") : std::nullopt;
  if (!recipient || !sender_public || !wrapped || wrapped->empty()) {
    return reply_error(res, 400,
                       "recipient_id, sender_public (32 bytes) and wrapped_key are required");
  }

  std::lock_guard lock(app.mutex);
  const auto note = app.notes.find(note_id);
  if (!note || note->owner_id != *user) {
    return reply_error(res, 404, "note not found");
  }
  if (!app.users.contains(*recipient)) {
    return reply_error(res, 404, "recipient not found");
  }
  note_share::KeyGrant grant;
  grant.grant_id = note_share::create_share_id();
  grant.note_id = note_id;
  grant.sender_id = *user;
  grant.recipient_id = *recipient;
  grant.sender_public = *sender_public;
  grant.wrapped_key = *wrapped;
  const auto grant_id = grant.grant_id;
  app.keys.save_grant(std::move(grant));
  reply(res, 200, json{{"grant_id", grant_id}});
}

void handle_list_grants(App& app, const httplib::Request& req, httplib::Response& res) {
  const auto user = require_user(app, req, res);
  if (!user) return;
  json items = json::array();
  {
    std::lock_guard lock(app.mutex);
    for (const auto& grant : app.keys.grants_for(*user)) {
      const auto note = app.notes.find(grant.note_id);
      if (!note) {
        continue;  // ghi chu da bi xoa
      }
      items.push_back({{"grant_id", grant.grant_id},
                       {"note_id", grant.note_id},
                       {"sender_id", grant.sender_id},
                       {"sender_public", b64(grant.sender_public)},
                       {"wrapped_key", b64(grant.wrapped_key)},
                       {"filename", note->filename},
                       {"sealed_bytes", b64(note->sealed_bytes)}});
    }
  }
  reply(res, 200, json{{"grants", items}});
}

// ---------- dang ky route ----------

void register_routes(httplib::Server& svr, App& app) {
  using Handler = void (*)(App&, const httplib::Request&, httplib::Response&);
  const auto bind = [&app](Handler handler) {
    return [&app, handler](const httplib::Request& req, httplib::Response& res) {
      try {
        handler(app, req, res);
      } catch (const std::exception& e) {
        std::cerr << "handler error: " << e.what() << '\n';
        reply_error(res, 500, "internal error");
      }
    };
  };

  svr.Post("/register", bind(handle_register));
  svr.Post("/login", bind(handle_login));

  svr.Post("/notes", bind(handle_create_note));
  svr.Get("/notes", bind(handle_list_notes));
  svr.Get(R"(/notes/([^/]+))", bind(handle_get_note));
  svr.Delete(R"(/notes/([^/]+))", bind(handle_delete_note));

  svr.Post(R"(/notes/([^/]+)/shares)", bind(handle_create_share));
  svr.Delete(R"(/shares/([^/]+))", bind(handle_revoke_share));
  svr.Get(R"(/s/([^/]+))", bind(handle_open_share));

  svr.Put("/me/public-key", bind(handle_put_public_key));
  svr.Get(R"(/users/([^/]+)/public-key)", bind(handle_get_public_key));
  svr.Post(R"(/notes/([^/]+)/grants)", bind(handle_create_grant));
  svr.Get("/grants", bind(handle_list_grants));
}

// Secret ky JWT: lay tu NOTE_SHARE_SECRET. Khong co thi sinh ngau nhien moi lan chay
// (token cu mat hieu luc khi server khoi dong lai).
std::string load_secret(const char* name, const char* missing_message) {
  if (const char* env = std::getenv(name); env != nullptr && *env != '\0') {
    return env;
  }
  std::random_device device;
  std::string secret;
  secret.reserve(64);
  for (int i = 0; i < 64; ++i) {
    secret.push_back(static_cast<char>(device() & 0xFF));
  }
  std::cerr << missing_message << '\n';
  return secret;
}

}  // namespace

int main(int argc, char** argv) {
  const std::string host = "127.0.0.1";  // chi mang noi bo, dung de bai
  const int port = argc > 1 ? std::atoi(argv[1]) : 8080;

  App app;
  app.hmac_secret = load_secret("NOTE_SHARE_SECRET",
                                "NOTE_SHARE_SECRET not set: using a random secret for this run");
  note_share::auth::set_password_pepper(
      load_secret("NOTE_SHARE_PEPPER", "NOTE_SHARE_PEPPER not set: using a random pepper for this run"));

  httplib::Server svr;
  svr.set_payload_max_length(kMaxBodyBytes);
  register_routes(svr, app);

  std::cout << "note_server listening on http://" << host << ':' << port << '\n';
  if (!svr.listen(host, port)) {
    std::cerr << "cannot listen on " << host << ':' << port << '\n';
    return 1;
  }
  return 0;
}
