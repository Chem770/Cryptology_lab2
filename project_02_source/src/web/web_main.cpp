#include "client/api_client.hpp"
#include "client/local_file.hpp"
#include "client/vault.hpp"
#include "note_share/crypto.hpp"

#include <httplib.h>
#include <nlohmann/json.hpp>
#include <sodium.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace note_share::web {
namespace {

namespace crypto = note_share::crypto;
namespace fs = std::filesystem;
using client::ApiClient;
using client::ApiError;
using client::Vault;
using json = nlohmann::json;

constexpr std::size_t kMaxUploadBody = 32 * 1024 * 1024;
constexpr std::size_t kMaxInputBytes = kMaxUploadBody / 4 * 3;
constexpr std::size_t kPasswordLimit = 4096;
constexpr auto kWrappedKeySize = crypto::kNonceSize + crypto::kKeySize + crypto::kTagSize;
constexpr std::size_t kFragmentLength = (crypto::kKeySize * 8 + 5) / 6;

struct PlainBytes {
  std::vector<std::uint8_t> data;
  ~PlainBytes() { crypto::wipe(data); }
};

struct SecretKey {
  crypto::KeyBytes value{};
  ~SecretKey() { crypto::wipe(value); }
};

struct CreatedLink {
  std::string share_id;
  std::string url;
  std::string note_id;
};

struct Session {
  std::string account;
  std::string token;
  std::string csrf;
  std::string flash;
  bool flash_error = false;
  std::unique_ptr<Vault> vault;
  std::vector<CreatedLink> links;
};

struct App {
  ApiClient api;
  fs::path vault_dir;
  std::string origin;
  std::mutex mutex;
  std::unordered_map<std::string, Session> sessions;
};

std::string html_escape(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  for (const char ch : text) {
    switch (ch) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      case '\'': out += "&#39;"; break;
      default: out += ch; break;
    }
  }
  return out;
}

std::string random_id() {
  std::array<unsigned char, 16> bytes{};
  randombytes_buf(bytes.data(), bytes.size());
  std::array<char, 33> hex{};
  sodium_bin2hex(hex.data(), hex.size(), bytes.data(), bytes.size());
  return hex.data();
}

bool is_base64url(std::string_view value) {
  return !value.empty() && std::ranges::all_of(value, [](unsigned char ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
           (ch >= '0' && ch <= '9') || ch == '-' || ch == '_';
  });
}

bool valid_account(std::string_view account) {
  return !account.empty() && account.size() <= 64 &&
         std::ranges::all_of(account, [](unsigned char ch) {
           return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                  (ch >= '0' && ch <= '9') || ch == '_' || ch == '-';
         });
}

std::string cookie_value(const httplib::Request& req, std::string_view name) {
  const auto header = req.get_header_value("Cookie");
  std::size_t start = 0;
  while (start < header.size()) {
    const auto end = header.find(';', start);
    auto part = header.substr(start, end == std::string::npos ? std::string::npos : end - start);
    while (!part.empty() && part.front() == ' ') {
      part.erase(part.begin());
    }
    const auto eq = part.find('=');
    if (eq != std::string::npos && part.substr(0, eq) == name) {
      return part.substr(eq + 1);
    }
    if (end == std::string::npos) {
      break;
    }
    start = end + 1;
  }
  return {};
}

std::string field(const httplib::Request& req, const char* name) {
  if (req.has_param(name)) {
    return req.get_param_value(name);
  }
  if (req.form.has_field(name)) {
    return req.form.get_field(name);
  }
  return {};
}

void set_session_cookie(httplib::Response& res, std::string_view id) {
  res.set_header("Set-Cookie", "ns_session=" + std::string(id) + "; Path=/; HttpOnly; SameSite=Lax");
}

void clear_session_cookie(httplib::Response& res) {
  res.set_header("Set-Cookie", "ns_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
}

bool same_origin(const App& app, const httplib::Request& req) {
  const auto origin = req.get_header_value("Origin");
  if (!origin.empty()) {
    return origin == app.origin;
  }
  const auto referer = req.get_header_value("Referer");
  return referer.starts_with(app.origin + "/") || referer == app.origin;
}

std::string page(std::string_view title, std::string_view body, std::string_view account = {}) {
  std::string html;
  html += "<!doctype html><html lang=\"vi\"><head><meta charset=\"utf-8\">";
  html += "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">";
  html += "<title>" + html_escape(title) + "</title><style>";
  html += "body{margin:0;font:16px/1.45 'Segoe UI',Tahoma,Arial,sans-serif;background:#f4efe6;color:#1d1a16}";
  html += "header,main{max-width:920px;margin:0 auto;padding:20px}";
  html += "header{display:flex;justify-content:space-between;align-items:center}";
  html += "h1{font-size:28px;margin:0} h2{font-size:20px;margin:0 0 12px}";
  html += ".card{background:#fffaf3;border:1px solid #d9cbb8;border-radius:12px;padding:16px;margin:0 0 16px}";
  html += "label{display:block;margin:8px 0 4px} input,button,select{font:inherit;padding:8px}";
  html += "input[type=text],input[type=password],input[type=number],input[type=file]{width:100%;box-sizing:border-box}";
  html += "button{background:#1d1a16;color:#fffaf3;border:0;border-radius:8px;cursor:pointer}";
  html += "button.secondary{background:#efe4d4;color:#1d1a16}";
  html += "table{width:100%;border-collapse:collapse} td,th{border-bottom:1px solid #eadfce;padding:8px;text-align:left;vertical-align:top}";
  html += ".flash{padding:10px 12px;border-radius:8px;margin:0 0 16px}";
  html += ".ok{background:#e5f2df} .err{background:#f8e0d8} .muted{color:#6b6258}";
  html += ".row{display:flex;gap:8px;flex-wrap:wrap;align-items:center} .row form{display:inline}";
  html += ".actions{display:flex;flex-direction:column;gap:8px} .actions form{display:flex;gap:8px;flex-wrap:wrap;align-items:center}";
  html += ".actions input[type=text],.actions input[type=number]{width:auto;min-width:88px}";
  html += "a{color:#1d1a16} code{font-family:Consolas,monospace;font-size:13px;word-break:break-all}";
  html += "</style></head><body><header><div><h1>Note Share</h1>";
  html += "<div class=\"muted\">Lab 02</div></div>";
  if (!account.empty()) {
    html += "<div>" + html_escape(account) + "</div>";
  }
  html += "</header><main>" + std::string(body) + "</main></body></html>";
  return html;
}

void send_html(httplib::Response& res, std::string html, int status = 200) {
  res.status = status;
  res.set_content(std::move(html), "text/html; charset=utf-8");
}

std::string flash_html(Session& session) {
  if (session.flash.empty()) {
    return {};
  }
  const auto css = session.flash_error ? "err" : "ok";
  auto html = "<div class=\"flash " + std::string(css) + "\">" + html_escape(session.flash) + "</div>";
  session.flash.clear();
  session.flash_error = false;
  return html;
}

void redirect(httplib::Response& res, std::string_view location) {
  res.set_redirect(std::string(location), 303);
}

std::string api_error(const client::ApiResponse& response) {
  if (response.error == ApiError::network) {
    return "Không kết nối được máy chủ ghi chú.";
  }
  if (response.error == ApiError::invalid_json) {
    return "Máy chủ trả về dữ liệu không hợp lệ.";
  }
  if (response.body.is_object()) {
    if (const auto error = response.body.find("error"); error != response.body.end() && error->is_string()) {
      return error->get<std::string>();
    }
  }
  return "Máy chủ từ chối yêu cầu (HTTP " + std::to_string(response.status) + ").";
}

const std::string* text_field(const json& object, std::string_view name) {
  const auto field = object.find(name);
  return field != object.end() && field->is_string() ? &field->get_ref<const std::string&>() : nullptr;
}

std::optional<crypto::X25519Public> public_key(const json& object, std::string_view name) {
  const auto* text = text_field(object, name);
  crypto::X25519Public key{};
  if (!text || !is_base64url(*text)) {
    return std::nullopt;
  }
  try {
    const auto bytes = crypto::from_base64url(*text);
    if (bytes.size() == key.size()) {
      std::ranges::copy(bytes, key.begin());
      return key;
    }
  } catch (const std::runtime_error&) {
  }
  return std::nullopt;
}

std::optional<std::vector<std::uint8_t>> sealed_bytes(const json& object) {
  const auto* text = text_field(object, "sealed_bytes");
  if (!text) {
    return std::nullopt;
  }
  try {
    return crypto::from_base64url(*text);
  } catch (const std::runtime_error&) {
    return std::nullopt;
  }
}

std::array<std::uint8_t, 32> hash_ciphertext(std::span<const std::uint8_t> bytes) {
  std::array<std::uint8_t, 32> hash{};
  crypto_generichash(hash.data(), hash.size(), bytes.data(), bytes.size(), nullptr, 0);
  return hash;
}

void register_public_key(App& app, Session& session) {
  const auto path = "/users/" + client::encode_path_segment(session.account) + "/public-key";
  const auto lookup = app.api.get(path, session.token);
  const auto& key = session.vault->key_pair().public_key;
  bool publish = true;
  if (lookup) {
    const auto registered = public_key(lookup.body, "public_key");
    if (!registered) {
      throw std::runtime_error("Máy chủ trả về khóa công khai không hợp lệ.");
    }
    publish = !std::ranges::equal(*registered, key);
    if (publish) {
      throw std::runtime_error("Máy chủ đang giữ khóa công khai khác với vault local.");
    }
  } else if (lookup.status != 404) {
    throw std::runtime_error(api_error(lookup));
  }
  if (publish) {
    const auto saved = app.api.put("/me/public-key", {{"public_key", crypto::to_base64url(key)}}, session.token);
    if (!saved || !saved.body.contains("saved") || saved.body["saved"] != true) {
      throw std::runtime_error("Không đăng ký được khóa công khai.");
    }
  }
  session.vault->mark_public_key_registered();
}

void open_or_create_vault(App& app, Session& session, std::string_view password) {
  const auto path = Vault::profile_path(app.vault_dir, app.api.origin(), session.account);
  session.vault = Vault::open(path, password);
  if (!session.vault) {
    session.vault = Vault::create(path, password);
  }
  register_public_key(app, session);
}

Session* find_session(App& app, const httplib::Request& req) {
  const auto id = cookie_value(req, "ns_session");
  if (id.empty()) {
    return nullptr;
  }
  const auto it = app.sessions.find(id);
  return it == app.sessions.end() ? nullptr : &it->second;
}

bool require_csrf(Session& session, const httplib::Request& req) {
  return field(req, "csrf") == session.csrf;
}

std::string login_page(std::string_view flash = {}, bool error = false) {
  std::string body;
  if (!flash.empty()) {
    body += "<div class=\"flash " + std::string(error ? "err" : "ok") + "\">" + html_escape(flash) + "</div>";
  }
  body += "<div class=\"card\"><h2>Đăng nhập</h2>";
  body += "<form method=\"post\" action=\"/login\">";
  body += "<label>Tài khoản</label><input type=\"text\" name=\"username\" value=\"alice\" required>";
  body += "<label>Mật khẩu</label><input type=\"password\" name=\"password\" required>";
  body += "<p class=\"row\"><button name=\"action\" value=\"login\">Đăng nhập</button> ";
  body += "<button class=\"secondary\" name=\"action\" value=\"register\">Đăng ký</button></p>";
  body += "</form></div>";
  return page("Note Share", body);
}

std::string dashboard(App& app, Session& session) {
  std::string body = flash_html(session);
  body += "<div class=\"card\"><h2>Tải lên</h2>";
  body += "<form method=\"post\" action=\"/upload\" enctype=\"multipart/form-data\">";
  body += "<input type=\"hidden\" name=\"csrf\" value=\"" + html_escape(session.csrf) + "\">";
  body += "<input type=\"file\" name=\"file\" required>";
  body += "<p><button>Tải lên</button></p></form></div>";

  body += "<div class=\"card\"><h2>Ghi chú</h2>";
  const auto notes = app.api.get("/notes", session.token);
  if (!notes || !notes.body.contains("notes") || !notes.body["notes"].is_array()) {
    body += "<p class=\"flash err\">" + html_escape(api_error(notes)) + "</p>";
  } else if (notes.body["notes"].empty()) {
    body += "<p class=\"muted\">Chưa có ghi chú.</p>";
  } else {
    body += "<table><tr><th>Tệp</th><th>Thao tác</th></tr>";
    for (const auto& note : notes.body["notes"]) {
      const auto* id = text_field(note, "note_id");
      const auto* name = text_field(note, "filename");
      if (!id || !name) {
        continue;
      }
      body += "<tr><td>" + html_escape(*name) + "</td><td class=\"actions\">";
      body += "<form method=\"post\" action=\"/download\"><input type=\"hidden\" name=\"csrf\" value=\"" +
              html_escape(session.csrf) + "\"><input type=\"hidden\" name=\"note_id\" value=\"" + html_escape(*id) +
              "\"><button>Tải về</button></form>";
      body += "<form method=\"post\" action=\"/share-user\"><input type=\"hidden\" name=\"csrf\" value=\"" +
              html_escape(session.csrf) + "\"><input type=\"hidden\" name=\"note_id\" value=\"" + html_escape(*id) +
              "\"><input type=\"text\" name=\"recipient\" placeholder=\"bob\" required><button>Chia sẻ</button></form>";
      body += "<form method=\"post\" action=\"/share-link\"><input type=\"hidden\" name=\"csrf\" value=\"" +
              html_escape(session.csrf) + "\"><input type=\"hidden\" name=\"note_id\" value=\"" + html_escape(*id) +
              "\"><input type=\"number\" name=\"ttl\" value=\"120\" min=\"1\" title=\"Giây\">";
      body += "<input type=\"number\" name=\"max_views\" value=\"1\" min=\"0\" title=\"Lượt\">";
      body += "<label><input type=\"checkbox\" name=\"require_auth\" value=\"1\"> Cần đăng nhập</label>";
      body += "<button>Tạo link</button></form>";
      body += "<form method=\"post\" action=\"/delete\"><input type=\"hidden\" name=\"csrf\" value=\"" +
              html_escape(session.csrf) + "\"><input type=\"hidden\" name=\"note_id\" value=\"" + html_escape(*id) +
              "\"><button class=\"secondary\">Xóa</button></form>";
      body += "</td></tr>";
    }
    body += "</table>";
  }
  body += "</div>";

  body += "<div class=\"card\"><h2>Link tạm</h2>";
  if (session.links.empty()) {
    body += "<p class=\"muted\">Chưa có link.</p>";
  } else {
    body += "<table><tr><th>Link</th><th></th></tr>";
    for (const auto& link : session.links) {
      body += "<tr><td><a href=\"" + html_escape(link.url) + "\"><code>" + html_escape(link.url) +
              "</code></a></td><td>";
      body += "<form method=\"post\" action=\"/revoke-link\"><input type=\"hidden\" name=\"csrf\" value=\"" +
              html_escape(session.csrf) + "\"><input type=\"hidden\" name=\"share_id\" value=\"" +
              html_escape(link.share_id) + "\"><button class=\"secondary\">Hủy link</button></form>";
      body += "</td></tr>";
    }
    body += "</table>";
  }
  body += "</div>";

  body += "<div class=\"card\"><h2>Hộp thư</h2>";
  const auto grants = app.api.get("/grants", session.token);
  if (!grants || !grants.body.contains("grants") || !grants.body["grants"].is_array()) {
    body += "<p class=\"flash err\">" + html_escape(api_error(grants)) + "</p>";
  } else if (grants.body["grants"].empty()) {
    body += "<p class=\"muted\">Chưa có chia sẻ.</p>";
  } else {
    body += "<table><tr><th>Người gửi</th><th>Tệp</th><th></th></tr>";
    for (const auto& grant : grants.body["grants"]) {
      const auto* id = text_field(grant, "grant_id");
      const auto* sender = text_field(grant, "sender_id");
      const auto* name = text_field(grant, "filename");
      if (!id || !sender || !name) {
        continue;
      }
      body += "<tr><td>" + html_escape(*sender) + "</td><td>" + html_escape(*name) + "</td><td>";
      body += "<form method=\"post\" action=\"/receive\"><input type=\"hidden\" name=\"csrf\" value=\"" +
              html_escape(session.csrf) + "\"><input type=\"hidden\" name=\"grant_id\" value=\"" + html_escape(*id) +
              "\"><button>Nhận</button></form></td></tr>";
    }
    body += "</table>";
  }
  body += "</div>";

  body += "<form method=\"post\" action=\"/logout\"><input type=\"hidden\" name=\"csrf\" value=\"" +
          html_escape(session.csrf) + "\"><button class=\"secondary\">Đăng xuất</button></form>";
  return page("Note Share", body, session.account);
}

void send_file(httplib::Response& res, std::string_view filename, std::span<const std::uint8_t> bytes) {
  std::string safe(filename);
  for (auto& ch : safe) {
    if (ch == '"' || ch == '\\' || static_cast<unsigned char>(ch) < 0x20) {
      ch = '_';
    }
  }
  if (safe.empty()) {
    safe = "note.bin";
  }
  res.set_header("Content-Disposition", "attachment; filename=\"" + safe + "\"");
  res.set_content(std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size()),
                  "application/octet-stream");
}

std::string open_page(std::string_view share_id, std::string_view message = {}, bool need_login = false,
                      std::string_view fragment = {}) {
  std::string body = "<div class=\"card\"><h2>Mở link</h2>";
  if (!message.empty()) {
    body += "<div class=\"flash err\">" + html_escape(message) + "</div>";
  }
  if (need_login) {
    body += "<p>Cần đăng nhập.</p>";
    body += "<form method=\"post\" action=\"/login\">";
    body += "<input type=\"hidden\" name=\"next\" value=\"/o/" + html_escape(share_id) + "\">";
    body += "<input type=\"hidden\" name=\"fragment\" value=\"" + html_escape(fragment) + "\">";
    body += "<label>Tài khoản</label><input type=\"text\" name=\"username\" required>";
    body += "<label>Mật khẩu</label><input type=\"password\" name=\"password\" required>";
    body += "<p><button name=\"action\" value=\"login\">Đăng nhập</button></p></form>";
  } else {
    body += "<p id=\"status\">Đang mở...</p>";
    body += "<form id=\"open-link\" method=\"post\" action=\"\">";
    body += "<input type=\"hidden\" name=\"fragment\" id=\"fragment\">";
    body += "<button type=\"submit\">Mở</button></form>";
    body += "<script>";
    body += "const hash=location.hash.startsWith('#k=')?location.hash.slice(3):'';";
    body += "if(!hash){document.getElementById('status').textContent='Link thiếu khóa.';}";
    body += "else{document.getElementById('fragment').value=hash;document.getElementById('open-link').submit();}";
    body += "</script>";
  }
  body += "</div>";
  return page("Mở link", body);
}

void handle_login(App& app, const httplib::Request& req, httplib::Response& res) {
  if (!same_origin(app, req)) {
    send_html(res, login_page("Yêu cầu không hợp lệ.", true), 403);
    return;
  }
  const auto username = field(req, "username");
  auto password = field(req, "password");
  const auto action = field(req, "action");
  const auto next = field(req, "next");
  const auto fragment = field(req, "fragment");
  if (!valid_account(username) || password.empty() || password.size() > kPasswordLimit) {
    sodium_memzero(password.data(), password.size());
    send_html(res, login_page("Tài khoản hoặc mật khẩu không hợp lệ.", true), 400);
    return;
  }

  if (action == "register") {
    const auto registered = app.api.post("/register", {{"username", username}, {"password", password}});
    if (!registered) {
      sodium_memzero(password.data(), password.size());
      send_html(res, login_page(registered.status == 409 ? "Tài khoản đã tồn tại." : api_error(registered), true),
                registered.status == 409 ? 409 : 400);
      return;
    }
  }

  const auto logged_in = app.api.post("/login", {{"username", username}, {"password", password}});
  if (!logged_in) {
    sodium_memzero(password.data(), password.size());
    send_html(res, login_page("Sai tài khoản hoặc mật khẩu.", true), 401);
    return;
  }
  const auto* token = text_field(logged_in.body, "token");
  if (!token || token->empty()) {
    sodium_memzero(password.data(), password.size());
    send_html(res, login_page("Máy chủ không trả token.", true), 502);
    return;
  }

  Session session;
  session.account = username;
  session.token = *token;
  session.csrf = random_id();
  {
    std::lock_guard lock(app.mutex);
    for (auto it = app.sessions.begin(); it != app.sessions.end();) {
      if (it->second.account == session.account) {
        it->second.vault.reset();
        it = app.sessions.erase(it);
      } else {
        ++it;
      }
    }
  }
  try {
    open_or_create_vault(app, session, password);
  } catch (const client::LocalFileInUse&) {
    sodium_memzero(password.data(), password.size());
    send_html(res, login_page("Tài khoản đang mở ở chỗ khác.", true), 409);
    return;
  } catch (const std::exception& error) {
    sodium_memzero(password.data(), password.size());
    send_html(res, login_page(error.what(), true), 400);
    return;
  }
  sodium_memzero(password.data(), password.size());

  const auto id = random_id();
  {
    std::lock_guard lock(app.mutex);
    app.sessions.emplace(id, std::move(session));
  }
  set_session_cookie(res, id);
  if (next.starts_with("/o/") && is_base64url(next.substr(3)) && is_base64url(fragment)) {
    redirect(res, next + "#k=" + fragment);
    return;
  }
  redirect(res, "/");
}

void with_session(App& app, const httplib::Request& req, httplib::Response& res,
                  const auto& handler) {
  std::unique_lock lock(app.mutex);
  auto* session = find_session(app, req);
  if (!session) {
    send_html(res, login_page());
    return;
  }
  handler(*session, lock);
}

}  // namespace

int run(int argc, char** argv) {
  if (sodium_init() < 0) {
    std::cerr << "sodium_init failed\n";
    return 1;
  }

  std::string server = "http://127.0.0.1:8080";
  int port = 8081;
  fs::path vault_dir = client::default_vault_directory();
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg = argv[i];
    if (arg == "--server" && i + 1 < argc) {
      server = argv[++i];
    } else if (arg == "--port" && i + 1 < argc) {
      port = std::atoi(argv[++i]);
    } else if (arg == "--vault-dir" && i + 1 < argc) {
      vault_dir = argv[++i];
    } else {
      std::cerr << "Usage: note_web [--server http://127.0.0.1:8080] [--port 8081] [--vault-dir path]\n";
      return 2;
    }
  }
  if (port < 1 || port > 65535) {
    std::cerr << "Port must be between 1 and 65535.\n";
    return 2;
  }

  App app{ApiClient(server), vault_dir, "http://127.0.0.1:" + std::to_string(port)};
  fs::create_directories(app.vault_dir);

  httplib::Server svr;
  svr.set_payload_max_length(kMaxUploadBody);

  svr.Get("/", [&](const httplib::Request& req, httplib::Response& res) {
    with_session(app, req, res, [&](Session& session, std::unique_lock<std::mutex>&) {
      send_html(res, dashboard(app, session));
    });
  });

  svr.Post("/login", [&](const httplib::Request& req, httplib::Response& res) { handle_login(app, req, res); });

  svr.Post("/logout", [&](const httplib::Request& req, httplib::Response& res) {
    std::lock_guard lock(app.mutex);
    auto* session = find_session(app, req);
    if (session && same_origin(app, req) && require_csrf(*session, req)) {
      session->vault.reset();
      app.sessions.erase(cookie_value(req, "ns_session"));
      clear_session_cookie(res);
    }
    redirect(res, "/");
  });

  svr.Post("/upload", [&](const httplib::Request& req, httplib::Response& res) {
    with_session(app, req, res, [&](Session& session, std::unique_lock<std::mutex>&) {
      if (!same_origin(app, req) || !require_csrf(session, req) || !req.form.has_file("file") || !session.vault) {
        session.flash = "Không nhận được tệp tải lên.";
        session.flash_error = true;
        redirect(res, "/");
        return;
      }
      const auto file = req.form.get_file("file");
      if (file.content.size() > kMaxInputBytes) {
        session.flash = "Tệp vượt quá giới hạn tải lên.";
        session.flash_error = true;
        redirect(res, "/");
        return;
      }
      auto filename = fs::path(file.filename).filename().string();
      if (filename.empty()) {
        filename = "note.bin";
      }
      try {
        PlainBytes plaintext;
        plaintext.data.assign(file.content.begin(), file.content.end());
        SecretKey key;
        key.value = crypto::generate_note_key();
        const auto sealed = crypto::serialize(crypto::encrypt(key.value, plaintext.data));
        const json body{{"filename", filename}, {"sealed_bytes", crypto::to_base64url(sealed)}};
        if (body.dump().size() > kMaxUploadBody) {
          throw std::runtime_error("Tệp vượt quá giới hạn sau khi mã hóa.");
        }
        client::PendingUpload pending{key.value, hash_ciphertext(sealed)};
        const auto pending_id = random_id();
        session.vault->add_pending_upload(pending_id, pending);
        crypto::wipe(pending.key);
        const auto uploaded = app.api.post("/notes", body, session.token);
        const auto* note_id = uploaded ? text_field(uploaded.body, "note_id") : nullptr;
        if (!note_id || !is_base64url(*note_id)) {
          throw std::runtime_error(uploaded ? "Máy chủ không trả mã ghi chú." : api_error(uploaded));
        }
        session.vault->attach_note_key(pending_id, *note_id);
        session.flash = "Đã tải lên: " + filename;
      } catch (const std::exception& error) {
        session.flash = error.what();
        session.flash_error = true;
      }
      redirect(res, "/");
    });
  });

  svr.Post("/download", [&](const httplib::Request& req, httplib::Response& res) {
    with_session(app, req, res, [&](Session& session, std::unique_lock<std::mutex>&) {
      const auto note_id = field(req, "note_id");
      if (!same_origin(app, req) || !require_csrf(session, req) || !session.vault || !is_base64url(note_id)) {
        session.flash = "Không tải được ghi chú.";
        session.flash_error = true;
        redirect(res, "/");
        return;
      }
      const auto* key = session.vault->find_note_key(note_id);
      if (!key) {
        session.flash = "Không có khóa ghi chú.";
        session.flash_error = true;
        redirect(res, "/");
        return;
      }
      const auto note = app.api.get("/notes/" + client::encode_path_segment(note_id), session.token);
      const auto sealed = note ? sealed_bytes(note.body) : std::nullopt;
      if (!sealed) {
        session.flash = api_error(note);
        session.flash_error = true;
        redirect(res, "/");
        return;
      }
      try {
        PlainBytes plaintext;
        plaintext.data = crypto::decrypt(*key, crypto::deserialize(*sealed));
        const auto* name = text_field(note.body, "filename");
        send_file(res, name ? *name : "note.bin", plaintext.data);
      } catch (const std::exception&) {
        session.flash = "Không giải mã được ghi chú.";
        session.flash_error = true;
        redirect(res, "/");
      }
    });
  });

  svr.Post("/delete", [&](const httplib::Request& req, httplib::Response& res) {
    with_session(app, req, res, [&](Session& session, std::unique_lock<std::mutex>&) {
      const auto note_id = field(req, "note_id");
      if (!same_origin(app, req) || !require_csrf(session, req) || !is_base64url(note_id)) {
        session.flash = "Không xóa được ghi chú.";
        session.flash_error = true;
        redirect(res, "/");
        return;
      }
      const auto removed = app.api.remove("/notes/" + client::encode_path_segment(note_id), session.token);
      if (!removed) {
        session.flash = api_error(removed);
        session.flash_error = true;
      } else {
        if (session.vault) {
          try {
            session.vault->remove_note_key(note_id);
          } catch (const std::runtime_error&) {
          }
        }
        session.flash = "Đã xóa ghi chú.";
      }
      redirect(res, "/");
    });
  });

  svr.Post("/share-user", [&](const httplib::Request& req, httplib::Response& res) {
    with_session(app, req, res, [&](Session& session, std::unique_lock<std::mutex>&) {
      const auto note_id = field(req, "note_id");
      const auto recipient = field(req, "recipient");
      if (!same_origin(app, req) || !require_csrf(session, req) || !session.vault ||
          !is_base64url(note_id) || !valid_account(recipient)) {
        session.flash = "Không chia sẻ được ghi chú.";
        session.flash_error = true;
        redirect(res, "/");
        return;
      }
      const auto* note_key = session.vault->find_note_key(note_id);
      if (!note_key) {
        session.flash = "Không có khóa ghi chú.";
        session.flash_error = true;
        redirect(res, "/");
        return;
      }
      const auto lookup = app.api.get("/users/" + client::encode_path_segment(recipient) + "/public-key",
                                      session.token);
      if (lookup.status == 404) {
        session.flash = "Người nhận chưa đăng nhập.";
        session.flash_error = true;
        redirect(res, "/");
        return;
      }
      const auto recipient_key = lookup ? public_key(lookup.body, "public_key") : std::nullopt;
      if (!recipient_key) {
        session.flash = lookup ? "Khóa công khai người nhận không hợp lệ." : api_error(lookup);
        session.flash_error = true;
        redirect(res, "/");
        return;
      }
      try {
        const auto& sender = session.vault->key_pair();
        const auto wrapped = crypto::seal_note_key_for(sender.secret_key, sender.public_key, *recipient_key, *note_key);
        const auto granted = app.api.post("/notes/" + client::encode_path_segment(note_id) + "/grants",
            {{"recipient_id", recipient},
             {"sender_public", crypto::to_base64url(wrapped.sender_public)},
             {"wrapped_key", crypto::to_base64url(wrapped.wrapped_key)}},
            session.token);
        if (!granted || !text_field(granted.body, "grant_id")) {
          throw std::runtime_error(granted ? "Máy chủ không xác nhận chia sẻ." : api_error(granted));
        }
        session.flash = "Đã chia sẻ cho " + recipient + ".";
      } catch (const std::exception& error) {
        session.flash = error.what();
        session.flash_error = true;
      }
      redirect(res, "/");
    });
  });

  svr.Post("/share-link", [&](const httplib::Request& req, httplib::Response& res) {
    with_session(app, req, res, [&](Session& session, std::unique_lock<std::mutex>&) {
      const auto note_id = field(req, "note_id");
      const auto ttl_text = field(req, "ttl");
      const auto views_text = field(req, "max_views");
      const bool require_auth = field(req, "require_auth") == "1";
      if (!same_origin(app, req) || !require_csrf(session, req) || !session.vault || !is_base64url(note_id)) {
        session.flash = "Không tạo được link.";
        session.flash_error = true;
        redirect(res, "/");
        return;
      }
      const auto* key = session.vault->find_note_key(note_id);
      if (!key) {
        session.flash = "Không có khóa ghi chú.";
        session.flash_error = true;
        redirect(res, "/");
        return;
      }
      const auto ttl = std::strtoll(ttl_text.c_str(), nullptr, 10);
      const auto views = views_text.empty() ? 0 : std::strtoll(views_text.c_str(), nullptr, 10);
      if (ttl <= 0 || views < 0) {
        session.flash = "Thời hạn hoặc số lượt mở không hợp lệ.";
        session.flash_error = true;
        redirect(res, "/");
        return;
      }
      const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                           std::chrono::system_clock::now().time_since_epoch())
                           .count();
      const auto created = app.api.post("/notes/" + client::encode_path_segment(note_id) + "/shares",
          {{"expires_at_unix", now + ttl}, {"max_views", views}, {"require_auth", require_auth}},
          session.token);
      const auto* share_id = created ? text_field(created.body, "share_id") : nullptr;
      if (!share_id || !is_base64url(*share_id)) {
        session.flash = created ? "Máy chủ không trả mã link." : api_error(created);
        session.flash_error = true;
        redirect(res, "/");
        return;
      }
      CreatedLink link;
      link.share_id = *share_id;
      link.note_id = note_id;
      link.url = app.origin + "/o/" + *share_id + "#k=" + crypto::key_to_fragment(*key);
      session.links.push_back(std::move(link));
      session.flash = "Đã tạo link.";
      redirect(res, "/");
    });
  });

  svr.Post("/revoke-link", [&](const httplib::Request& req, httplib::Response& res) {
    with_session(app, req, res, [&](Session& session, std::unique_lock<std::mutex>&) {
      const auto share_id = field(req, "share_id");
      if (!same_origin(app, req) || !require_csrf(session, req) || !is_base64url(share_id)) {
        session.flash = "Không hủy được link.";
        session.flash_error = true;
        redirect(res, "/");
        return;
      }
      const auto revoked = app.api.remove("/shares/" + share_id, session.token);
      if (!revoked) {
        session.flash = api_error(revoked);
        session.flash_error = true;
      } else {
        std::erase_if(session.links, [&](const CreatedLink& link) { return link.share_id == share_id; });
        session.flash = "Đã hủy link.";
      }
      redirect(res, "/");
    });
  });

  svr.Post("/receive", [&](const httplib::Request& req, httplib::Response& res) {
    with_session(app, req, res, [&](Session& session, std::unique_lock<std::mutex>&) {
      const auto grant_id = field(req, "grant_id");
      if (!same_origin(app, req) || !require_csrf(session, req) || !session.vault || !is_base64url(grant_id)) {
        session.flash = "Không nhận được ghi chú chia sẻ.";
        session.flash_error = true;
        redirect(res, "/");
        return;
      }
      const auto grants = app.api.get("/grants", session.token);
      if (!grants || !grants.body.contains("grants") || !grants.body["grants"].is_array()) {
        session.flash = api_error(grants);
        session.flash_error = true;
        redirect(res, "/");
        return;
      }
      const json* row = nullptr;
      for (const auto& grant : grants.body["grants"]) {
        const auto* id = text_field(grant, "grant_id");
        if (id && *id == grant_id) {
          row = &grant;
          break;
        }
      }
      if (!row) {
        session.flash = "Không thấy chia sẻ.";
        session.flash_error = true;
        redirect(res, "/");
        return;
      }
      const auto sender = public_key(*row, "sender_public");
      const auto* wrapped = text_field(*row, "wrapped_key");
      const auto sealed = sealed_bytes(*row);
      if (!sender || !wrapped || wrapped->size() != (kWrappedKeySize * 8 + 5) / 6 || !sealed) {
        session.flash = "Gói chia sẻ không hợp lệ.";
        session.flash_error = true;
        redirect(res, "/");
        return;
      }
      try {
        SecretKey key;
        key.value = crypto::open_note_key(session.vault->key_pair().secret_key, *sender,
                                          crypto::from_base64url(*wrapped));
        PlainBytes plaintext;
        plaintext.data = crypto::decrypt(key.value, crypto::deserialize(*sealed));
        const auto* name = text_field(*row, "filename");
        send_file(res, name ? *name : "shared.bin", plaintext.data);
      } catch (const std::exception&) {
        session.flash = "Không mở được chia sẻ.";
        session.flash_error = true;
        redirect(res, "/");
      }
    });
  });

  svr.Get(R"(/o/([A-Za-z0-9_-]+))", [&](const httplib::Request& req, httplib::Response& res) {
    send_html(res, open_page(std::string(req.matches[1])));
  });

  svr.Post(R"(/o/([A-Za-z0-9_-]+))", [&](const httplib::Request& req, httplib::Response& res) {
    const std::string share_id = req.matches[1];
    const auto fragment = field(req, "fragment");
    if (!same_origin(app, req) || !is_base64url(share_id) || fragment.size() != kFragmentLength ||
        !is_base64url(fragment)) {
      send_html(res, open_page(share_id, "Link không hợp lệ."), 400);
      return;
    }
    std::string token;
    {
      std::lock_guard lock(app.mutex);
      if (auto* session = find_session(app, req)) {
        token = session->token;
      }
    }
    SecretKey key;
    try {
      key.value = crypto::key_from_fragment(fragment);
    } catch (const std::runtime_error&) {
      send_html(res, open_page(share_id, "Không đọc được khóa."), 400);
      return;
    }
    const auto opened = app.api.get("/s/" + share_id, token);
    if (opened.status == 401 || (opened.status == 403 && token.empty())) {
      send_html(res, open_page(share_id, "Cần đăng nhập hoặc bị từ chối.", true, fragment),
                opened.status);
      return;
    }
    if (opened.status == 403) {
      send_html(res, open_page(share_id, "Link hết hạn hoặc bị từ chối."), 403);
      return;
    }
    const auto sealed = opened ? sealed_bytes(opened.body) : std::nullopt;
    if (!sealed) {
      send_html(res, open_page(share_id, api_error(opened)), opened.status == 0 ? 502 : opened.status);
      return;
    }
    try {
      PlainBytes plaintext;
      plaintext.data = crypto::decrypt(key.value, crypto::deserialize(*sealed));
      const auto* name = text_field(opened.body, "filename");
      send_file(res, name ? *name : "shared.bin", plaintext.data);
    } catch (const std::exception&) {
      send_html(res, open_page(share_id, "Không giải mã được."), 400);
    }
  });

  std::cout << "note_web listening on " << app.origin << '\n';
  std::cout << "API server: " << app.api.origin() << '\n';
  if (!svr.listen("127.0.0.1", port)) {
    std::cerr << "cannot listen on " << app.origin << '\n';
    return 1;
  }
  return 0;
}

}  // namespace note_share::web

int main(int argc, char** argv) {
  try {
    return note_share::web::run(argc, argv);
  } catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
