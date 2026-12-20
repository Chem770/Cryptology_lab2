#include "api_client.hpp"

#include "http_transport.hpp"

#include <algorithm>
#include <charconv>
#include <stdexcept>

namespace note_share::client {
namespace {

bool invalid_http_character(unsigned char byte) {
  return byte <= 0x20 || byte == 0x7f;
}

}  // namespace

std::string encode_path_segment(std::string_view segment) {
  if (segment.empty() || segment == "." || segment == ".." ||
      segment.find_first_of("/\\") != segment.npos || segment.find('\0') != segment.npos) {
    throw std::invalid_argument("Invalid identifier for a server route.");
  }
  return httplib::encode_uri_component(std::string(segment));
}

ApiClient::ApiClient(std::string_view server) {
  constexpr std::string_view scheme = "http://";
  if (!server.starts_with(scheme)) {
    throw std::invalid_argument("Use an HTTP loopback server address.");
  }
  server.remove_prefix(scheme.size());
  if (server.ends_with('/')) {
    server.remove_suffix(1);
  }

  // Resolve localhost ourselves so the connection is always to a numeric loopback address.
  if (server.starts_with("localhost")) {
    host_ = "127.0.0.1";
    server.remove_prefix(9);
  } else if (server.starts_with("127.0.0.1")) {
    host_ = "127.0.0.1";
    server.remove_prefix(9);
  } else if (server.starts_with("[::1]")) {
    host_ = "::1";
    server.remove_prefix(5);
  } else {
    throw std::invalid_argument("Use localhost, 127.0.0.1, or [::1] as the server host.");
  }

  if (!server.empty()) {
    if (!server.starts_with(':') || server.size() == 1) {
      throw std::invalid_argument("Server address may only include a port after the host.");
    }
    server.remove_prefix(1);
    const auto end = server.data() + server.size();
    const auto parsed = std::from_chars(server.data(), end, port_);
    if (parsed.ec != std::errc{} || parsed.ptr != end || port_ < 1 || port_ > 65535) {
      throw std::invalid_argument("Server port must be between 1 and 65535.");
    }
  }
  const auto origin_host = host_ == "::1" ? "[::1]" : host_;
  origin_ = std::string(scheme) + origin_host + ":" + std::to_string(port_);
}

ApiResponse ApiClient::get(std::string_view path, std::string_view token) const {
  return request(Method::get, path, nullptr, token);
}

ApiResponse ApiClient::post(std::string_view path, const nlohmann::json& body, std::string_view token) const {
  return request(Method::post, path, &body, token);
}

ApiResponse ApiClient::put(std::string_view path, const nlohmann::json& body, std::string_view token) const {
  return request(Method::put, path, &body, token);
}

ApiResponse ApiClient::remove(std::string_view path, std::string_view token) const {
  return request(Method::remove, path, nullptr, token);
}

ApiResponse ApiClient::request(Method method, std::string_view path, const nlohmann::json* body,
                               std::string_view token) const {
  if (!path.starts_with('/') || path.starts_with("//") || path.find_first_of("#\\") != path.npos ||
      std::ranges::any_of(path, invalid_http_character)) {
    throw std::invalid_argument("Use a server-relative request path without a fragment.");
  }
  if (std::ranges::any_of(token, invalid_http_character)) {
    throw std::invalid_argument("Bearer token contains an invalid character.");
  }

  httplib::Client client(host_, port_);
  client.set_follow_location(false);
  client.set_connection_timeout(3, 0);
  client.set_read_timeout(10, 0);
  client.set_write_timeout(10, 0);
  httplib::Headers headers{{"Accept", "application/json"}};
  if (!token.empty()) {
    headers.emplace("Authorization", "Bearer " + std::string(token));
  }
  const std::string target(path);
  const auto response = [&] {
    switch (method) {
      case Method::get: return client.Get(target, headers);
      case Method::post: return client.Post(target, headers, body->dump(), "application/json");
      case Method::put: return client.Put(target, headers, body->dump(), "application/json");
      case Method::remove: return client.Delete(target, headers);
    }
    throw std::logic_error("Unsupported HTTP method.");
  }();

  if (!response) {
    return {ApiError::network, 0, {}};
  }

  const int status = response->status;
  if (status == 204 && response->body.empty()) {
    return {ApiError::none, status, {}};
  }
  auto json = nlohmann::json::parse(response->body, nullptr, false);
  if (status < 200 || status >= 300) {
    return {ApiError::http, status, json.is_object() ? std::move(json) : nlohmann::json{}};
  }
  if (!json.is_object()) {
    return {ApiError::invalid_json, status, {}};
  }
  return {ApiError::none, status, std::move(json)};
}

}  // namespace note_share::client
