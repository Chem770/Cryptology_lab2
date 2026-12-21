#pragma once

#include <nlohmann/json.hpp>

#include <string>
#include <string_view>

namespace note_share::client {

enum class ApiError { none, network, invalid_json, http };

std::string encode_path_segment(std::string_view segment);

struct ApiResponse {
  ApiError error = ApiError::none;
  int status = 0;
  nlohmann::json body;

  explicit operator bool() const { return error == ApiError::none; }
};

class ApiClient {
 public:
  explicit ApiClient(std::string_view server = "http://127.0.0.1:8080");

  // Canonical origin for links and for selecting the local vault profile.
  const std::string& origin() const { return origin_; }

  ApiResponse get(std::string_view path, std::string_view token = {}) const;
  ApiResponse post(std::string_view path, const nlohmann::json& body, std::string_view token = {}) const;
  ApiResponse put(std::string_view path, const nlohmann::json& body, std::string_view token = {}) const;
  ApiResponse remove(std::string_view path, std::string_view token = {}) const;

 private:
  enum class Method { get, post, put, remove };
  ApiResponse request(Method method, std::string_view path, const nlohmann::json* body,
                      std::string_view token) const;

  std::string origin_;
  std::string host_;
  int port_ = 80;
};

}  // namespace note_share::client
