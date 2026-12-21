#pragma once

#include "client/http_transport.hpp"

#include <gtest/gtest.h>

#include <filesystem>
#include <random>
#include <stdexcept>
#include <thread>

namespace note_share::client::test {

class LoopbackServer {
 public:
  ~LoopbackServer() { stop(); }

  void start() {
    port_ = server.bind_to_any_port("127.0.0.1");
    if (port_ <= 0) {
      throw std::runtime_error("Could not start the HTTP test server on loopback.");
    }
    worker_ = std::thread([this] { server.listen_after_bind(); });
    server.wait_until_ready();
    if (!server.is_running()) {
      throw std::runtime_error("HTTP test server is not running.");
    }
  }

  void stop() {
    if (worker_.joinable()) {
      server.stop();
      worker_.join();
    }
  }

  std::string origin() const { return "http://127.0.0.1:" + std::to_string(port_); }

  httplib::Server server;

 private:
  int port_ = 0;
  std::thread worker_;
};

class LocalProfileTest : public ::testing::Test {
 protected:
  void SetUp() override {
    const auto root = std::filesystem::temp_directory_path();
    std::random_device random;
    for (int attempt = 0; attempt < 10; ++attempt) {
      const auto path = root / ("note-cli-" + std::to_string(random()));
      if (std::filesystem::create_directory(path)) {
        directory = path;
        return;
      }
    }
    FAIL() << "Could not create the client test directory";
  }

  void TearDown() override {
    if (!directory.empty()) {
      std::error_code ignored;
      std::filesystem::remove_all(directory, ignored);
    }
  }

  std::filesystem::path directory;
};

}  // namespace note_share::client::test
