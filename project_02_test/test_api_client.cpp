#include "client/api_client.hpp"
#include "client/http_transport.hpp"

#include <gtest/gtest.h>

#include <atomic>
#include <stdexcept>
#include <thread>

namespace note_share::client {
namespace {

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

TEST(ApiClient, AcceptsAndNormalizesOnlyLoopbackOrigins) {
  EXPECT_EQ(ApiClient().origin(), "http://127.0.0.1:8080");
  EXPECT_EQ(ApiClient("http://localhost:08180/").origin(), "http://127.0.0.1:8180");
  EXPECT_EQ(ApiClient("http://[::1]:8180").origin(), "http://[::1]:8180");
  for (const auto* address : {"http://localhost.example:80", "http://192.0.2.1:8080",
                              "http://127.0.0.1@elsewhere", "http://127.0.0.1:65536",
                              "http://127.0.0.1:0", "http://127.0.0.1:-1", "http://127.0.0.1:",
                              "http://127.0.0.1/path", "https://localhost:8080"}) {
    EXPECT_THROW((ApiClient(address)), std::invalid_argument) << address;
  }
}

TEST(ApiClient, RejectsUnsafePathsAndMalformedBearerInputBeforeConnecting) {
  const ApiClient client;
  for (const auto* path : {"http://127.0.0.1:8081/login", "//127.0.0.1:8081/login",
                           "/s/share#k=local-only", "/notes with spaces", "/\\elsewhere"}) {
    EXPECT_THROW(client.get(path, "token"), std::invalid_argument) << path;
  }
  EXPECT_THROW(client.get("/notes", "token\r\n"), std::invalid_argument);
}

TEST(ApiClient, SendsJsonAndBearerOnlyWhenRequested) {
  LoopbackServer server;
  server.server.Post("/login", [](const httplib::Request& request, httplib::Response& response) {
    EXPECT_FALSE(request.has_header("Authorization"));
    EXPECT_EQ(nlohmann::json::parse(request.body, nullptr, false),
              (nlohmann::json{{"username", "alice"}, {"password", "example"}}));
    response.set_content(R"({"token":"session-token"})", "application/json");
  });
  server.server.Get("/notes", [](const httplib::Request& request, httplib::Response& response) {
    EXPECT_EQ(request.get_header_value("Authorization"), "Bearer session-token");
    response.set_content(R"({"notes":[]})", "application/json");
  });
  server.server.Put("/key", [](const httplib::Request& request, httplib::Response& response) {
    EXPECT_EQ(request.get_header_value("Authorization"), "Bearer session-token");
    EXPECT_EQ(nlohmann::json::parse(request.body, nullptr, false), (nlohmann::json{{"key", "public"}}));
    response.set_content(R"({"saved":true})", "application/json");
  });
  server.server.Delete("/notes/n1", [](const httplib::Request& request, httplib::Response& response) {
    EXPECT_EQ(request.get_header_value("Authorization"), "Bearer session-token");
    response.status = 204;
  });
  server.start();

  const ApiClient api(server.origin());
  const auto login = api.post("/login", {{"username", "alice"}, {"password", "example"}});
  ASSERT_TRUE(login);
  EXPECT_EQ(login.body.at("token"), "session-token");
  const auto notes = api.get("/notes", "session-token");
  ASSERT_TRUE(notes);
  EXPECT_TRUE(notes.body.at("notes").empty());
  EXPECT_TRUE(api.put("/key", {{"key", "public"}}, "session-token"));
  const auto removed = api.remove("/notes/n1", "session-token");
  EXPECT_TRUE(removed);
  EXPECT_EQ(removed.status, 204);
}

TEST(ApiClient, DistinguishesInvalidJsonHttpErrorsAndConnectionFailure) {
  LoopbackServer server;
  server.server.Get("/broken", [](const httplib::Request&, httplib::Response& response) {
    response.set_content("{invalid", "application/json");
  });
  server.server.Get("/notes", [](const httplib::Request&, httplib::Response& response) {
    response.status = 401;
    response.set_content(R"({"error":"unauthorized"})", "application/json");
  });
  server.server.Get("/plain-error", [](const httplib::Request&, httplib::Response& response) {
    response.status = 502;
    response.set_content("bad gateway", "text/plain");
  });
  server.start();

  const ApiClient client(server.origin());
  const auto invalid = client.get("/broken");
  EXPECT_EQ(invalid.error, ApiError::invalid_json);
  EXPECT_EQ(invalid.status, 200);
  const auto denied = client.get("/notes");
  EXPECT_EQ(denied.error, ApiError::http);
  EXPECT_EQ(denied.status, 401);
  EXPECT_EQ(denied.body.at("error"), "unauthorized");
  EXPECT_EQ(client.get("/plain-error").error, ApiError::http);
  server.stop();

  const auto offline = client.get("/notes");
  EXPECT_EQ(offline.error, ApiError::network);
  EXPECT_EQ(offline.status, 0);
}

TEST(ApiClient, DoesNotForwardPasswordOrTokenOnRedirect) {
  LoopbackServer destination;
  std::atomic<int> received{0};
  const auto capture = [&](const httplib::Request&, httplib::Response& response) {
    ++received;
    response.set_content("{}", "application/json");
  };
  destination.server.Get("/unexpected", capture);
  destination.server.Post("/unexpected", capture);
  destination.start();

  LoopbackServer original;
  const auto redirect = [&](const httplib::Request&, httplib::Response& response) {
    response.set_redirect(destination.origin() + "/unexpected", 307);
  };
  original.server.Post("/login", redirect);
  original.server.Get("/notes", redirect);
  original.start();
  const ApiClient client(original.origin());

  const auto password = client.post("/login", {{"password", "example"}});
  const auto bearer = client.get("/notes", "example-token");
  EXPECT_EQ(password.error, ApiError::http);
  EXPECT_EQ(password.status, 307);
  EXPECT_EQ(bearer.error, ApiError::http);
  EXPECT_EQ(bearer.status, 307);
  EXPECT_EQ(received.load(), 0);
}

}  // namespace
}  // namespace note_share::client
