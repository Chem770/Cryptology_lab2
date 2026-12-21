#include "client/cli.hpp"

#include <gtest/gtest.h>

#include <sstream>

namespace note_share::client {
namespace {

TEST(Cli, ParsesQuotedPathsWithoutChangingBackslashes) {
  const auto args = parse_command_line(R"(upload "C:\My Notes\a.txt" 'another path' "")");
  ASSERT_TRUE(args);
  EXPECT_EQ(*args, (std::vector<std::string>{"upload", R"(C:\My Notes\a.txt)", "another path", ""}));
  EXPECT_FALSE(parse_command_line("upload \"unterminated"));
  EXPECT_TRUE(parse_command_line(" \t\r")->empty());
}

TEST(Cli, RunsMultipleCommandsAndSignsOutWithoutPrintingInput) {
  Session session;
  session.begin("session-token", "alice");
  std::istringstream input("status\nunknown command-secret\nhelp unexpected\nhelp\nlogout\nstatus\nexit\nstatus\n");
  std::ostringstream output;
  EXPECT_EQ(run_cli(input, output, session), 0);
  const auto text = output.str();
  EXPECT_NE(text.find("Signed in as alice."), std::string::npos);
  EXPECT_NE(text.find("Unknown command."), std::string::npos);
  EXPECT_NE(text.find("does not take arguments"), std::string::npos);
  EXPECT_NE(text.find("Commands:"), std::string::npos);
  EXPECT_NE(text.find("Signed out."), std::string::npos);
  EXPECT_EQ(text.find("command-secret"), std::string::npos);
  EXPECT_EQ(text.find("session-token"), std::string::npos);
  EXPECT_TRUE(session.token().empty());
  std::string unread;
  EXPECT_TRUE(static_cast<bool>(std::getline(input, unread)));
  EXPECT_EQ(unread, "status");
}

TEST(Cli, ClearsSessionOnEndOfInput) {
  Session session;
  session.begin("old-token", "alice");
  std::istringstream input("help\n");
  std::ostringstream output;
  EXPECT_EQ(run_cli(input, output, session), 0);
  EXPECT_TRUE(session.token().empty());
}

TEST(Cli, PasswordReaderPreservesSpacesAndDoesNotPrintPassword) {
  std::istringstream input("a private password\nstatus\n");
  std::ostringstream output;
  const auto password = read_password(input, output);
  ASSERT_TRUE(password);
  EXPECT_EQ(password->view(), "a private password");
  EXPECT_EQ(output.str(), "Password: \n");
  std::string following;
  EXPECT_TRUE(static_cast<bool>(std::getline(input, following)));
  EXPECT_EQ(following, "status");
  EXPECT_FALSE(read_password(input, output));
}

}  // namespace
}  // namespace note_share::client
