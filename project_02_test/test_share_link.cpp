#include "note_share/share_link.hpp"

#include <gtest/gtest.h>

#define REQUIRE_RULES()                                          \
  do {                                                           \
    if (!note_share::rules_implemented()) {                      \
      GTEST_SKIP() << "Person 1: access_allowed chua implement"; \
    }                                                            \
  } while (0)

namespace {

note_share::ShareRecord open_record() {
  note_share::ShareRecord record;
  record.share_id = "s1";
  record.note_id = "n1";
  record.owner_id = "u1";
  record.expires_at_unix = 1000;
  record.max_views = 2;
  record.views_used = 0;
  record.require_auth = false;
  record.revoked = false;
  return record;
}

}  // namespace

TEST(ShareLink, ValidLinkOpens) {
  REQUIRE_RULES();
  EXPECT_TRUE(note_share::access_allowed(open_record(), 999, false));
}

TEST(ShareLink, ExpiredAtExactTimeRejected) {
  REQUIRE_RULES();
  EXPECT_FALSE(note_share::access_allowed(open_record(), 1000, false));
}

TEST(ShareLink, RevokedRejected) {
  REQUIRE_RULES();
  auto record = open_record();
  record.revoked = true;
  EXPECT_FALSE(note_share::access_allowed(record, 999, true));
}

TEST(ShareLink, ViewLimitRejected) {
  REQUIRE_RULES();
  auto record = open_record();
  record.views_used = record.max_views;
  EXPECT_FALSE(note_share::access_allowed(record, 999, false));
}

TEST(ShareLink, ZeroMaxViewsMeansUnlimited) {
  REQUIRE_RULES();
  auto record = open_record();
  record.max_views = 0;
  record.views_used = 100;
  EXPECT_TRUE(note_share::access_allowed(record, 999, false));
}

TEST(ShareLink, AuthRequired) {
  REQUIRE_RULES();
  auto record = open_record();
  record.require_auth = true;
  EXPECT_FALSE(note_share::access_allowed(record, 999, false));
  EXPECT_TRUE(note_share::access_allowed(record, 999, true));
}
