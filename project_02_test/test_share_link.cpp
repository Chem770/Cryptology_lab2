#include <gtest/gtest.h>

TEST(ShareLink, ValidLinkOpens) {
  GTEST_SKIP() << "Person 3: link con han mo duoc ban ma";
}

TEST(ShareLink, ExpiredLinkRejected) {
  GTEST_SKIP() << "Person 3: qua han thi tu choi";
}

TEST(ShareLink, RevokedLinkRejected) {
  GTEST_SKIP() << "Person 3: huy chia se roi mo lai that bai";
}

TEST(ShareLink, ViewLimitRejected) {
  GTEST_SKIP() << "Person 3: het luot truy cap thi tu choi";
}
