#include <gtest/gtest.h>

TEST(Auth, RegisterAndLogin) {
  GTEST_SKIP() << "Person 2: dang ky, dang nhap dung";
}

TEST(Auth, DuplicateRegisterRejected) {
  GTEST_SKIP() << "Person 2: trung username";
}

TEST(Auth, WrongPasswordRejected) {
  GTEST_SKIP() << "Person 2: sai mat khau";
}

TEST(Auth, ExpiredOrForgedTokenRejected) {
  GTEST_SKIP() << "Person 2: token het han hoac token gia";
}

TEST(Auth, BearerHeaderAcceptedAndRejected) {
  GTEST_SKIP() << "Person 2: authenticate_header nhan Bearer hop le, tu choi header thieu hoac sai";
}
