#include <gtest/gtest.h>

TEST(Server, CreateSharePersistsRecord) {
  GTEST_SKIP() << "Person 3: POST /notes/{id}/shares tra share_id va luu record";
}

TEST(Server, OpenLinkReturnsCiphertextAndCountsView) {
  GTEST_SKIP() << "Person 3: GET /s/{id} goi access_allowed, tra sealed_bytes, tang views_used";
}

TEST(Server, DeleteNoteRemovesShares) {
  GTEST_SKIP() << "Person 3: DELETE /notes/{id} xoa ghi chu va moi link cua no";
}

TEST(Server, RevokeShare) {
  GTEST_SKIP() << "Person 3: DELETE /shares/{id} dat revoked = true";
}
