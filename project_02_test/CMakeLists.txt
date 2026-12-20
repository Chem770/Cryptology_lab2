find_package(GTest CONFIG REQUIRED)
find_package(httplib CONFIG REQUIRED)

add_executable(lab02_tests
  test_crypto.cpp
  test_auth.cpp
  test_share_link.cpp
  test_server.cpp
  test_key_store.cpp
  test_records.cpp
  test_e2e.cpp
  test_vault.cpp
  test_cli.cpp
  test_api_client.cpp
  test_cli_workflow.cpp
  test_cli_grants.cpp
)
target_link_libraries(lab02_tests PRIVATE note_client note_crypto note_access note_keystore note_records
  httplib::httplib GTest::gtest GTest::gtest_main)
add_test(NAME lab02_tests COMMAND lab02_tests)
