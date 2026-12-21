find_package(GTest CONFIG REQUIRED)

add_executable(lab02_tests
  test_crypto.cpp
  test_auth.cpp
  test_share_link.cpp
  test_server.cpp
  test_key_store.cpp
  test_records.cpp
  test_e2e.cpp
)
target_link_libraries(lab02_tests PRIVATE note_crypto note_access note_keystore note_records GTest::gtest GTest::gtest_main)
add_test(NAME lab02_tests COMMAND lab02_tests)

find_package(nlohmann_json CONFIG REQUIRED)
if(NOT TARGET note_auth)
  find_package(unofficial-sodium CONFIG REQUIRED)
  add_library(note_auth ../project_02_source/src/auth/auth.cpp)
  target_include_directories(note_auth PUBLIC ../project_02_source/include)
  target_link_libraries(note_auth PUBLIC unofficial-sodium::sodium)
endif()
target_link_libraries(note_auth PRIVATE nlohmann_json::nlohmann_json)
target_link_libraries(lab02_tests PRIVATE note_auth)
