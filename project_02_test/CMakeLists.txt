find_package(GTest CONFIG REQUIRED)
find_package(httplib CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)

add_executable(lab02_tests
  test_crypto.cpp
  test_auth.cpp
  test_share_link.cpp
  test_server.cpp
  test_key_store.cpp
  test_records.cpp
  test_vault.cpp
  test_cli.cpp
  test_api_client.cpp
  test_cli_workflow.cpp
  test_cli_grants.cpp
)
target_link_libraries(lab02_tests PRIVATE note_client note_auth note_crypto note_access note_keystore note_records
  httplib::httplib nlohmann_json::nlohmann_json GTest::gtest GTest::gtest_main)
add_test(NAME lab02_tests COMMAND lab02_tests)

set(NOTE_SHARE_E2E_SERVER "" CACHE FILEPATH "Optional note_server path; empty uses the built note_server target")
find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_executable(note_cli_e2e test_e2e.cpp)
target_link_libraries(note_cli_e2e PRIVATE note_client httplib::httplib GTest::gtest GTest::gtest_main)
if(NOTE_SHARE_E2E_SERVER)
  if(NOT EXISTS "${NOTE_SHARE_E2E_SERVER}" OR IS_DIRECTORY "${NOTE_SHARE_E2E_SERVER}")
    message(FATAL_ERROR "NOTE_SHARE_E2E_SERVER must point to a built note_server executable.")
  endif()
  set(NOTE_SHARE_E2E_SERVER_PATH "${NOTE_SHARE_E2E_SERVER}")
else()
  set(NOTE_SHARE_E2E_SERVER_PATH "$<TARGET_FILE:note_server>")
endif()
add_test(NAME note_cli_e2e
  COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/run_e2e.py"
    --server "${NOTE_SHARE_E2E_SERVER_PATH}"
    --test "$<TARGET_FILE:note_cli_e2e>"
    --scratch "${CMAKE_BINARY_DIR}")
set_tests_properties(note_cli_e2e PROPERTIES LABELS e2e TIMEOUT 120)
