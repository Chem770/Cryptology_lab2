if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  cmake_minimum_required(VERSION 3.20)
  project(mmh_lab02 LANGUAGES CXX)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS OFF)
  if(WIN32)
    add_compile_definitions(NOMINMAX)
  endif()
  if(MSVC)
    add_compile_options(/utf-8)
  endif()
endif()

add_library(note_crypto
  src/crypto/crypto.cpp
)
target_include_directories(note_crypto PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

add_library(note_access
  src/share/access.cpp
)
target_include_directories(note_access PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

add_library(note_keystore
  src/server/key_store.cpp
)
target_include_directories(note_keystore PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

add_library(note_records
  src/server/note_store.cpp
  src/server/share_store.cpp
)
target_include_directories(note_records PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

find_package(unofficial-sodium CONFIG REQUIRED)
target_link_libraries(note_crypto PUBLIC unofficial-sodium::sodium)

find_package(httplib CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)

add_library(note_auth src/auth/auth.cpp)
target_include_directories(note_auth PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(note_auth PUBLIC unofficial-sodium::sodium)
target_link_libraries(note_auth PRIVATE nlohmann_json::nlohmann_json)

add_library(note_client
  src/client/api_client.cpp
  src/client/cli.cpp
  src/client/grant_commands.cpp
  src/client/link_commands.cpp
  src/client/local_file.cpp
  src/client/note_commands.cpp
  src/client/vault.cpp
  src/client/vault_commands.cpp
)
target_include_directories(note_client PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(note_client PUBLIC note_crypto nlohmann_json::nlohmann_json)
target_link_libraries(note_client PRIVATE
  note_access
  httplib::httplib
)

add_executable(note_server src/server/main.cpp)
target_link_libraries(note_server PRIVATE note_auth note_crypto note_access note_keystore note_records
                                         httplib::httplib nlohmann_json::nlohmann_json)

add_executable(note_share src/main.cpp)
target_link_libraries(note_share PRIVATE note_client)

add_executable(note_web src/web/web_main.cpp)
target_link_libraries(note_web PRIVATE note_client httplib::httplib nlohmann_json::nlohmann_json
                                      unofficial-sodium::sodium)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  option(BUILD_TESTS "Build project_02_test" OFF)
  if(BUILD_TESTS)
    enable_testing()
    add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../project_02_test
                     ${CMAKE_CURRENT_BINARY_DIR}/project_02_test)
  endif()
endif()
