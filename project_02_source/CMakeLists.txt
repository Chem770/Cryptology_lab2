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

add_executable(note_share src/main.cpp)
target_link_libraries(note_share PRIVATE note_client)
