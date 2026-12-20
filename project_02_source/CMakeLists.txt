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

add_executable(note_share src/main.cpp)
target_link_libraries(note_share PRIVATE note_crypto note_access note_keystore note_records)

# HTTP server (nguoi 3). Can thu vien auth cua nguoi 2: khi co src/auth/auth.cpp thi tu dong build.
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/auth/auth.cpp")
  find_package(httplib CONFIG REQUIRED)
  find_package(nlohmann_json CONFIG REQUIRED)

  add_library(note_auth src/auth/auth.cpp)
  target_include_directories(note_auth PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
  target_link_libraries(note_auth PUBLIC unofficial-sodium::sodium)
  # Nguoi 2: neu auth.cpp dung jwt-cpp thi them find_package(jwt-cpp) va link vao note_auth.

  add_executable(note_server src/server/main.cpp)
  target_link_libraries(note_server PRIVATE note_auth note_crypto note_access note_keystore note_records
                                           httplib::httplib nlohmann_json::nlohmann_json)
endif()
