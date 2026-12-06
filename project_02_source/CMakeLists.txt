add_library(note_crypto
  src/crypto/crypto.cpp
)
target_include_directories(note_crypto PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

add_library(note_access
  src/share/access.cpp
)
target_include_directories(note_access PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

# Person 1: bo comment khi bat dau implement, sau khi da cai libsodium qua vcpkg.
# find_package(unofficial-sodium CONFIG REQUIRED)
# target_link_libraries(note_crypto PUBLIC unofficial-sodium::sodium)

add_executable(note_share src/main.cpp)
target_link_libraries(note_share PRIVATE note_crypto note_access)
