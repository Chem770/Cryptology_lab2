# Apply only to the isolated snapshot that combines the team's server and auth branches.
find_package(nlohmann_json CONFIG REQUIRED)

function(configure_e2e_server_snapshot)
  if(NOT TARGET note_auth OR NOT TARGET note_server)
    message(FATAL_ERROR "The E2E server snapshot must contain both the HTTP and authentication sources.")
  endif()

  # auth.cpp includes json.hpp even when the test subdirectory is disabled.
  target_link_libraries(note_auth PRIVATE nlohmann_json::nlohmann_json)
  if(MINGW)
    # The snapshot listens on a numeric loopback address. MinGW does not
    # declare the Winsock cancellation function used by optional async DNS.
    target_compile_options(note_server PRIVATE -UCPPHTTPLIB_USE_NON_BLOCKING_GETADDRINFO)
  endif()
endfunction()

cmake_language(DEFER DIRECTORY "${CMAKE_SOURCE_DIR}" CALL configure_e2e_server_snapshot)
