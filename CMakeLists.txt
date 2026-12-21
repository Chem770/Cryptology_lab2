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

add_subdirectory(project_02_source)

option(BUILD_TESTS "Build project_02_test" OFF)
if(BUILD_TESTS)
  enable_testing()
  add_subdirectory(project_02_test)
endif()
