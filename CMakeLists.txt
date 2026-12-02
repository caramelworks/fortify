cmake_minimum_required(VERSION 3.24)
project(caramel_fortify VERSION 0.1.0 LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Caramel CONFIG REQUIRED)
find_package(OpenSSL REQUIRED)

# Header-only library
add_library(caramel_fortify INTERFACE)
target_include_directories(caramel_fortify INTERFACE
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:include>
)
target_link_libraries(caramel_fortify INTERFACE
  Caramel::caramel
  OpenSSL::Crypto
)
target_compile_options(caramel_fortify INTERFACE -Wall -Wextra)
add_library(Caramel::fortify ALIAS caramel_fortify)

# Tests
include(CTest)
if(BUILD_TESTING)
  add_executable(fortify_unit tests/fortify.cpp)
  target_link_libraries(fortify_unit PRIVATE caramel_fortify)
  add_test(NAME fortify_unit COMMAND fortify_unit)
endif()

# Install
install(TARGETS caramel_fortify EXPORT CaramelFortifyTargets)
install(DIRECTORY include/ DESTINATION include)
install(EXPORT CaramelFortifyTargets NAMESPACE Caramel:: DESTINATION lib/cmake/CaramelFortify)
