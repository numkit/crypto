cmake_minimum_required(VERSION 3.20)
project(numkit_crypto VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(NUMKIT_WITH_SIMD "Enable Google Highway SIMD acceleration" ON)
option(NUMKIT_WITH_THREADS "Enable multi-threaded parallel execution" ON)
option(NUMKIT_BUILD_TESTS "Build GoogleTest suite" ON)
option(NUMKIT_CRYPTO_BUILD_TESTS "Build numkit_crypto C++ unit tests" ON)

include(FetchContent)

foreach(_keel_pair
    "KEEL:keel"
    "KEEL_CRYPTO:crypto"
)
    string(REPLACE ":" ";" _keel_parts "${_keel_pair}")
    list(GET _keel_parts 0 _keel_var)
    list(GET _keel_parts 1 _keel_dir)
    if(NOT DEFINED FETCHCONTENT_SOURCE_DIR_${_keel_var})
        if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../../../keelcpp/${_keel_dir}/CMakeLists.txt")
            set(FETCHCONTENT_SOURCE_DIR_${_keel_var}
                "${CMAKE_CURRENT_SOURCE_DIR}/../../../../keelcpp/${_keel_dir}" CACHE PATH "")
        elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../../keelcpp/${_keel_dir}/CMakeLists.txt")
            set(FETCHCONTENT_SOURCE_DIR_${_keel_var}
                "${CMAKE_CURRENT_SOURCE_DIR}/../../../keelcpp/${_keel_dir}" CACHE PATH "")
        elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../keelcpp/${_keel_dir}/CMakeLists.txt")
            set(FETCHCONTENT_SOURCE_DIR_${_keel_var}
                "${CMAKE_CURRENT_SOURCE_DIR}/../../keelcpp/${_keel_dir}" CACHE PATH "")
        endif()
    endif()
endforeach()

if(NOT TARGET numkit_value)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../value/CMakeLists.txt")
        add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../value" _deps/numkit_value)
    else()
        FetchContent_Declare(
            numkit_value
            GIT_REPOSITORY https://github.com/numkit/value.git
            GIT_TAG main
        )
        FetchContent_MakeAvailable(numkit_value)
    endif()
endif()

if(NOT TARGET numkit_sys)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../sys/CMakeLists.txt")
        add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../sys" _deps/numkit_sys)
    else()
        FetchContent_Declare(
            numkit_sys
            GIT_REPOSITORY https://github.com/numkit/sys.git
            GIT_TAG main
        )
        FetchContent_MakeAvailable(numkit_sys)
    endif()
endif()

set(KEEL_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(KEEL_CRYPTO_BUILD_TESTS OFF CACHE BOOL "" FORCE)

if(NOT TARGET keel::keel)
    find_package(keel QUIET CONFIG)
endif()
if(NOT TARGET keel::keel)
    FetchContent_Declare(keel GIT_REPOSITORY https://github.com/keelcpp/keel.git GIT_TAG 8002681e58e27238c0ae57b42407def7829ad204)
    FetchContent_MakeAvailable(keel)
endif()

if(NOT TARGET keel::crypto)
    find_package(keel_crypto QUIET CONFIG)
    if(TARGET keel::keel_crypto AND NOT TARGET keel::crypto)
        add_library(keel::crypto ALIAS keel::keel_crypto)
    endif()
endif()
if(NOT TARGET keel::crypto)
    FetchContent_Declare(keel_crypto GIT_REPOSITORY https://github.com/keelcpp/crypto.git GIT_TAG 71440c13e50e0bb06518abda8192e1d79ec0ecbd)
    FetchContent_MakeAvailable(keel_crypto)
endif()

add_library(numkit_crypto STATIC
    src/crypto_hash.cpp
    src/crypto_mac_kdf.cpp
    src/crypto_classes.cpp
    src/module.cpp
)
add_library(numkit::crypto ALIAS numkit_crypto)

target_compile_definitions(numkit_crypto PUBLIC NUMKIT_CRYPTO_STATIC=1)

target_include_directories(numkit_crypto
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_link_libraries(numkit_crypto
    PUBLIC
        numkit_value
        numkit_sys
    PRIVATE
        keel::keel
        keel::crypto
)

if(MSVC)
    target_compile_options(numkit_crypto PRIVATE /W4 /MP /bigobj)
else()
    target_compile_options(numkit_crypto PRIVATE -Wall -Wextra -fPIC)
endif()

if(NUMKIT_CRYPTO_BUILD_TESTS AND NUMKIT_BUILD_TESTS)
    enable_testing()
    if(NOT TARGET GTest::gtest_main)
        set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
        set(BUILD_GMOCK OFF CACHE BOOL "" FORCE)
        set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
        FetchContent_Declare(
            googletest
            GIT_REPOSITORY https://github.com/google/googletest.git
            GIT_TAG v1.14.0
            GIT_SHALLOW TRUE
        )
        FetchContent_MakeAvailable(googletest)
    endif()

    add_executable(numkit_crypto_test
        tests/cpp_api_test.cpp
        tests/crypto_test.cpp
    )
    target_link_libraries(numkit_crypto_test PRIVATE numkit_crypto GTest::gtest_main)
    if(MSVC)
        target_compile_options(numkit_crypto_test PRIVATE /W4 /MP /bigobj)
    endif()
    add_test(NAME numkit_crypto_test COMMAND numkit_crypto_test)
endif()
