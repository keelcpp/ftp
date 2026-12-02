cmake_minimum_required(VERSION 3.21)
project(keel_ftp VERSION 1.0.0 LANGUAGES CXX)

option(KEEL_FTP_NO_EXCEPTIONS_RTTI "Compile keel_ftp without C++ exceptions and RTTI" OFF)
option(KEEL_FTP_WARNINGS_AS_ERRORS "Treat compiler warnings as errors in keel_ftp" ${PROJECT_IS_TOP_LEVEL})
option(KEEL_FTP_BUILD_TESTS "Build keel_ftp unit tests and header purity checks" ${PROJECT_IS_TOP_LEVEL})

if(NOT TARGET keel::keel)
    find_package(keel 1.5.0 QUIET CONFIG)
endif()
if(NOT TARGET keel::keel)
    include(FetchContent)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../keel/CMakeLists.txt" AND NOT DEFINED FETCHCONTENT_SOURCE_DIR_KEEL)
        set(FETCHCONTENT_SOURCE_DIR_KEEL "${CMAKE_CURRENT_SOURCE_DIR}/../keel" CACHE PATH "Local keel checkout")
    endif()
    if(KEEL_FTP_NO_EXCEPTIONS_RTTI)
        set(KEEL_NO_EXCEPTIONS_RTTI ON CACHE BOOL "" FORCE)
    endif()
    set(KEEL_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(KEEL_BUILD_BENCHMARKS OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(
        keel
        GIT_REPOSITORY https://github.com/keelcpp/keel.git
        GIT_TAG        4d7151744f7963edfaf5bb50a701efac344f769e
    )
    FetchContent_MakeAvailable(keel)
endif()

if(NOT TARGET keel::net)
    find_package(keel_net QUIET CONFIG)
    if(TARGET keel::keel_net AND NOT TARGET keel::net)
        add_library(keel::net ALIAS keel::keel_net)
    endif()
endif()
if(NOT TARGET keel::net)
    include(FetchContent)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../net/CMakeLists.txt" AND NOT DEFINED FETCHCONTENT_SOURCE_DIR_KEEL_NET)
        set(FETCHCONTENT_SOURCE_DIR_KEEL_NET "${CMAKE_CURRENT_SOURCE_DIR}/../net" CACHE PATH "Local keel_net checkout")
    endif()
    if(KEEL_FTP_NO_EXCEPTIONS_RTTI)
        set(KEEL_NET_NO_EXCEPTIONS_RTTI ON CACHE BOOL "" FORCE)
    endif()
    set(KEEL_NET_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(
        keel_net
        GIT_REPOSITORY https://github.com/keelcpp/net.git
        GIT_TAG        d4c55bd6a6e19d238ff5209e5e4f1efe66e40e75
    )
    FetchContent_MakeAvailable(keel_net)
endif()

set(KEEL_FTP_SOURCES
    src/protocol.cpp
    src/vfs.cpp
    src/client.cpp
    src/server.cpp
    src/server_session.cpp
)

add_library(keel_ftp STATIC ${KEEL_FTP_SOURCES})
add_library(keel::ftp ALIAS keel_ftp)

target_link_libraries(keel_ftp PUBLIC keel::keel keel::net)

target_compile_features(keel_ftp PUBLIC cxx_std_20)
set_target_properties(keel_ftp PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON
)

target_include_directories(keel_ftp PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

if(MSVC)
    if(KEEL_FTP_NO_EXCEPTIONS_RTTI)
        string(REGEX REPLACE "/EH[a-z]+" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
        string(REGEX REPLACE "/GR" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
        target_compile_options(keel_ftp PUBLIC /EHs-c- /GR-)
        target_compile_definitions(keel_ftp PUBLIC _HAS_EXCEPTIONS=0)
    endif()
else()
    if(KEEL_FTP_NO_EXCEPTIONS_RTTI)
        target_compile_options(keel_ftp PUBLIC -fno-exceptions -fno-rtti)
    endif()
endif()

if(KEEL_FTP_BUILD_TESTS)
    enable_testing()
endif()

keel_enforce_guidelines(keel_ftp
    SCOPE ALL
    BAN_STL ON
    BAN_RAW_INTS ALL
    BAN_RAW_FLOATS ALL
    BAN_ARITHMETIC_STATIC_CAST ALL
    ALLOW_STDEXCEPT OFF
    HEADERS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/include"
    SCAN_DIRS "${CMAKE_CURRENT_SOURCE_DIR}/src"
    STANDALONE_HEADERS ${KEEL_FTP_BUILD_TESTS}
    TEST_NAME test_guidelines_headers
    WARNINGS ON
    WARNINGS_AS_ERRORS ${KEEL_FTP_WARNINGS_AS_ERRORS}
)

include(CMakePackageConfigHelpers)
install(TARGETS keel_ftp EXPORT keel_ftpTargets
    ARCHIVE DESTINATION lib
    LIBRARY DESTINATION lib
    RUNTIME DESTINATION bin
)
install(DIRECTORY include/keel DESTINATION include)
install(EXPORT keel_ftpTargets
    FILE keel_ftpTargets.cmake
    NAMESPACE keel::
    DESTINATION lib/cmake/keel_ftp
)
configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/keel_ftpConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/keel_ftpConfig.cmake"
    INSTALL_DESTINATION lib/cmake/keel_ftp
)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/keel_ftpConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMinorVersion
)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/keel_ftpConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/keel_ftpConfigVersion.cmake"
    DESTINATION lib/cmake/keel_ftp
)

if(KEEL_FTP_BUILD_TESTS)
    add_executable(test_ftp tests/test_ftp.cpp)
    target_link_libraries(test_ftp PRIVATE keel::ftp)
    keel_enforce_guidelines(test_ftp
        SCOPE ALL
        BAN_STL ON
        BAN_RAW_INTS ALL
        BAN_RAW_FLOATS ALL
        BAN_ARITHMETIC_STATIC_CAST ALL
        ALLOW_STDEXCEPT OFF
        WARNINGS ON
        WARNINGS_AS_ERRORS ${KEEL_FTP_WARNINGS_AS_ERRORS}
    )
    add_test(NAME test_ftp COMMAND test_ftp)

    set(KEEL_FTP_DEP_INC_CLEAN "")
    foreach(_DEP_TGT keel::keel keel::net)
        get_target_property(_DEP_INCS ${_DEP_TGT} INTERFACE_INCLUDE_DIRECTORIES)
        foreach(IDIR IN LISTS _DEP_INCS)
            string(REGEX REPLACE "\\$<BUILD_INTERFACE:([^>]+)>" "\\1" IDIR_STRIPPED "${IDIR}")
            if(NOT IDIR_STRIPPED MATCHES "\\$<INSTALL_INTERFACE:" AND EXISTS "${IDIR_STRIPPED}")
                list(APPEND KEEL_FTP_DEP_INC_CLEAN "${IDIR_STRIPPED}")
            endif()
        endforeach()
    endforeach()
    list(REMOVE_DUPLICATES KEEL_FTP_DEP_INC_CLEAN)
    string(REPLACE ";" "|" KEEL_DEP_INC_JOINED "${KEEL_FTP_DEP_INC_CLEAN}")
    string(REPLACE ";" "|" KEEL_STD_INC_JOINED "${CMAKE_CXX_STANDARD_INCLUDE_DIRECTORIES}")

    add_test(
        NAME test_header_purity
        COMMAND ${CMAKE_COMMAND}
            "-DKEEL_INCLUDE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/include"
            "-DKEEL_DEP_INC_DIRS=${KEEL_DEP_INC_JOINED}"
            "-DCOMPILER_PATH=${CMAKE_CXX_COMPILER}"
            "-DCOMPILER_ID=${CMAKE_CXX_COMPILER_ID}"
            "-DSTD_INC_DIRS=${KEEL_STD_INC_JOINED}"
            "-DCMAKE_BINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/CheckHeaderPurity.cmake"
    )

    find_package(Python3 COMPONENTS Interpreter QUIET)
    if(Python3_Interpreter_FOUND)
        add_test(
            NAME test_verify_reference
            COMMAND ${Python3_EXECUTABLE}
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/verify_reference.py"
                "$<TARGET_FILE:test_ftp>"
        )
    endif()
endif()
