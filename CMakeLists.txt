cmake_minimum_required(VERSION 3.22)
project(WinSidShift VERSION 0.5.10 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT WIN32)
    message(FATAL_ERROR "WinSidShift is a Windows-only native Win32 utility.")
endif()

# Hardened MSVC compile and link options
add_library(winsidshift_options INTERFACE)
target_compile_definitions(winsidshift_options INTERFACE
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    WINVER=0x0A00
    _WIN32_WINNT=0x0A00
)

if(MSVC)
    target_compile_options(winsidshift_options INTERFACE
        /W4
        /WX
        /permissive-
        /Zc:__cplusplus
        /utf-8
        /GS
        /guard:cf
        /sdl
        /EHsc
    )
    target_link_options(winsidshift_options INTERFACE
        /DYNAMICBASE
        /NXCOMPAT
        /HIGHENTROPYVA
        /GUARD:CF
    )
    # Static CRT (/MT / /MTd) so the binary has zero external VC++ runtime DLL dependencies
    # (essential for WinPE/WinRE and LocalSystem service execution).
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

# Core static library (SOLID-decoupled, testable without running live service)
add_library(winsidshift_core STATIC
    src/core/Logger.cpp
    src/core/Sid.cpp
    src/cli/CliParser.cpp
    src/preflight/PreFlightChecks.cpp
    src/engine/MachineSidProvider.cpp
    src/engine/StateStore.cpp
    src/engine/SecurityDescriptorRewriter.cpp
    src/engine/RegistrySidMutator.cpp
    src/engine/NtfsAclMutator.cpp
    src/engine/ComputerNameMutator.cpp
    src/engine/IdentifiersMutator.cpp
    src/engine/PostLogonAppsMutator.cpp
    src/engine/Orchestrator.cpp
    src/service/LogonBanner.cpp
    src/service/TempServiceHost.cpp
)

target_include_directories(winsidshift_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(winsidshift_core PUBLIC
    winsidshift_options
    advapi32
    bcrypt
    iphlpapi
    netapi32
    ole32
    oleaut32
    rpcrt4
    shlwapi
    taskschd
    wbemuuid
    wtsapi32
)

# Main CLI + Service executable
add_executable(sidshift64
    src/main.cpp
)

target_link_libraries(sidshift64 PRIVATE winsidshift_core)

# Request Administrator elevation via embedded manifest
if(MSVC)
    set_target_properties(sidshift64 PROPERTIES
        LINK_FLAGS "/MANIFESTUAC:\"level='requireAdministrator' uiAccess='false'\""
    )
endif()

# Unit & safe integration tests
enable_testing()
add_executable(sidshift_tests
    tests/test_main.cpp
)
target_link_libraries(sidshift_tests PRIVATE winsidshift_core)
add_test(NAME WinSidShiftTests COMMAND sidshift_tests)
