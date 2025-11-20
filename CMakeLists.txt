cmake_minimum_required(VERSION 3.15)

project(AES_Lab2_Pure_CPP LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED True)

# Executable sources
add_executable(my_aes_tool
    src/main.cpp
    src/aes.cpp
    src/kat_tests.cpp
)

# Compiler flags and platform checks
if(MSVC)
    if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
        message(FATAL_ERROR "This project requires 64-bit build. Use -A x64")
    endif()
    set_property(TARGET my_aes_tool PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    target_compile_options(my_aes_tool PRIVATE /EHsc /W4)
    target_compile_definitions(my_aes_tool PRIVATE _WIN32_WINNT=0x0A00)
elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    target_compile_options(my_aes_tool PRIVATE -Wall)
    target_compile_definitions(my_aes_tool PRIVATE _WIN32_WINNT=0x0A00)
elseif(CMAKE_CXX_COMPILER_ID MATCHES "GNU")
    target_compile_options(my_aes_tool PRIVATE -Wall)
    target_compile_definitions(my_aes_tool PRIVATE _WIN32_WINNT=0x0A00)
endif()

add_custom_command(TARGET my_aes_tool POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E echo "Build my_aes_tool (Lab 2 - Pure C++) completed."
)