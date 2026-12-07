cmake_minimum_required(VERSION 3.16)
project(velnorith VERSION 0.8.44 LANGUAGES C CXX)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
find_package(OpenSSL REQUIRED COMPONENTS Crypto)
find_package(Threads REQUIRED)

# Local, pinned Argon2d reference source with one observe hook in finalize().
# No system libargon2, package installation or server process is changed.
add_library(velnorith SHARED
    third_party/argon2/src/argon2.c
    third_party/argon2/src/encoding.c
    third_party/argon2/src/ref.c
    third_party/argon2/src/blake2/blake2b.c
    src/argon2_core_observed.c
    src/vm_previous_d_audit.c
    src/velnorith_v0835.c
    src/velnorith_v0836.c)
target_compile_definitions(velnorith PRIVATE ARGON2_NO_THREADS)
target_include_directories(velnorith PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/argon2/include
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/argon2/src)
target_include_directories(velnorith PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(velnorith PRIVATE OpenSSL::Crypto)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(velnorith PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()
set_target_properties(velnorith PROPERTIES OUTPUT_NAME velnorith)

add_executable(velnorith-cli tools/velnorith_cli.cpp)
target_link_libraries(velnorith-cli PRIVATE velnorith)
add_executable(velnorith-tests tests/test_vectors.cpp)
target_link_libraries(velnorith-tests PRIVATE velnorith Threads::Threads)
enable_testing()
add_test(NAME velnorith-v0836-vectors COMMAND velnorith-tests)
add_executable(velnorith-target-tests tests/test_targets.cpp)
target_link_libraries(velnorith-target-tests PRIVATE velnorith)
add_test(NAME velnorith-target-edge-cases COMMAND velnorith-target-tests)
add_executable(velnorith-miner tools/velnorith_miner.cpp)
target_link_libraries(velnorith-miner PRIVATE velnorith Threads::Threads)
add_test(NAME velnorith-miner-smoke COMMAND velnorith-miner mine 8 207fffff 2 120)
