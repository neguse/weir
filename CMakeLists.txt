cmake_minimum_required(VERSION 3.20)
project(weir C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

option(WEIR_SANITIZE "Build everything with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(WEIR_FUZZ "Build the libFuzzer harness (clang only)" OFF)
option(WEIR_DOTNET "Run the C# loopback test against the shared library (needs dotnet)" OFF)
option(WEIR_WEBTRANSPORT "WebTransport, where the libraries it stands on are found" ON)

if(MSVC)
  set(WEIR_WARNINGS /W4 /WX)
  add_compile_definitions(_CRT_SECURE_NO_WARNINGS) # C99 has fopen and strcpy, and not what replaces them there
else()
  set(WEIR_WARNINGS -Wall -Wextra -Wconversion -Wsign-conversion -Wvla -Wshadow -Wstrict-prototypes -pedantic -Werror)
endif()
set(WEIR_PROTO_SOURCES proto/wire.c proto/crypto.c proto/conn.c proto/token.c proto/client.c proto/server.c)
set(WEIR_RT_SOURCES rt/rt.c rt/udp.c rt/tcp.c rt/ws.c rt/uring.c rt/rio.c rt/pump.c rt/pcap.c rt/pcapread.c rt/record.c rt/webtransport.c)
set(WEIR_SYNC_SOURCES sync/sync.c)

if(WEIR_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
  add_link_options(-fsanitize=address,undefined)
endif()
# The libraries are what is fuzzed: without coverage and sanitizers in them libFuzzer sees only the harness.
if(WEIR_FUZZ)
  add_compile_options(-fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all -O1 -g)
  add_link_options(-fsanitize=address,undefined)
endif()

# proto/ compiled once; the static and shared libraries share the objects.
add_library(weir_proto OBJECT ${WEIR_PROTO_SOURCES})
target_compile_options(weir_proto PRIVATE ${WEIR_WARNINGS})
if(NOT MSVC)
  target_compile_options(weir_proto PRIVATE -fvisibility=hidden)
endif()
target_compile_definitions(weir_proto PRIVATE WEIR_SHARED WEIR_BUILD)
set_target_properties(weir_proto PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(weir_proto PUBLIC ffi)

add_library(weir_static STATIC $<TARGET_OBJECTS:weir_proto>)
if(NOT MSVC) # which calls the shared library's import library weir.lib too
  set_target_properties(weir_static PROPERTIES OUTPUT_NAME weir)
endif()
target_include_directories(weir_static PUBLIC ffi)

# The runtime (sockets, clocks, randomness) is not freestanding: a separate static
# library for C users, and part of the shared library for bindings.
add_library(weir_rt STATIC ${WEIR_RT_SOURCES})
target_compile_options(weir_rt PRIVATE ${WEIR_WARNINGS})
target_include_directories(weir_rt PUBLIC rt ffi)
target_link_libraries(weir_rt PUBLIC weir_static)

# The replication helper above proto: freestanding like proto, optional like rt.
add_library(weir_sync STATIC ${WEIR_SYNC_SOURCES})
target_compile_options(weir_sync PRIVATE ${WEIR_WARNINGS})
target_include_directories(weir_sync PUBLIC sync ffi)

# Everything in one static library, for players that link statically (Unity IL2CPP on
# iOS and consoles: DllImport("__Internal")).
add_library(weir_full STATIC $<TARGET_OBJECTS:weir_proto> ${WEIR_RT_SOURCES} ${WEIR_SYNC_SOURCES})
target_compile_options(weir_full PRIVATE ${WEIR_WARNINGS})
target_include_directories(weir_full PUBLIC ffi rt sync)

add_library(weir SHARED $<TARGET_OBJECTS:weir_proto> ${WEIR_RT_SOURCES} ${WEIR_SYNC_SOURCES})
target_compile_options(weir PRIVATE ${WEIR_WARNINGS})
target_compile_definitions(weir PRIVATE WEIR_SHARED WEIR_BUILD)
target_include_directories(weir PUBLIC ffi rt sync)
if(NOT MSVC)
  target_compile_options(weir PRIVATE -fvisibility=hidden)
endif()
if(WIN32)
  target_link_libraries(weir_rt PUBLIC ws2_32 bcrypt)
  target_link_libraries(weir PRIVATE ws2_32 bcrypt)
endif()

# WebTransport stands on QUIC (ngtcp2), HTTP/3 (nghttp3) and a TLS library, all from outside. Whoever
# builds may say which: WEIR_WT_LIBS is what to link, targets or libraries whose headers the compiler
# finds, and WEIR_WT_TLS the file that puts the TLS among them behind rt/wt_tls.h. Unsaid, it is what
# pkg-config finds, with OpenSSL, which most systems have.
if(NOT WEIR_WT_TLS)
  set(WEIR_WT_TLS ${CMAKE_CURRENT_SOURCE_DIR}/rt/wt_tls_openssl.c)
endif()
if(WEIR_WEBTRANSPORT AND NOT WEIR_WT_LIBS AND NOT CMAKE_CROSSCOMPILING)
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    pkg_check_modules(WEIR_WT IMPORTED_TARGET libngtcp2 libngtcp2_crypto_ossl libnghttp3 libssl libcrypto)
  endif()
  if(WEIR_WT_FOUND)
    set(WEIR_WT_LIBS PkgConfig::WEIR_WT)
  endif()
endif()
if(WEIR_WEBTRANSPORT AND WEIR_WT_LIBS)
  message(STATUS "WebTransport: on, with ${WEIR_WT_LIBS} and ${WEIR_WT_TLS}")
  foreach(lib weir_rt weir_full weir)
    target_sources(${lib} PRIVATE ${WEIR_WT_TLS})
    target_compile_definitions(${lib} PRIVATE WEIR_HAVE_WEBTRANSPORT)
    target_include_directories(${lib} PRIVATE rt)
    target_link_libraries(${lib} PRIVATE ${WEIR_WT_LIBS})
  endforeach()
  # Linked statically, their names stay inside: an application with a TLS library of its own would get the
  # functions of this one.
  if(UNIX AND NOT APPLE)
    target_link_options(weir PRIVATE LINKER:--exclude-libs,ALL)
  endif()
else()
  message(STATUS "WebTransport: off (WEIR_WT_LIBS is not set, and pkg-config does not find all of libngtcp2, "
                 "libngtcp2_crypto_ossl, libnghttp3 and libssl)")
endif()

add_library(weir_sim STATIC sim/sim.c)
target_compile_options(weir_sim PRIVATE ${WEIR_WARNINGS})

enable_testing()

foreach(t test_wire test_crypto test_conn test_handshake test_loss test_rate)
  add_executable(${t} tests/${t}.c)
  target_compile_options(${t} PRIVATE ${WEIR_WARNINGS})
  target_link_libraries(${t} PRIVATE weir_static weir_sim)
  add_test(NAME ${t} COMMAND ${t})
endforeach()

add_executable(test_rt tests/test_rt.c)
target_compile_options(test_rt PRIVATE ${WEIR_WARNINGS})
target_link_libraries(test_rt PRIVATE weir_rt)
add_test(NAME test_rt COMMAND test_rt)

# A soak over real sockets for emulated links; not a test, see tests/soak.sh.
add_executable(soak_rt EXCLUDE_FROM_ALL tests/soak_rt.c)
target_compile_options(soak_rt PRIVATE ${WEIR_WARNINGS})
target_link_libraries(soak_rt PRIVATE weir_rt)

# A WebTransport echo server for the browser check; not a test, see tests/wt_browser.sh.
add_executable(wt_echo EXCLUDE_FROM_ALL tests/wt_echo.c)
target_compile_options(wt_echo PRIVATE ${WEIR_WARNINGS})
target_link_libraries(wt_echo PRIVATE weir_rt)

add_executable(test_sync tests/test_sync.c)
target_compile_options(test_sync PRIVATE ${WEIR_WARNINGS})
target_link_libraries(test_sync PRIVATE weir_sync)
add_test(NAME test_sync COMMAND test_sync)

if(NOT WIN32)
  # Same sources with freestanding flags, only to prove they need nothing from libc. Some distributions
  # turn on _FORTIFY_SOURCE in the compiler itself, which calls libc's checked memcpy.
  add_library(weir_freestanding OBJECT EXCLUDE_FROM_ALL ${WEIR_PROTO_SOURCES})
  target_compile_options(weir_freestanding PRIVATE ${WEIR_WARNINGS} -ffreestanding -fno-stack-protector
                         -fno-sanitize=all -U_FORTIFY_SOURCE)
  add_test(NAME freestanding
           COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_freestanding.sh $<TARGET_OBJECTS:weir_freestanding>
           COMMAND_EXPAND_LISTS)
  set_tests_properties(freestanding PROPERTIES FIXTURES_REQUIRED freestanding_objects)
  add_test(NAME build_freestanding
           COMMAND ${CMAKE_COMMAND} --build ${CMAKE_BINARY_DIR} --target weir_freestanding)
  set_tests_properties(build_freestanding PROPERTIES FIXTURES_SETUP freestanding_objects)
endif()

if(WEIR_DOTNET)
  add_test(NAME dotnet_loopback
           COMMAND dotnet run --project ${CMAKE_CURRENT_SOURCE_DIR}/dotnet/Weir.Tests/Weir.Tests.csproj)
  set_tests_properties(dotnet_loopback PROPERTIES ENVIRONMENT "WEIR_NATIVE_LIB=$<TARGET_FILE:weir>")
  # The same sources as a Unity player sees them (netstandard 2.1, C# 9, Unity defines).
  add_test(NAME dotnet_unity_compile
           COMMAND dotnet build -nologo -v q ${CMAKE_CURRENT_SOURCE_DIR}/dotnet/Weir.UnityCheck/Weir.UnityCheck.csproj)
endif()

if(WEIR_FUZZ)
  foreach(f fuzz_recv fuzz_server)
    add_executable(${f} tests/${f}.c)
    target_link_options(${f} PRIVATE -fsanitize=fuzzer)
    target_link_libraries(${f} PRIVATE weir_static)
  endforeach()
  foreach(f fuzz_ws fuzz_pcap)
    add_executable(${f} tests/${f}.c)
    target_link_options(${f} PRIVATE -fsanitize=fuzzer)
    target_link_libraries(${f} PRIVATE weir_rt)
  endforeach()
endif()
