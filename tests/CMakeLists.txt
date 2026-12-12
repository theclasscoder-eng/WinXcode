# Stands in for swift.exe in the build-driver tests.
add_executable(fake_swift fake_swift.cpp)
# Stands in for tools driven over stdin/stdout (language servers, debug adapters).
add_executable(fake_server fake_server.cpp)
target_link_libraries(fake_server PRIVATE nlohmann_json::nlohmann_json)

add_executable(winx_tests
    apple_id_tests.cpp
    auth_tests.cpp
    build_tests.cpp
    codesign_tests.cpp
    core_tests.cpp
    debug_tests.cpp
    device_tests.cpp
    extension_tests.cpp
    ipa_tests.cpp
    fake_device.cpp
    ide_tests.cpp
    infra_tests.cpp
    intelligence_tests.cpp
    lsp_tests.cpp
    debugger_tests.cpp
    pair_record_tests.cpp
    plist_tests.cpp
    support.cpp
    tunnel_tests.cpp
    usbmux_tests.cpp)

target_link_libraries(winx_tests PRIVATE
    winx::engine
    winx::lsp
    winx::debug
    win_ide_core
    Catch2::Catch2WithMain
    nlohmann_json::nlohmann_json
    miniz liblzma
    crypt32 ncrypt)
target_include_directories(winx_tests SYSTEM PRIVATE "${xz_SOURCE_DIR}/src/liblzma/api")
target_compile_definitions(winx_tests PRIVATE
    LZMA_API_STATIC
    WINX_FAKE_SWIFT_PATH="$<TARGET_FILE:fake_swift>"
    WINX_FAKE_SERVER_PATH="$<TARGET_FILE:fake_server>")
add_dependencies(winx_tests fake_swift fake_server)

include(Catch)
catch_discover_tests(winx_tests)
