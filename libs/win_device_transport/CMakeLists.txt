add_library(win_device_transport STATIC
    src/core_device_tunnel.cpp
    src/device_services.cpp
    src/debug_services.cpp
    src/gdb_remote.cpp
    src/lockdown.cpp
    src/pair_record.cpp
    src/remote_xpc.cpp
    src/tls.cpp
    src/usbmux.cpp
    src/userspace_tcp.cpp
    src/xpc.cpp)
add_library(winx::device_transport ALIAS win_device_transport)

target_include_directories(win_device_transport PUBLIC include)
target_link_libraries(win_device_transport
    PUBLIC winx::core
    PRIVATE nlohmann_json::nlohmann_json shell32 ole32 secur32 crypt32 ncrypt)
