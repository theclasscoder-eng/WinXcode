add_library(winx_debug STATIC
    src/dap.cpp
    src/debugger.cpp)
add_library(winx::debug ALIAS winx_debug)

target_include_directories(winx_debug PUBLIC include)
target_link_libraries(winx_debug PUBLIC winx::core nlohmann_json::nlohmann_json)
