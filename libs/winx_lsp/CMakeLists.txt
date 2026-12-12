add_library(winx_lsp STATIC
    src/client.cpp
    src/session.cpp
    src/text.cpp)
add_library(winx::lsp ALIAS winx_lsp)

target_include_directories(winx_lsp PUBLIC include)
target_link_libraries(winx_lsp PUBLIC winx::core nlohmann_json::nlohmann_json)
