#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "winx/project.hpp"

// Adding an app extension to a project: sources, Info.plist, an xtool.yml
// entry, and the library product and target in Package.swift.
namespace winx::build {

enum class ExtensionKind { Widget, NotificationService, Custom };

std::optional<ExtensionKind> parse_extension_kind(std::string_view text);
std::string_view to_string(ExtensionKind kind);
// The NSExtensionPointIdentifier a kind uses; empty for Custom.
std::string_view extension_point(ExtensionKind kind);

struct ExtensionRequest {
    std::filesystem::path project_dir;
    std::string name;
    ExtensionKind kind = ExtensionKind::Widget;
    // Required for Custom: the extension point, e.g. "com.apple.share-services".
    std::string point;
};

struct ExtensionResult {
    std::vector<std::filesystem::path> files;
    // False when Package.swift was not in the shape this knows how to edit.
    bool package_updated = false;
    // What the user still has to do by hand; empty when nothing.
    std::string manual_steps;
};

// Adds `library` and `target` entries for `name` to a Package.swift whose
// "products: [" and "targets: [" arrays are written one per line, as `winx
// new` writes them. Returns nullopt when it cannot do that safely, including
// when the name is already there.
std::optional<std::string> add_target_to_manifest(const std::string& manifest,
                                                  const std::string& name);

// Throws ProjectError for a bad name, a name already in use, or a project that
// has no xtool.yml.
ExtensionResult add_extension(const ExtensionRequest& request);

}  // namespace winx::build
