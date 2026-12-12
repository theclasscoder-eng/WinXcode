#pragma once

#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "winx/plist.hpp"
#include "winx/project.hpp"
#include "winx/swiftpm.hpp"

// Assembles an iOS .app bundle from build products.
namespace winx::build {

struct BundleRequest {
    std::filesystem::path project_dir;
    ProjectConfig config;
    std::string product;
    std::string deployment_target;  // e.g. "17.0"; taken from the package manifest
    std::string sdk_version;        // e.g. "18.2"
    std::filesystem::path executable;
    // Directory the build left its products in; resource bundles and dynamic
    // libraries found here are copied into the app.
    std::filesystem::path bin_dir;
    std::filesystem::path output_dir;
    // Built executables of the extensions listed in config.extensions.
    std::vector<ExtensionBinary> extensions;
};

struct ExtensionBundle {
    std::string product;
    std::filesystem::path bundle;  // .../Hello.app/PlugIns/<product>.appex
    std::string bundle_id;
    // The user's entitlements file for it, relative to the project; may be empty.
    std::string entitlements_path;
};

struct BundleResult {
    std::filesystem::path bundle;
    std::string bundle_id;
    std::vector<ExtensionBundle> extensions;
    std::vector<std::string> warnings;
};

// Info.plist contents: the keys iOS requires, overlaid with the user's own
// plist when the project has one.
plist::Value make_info_plist(const BundleRequest& request, const std::string& bundle_id,
                             const plist::Value* user_plist);

// Info.plist for an app extension: the keys iOS requires, its version taken
// from the app (a mismatch is rejected by the App Store), overlaid with the
// extension's own plist, which must declare NSExtension. Throws ProjectError
// when it does not.
plist::Value make_extension_info_plist(const BundleRequest& request,
                                       const ExtensionConfig& extension,
                                       const std::string& bundle_id, const plist::Value& app_info,
                                       const plist::Value& user_plist);

// Creates <output_dir>/<product>.app, replacing an existing one.
BundleResult assemble_bundle(const BundleRequest& request);

// ---- Images (Windows Imaging Component) -----------------------------------

// Writes `source` scaled to size x size pixels as a PNG.
void scale_png(const std::filesystem::path& source, const std::filesystem::path& destination,
               unsigned size);
// Writes 32-bit BGRA pixels as a PNG.
void write_png(const std::filesystem::path& destination, unsigned width, unsigned height,
               std::span<const std::uint8_t> bgra);
std::pair<unsigned, unsigned> image_size(const std::filesystem::path& path);

}  // namespace winx::build
