#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "winx/provisioning_profile.hpp"

// .ipa files: a zip with the signed .app under Payload/.
namespace winx::engine {

// How an exported app is meant to be distributed.
enum class ExportMethod {
    Development,  // devices in a development profile; debuggable
    AdHoc,        // registered devices, installed from a link or file
    AppStore,     // uploaded to App Store Connect (TestFlight, review)
};

std::string_view to_string(ExportMethod method) noexcept;
// "development", "ad-hoc" (also "adhoc"), "app-store" (also "appstore").
std::optional<ExportMethod> parse_export_method(std::string_view text);
auth::ProfileKind profile_kind_for(ExportMethod method) noexcept;

// Zips `bundle` (an .app directory) as Payload/<name>.app/... into `output`,
// with executable bits set on Mach-O files so the device accepts them.
void write_ipa(const std::filesystem::path& bundle, const std::filesystem::path& output);

struct IpaInfo {
    std::string app_directory;  // "Hello.app"
    std::string bundle_id;
    std::string version;
    std::string build;
    std::string minimum_os;
    std::string executable;
    std::string profile_name;
    std::string profile_kind;  // development / ad-hoc / app-store / enterprise / none
    std::string team_id;
    std::size_t provisioned_devices = 0;
    bool get_task_allow = false;
    std::vector<std::string> extensions;  // bundle identifiers of the .appex bundles
    std::size_t file_count = 0;
    std::uint64_t size_bytes = 0;
    // Everything that would make a device or App Store Connect refuse it:
    // a missing profile or signature, files that no longer match the seal.
    std::vector<std::string> problems;
};

// Reads an .ipa without installing it, including re-verifying its signature.
// Throws when the file is not an .ipa at all.
IpaInfo inspect_ipa(const std::filesystem::path& ipa);

}  // namespace winx::engine
