#include "winx/ipa.hpp"

#include <algorithm>
#include <format>
#include <fstream>
#include <random>

#include "winx/codesign.hpp"
#include "winx/files.hpp"
#include "winx/plist.hpp"
#include "winx/text.hpp"
#include "winx/zip.hpp"

namespace winx::engine {
namespace {

namespace fs = std::filesystem;

bool is_mach_o(const std::vector<std::uint8_t>& data) {
    if (data.size() < 4) return false;
    const std::uint32_t magic = static_cast<std::uint32_t>(data[0]) << 24 |
                                static_cast<std::uint32_t>(data[1]) << 16 |
                                static_cast<std::uint32_t>(data[2]) << 8 | data[3];
    // Thin 32/64-bit in either byte order, and fat (universal) files.
    return magic == 0xFEEDFACE || magic == 0xFEEDFACF || magic == 0xCEFAEDFE ||
           magic == 0xCFFAEDFE || magic == 0xCAFEBABE || magic == 0xBEBAFECA;
}

std::string zip_path(const fs::path& relative) {
    std::string text = to_utf8(relative.generic_wstring());
    return text;
}

void add_tree(build::ZipWriter& zip, const fs::path& root, const fs::path& directory,
              const std::string& prefix) {
    std::vector<fs::directory_entry> children;
    for (const fs::directory_entry& entry : fs::directory_iterator(directory)) {
        children.push_back(entry);
    }
    std::sort(children.begin(), children.end(),
              [](const auto& a, const auto& b) { return a.path().filename() < b.path().filename(); });
    for (const fs::directory_entry& child : children) {
        const std::string name = prefix + zip_path(child.path().lexically_relative(root));
        if (child.is_symlink()) {
            zip.add_symlink(name, to_utf8(fs::read_symlink(child.path()).generic_wstring()));
        } else if (child.is_directory()) {
            zip.add_directory(name);
            add_tree(zip, root, child.path(), prefix);
        } else if (child.is_regular_file()) {
            const auto data = read_file(child.path());
            if (!data) throw build::ZipError("cannot read " + to_utf8(child.path().wstring()));
            zip.add_file(name, *data, is_mach_o(*data) ? 0755 : 0644);
        }
    }
}

// A scratch directory that goes away with the object.
class ScratchDirectory {
public:
    ScratchDirectory() {
        std::random_device random;
        path_ = fs::temp_directory_path() / to_wide(std::format("winx_ipa_{:08x}", random()));
        fs::create_directories(path_);
    }
    ~ScratchDirectory() {
        std::error_code ignored;
        fs::remove_all(path_, ignored);
    }
    ScratchDirectory(const ScratchDirectory&) = delete;
    ScratchDirectory& operator=(const ScratchDirectory&) = delete;
    const fs::path& path() const { return path_; }

private:
    fs::path path_;
};

}  // namespace

std::string_view to_string(ExportMethod method) noexcept {
    switch (method) {
        case ExportMethod::Development: return "development";
        case ExportMethod::AdHoc: return "ad-hoc";
        case ExportMethod::AppStore: return "app-store";
    }
    return "development";
}

std::optional<ExportMethod> parse_export_method(std::string_view text) {
    std::string lower(text);
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (lower == "development" || lower == "dev") return ExportMethod::Development;
    if (lower == "ad-hoc" || lower == "adhoc") return ExportMethod::AdHoc;
    if (lower == "app-store" || lower == "appstore") return ExportMethod::AppStore;
    return std::nullopt;
}

auth::ProfileKind profile_kind_for(ExportMethod method) noexcept {
    switch (method) {
        case ExportMethod::Development: return auth::ProfileKind::Development;
        case ExportMethod::AdHoc: return auth::ProfileKind::AdHoc;
        case ExportMethod::AppStore: return auth::ProfileKind::AppStore;
    }
    return auth::ProfileKind::Development;
}

void write_ipa(const fs::path& bundle, const fs::path& output) {
    if (!fs::is_directory(bundle) || !fs::is_regular_file(bundle / L"Info.plist")) {
        throw build::ZipError("not an app bundle: " + to_utf8(bundle.wstring()));
    }
    if (bundle.filename().extension() != L".app") {
        throw build::ZipError("an app bundle's folder name must end in .app");
    }
    if (!output.parent_path().empty()) fs::create_directories(output.parent_path());

    const std::string app = to_utf8(bundle.filename().wstring());
    build::ZipWriter zip(output);
    zip.add_directory("Payload");
    zip.add_directory("Payload/" + app);
    add_tree(zip, bundle, bundle, "Payload/" + app + "/");
    zip.finish();
}

IpaInfo inspect_ipa(const fs::path& ipa) {
    build::ZipReader zip(ipa);
    IpaInfo info;
    info.size_bytes = fs::file_size(ipa);

    // Exactly one Payload/<name>.app.
    std::string app;
    for (const auto& entry : zip.entries()) {
        if (!entry.name.starts_with("Payload/")) continue;
        const std::size_t slash = entry.name.find('/', 8);
        const std::string top = entry.name.substr(8, slash == std::string::npos ? slash : slash - 8);
        if (!top.ends_with(".app")) continue;
        if (app.empty()) app = top;
        else if (app != top) throw build::ZipError("the .ipa holds more than one app");
        if (!entry.is_directory()) ++info.file_count;
    }
    if (app.empty()) throw build::ZipError("not an .ipa: there is no Payload/<name>.app");
    info.app_directory = app;

    const ScratchDirectory scratch;
    zip.extract_all(scratch.path());
    const fs::path bundle = scratch.path() / L"Payload" / to_wide(app);
    if (!fs::is_regular_file(bundle / L"Info.plist")) {
        throw build::ZipError("the app inside the .ipa has no Info.plist");
    }

    const plist::Value plist = plist::load_file(bundle / L"Info.plist");
    info.bundle_id = plist.string_at("CFBundleIdentifier").value_or("");
    info.version = plist.string_at("CFBundleShortVersionString").value_or("");
    info.build = plist.string_at("CFBundleVersion").value_or("");
    info.minimum_os = plist.string_at("MinimumOSVersion").value_or("");
    info.executable = plist.string_at("CFBundleExecutable").value_or("");

    const fs::path plugins = bundle / L"PlugIns";
    if (fs::is_directory(plugins)) {
        std::vector<fs::path> appexes;
        for (const auto& child : fs::directory_iterator(plugins)) {
            if (child.path().extension() == L".appex") appexes.push_back(child.path());
        }
        std::sort(appexes.begin(), appexes.end());
        for (const fs::path& appex : appexes) {
            try {
                info.extensions.push_back(plist::load_file(appex / L"Info.plist")
                                              .string_at("CFBundleIdentifier")
                                              .value_or(to_utf8(appex.filename().wstring())));
            } catch (const std::exception&) {
                info.problems.push_back("extension " + to_utf8(appex.filename().wstring()) +
                                        " has no readable Info.plist");
            }
        }
    }

    info.profile_kind = "none";
    const fs::path profile_path = bundle / L"embedded.mobileprovision";
    if (const auto raw = read_file(profile_path)) {
        try {
            const auth::ProvisioningProfile profile = auth::ProvisioningProfile::parse(*raw);
            info.profile_name = profile.name;
            info.profile_kind = std::string(auth::to_string(profile.kind()));
            info.team_id = profile.team_id;
            info.provisioned_devices = profile.provisioned_devices.size();
            if (!profile.covers_bundle_id(info.bundle_id)) {
                info.problems.push_back("the provisioning profile does not cover " + info.bundle_id);
            }
            if (profile.expired(std::chrono::system_clock::now())) {
                info.problems.push_back("the provisioning profile has expired");
            }
        } catch (const std::exception& error) {
            info.problems.push_back(std::string("the provisioning profile cannot be read: ") +
                                    error.what());
        }
    } else {
        info.problems.push_back("there is no embedded.mobileprovision; the app is not signed for "
                                "devices");
    }

    // What the signature itself claims, which is what the device enforces.
    if (!info.executable.empty()) {
        if (const auto image = read_file(bundle / to_wide(info.executable))) {
            if (const auto signature = codesign::read_signature(*image)) {
                if (!signature->entitlements.empty()) {
                    try {
                        const plist::Value entitlements = plist::parse(signature->entitlements);
                        info.get_task_allow = entitlements.bool_at("get-task-allow").value_or(false);
                    } catch (const std::exception&) {
                    }
                }
            } else {
                info.problems.push_back("the main executable carries no code signature");
            }
        } else {
            info.problems.push_back("the executable " + info.executable + " is missing");
        }
    }
    for (std::string& problem : codesign::verify_bundle(bundle)) {
        info.problems.push_back(std::move(problem));
    }
    return info;
}

}  // namespace winx::engine
