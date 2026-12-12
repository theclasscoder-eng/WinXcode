#pragma once

#include <cstdlib>
#include <filesystem>
#include <string>

#include <nlohmann/json.hpp>

#include "winx/files.hpp"
#include "winx/sdk.hpp"

// Stand-ins shared by the tests that drive the build driver through fake_swift.
namespace winx::test {

inline const std::filesystem::path kFakeSwift = WINX_FAKE_SWIFT_PATH;

// Sets an environment variable for the lifetime of the object.
class ScopedEnv {
public:
    ScopedEnv(const char* name, const std::string& value) : name_(name) {
        _putenv_s(name, value.c_str());
    }
    ~ScopedEnv() { _putenv_s(name_.c_str(), ""); }
    ScopedEnv(const ScopedEnv&) = delete;
    ScopedEnv& operator=(const ScopedEnv&) = delete;

private:
    std::string name_;
};


inline nlohmann::json package_dump(const std::string& name = "Hello") {
    using nlohmann::json;
    return {{"name", name},
            {"platforms", nlohmann::json::array({{{"platformName", "ios"}, {"version", "17.0"}},
                                       {{"platformName", "macos"}, {"version", "14.0"}}})},
            {"products",
             nlohmann::json::array({{{"name", name}, {"type", {{"library", nlohmann::json::array({"automatic"})}}}},
                          {{"name", "tool"}, {"type", {{"executable", nullptr}}}}})}};
}

// A directory that find_installed_sdk accepts, without any real SDK content.
inline void write_stub_sdk(const std::filesystem::path& sdk_dir) {
    const std::filesystem::path bundle = sdk_dir / build::kSdkBundleName;
    std::filesystem::create_directories(bundle / "Developer" / "Platforms" / "iPhoneOS.platform" / "Developer" /
                           "SDKs" / "iPhoneOS18.2.sdk");
    write_text_file(bundle / "swift-sdk.json", build::make_swift_sdk_json("iPhoneOS18.2.sdk").dump());
}


}  // namespace winx::test
