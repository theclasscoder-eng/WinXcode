#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

#include "build_support.hpp"
#include "support.hpp"
#include "winx/codesign.hpp"
#include "winx/extension.hpp"
#include "winx/files.hpp"
#include "winx/debug_session.hpp"
#include "winx/ipa.hpp"
#include "winx/pipeline.hpp"
#include "winx/plist.hpp"
#include "winx/project.hpp"
#include "winx/provisioning_profile.hpp"
#include "winx/text.hpp"
#include "winx/zip.hpp"

using namespace winx;
using Catch::Matchers::ContainsSubstring;
using test::ScopedEnv;
namespace fs = std::filesystem;

namespace {

crypto::Bytes bytes_of(std::string_view text) { return {text.begin(), text.end()}; }

std::string text_of(const std::vector<std::uint8_t>& data) { return {data.begin(), data.end()}; }

}  // namespace

TEST_CASE("zip files round-trip names, contents and permissions", "[zip]") {
    const test::TempDir dir("winx_zip");
    const fs::path archive = dir.path() / "a.zip";
    const crypto::Bytes random = crypto::random_bytes(300);
    const std::string compressible(5000, 'x');
    {
        build::ZipWriter zip(archive);
        zip.add_directory("Payload");
        zip.add_directory("Payload/App.app/");
        zip.add_file("Payload/App.app/App", bytes_of("binary"), 0755);
        zip.add_file("Payload/App.app/text.txt", bytes_of(compressible));
        zip.add_file("Payload/App.app/random.bin", random);
        zip.add_file("Payload/App.app/empty", {});
        zip.add_symlink("Payload/App.app/link", "text.txt");
        zip.finish();
    }

    build::ZipReader reader(archive);
    REQUIRE(reader.entries().size() == 7);
    const auto* app = reader.find("Payload/App.app/App");
    REQUIRE(app);
    CHECK((app->unix_mode & 0777) == 0755);
    CHECK_FALSE(app->is_directory());
    const auto* text = reader.find("Payload/App.app/text.txt");
    REQUIRE(text);
    CHECK((text->unix_mode & 0777) == 0644);
    CHECK(text->method == 8);  // it compressed
    CHECK(text->compressed_size < text->size);
    CHECK(text_of(reader.read(*text)) == compressible);
    CHECK(reader.find("Payload/App.app/random.bin")->method == 0);  // it did not
    CHECK(reader.read(*reader.find("Payload/App.app/random.bin")) == random);
    CHECK(reader.read(*reader.find("Payload/App.app/empty")).empty());
    CHECK(reader.find("Payload/")->is_directory());
    CHECK(reader.find("Payload/App.app/")->is_directory());
    const auto* link = reader.find("Payload/App.app/link");
    REQUIRE(link);
    CHECK(link->is_symlink());
    CHECK(text_of(reader.read(*link)) == "text.txt");

    SECTION("extraction writes the files") {
        reader.extract_all(dir.path() / "out");
        CHECK(read_text_file(dir.path() / "out" / "Payload" / "App.app" / "text.txt").value() ==
              compressible);
        CHECK(fs::is_directory(dir.path() / "out" / "Payload" / "App.app"));
    }
    SECTION("the standard tools agree it is a zip") {
        // The signature bytes of the end record are where every reader looks.
        const auto raw = read_file(archive).value();
        REQUIRE(raw.size() > 22);
        CHECK(raw[0] == 'P');
        CHECK(raw[1] == 'K');
        CHECK(raw[raw.size() - 22] == 'P');
        CHECK(raw[raw.size() - 21] == 'K');
    }
}

TEST_CASE("zip names are UTF-8", "[zip]") {
    const test::TempDir dir("winx_zip_utf8");
    const fs::path archive = dir.path() / "u.zip";
    {
        build::ZipWriter zip(archive);
        zip.add_file("Payload/App.app/na\xC3\xAFve \xE2\x9C\x93.txt", bytes_of("unicode"));
        zip.finish();
    }
    build::ZipReader reader(archive);
    const auto* entry = reader.find("Payload/App.app/na\xC3\xAFve \xE2\x9C\x93.txt");
    REQUIRE(entry);
    CHECK(text_of(reader.read(*entry)) == "unicode");
}

TEST_CASE("a zip that was never finished leaves nothing behind", "[zip]") {
    const test::TempDir dir("winx_zip_partial");
    const fs::path archive = dir.path() / "partial.zip";
    {
        build::ZipWriter zip(archive);
        zip.add_file("a.txt", bytes_of("hello"));
    }
    CHECK_FALSE(fs::exists(archive));
}

TEST_CASE("zip names that escape the extraction folder are refused", "[zip]") {
    CHECK(build::is_safe_zip_name("Payload/App.app/Info.plist"));
    CHECK(build::is_safe_zip_name("a/b..c/d"));
    CHECK_FALSE(build::is_safe_zip_name("../evil"));
    CHECK_FALSE(build::is_safe_zip_name("a/../../evil"));
    CHECK_FALSE(build::is_safe_zip_name("/etc/passwd"));
    CHECK_FALSE(build::is_safe_zip_name("C:/Windows/x"));
    CHECK_FALSE(build::is_safe_zip_name("a\\b"));
    CHECK_FALSE(build::is_safe_zip_name(""));

    const test::TempDir dir("winx_zip_slip");
    const fs::path archive = dir.path() / "evil.zip";
    {
        build::ZipWriter zip(archive);
        zip.add_file("xx/evil.txt", bytes_of("owned"));
        zip.add_file("fine.txt", bytes_of("fine"));
        zip.finish();
    }
    // Rewrite the name, in the local header and the directory, to "../evil.txt".
    auto raw = read_file(archive).value();
    const std::string original = "xx/evil.txt";
    int patched = 0;
    for (std::size_t i = 0; i + original.size() <= raw.size(); ++i) {
        if (std::equal(original.begin(), original.end(), raw.begin() + static_cast<std::ptrdiff_t>(i))) {
            raw[i] = '.';
            raw[i + 1] = '.';
            ++patched;
        }
    }
    REQUIRE(patched == 2);
    write_file(archive, raw);

    build::ZipReader reader(archive);
    const fs::path out = dir.path() / "out" / "inner";
    CHECK_THROWS_WITH(reader.extract_all(out), ContainsSubstring("outside the folder"));
    CHECK_FALSE(fs::exists(dir.path() / "out" / "evil.txt"));
    CHECK_FALSE(fs::exists(out / "fine.txt"));  // nothing is written once one name is bad
}

TEST_CASE("damaged zips are reported, not trusted", "[zip]") {
    const test::TempDir dir("winx_zip_bad");
    CHECK_THROWS_AS(build::ZipReader(dir.path() / "missing.zip"), build::ZipError);
    write_file(dir.path() / "junk.zip", crypto::random_bytes(100));
    CHECK_THROWS_AS(build::ZipReader(dir.path() / "junk.zip"), build::ZipError);
    write_file(dir.path() / "tiny.zip", bytes_of("PK"));
    CHECK_THROWS_AS(build::ZipReader(dir.path() / "tiny.zip"), build::ZipError);

    const fs::path archive = dir.path() / "a.zip";
    const crypto::Bytes payload = crypto::random_bytes(64);
    {
        build::ZipWriter zip(archive);
        zip.add_file("data.bin", payload);
        zip.finish();
    }
    // Flip a byte of the stored data: the checksum catches it.
    auto raw = read_file(archive).value();
    const auto at = std::search(raw.begin(), raw.end(), payload.begin(), payload.end());
    REQUIRE(at != raw.end());
    *at ^= 0x55;
    write_file(archive, raw);
    build::ZipReader reader(archive);
    CHECK_THROWS_WITH(reader.read(*reader.find("data.bin")), ContainsSubstring("checksum"));

    // Truncating it loses the directory.
    raw.resize(raw.size() - 30);
    write_file(dir.path() / "cut.zip", raw);
    CHECK_THROWS_AS(build::ZipReader(dir.path() / "cut.zip"), build::ZipError);
}

TEST_CASE("export methods are parsed and mapped", "[ipa]") {
    CHECK(engine::parse_export_method("ad-hoc") == engine::ExportMethod::AdHoc);
    CHECK(engine::parse_export_method("AdHoc") == engine::ExportMethod::AdHoc);
    CHECK(engine::parse_export_method("app-store") == engine::ExportMethod::AppStore);
    CHECK(engine::parse_export_method("development") == engine::ExportMethod::Development);
    CHECK_FALSE(engine::parse_export_method("enterprise").has_value());
    CHECK(engine::to_string(engine::ExportMethod::AppStore) == "app-store");
    CHECK(engine::profile_kind_for(engine::ExportMethod::AdHoc) == auth::ProfileKind::AdHoc);
}

TEST_CASE("an app bundle is zipped under Payload with executable bits", "[ipa]") {
    const test::TempDir dir("winx_ipa_write");
    const fs::path bundle = dir.path() / "Hello.app";
    write_file(bundle / "Hello", test::simple_macho());
    write_text_file(bundle / "Info.plist", plist::to_xml(plist::Dict{{"CFBundleIdentifier", "x"}}));
    write_text_file(bundle / "Assets" / "a.txt", "asset");
    write_file(bundle / "Frameworks" / "Lib.framework" / "Lib", test::simple_macho());

    const fs::path ipa = dir.path() / "out" / "Hello.ipa";
    engine::write_ipa(bundle, ipa);

    build::ZipReader reader(ipa);
    REQUIRE_FALSE(reader.entries().empty());
    CHECK(reader.entries().front().name == "Payload/");
    CHECK(reader.entries()[1].name == "Payload/Hello.app/");
    CHECK((reader.find("Payload/Hello.app/Hello")->unix_mode & 0777) == 0755);
    CHECK((reader.find("Payload/Hello.app/Frameworks/Lib.framework/Lib")->unix_mode & 0777) == 0755);
    CHECK((reader.find("Payload/Hello.app/Info.plist")->unix_mode & 0777) == 0644);
    CHECK((reader.find("Payload/Hello.app/Assets/a.txt")->unix_mode & 0777) == 0644);
    CHECK(reader.find("Payload/Hello.app/Assets/")->is_directory());

    CHECK_THROWS_AS(engine::write_ipa(dir.path(), dir.path() / "x.ipa"), build::ZipError);
    fs::create_directories(dir.path() / "NotApp");
    write_text_file(dir.path() / "NotApp" / "Info.plist", "x");
    CHECK_THROWS_WITH(engine::write_ipa(dir.path() / "NotApp", dir.path() / "x.ipa"),
                      ContainsSubstring(".app"));

    SECTION("an unsigned app is inspected and its problems listed") {
        write_text_file(bundle / "Info.plist",
                        plist::to_xml(plist::Dict{{"CFBundleIdentifier", "com.example.Hello"},
                                                  {"CFBundleExecutable", "Hello"},
                                                  {"CFBundleShortVersionString", "1.2"},
                                                  {"CFBundleVersion", "7"},
                                                  {"MinimumOSVersion", "16.0"}}));
        engine::write_ipa(bundle, ipa);
        const engine::IpaInfo info = engine::inspect_ipa(ipa);
        CHECK(info.bundle_id == "com.example.Hello");
        CHECK(info.version == "1.2");
        CHECK(info.build == "7");
        CHECK(info.minimum_os == "16.0");
        CHECK(info.app_directory == "Hello.app");
        CHECK(info.profile_kind == "none");
        CHECK_FALSE(info.problems.empty());
        CHECK_THAT(info.problems.front(), ContainsSubstring("embedded.mobileprovision"));
    }
    SECTION("a zip without an app is not an .ipa") {
        const fs::path other = dir.path() / "other.zip";
        {
            build::ZipWriter zip(other);
            zip.add_file("readme.txt", bytes_of("hi"));
            zip.finish();
        }
        CHECK_THROWS_WITH(engine::inspect_ipa(other), ContainsSubstring("Payload"));
    }
}

namespace {

struct ExportFixture {
    test::TempDir dir{"winx_ipa_export"};
    fs::path project;
    engine::PipelineOptions options;
    std::vector<std::string> provisioned;
    std::vector<engine::ExportMethod> methods;
    bool device_requested = false;
    bool device_given = false;
    std::optional<ScopedEnv> dump;
    std::optional<ScopedEnv> binary;

    ExportFixture() : project(dir.path() / "Hello") {
        build::create_project(project, "Hello");
        build::ExtensionRequest request;
        request.project_dir = project;
        request.name = "HelloWidget";
        build::add_extension(request);
        test::write_stub_sdk(dir.path() / "sdk");

        nlohmann::json package = test::package_dump();
        package["products"].push_back(
            {{"name", "HelloWidget"}, {"type", {{"library", nlohmann::json::array({"automatic"})}}}});
        write_text_file(dir.path() / "dump.json", package.dump());
        write_file(dir.path() / "product.bin", test::simple_macho());
        dump.emplace("WINX_FAKE_SWIFT_DUMP", to_utf8((dir.path() / "dump.json").wstring()));
        binary.emplace("WINX_FAKE_SWIFT_PRODUCT", to_utf8((dir.path() / "product.bin").wstring()));

        options.project_dir = project;
        options.swift = test::kFakeSwift;
        options.sdk_dir = dir.path() / "sdk";
        options.release = true;
        options.resolve_device = [this](const std::string&) {
            device_requested = true;
            return engine::TargetDevice{"UDID-1", "Phone"};
        };
        options.install_bundle = [](const fs::path&, const engine::TargetDevice&,
                                    const std::function<void(const std::string&, int)>&) {
            FAIL("an export must not install anything");
        };
        options.provision_export = [this](const std::string& bundle_id, engine::ExportMethod method,
                                          const std::optional<engine::TargetDevice>& device,
                                          const std::function<void(const std::string&)>&) {
            provisioned.push_back(bundle_id);
            methods.push_back(method);
            if (device) device_given = true;
            return material_for(bundle_id, method);
        };
    }

    // What Apple would return for each kind of profile.
    static engine::SigningMaterial material_for(const std::string& bundle_id,
                                                engine::ExportMethod method) {
        plist::Dict entitlements{{"application-identifier", "TEAM123456." + bundle_id},
                                 {"com.apple.developer.team-identifier", "TEAM123456"},
                                 {"get-task-allow", method == engine::ExportMethod::Development}};
        plist::Dict payload{{"Name", "Test " + bundle_id},
                            {"TeamIdentifier", plist::Array{"TEAM123456"}},
                            {"ExpirationDate", plist::Date{1.2e9}},
                            {"DeveloperCertificates", plist::Array{}},
                            {"Entitlements", entitlements}};
        if (method != engine::ExportMethod::AppStore) {
            payload.set("ProvisionedDevices", plist::Array{"UDID-1", "UDID-2"});
        }
        const auto raw = test::wrap_in_cms(crypto::as_bytes(plist::to_xml(payload)));
        const auth::ProvisioningProfile profile = auth::ProvisioningProfile::parse(raw);

        engine::SigningMaterial material;  // no certificate: an ad hoc signature
        material.provisioning_profile = raw;
        material.entitlements = auth::make_entitlements(profile, bundle_id);
        return material;
    }
};

}  // namespace

TEST_CASE("an ad-hoc export is built, signed, zipped and checked without a phone", "[ipa][pipeline]") {
    ExportFixture fixture;
    fixture.options.export_ipa = engine::ExportOptions{engine::ExportMethod::AdHoc, {}};
    // The user's own entitlements must not make a distribution build debuggable.
    write_text_file(fixture.project / "App.entitlements",
                    plist::to_xml(plist::Dict{{"get-task-allow", true},
                                              {"com.apple.developer.extra", true}}));
    auto config = build::ProjectConfig::load(fixture.project);
    config.entitlements_path = "App.entitlements";
    config.save(fixture.project);

    std::vector<std::string> stages;
    const engine::PipelineResult result = engine::run_pipeline(
        fixture.options, [&](const engine::Event& event) {
            if (event.kind == engine::Event::Kind::Stage) stages.push_back(event.text);
        });
    INFO(result.error);
    REQUIRE(result.success);
    CHECK_FALSE(fixture.device_requested);
    CHECK_FALSE(fixture.device_given);
    CHECK(fixture.provisioned ==
          std::vector<std::string>{"com.example.Hello", "com.example.Hello.HelloWidget"});
    CHECK(fixture.methods[0] == engine::ExportMethod::AdHoc);
    CHECK(stages.back() == "Exporting");

    CHECK(result.ipa == fixture.project / ".build" / "winx" / "export" / "Hello.ipa");
    REQUIRE(fs::exists(result.ipa));
    const engine::IpaInfo info = engine::inspect_ipa(result.ipa);
    CHECK(info.problems.empty());
    CHECK(info.bundle_id == "com.example.Hello");
    CHECK(info.profile_kind == "ad-hoc");
    CHECK(info.team_id == "TEAM123456");
    CHECK(info.provisioned_devices == 2);
    CHECK_FALSE(info.get_task_allow);
    REQUIRE(info.extensions.size() == 1);
    CHECK(info.extensions[0] == "com.example.Hello.HelloWidget");

    // The extension's own profile is inside it.
    build::ZipReader reader(result.ipa);
    const auto* appex_profile =
        reader.find("Payload/Hello.app/PlugIns/HelloWidget.appex/embedded.mobileprovision");
    REQUIRE(appex_profile);
    CHECK(auth::ProvisioningProfile::parse(reader.read(*appex_profile)).name ==
          "Test com.example.Hello.HelloWidget");
}

TEST_CASE("an App Store export has no devices and picks its own output path", "[ipa][pipeline]") {
    ExportFixture fixture;
    fixture.options.export_ipa =
        engine::ExportOptions{engine::ExportMethod::AppStore, fixture.dir.path() / "dist" / "Store.ipa"};
    const engine::PipelineResult result = engine::run_pipeline(fixture.options, {});
    INFO(result.error);
    REQUIRE(result.success);
    CHECK(result.ipa == fixture.dir.path() / "dist" / "Store.ipa");
    const engine::IpaInfo info = engine::inspect_ipa(result.ipa);
    CHECK(info.profile_kind == "app-store");
    CHECK(info.provisioned_devices == 0);
    CHECK_FALSE(fixture.device_requested);
}

TEST_CASE("a development export still targets the attached phone", "[ipa][pipeline]") {
    ExportFixture fixture;
    fixture.options.export_ipa = engine::ExportOptions{engine::ExportMethod::Development, {}};
    const engine::PipelineResult result = engine::run_pipeline(fixture.options, {});
    INFO(result.error);
    REQUIRE(result.success);
    CHECK(fixture.device_requested);
    CHECK(fixture.device_given);
    const engine::IpaInfo info = engine::inspect_ipa(result.ipa);
    CHECK(info.profile_kind == "development");
    CHECK(info.get_task_allow);
}

TEST_CASE("an export refuses a profile of the wrong kind", "[ipa][pipeline]") {
    ExportFixture fixture;
    fixture.options.export_ipa = engine::ExportOptions{engine::ExportMethod::AppStore, {}};
    // A provisioner that hands back development profiles whatever was asked.
    fixture.options.provision_export = [](const std::string& bundle_id, engine::ExportMethod,
                                          const std::optional<engine::TargetDevice>&,
                                          const std::function<void(const std::string&)>&) {
        return ExportFixture::material_for(bundle_id, engine::ExportMethod::Development);
    };
    const engine::PipelineResult result = engine::run_pipeline(fixture.options, {});
    CHECK_FALSE(result.success);
    CHECK_THAT(result.error, ContainsSubstring("development profile"));
}

TEST_CASE("only development-signed builds can be debugged", "[ipa][pipeline][debug]") {
    ExportFixture fixture;
    SECTION("a development build") {
        fixture.options.export_ipa = engine::ExportOptions{engine::ExportMethod::Development, {}};
        const engine::PipelineResult result = engine::run_pipeline(fixture.options, {});
        INFO(result.error);
        REQUIRE(result.success);
        REQUIRE(fs::is_directory(result.bundle));
        CHECK(engine::debuggable_problem(result.bundle).empty());
    }
    SECTION("an ad-hoc build") {
        fixture.options.export_ipa = engine::ExportOptions{engine::ExportMethod::AdHoc, {}};
        const engine::PipelineResult result = engine::run_pipeline(fixture.options, {});
        INFO(result.error);
        REQUIRE(result.success);
        CHECK_THAT(engine::debuggable_problem(result.bundle),
                   Catch::Matchers::ContainsSubstring("get-task-allow"));
    }
    SECTION("no app at all") {
        CHECK_THAT(engine::debuggable_problem(fixture.dir.path() / "nowhere"),
                   Catch::Matchers::ContainsSubstring("Info.plist"));
    }
}

TEST_CASE("the lldb commands attach through the relay", "[debug]") {
    debug::AttachPlan plan;
    plan.port = 51234;
    plan.program = L"C:\\proj\\.build\\winx\\Hello.app\\Hello";
    plan.init_commands = {"settings set target.max-string-summary-length 200"};
    const auto commands = engine::lldb_attach_commands(plan);
    REQUIRE(commands.size() == 4);
    CHECK(commands[0] == "platform select remote-ios");
    CHECK(commands[1] == "settings set target.max-string-summary-length 200");
    CHECK(commands[2] == "target create \"C:/proj/.build/winx/Hello.app/Hello\"");
    CHECK(commands[3] == "gdb-remote 127.0.0.1:51234");
}
