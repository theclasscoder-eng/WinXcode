#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include <filesystem>
#include <map>
#include <string>
#include <vector>

#include "build_support.hpp"
#include "support.hpp"
#include "winx/bundler.hpp"
#include "winx/codesign.hpp"
#include "winx/extension.hpp"
#include "winx/files.hpp"
#include "winx/pipeline.hpp"
#include "winx/plist.hpp"
#include "winx/project.hpp"
#include "winx/swiftpm.hpp"
#include "winx/text.hpp"

using namespace winx;
using Catch::Matchers::ContainsSubstring;
using test::ScopedEnv;
namespace fs = std::filesystem;

namespace {

build::ExtensionConfig extension_named(const std::string& product, const std::string& bundle_id = {}) {
    build::ExtensionConfig extension;
    extension.product = product;
    extension.bundle_id = bundle_id;
    extension.info_path = "Extensions/" + product + "/Info.plist";
    return extension;
}

build::PackageInfo package_with(std::vector<std::string> products) {
    build::PackageInfo package;
    package.name = "Hello";
    package.library_products = std::move(products);
    return package;
}

// A project with an app ("Hello") and a widget extension, ready for the fake toolchain.
struct ExtensionProject {
    fs::path project;
    explicit ExtensionProject(const fs::path& root) : project(root / "Hello") {
        build::create_project(project, "Hello");
        build::ExtensionRequest request;
        request.project_dir = project;
        request.name = "HelloWidget";
        build::add_extension(request);
    }
};

nlohmann::json two_product_dump() {
    nlohmann::json dump = test::package_dump();
    dump["products"].push_back({{"name", "HelloWidget"},
                                {"type", {{"library", nlohmann::json::array({"automatic"})}}}});
    return dump;
}

}  // namespace

TEST_CASE("an extension's identifier extends the app's", "[extension][project]") {
    CHECK(build::ProjectConfig::extension_bundle_id(extension_named("Widget"), "com.example.Hello") ==
          "com.example.Hello.Widget");
    CHECK(build::ProjectConfig::extension_bundle_id(extension_named("Widget", "com.example.Hello.w"),
                                                    "com.example.Hello") == "com.example.Hello.w");
}

TEST_CASE("extensions are checked against the package and the app", "[extension][project]") {
    build::ProjectConfig config;
    config.bundle_id = "com.example.Hello";
    config.extensions.push_back(extension_named("Widget"));
    const build::PackageInfo package = package_with({"Hello", "Widget"});

    CHECK_NOTHROW(build::validate_extensions(config, package, "Hello"));

    SECTION("a product the package does not have") {
        config.extensions[0].product = "Missing";
        CHECK_THROWS_WITH(build::validate_extensions(config, package, "Hello"),
                          ContainsSubstring("no library product by that name"));
    }
    SECTION("the app cannot be its own extension") {
        config.extensions[0].product = "Hello";
        CHECK_THROWS_WITH(build::validate_extensions(config, package, "Hello"),
                          ContainsSubstring("app's own product"));
    }
    SECTION("an identifier outside the app's namespace") {
        config.extensions[0].bundle_id = "com.other.Widget";
        CHECK_THROWS_WITH(build::validate_extensions(config, package, "Hello"),
                          ContainsSubstring("must start with the app's"));
        config.extensions[0].bundle_id = "com.example.Hello";  // the app's own identifier
        CHECK_THROWS_AS(build::validate_extensions(config, package, "Hello"), build::ProjectError);
    }
    SECTION("duplicates") {
        config.extensions.push_back(extension_named("Widget"));
        CHECK_THROWS_WITH(build::validate_extensions(config, package, "Hello"),
                          ContainsSubstring("listed twice"));
        config.extensions[1] = extension_named("Share", "com.example.Hello.Widget");
        const build::PackageInfo three = package_with({"Hello", "Widget", "Share"});
        CHECK_THROWS_WITH(build::validate_extensions(config, three, "Hello"),
                          ContainsSubstring("share the bundle identifier"));
    }
}

TEST_CASE("the app is the library product that is not an extension", "[extension][project]") {
    build::ProjectConfig config;
    const build::PackageInfo package = package_with({"Widget", "Hello"});
    // Without the extension declared, two products are ambiguous...
    CHECK_THROWS_AS(build::select_product(config, package), build::ProjectError);
    // ...with it, the other one is the app.
    config.extensions.push_back(extension_named("Widget"));
    CHECK(build::select_product(config, package) == "Hello");
    // An explicit product still wins.
    config.product = "Widget";
    CHECK(build::select_product(config, package) == "Widget");
    // And a package of nothing but extensions has no app.
    config.product.clear();
    CHECK_THROWS_WITH(build::select_product(config, package_with({"Widget"})),
                      ContainsSubstring("every library product"));
}

TEST_CASE("the wrapper package gives each extension an entry point of its own", "[extension][swiftpm]") {
    const build::PackageInfo package = package_with({"Hello", "Widget"});

    const std::string single = build::wrapper_manifest(package, "Hello", "../../..");
    CHECK(single == build::wrapper_manifest(package, "Hello", {}, "../../.."));
    CHECK(single.find("_NSExtensionMain") == std::string::npos);
    CHECK(single.find("Hello-App") != std::string::npos);

    const std::string both = build::wrapper_manifest(package, "Hello", {"Widget"}, "../../..");
    CHECK_THAT(both, ContainsSubstring("name: \"Hello-App\""));
    CHECK_THAT(both, ContainsSubstring("name: \"Widget-Extension\""));
    CHECK_THAT(both, ContainsSubstring("_NSExtensionMain"));
    CHECK_THAT(both, ContainsSubstring("@executable_path/../../Frameworks"));
    // Only the extension gets the extension entry point.
    CHECK(both.find("_NSExtensionMain") > both.find("Widget-Extension"));
}

TEST_CASE("an extension is scaffolded into a project", "[extension][scaffold]") {
    const test::TempDir dir("winx_extension_scaffold");
    const fs::path project = dir.path() / "Hello";
    build::create_project(project, "Hello");

    build::ExtensionRequest request;
    request.project_dir = project;
    request.name = "HelloWidget";

    SECTION("a widget") {
        const build::ExtensionResult result = build::add_extension(request);
        CHECK(result.package_updated);
        CHECK(result.manual_steps.empty());
        CHECK(result.files.size() == 2);

        const std::string source =
            read_text_file(project / "Sources" / "HelloWidget" / "HelloWidget.swift").value();
        CHECK_THAT(source, ContainsSubstring("import WidgetKit"));
        CHECK_THAT(source, ContainsSubstring("struct HelloWidgetBundle: WidgetBundle"));

        const plist::Value info = plist::load_file(project / "Extensions" / "HelloWidget" / "Info.plist");
        CHECK(info.find("NSExtension")->string_at("NSExtensionPointIdentifier") ==
              "com.apple.widgetkit-extension");

        const build::ProjectConfig config = build::ProjectConfig::load(project);
        REQUIRE(config.extensions.size() == 1);
        CHECK(config.extensions[0].product == "HelloWidget");
        CHECK(config.extensions[0].info_path == "Extensions/HelloWidget/Info.plist");

        // Package.swift gained the product and the target, still in the right arrays.
        const std::string manifest = read_text_file(project / "Package.swift").value();
        const auto products = manifest.find("products: [");
        const auto targets = manifest.find("targets: [\n");
        const auto library = manifest.find(".library(\n            name: \"HelloWidget\"");
        const auto target = manifest.find(".target(\n            name: \"HelloWidget\"");
        REQUIRE(library != std::string::npos);
        REQUIRE(target != std::string::npos);
        CHECK((library > products && library < targets));
        CHECK(target > targets);
        // The original app product is intact.
        CHECK_THAT(manifest, ContainsSubstring("targets: [\"Hello\"]"));
    }
    SECTION("a notification service names its principal class") {
        request.kind = build::ExtensionKind::NotificationService;
        request.name = "Rich";
        build::add_extension(request);
        const plist::Value info = plist::load_file(project / "Extensions" / "Rich" / "Info.plist");
        CHECK(info.find("NSExtension")->string_at("NSExtensionPrincipalClass") ==
              "Rich.NotificationService");
        CHECK_THAT(read_text_file(project / "Sources" / "Rich" / "Rich.swift").value(),
                   ContainsSubstring("UNNotificationServiceExtension"));
    }
    SECTION("a custom extension needs its extension point") {
        request.kind = build::ExtensionKind::Custom;
        CHECK_THROWS_WITH(build::add_extension(request), ContainsSubstring("--point"));
        request.point = "com.apple.share-services";
        build::add_extension(request);
        const plist::Value info = plist::load_file(project / "Extensions" / "HelloWidget" / "Info.plist");
        CHECK(info.find("NSExtension")->string_at("NSExtensionPointIdentifier") ==
              "com.apple.share-services");
    }
    SECTION("bad names and repeats are refused before anything is written") {
        request.name = "1bad";
        CHECK_THROWS_AS(build::add_extension(request), build::ProjectError);
        request.name = "HelloWidget";
        build::add_extension(request);
        CHECK_THROWS_WITH(build::add_extension(request), ContainsSubstring("already exists"));
        request.name = "Hello";  // the app's own sources
        CHECK_THROWS_WITH(build::add_extension(request), ContainsSubstring("already exists"));
        CHECK(build::ProjectConfig::load(project).extensions.size() == 1);
    }
    SECTION("a manifest in an unexpected shape is left alone and the steps are printed") {
        write_text_file(project / "Package.swift",
                        "let package = Package(name: \"Hello\", products: [.library(name: \"Hello\", "
                        "targets: [\"Hello\"])], targets: [.target(name: \"Hello\")])\n");
        const build::ExtensionResult result = build::add_extension(request);
        CHECK_FALSE(result.package_updated);
        CHECK_THAT(result.manual_steps, ContainsSubstring(".library(name: \"HelloWidget\""));
        CHECK_THAT(read_text_file(project / "Package.swift").value(),
                   !ContainsSubstring("HelloWidget"));
        // The rest was still done.
        CHECK(build::ProjectConfig::load(project).extensions.size() == 1);
    }
}

TEST_CASE("manifest edits are refused when they could go wrong", "[extension][scaffold]") {
    const std::string manifest =
        "let package = Package(\n    products: [\n        .library(name: \"Hello\", targets: "
        "[\"Hello\"]),\n    ],\n    targets: [\n        .target(name: \"Hello\"),\n    ]\n)\n";
    const auto edited = build::add_target_to_manifest(manifest, "Widget");
    REQUIRE(edited.has_value());
    CHECK_THAT(*edited, ContainsSubstring(".library(\n            name: \"Widget\""));
    // Adding it twice, or a name that already appears quoted, is declined.
    CHECK_FALSE(build::add_target_to_manifest(*edited, "Widget").has_value());
    CHECK_FALSE(build::add_target_to_manifest(manifest, "Hello").has_value());
    // A prefix of an existing name is fine.
    CHECK(build::add_target_to_manifest(manifest, "Hell").has_value());
    // No targets array to extend.
    CHECK_FALSE(build::add_target_to_manifest("products: [\n]\n", "Widget").has_value());
}

TEST_CASE("an app and its extension are built and bundled together", "[extension][bundler]") {
    const test::TempDir dir("winx_extension_build");
    const ExtensionProject setup(dir.path());
    test::write_stub_sdk(dir.path() / "sdk");
    write_text_file(dir.path() / "dump.json", two_product_dump().dump());
    const crypto::Bytes product = test::simple_macho();
    write_file(dir.path() / "product.bin", product);
    const fs::path log = dir.path() / "swift.log";
    const ScopedEnv dump("WINX_FAKE_SWIFT_DUMP", to_utf8((dir.path() / "dump.json").wstring()));
    const ScopedEnv binary("WINX_FAKE_SWIFT_PRODUCT", to_utf8((dir.path() / "product.bin").wstring()));
    const ScopedEnv record("WINX_FAKE_SWIFT_LOG", to_utf8(log.wstring()));

    build::BuildRequest request;
    request.project_dir = setup.project;
    request.config = build::ProjectConfig::load(setup.project);
    request.toolchain = build::find_toolchain(test::kFakeSwift);
    request.sdk_bundles_dir = dir.path() / "sdk";

    const build::BuildResult built = build::build_package(request);
    REQUIRE(built.success);
    CHECK(built.product == "Hello");  // the extension product is not mistaken for the app
    REQUIRE(built.extensions.size() == 1);
    CHECK(built.extensions[0].product == "HelloWidget");
    CHECK(built.extensions[0].executable.filename() == "HelloWidget-Extension");
    CHECK(read_file(built.extensions[0].executable) == product);

    const std::string invocations = read_text_file(log).value();
    CHECK_THAT(invocations, ContainsSubstring("--product\tHello-App"));
    CHECK_THAT(invocations, ContainsSubstring("--product\tHelloWidget-Extension"));
    const std::string wrapper =
        read_text_file(setup.project / ".build" / "winx" / "package" / "Package.swift").value();
    CHECK_THAT(wrapper, ContainsSubstring("_NSExtensionMain"));
    CHECK(fs::exists(setup.project / ".build" / "winx" / "package" / "Sources" /
                     "HelloWidget-Extension" / "stub.c"));

    SECTION("the bundle has a PlugIns/<name>.appex the system will accept") {
        // A resource bundle for each of the two targets.
        write_text_file(built.bin_dir / "Hello_Hello.bundle" / "a.txt", "app");
        write_text_file(built.bin_dir / "Hello_HelloWidget.bundle" / "w.txt", "widget");

        build::BundleRequest bundle;
        bundle.project_dir = setup.project;
        bundle.config = request.config;
        bundle.product = built.product;
        bundle.deployment_target = "17.0";
        bundle.sdk_version = "18.2";
        bundle.executable = built.executable;
        bundle.bin_dir = built.bin_dir;
        bundle.output_dir = dir.path() / "products";
        bundle.extensions = built.extensions;
        const build::BundleResult result = build::assemble_bundle(bundle);

        REQUIRE(result.extensions.size() == 1);
        const build::ExtensionBundle& extension = result.extensions[0];
        CHECK(extension.bundle_id == "com.example.Hello.HelloWidget");
        const fs::path appex = result.bundle / "PlugIns" / "HelloWidget.appex";
        CHECK(extension.bundle == appex);
        CHECK(read_file(appex / "HelloWidget") == product);

        const plist::Value info = plist::load_file(appex / "Info.plist");
        CHECK(info.string_at("CFBundlePackageType") == "XPC!");
        CHECK(info.string_at("CFBundleIdentifier") == "com.example.Hello.HelloWidget");
        CHECK(info.string_at("CFBundleExecutable") == "HelloWidget");
        CHECK(info.string_at("MinimumOSVersion") == "17.0");
        CHECK(info.find("NSExtension")->string_at("NSExtensionPointIdentifier") ==
              "com.apple.widgetkit-extension");
        // Versions track the app's.
        const plist::Value app_info = plist::load_file(result.bundle / "Info.plist");
        CHECK(info.string_at("CFBundleVersion") == app_info.string_at("CFBundleVersion"));
        CHECK(info.string_at("CFBundleShortVersionString") ==
              app_info.string_at("CFBundleShortVersionString"));

        // Resource bundles sit next to the code that loads them.
        CHECK(fs::exists(result.bundle / "Hello_Hello.bundle" / "a.txt"));
        CHECK(fs::exists(appex / "Hello_HelloWidget.bundle" / "w.txt"));
        CHECK_FALSE(fs::exists(result.bundle / "Hello_HelloWidget.bundle"));
        CHECK(result.warnings.empty());
    }
    SECTION("an Info.plist without NSExtension is explained, not bundled") {
        write_text_file(setup.project / "Extensions" / "HelloWidget" / "Info.plist",
                        plist::to_xml(plist::Dict{{"CFBundleDisplayName", "Oops"}}));
        build::BundleRequest bundle;
        bundle.project_dir = setup.project;
        bundle.config = request.config;
        bundle.product = built.product;
        bundle.executable = built.executable;
        bundle.bin_dir = built.bin_dir;
        bundle.output_dir = dir.path() / "products";
        bundle.extensions = built.extensions;
        CHECK_THROWS_WITH(build::assemble_bundle(bundle), ContainsSubstring("must declare NSExtension"));
    }
    SECTION("an extension that is not in the package fails the build before compiling") {
        request.config.extensions.push_back(extension_named("Ghost"));
        CHECK_THROWS_WITH(build::build_package(request), ContainsSubstring("Ghost"));
    }
}

TEST_CASE("each extension is provisioned and signed with its own profile", "[extension][pipeline]") {
    const test::TempDir dir("winx_extension_pipeline");
    const ExtensionProject setup(dir.path());
    test::write_stub_sdk(dir.path() / "sdk");
    write_text_file(dir.path() / "dump.json", two_product_dump().dump());
    write_file(dir.path() / "product.bin", test::simple_macho());
    write_text_file(setup.project / "Widget.entitlements",
                    plist::to_xml(plist::Dict{{"com.apple.developer.widget-extra", true}}));
    build::ProjectConfig config = build::ProjectConfig::load(setup.project);
    config.extensions[0].entitlements_path = "Widget.entitlements";
    config.save(setup.project);
    const ScopedEnv dump("WINX_FAKE_SWIFT_DUMP", to_utf8((dir.path() / "dump.json").wstring()));
    const ScopedEnv binary("WINX_FAKE_SWIFT_PRODUCT", to_utf8((dir.path() / "product.bin").wstring()));

    engine::PipelineOptions options;
    options.project_dir = setup.project;
    options.swift = test::kFakeSwift;
    options.sdk_dir = dir.path() / "sdk";
    options.install = false;
    options.resolve_device = [](const std::string&) { return engine::TargetDevice{"UDID-1", "Phone"}; };
    std::vector<std::string> provisioned;
    options.provision = [&](const std::string& bundle_id, const engine::TargetDevice&,
                            const std::function<void(const std::string&)>&) {
        provisioned.push_back(bundle_id);
        engine::SigningMaterial material;  // no certificate: an ad hoc signature
        const std::string marker = "profile-for-" + bundle_id;
        material.provisioning_profile.assign(marker.begin(), marker.end());
        material.entitlements = plist::Dict{{"application-identifier", "TEAM." + bundle_id}};
        return material;
    };

    const engine::PipelineResult result = engine::run_pipeline(options, {});
    INFO(result.error);
    REQUIRE(result.success);
    CHECK(provisioned == std::vector<std::string>{"com.example.Hello", "com.example.Hello.HelloWidget"});
    CHECK(codesign::verify_bundle(result.bundle).empty());

    const fs::path appex = result.bundle / "PlugIns" / "HelloWidget.appex";
    const auto text = [](const fs::path& path) {
        const auto bytes = read_file(path).value();
        return std::string(bytes.begin(), bytes.end());
    };
    // Different bundles, different profiles.
    CHECK(text(result.bundle / "embedded.mobileprovision") == "profile-for-com.example.Hello");
    CHECK(text(appex / "embedded.mobileprovision") == "profile-for-com.example.Hello.HelloWidget");

    const auto signature = codesign::read_signature(read_file(appex / "HelloWidget").value());
    REQUIRE(signature.has_value());
    CHECK(signature->code_directories[0].identifier == "com.example.Hello.HelloWidget");
    const plist::Value entitlements = plist::parse(signature->entitlements);
    CHECK(entitlements.string_at("application-identifier") == "TEAM.com.example.Hello.HelloWidget");
    CHECK(entitlements.bool_at("com.apple.developer.widget-extra") == true);

    // The app itself was not given the extension's entitlements.
    const auto app_signature = codesign::read_signature(read_file(result.bundle / "Hello").value());
    REQUIRE(app_signature.has_value());
    CHECK(plist::parse(app_signature->entitlements).find("com.apple.developer.widget-extra") == nullptr);
}
