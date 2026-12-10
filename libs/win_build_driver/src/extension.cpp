#include "winx/extension.hpp"

#include <algorithm>
#include <format>

#include "winx/files.hpp"
#include "winx/plist.hpp"
#include "winx/text.hpp"

namespace winx::build {
namespace {

namespace fs = std::filesystem;

std::string widget_source(const std::string& name) {
    return std::format(
        "import SwiftUI\n"
        "import WidgetKit\n"
        "\n"
        "struct {0}Entry: TimelineEntry {{\n"
        "    let date: Date\n"
        "}}\n"
        "\n"
        "struct {0}Provider: TimelineProvider {{\n"
        "    func placeholder(in context: Context) -> {0}Entry {{\n"
        "        {0}Entry(date: Date())\n"
        "    }}\n"
        "\n"
        "    func getSnapshot(in context: Context, completion: @escaping ({0}Entry) -> Void) {{\n"
        "        completion({0}Entry(date: Date()))\n"
        "    }}\n"
        "\n"
        "    func getTimeline(in context: Context, completion: @escaping (Timeline<{0}Entry>) -> "
        "Void) {{\n"
        "        let now = Date()\n"
        "        completion(Timeline(entries: [{0}Entry(date: now)],\n"
        "                            policy: .after(now.addingTimeInterval(15 * 60))))\n"
        "    }}\n"
        "}}\n"
        "\n"
        "struct {0}View: View {{\n"
        "    var entry: {0}Entry\n"
        "\n"
        "    var body: some View {{\n"
        "        Text(entry.date, style: .time)\n"
        "            .containerBackground(.fill.tertiary, for: .widget)\n"
        "    }}\n"
        "}}\n"
        "\n"
        "struct {0}Widget: Widget {{\n"
        "    var body: some WidgetConfiguration {{\n"
        "        StaticConfiguration(kind: \"{0}\", provider: {0}Provider()) {{ entry in\n"
        "            {0}View(entry: entry)\n"
        "        }}\n"
        "        .configurationDisplayName(\"{0}\")\n"
        "        .description(\"Shows the time.\")\n"
        "    }}\n"
        "}}\n"
        "\n"
        "@main\n"
        "struct {0}Bundle: WidgetBundle {{\n"
        "    var body: some Widget {{\n"
        "        {0}Widget()\n"
        "    }}\n"
        "}}\n",
        name);
}

std::string notification_service_source() {
    return
        "import UserNotifications\n"
        "\n"
        "final class NotificationService: UNNotificationServiceExtension {\n"
        "    private var contentHandler: ((UNNotificationContent) -> Void)?\n"
        "    private var bestAttempt: UNMutableNotificationContent?\n"
        "\n"
        "    override func didReceive(\n"
        "        _ request: UNNotificationRequest,\n"
        "        withContentHandler contentHandler: @escaping (UNNotificationContent) -> Void\n"
        "    ) {\n"
        "        self.contentHandler = contentHandler\n"
        "        bestAttempt = request.content.mutableCopy() as? UNMutableNotificationContent\n"
        "        if let content = bestAttempt {\n"
        "            // Modify the notification here before it is shown.\n"
        "            contentHandler(content)\n"
        "        }\n"
        "    }\n"
        "\n"
        "    override func serviceExtensionTimeWillExpire() {\n"
        "        // Called just before the system ends the extension: deliver what there is.\n"
        "        if let contentHandler, let content = bestAttempt {\n"
        "            contentHandler(content)\n"
        "        }\n"
        "    }\n"
        "}\n";
}

std::string custom_source(const std::string& name, const std::string& point) {
    return std::format(
        "// Sources for the '{0}' extension (extension point {1}).\n"
        "//\n"
        "// Add the principal class named by NSExtensionPrincipalClass in\n"
        "// Extensions/{0}/Info.plist, or an @main type for SwiftUI-based points.\n"
        "import Foundation\n",
        name, point);
}

std::string info_plist(const std::string& name, ExtensionKind kind, const std::string& point) {
    plist::Dict extension{{"NSExtensionPointIdentifier", point}};
    if (kind == ExtensionKind::NotificationService) {
        // SwiftPM names the module after the target.
        extension.set("NSExtensionPrincipalClass", name + ".NotificationService");
    }
    const plist::Value info = plist::Dict{{"CFBundleDisplayName", name},
                                          {"NSExtension", std::move(extension)}};
    return plist::to_xml(info);
}

}  // namespace

std::optional<ExtensionKind> parse_extension_kind(std::string_view text) {
    if (text == "widget") return ExtensionKind::Widget;
    if (text == "notification-service") return ExtensionKind::NotificationService;
    if (text == "custom") return ExtensionKind::Custom;
    return std::nullopt;
}

std::string_view to_string(ExtensionKind kind) {
    switch (kind) {
        case ExtensionKind::Widget: return "widget";
        case ExtensionKind::NotificationService: return "notification-service";
        default: return "custom";
    }
}

std::string_view extension_point(ExtensionKind kind) {
    switch (kind) {
        case ExtensionKind::Widget: return "com.apple.widgetkit-extension";
        case ExtensionKind::NotificationService: return "com.apple.usernotifications.service";
        default: return {};
    }
}

std::optional<std::string> add_target_to_manifest(const std::string& manifest,
                                                  const std::string& name) {
    // Quoted, so that "Hello" does not match inside "HelloWidget".
    if (manifest.find("\"" + name + "\"") != std::string::npos) return std::nullopt;

    const auto insert_after_line = [](std::string& text, std::string_view anchor,
                                      const std::string& addition) {
        // The first occurrence that opens an array on its own line; "targets: ["
        // also appears inside a product, with its elements on the same line.
        for (std::size_t at = text.find(anchor); at != std::string::npos;
             at = text.find(anchor, at + 1)) {
            const auto line_end = text.find('\n', at);
            if (line_end == std::string::npos) return false;
            const std::string_view rest(text.data() + at + anchor.size(),
                                        line_end - at - anchor.size());
            if (rest.find_first_not_of(" \t\r") != std::string_view::npos) continue;
            text.insert(line_end + 1, addition);
            return true;
        }
        return false;
    };

    std::string edited = manifest;
    if (!insert_after_line(edited, "products: [",
                           std::format("        .library(\n"
                                       "            name: \"{0}\",\n"
                                       "            targets: [\"{0}\"]\n"
                                       "        ),\n",
                                       name))) {
        return std::nullopt;
    }
    if (!insert_after_line(edited, "targets: [",
                           std::format("        .target(\n"
                                       "            name: \"{0}\"\n"
                                       "        ),\n",
                                       name))) {
        return std::nullopt;
    }
    return edited;
}

ExtensionResult add_extension(const ExtensionRequest& request) {
    if (!is_valid_project_name(request.name)) {
        throw ProjectError("the extension name must start with a letter and contain only letters, "
                           "digits and underscores");
    }
    std::string point(extension_point(request.kind));
    if (request.kind == ExtensionKind::Custom) {
        point = request.point;
        if (point.empty()) {
            throw ProjectError("a custom extension needs its extension point, for example "
                               "--point com.apple.share-services");
        }
    }

    ProjectConfig config = ProjectConfig::load(request.project_dir);
    const bool taken = std::any_of(config.extensions.begin(), config.extensions.end(),
                                   [&](const ExtensionConfig& extension) {
                                       return extension.product == request.name;
                                   });
    const fs::path sources = request.project_dir / L"Sources" / to_wide(request.name);
    const fs::path extension_dir = request.project_dir / L"Extensions" / to_wide(request.name);
    std::error_code ec;
    if (taken || fs::exists(sources, ec) || fs::exists(extension_dir, ec)) {
        throw ProjectError("'" + request.name + "' already exists in this project");
    }

    ExtensionResult result;
    const fs::path source_file = sources / to_wide(request.name + ".swift");
    switch (request.kind) {
        case ExtensionKind::Widget: write_text_file(source_file, widget_source(request.name)); break;
        case ExtensionKind::NotificationService:
            write_text_file(source_file, notification_service_source());
            break;
        default: write_text_file(source_file, custom_source(request.name, point)); break;
    }
    result.files.push_back(source_file);
    const fs::path info_file = extension_dir / L"Info.plist";
    write_text_file(info_file, info_plist(request.name, request.kind, point));
    result.files.push_back(info_file);

    ExtensionConfig extension;
    extension.product = request.name;
    extension.info_path = "Extensions/" + request.name + "/Info.plist";
    config.extensions.push_back(std::move(extension));
    config.save(request.project_dir);

    const fs::path manifest_path = request.project_dir / L"Package.swift";
    if (const auto manifest = read_text_file(manifest_path)) {
        if (const auto edited = add_target_to_manifest(*manifest, request.name)) {
            write_text_file(manifest_path, *edited);
            result.package_updated = true;
        }
    }
    if (!result.package_updated) {
        result.manual_steps = std::format(
            "Add the extension to Package.swift:\n"
            "    products: [ .library(name: \"{0}\", targets: [\"{0}\"]) ]\n"
            "    targets:  [ .target(name: \"{0}\") ]",
            request.name);
    }
    return result;
}

}  // namespace winx::build
