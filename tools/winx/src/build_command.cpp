#include "commands.hpp"

#include <windows.h>

#include <format>
#include <iostream>
#include <optional>
#include <stop_token>
#include <thread>

#include "winx/debug_session.hpp"
#include "winx/extension.hpp"
#include "winx/pipeline.hpp"
#include "winx/project.hpp"
#include "winx/sdk.hpp"
#include "winx/process.hpp"
#include "winx/swiftpm.hpp"
#include "winx/usbmux.hpp"
#include "winx/text.hpp"

namespace winx::cli {
namespace {

std::stop_source g_stop;

BOOL WINAPI on_control(DWORD) {
    g_stop.request_stop();
    return TRUE;
}

const char* severity_name(build::Diagnostic::Severity severity) {
    switch (severity) {
        case build::Diagnostic::Severity::Error: return "error";
        case build::Diagnostic::Severity::Warning: return "warning";
        case build::Diagnostic::Severity::Note: return "note";
    }
    return "";
}

int run_pipeline_command(const BuildOptions& options, bool sign, bool install,
                         bool export_ipa = false, engine::PipelineResult* out = nullptr) {
    engine::PipelineOptions pipeline;
    pipeline.project_dir = std::filesystem::absolute(to_wide(options.project_dir));
    pipeline.udid = options.udid;
    pipeline.connection =
        device::parse_connection_preference(options.connection).value_or(device::ConnectionPreference::Any);
    pipeline.release = options.release;
    pipeline.sign = sign;
    pipeline.install = install;
    if (export_ipa) {
        const auto method = engine::parse_export_method(options.export_method);
        if (!method) {
            std::cerr << "error: --method must be development, ad-hoc or app-store\n";
            return 1;
        }
        engine::ExportOptions exporting;
        exporting.method = *method;
        if (!options.output.empty()) exporting.output = std::filesystem::absolute(to_wide(options.output));
        pipeline.export_ipa = std::move(exporting);
        pipeline.release = !options.debug_configuration;
        pipeline.install = false;
    }
    if (!options.swift_path.empty()) pipeline.swift = to_wide(options.swift_path);
    pipeline.stop = g_stop.get_token();
    SetConsoleCtrlHandler(on_control, TRUE);

    bool progress_line_open = false;
    const engine::PipelineResult result =
        engine::run_pipeline(pipeline, [&](const engine::Event& event) {
            if (progress_line_open && event.kind != engine::Event::Kind::Progress) {
                std::cout << '\n';
                progress_line_open = false;
            }
            switch (event.kind) {
                case engine::Event::Kind::Stage:
                    std::cout << "==> " << event.text << '\n';
                    break;
                case engine::Event::Kind::Log:
                    // Diagnostics are printed from their own event below.
                    if (!build::parse_diagnostic(event.text)) std::cout << event.text << '\n';
                    break;
                case engine::Event::Kind::Diagnostic:
                    std::cout << std::format("{}:{}:{}: {}: {}\n", event.diagnostic->file,
                                             event.diagnostic->line, event.diagnostic->column,
                                             severity_name(event.diagnostic->severity), event.text);
                    break;
                case engine::Event::Kind::Warning:
                    std::cout << "warning: " << event.text << '\n';
                    break;
                case engine::Event::Kind::Progress:
                    if (event.percent >= 0) {
                        std::cout << std::format("\r{} {:3}%   ", event.text, event.percent)
                                  << std::flush;
                        progress_line_open = true;
                    } else {
                        std::cout << event.text << '\n';
                    }
                    break;
            }
        });
    if (progress_line_open) std::cout << '\n';
    SetConsoleCtrlHandler(on_control, FALSE);

    if (!result.success) {
        std::cerr << "error: " << result.error << '\n';
        return result.cancelled ? 130 : 1;
    }
    if (out) *out = result;
    if (export_ipa) {
        std::cout << "Exported " << result.bundle_id << " to " << to_utf8(result.ipa.wstring()) << '\n';
        if (pipeline.export_ipa->method == engine::ExportMethod::AppStore) {
            std::cout << "Upload it to App Store Connect with Apple's Transporter app, or "
                         "`xcrun altool`/the App Store Connect API from a Mac.\n";
        } else if (pipeline.export_ipa->method == engine::ExportMethod::AdHoc) {
            std::cout << "It installs only on devices registered in the profile; share it with "
                         "`winx install <file>.ipa`.\n";
        }
        return 0;
    }
    std::cout << (install ? "Installed " : sign ? "Signed " : "Built ") << result.bundle_id << " at "
              << to_utf8(result.bundle.wstring()) << '\n';
    if (install && !out) std::cout << "Tap the app on the device to launch it.\n";
    return 0;
}

}  // namespace

int run_build(const BuildOptions& options) { return run_pipeline_command(options, false, false); }

int run_dev(const BuildOptions& options) { return run_pipeline_command(options, true, true); }

namespace {

// Runs a program attached to this console and waits for it, leaving Ctrl-C
// to it (lldb uses it to interrupt the app).
int run_in_console(const std::filesystem::path& program, const std::vector<std::string>& arguments) {
    std::string command = process::quote_argument(to_utf8(program.wstring()));
    for (const std::string& argument : arguments) command += " " + process::quote_argument(argument);
    std::wstring wide = to_wide(command);
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION info{};
    if (!CreateProcessW(nullptr, wide.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &startup, &info)) {
        std::cerr << "error: cannot start " << to_utf8(program.wstring()) << " (error "
                  << GetLastError() << ")\n";
        return 1;
    }
    SetConsoleCtrlHandler(nullptr, TRUE);
    WaitForSingleObject(info.hProcess, INFINITE);
    SetConsoleCtrlHandler(nullptr, FALSE);
    DWORD code = 0;
    GetExitCodeProcess(info.hProcess, &code);
    CloseHandle(info.hThread);
    CloseHandle(info.hProcess);
    return static_cast<int>(code);
}

}  // namespace

int run_debug(const BuildOptions& options) {
    engine::PipelineResult built;
    if (const int code = run_pipeline_command(options, true, true, false, &built); code != 0) return code;

    try {
        std::optional<std::filesystem::path> swift;
        if (!options.swift_path.empty()) swift = to_wide(options.swift_path);
        std::optional<std::filesystem::path> lldb;
        if (!options.lldb_path.empty()) {
            lldb = to_wide(options.lldb_path);
        } else {
            try {
                const build::Toolchain toolchain = build::find_toolchain(swift);
                if (std::filesystem::is_regular_file(toolchain.bin_dir / L"lldb.exe")) {
                    lldb = toolchain.bin_dir / L"lldb.exe";
                }
            } catch (const build::BuildError&) {
            }
            if (!lldb) lldb = process::find_on_path(L"lldb.exe");
        }
        if (!lldb && !options.relay_only) {
            std::cerr << "error: lldb.exe was not found next to swift.exe or on PATH; pass --lldb, or "
                         "use --relay-only and attach a debugger yourself\n";
            return 1;
        }

        engine::DebugTarget target;
        target.udid = options.udid;
        target.connection = device::parse_connection_preference(options.connection)
                                .value_or(device::ConnectionPreference::Any);
        target.bundle_id = built.bundle_id;
        target.bundle = built.bundle;
        target.arguments = options.app_arguments;
        const debug::AttachPlan plan = engine::prepare_device_debug(
            target, [](const std::string& text) { std::cout << text << '\n'; }, g_stop.get_token());

        std::vector<std::string> arguments;
        for (const std::string& command : engine::lldb_attach_commands(plan)) {
            arguments.push_back("-o");
            arguments.push_back(command);
        }
        std::cout << "The app is on the device, held at its first instruction.\n";
        if (options.relay_only) {
            std::cout << "Attach with:\n";
            for (const std::string& command : engine::lldb_attach_commands(plan)) {
                std::cout << "  (lldb) " << command << '\n';
            }
            std::cout << "Press Ctrl-C to end the session.\n";
            SetConsoleCtrlHandler(on_control, TRUE);
            while (!g_stop.stop_requested()) std::this_thread::sleep_for(std::chrono::milliseconds(200));
            return 0;
        }
        std::cout << "Type `continue` to run it. `quit` ends the session.\n";
        return run_in_console(*lldb, arguments);
    } catch (const std::exception& error) {
        std::cerr << "error: " << error.what() << '\n';
        return 1;
    }
}

int run_export(const BuildOptions& options) {
    return run_pipeline_command(options, true, false, true);
}

int run_ipa_info(const IpaOptions& options) {
    try {
        const engine::IpaInfo info = engine::inspect_ipa(to_wide(options.path));
        std::cout << std::format("{}  {}\n", info.bundle_id, info.app_directory);
        std::cout << std::format("  version      {} ({})\n", info.version, info.build);
        std::cout << std::format("  minimum iOS  {}\n", info.minimum_os);
        std::cout << std::format("  size         {:.1f} MB, {} files\n",
                                 static_cast<double>(info.size_bytes) / (1024.0 * 1024.0),
                                 info.file_count);
        std::cout << std::format("  profile      {} ({}, team {})\n", info.profile_name,
                                 info.profile_kind, info.team_id);
        if (info.profile_kind == "development" || info.profile_kind == "ad-hoc") {
            std::cout << std::format("  devices      {}\n", info.provisioned_devices);
        }
        std::cout << std::format("  debuggable   {}\n", info.get_task_allow ? "yes" : "no");
        for (const std::string& extension : info.extensions) {
            std::cout << "  extension    " << extension << '\n';
        }
        if (info.problems.empty()) {
            std::cout << "  signature    consistent\n";
            return 0;
        }
        for (const std::string& problem : info.problems) std::cout << "  problem      " << problem << '\n';
        return 1;
    } catch (const std::exception& error) {
        std::cerr << "error: " << error.what() << '\n';
        return 1;
    }
}

int run_new(const NewOptions& options) {
    try {
        const std::filesystem::path directory = std::filesystem::absolute(to_wide(options.name));
        build::create_project(directory, options.name, options.org_id);
        std::cout << "Created " << to_utf8(directory.wstring()) << "\n"
                  << "Next: cd " << options.name << " && winx dev\n";
        return 0;
    } catch (const build::ProjectError& error) {
        std::cerr << "error: " << error.what() << '\n';
        return 1;
    }
}

int run_extension_add(const ExtensionOptions& options) {
    try {
        build::ExtensionRequest request;
        request.project_dir = std::filesystem::absolute(to_wide(options.project_dir));
        request.name = options.name;
        request.kind = build::parse_extension_kind(options.kind).value_or(build::ExtensionKind::Widget);
        request.point = options.point;
        const build::ExtensionResult result = build::add_extension(request);
        for (const auto& file : result.files) std::cout << "Created " << to_utf8(file.wstring()) << '\n';
        std::cout << "Added " << options.name << " to xtool.yml";
        if (result.package_updated) std::cout << " and Package.swift";
        std::cout << ".\n";
        if (!result.manual_steps.empty()) std::cout << result.manual_steps << '\n';
        std::cout << "It gets its own bundle identifier, App ID and provisioning profile on the "
                     "next `winx dev`.\n";
        return 0;
    } catch (const build::ProjectError& error) {
        std::cerr << "error: " << error.what() << '\n';
        return 1;
    }
}

int run_sdk(const SdkOptions& options) {
    try {
        if (options.action == "status") {
            if (const auto sdk = build::find_installed_sdk(build::default_sdk_dir())) {
                std::cout << sdk->sdk_name << " at " << to_utf8(sdk->bundle.wstring()) << '\n';
                return 0;
            }
            std::cout << "No iOS SDK is installed. Run `winx sdk install <Xcode.xip>`.\n";
            return 1;
        }

        std::cout
            << "The iOS SDK is taken from your own copy of Xcode. Apple's Xcode and Apple SDKs\n"
               "Agreement limits use of the SDK to Apple-branded computers; whether to use it on\n"
               "this PC is your decision.\n\n";
        if (!options.accept && !confirm("Continue?")) return 1;

        build::SdkInstallOptions install;
        install.xip = to_wide(options.xip);
        try {
            install.toolchain = build::find_toolchain();
        } catch (const build::BuildError& error) {
            std::cout << "warning: " << error.what() << '\n';
        }
        install.log = [](const std::string& line) { std::cout << line << '\n'; };
        int last = -1;
        install.progress = [&](std::uint64_t done, std::uint64_t total) {
            const int percent = total == 0 ? 0 : static_cast<int>(done * 100 / total);
            if (percent != last) std::cout << std::format("\r{:3}%", percent) << std::flush;
            last = percent;
        };
        g_stop = std::stop_source();
        install.stop = g_stop.get_token();
        SetConsoleCtrlHandler(on_control, TRUE);
        const build::SdkInstallReport report = build::install_sdk(install);
        SetConsoleCtrlHandler(on_control, FALSE);
        std::cout << '\n';

        std::cout << std::format("Links: {} created, {} replaced by copies\n", report.links_as_links,
                                 report.links_as_copies);
        if (!report.skipped.empty()) {
            std::cout << report.skipped.size()
                      << " path(s) could not be represented on Windows and were left out:\n";
            for (std::size_t i = 0; i < report.skipped.size() && i < 10; ++i) {
                std::cout << "  " << report.skipped[i] << '\n';
            }
            if (report.skipped.size() > 10) std::cout << "  ...\n";
        }
        for (const std::string& tool : report.missing_tools) {
            std::cout << "warning: not found, builds will fail until it is available: " << tool << '\n';
        }
        return report.missing_tools.empty() ? 0 : 1;
    } catch (const build::ArchiveError& error) {
        std::cerr << "\nerror: " << error.what() << '\n';
    }
    return 1;
}

int run_setup() {
    bool all_ready = true;
    for (const engine::Prerequisite& item : engine::check_prerequisites()) {
        std::cout << std::format("[{}] {:<28} {}\n", item.ready ? "ok" : "  ", item.name, item.detail);
        // A device is only needed at install time.
        if (!item.ready && item.name != "Device") all_ready = false;
    }
    return all_ready ? 0 : 1;
}

}  // namespace winx::cli
