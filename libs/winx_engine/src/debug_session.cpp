#include "winx/debug_session.hpp"

#include "winx/codesign.hpp"
#include "winx/device_services.hpp"
#include "winx/files.hpp"
#include "winx/gdb_remote.hpp"
#include "winx/plist.hpp"
#include "winx/text.hpp"

namespace winx::engine {

namespace fs = std::filesystem;

std::string debuggable_problem(const fs::path& bundle) {
    const auto info_bytes = read_file(bundle / L"Info.plist");
    if (!info_bytes) return "the app bundle has no Info.plist";
    std::string executable;
    try {
        executable = plist::parse(*info_bytes).string_at("CFBundleExecutable").value_or("");
    } catch (const std::exception& error) {
        return std::string("Info.plist cannot be read: ") + error.what();
    }
    if (executable.empty()) return "Info.plist has no CFBundleExecutable";
    const auto image = read_file(bundle / to_wide(executable));
    if (!image) return "the executable " + executable + " is missing";
    const auto signature = codesign::read_signature(*image);
    if (!signature) return "the executable is not code-signed";
    bool task_allow = false;
    if (!signature->entitlements.empty()) {
        try {
            task_allow = plist::parse(signature->entitlements).bool_at("get-task-allow").value_or(false);
        } catch (const std::exception&) {
        }
    }
    if (!task_allow) {
        return "the app is not signed with get-task-allow, so the device would refuse a debugger; "
               "rebuild with a development profile (`winx dev`) instead of a distribution one";
    }
    return {};
}

debug::AttachPlan prepare_device_debug(const DebugTarget& target, const debug::Status& status,
                                       std::stop_token stop) {
    const auto cancelled = [&] {
        if (stop.stop_requested()) throw std::runtime_error("cancelled");
    };
    if (const std::string problem = debuggable_problem(target.bundle); !problem.empty()) {
        throw std::runtime_error(problem);
    }
    status("Connecting to the device...");
    device::DeviceConnection connection =
        device::DeviceConnection::open(target.endpoint, target.udid, target.connection);
    cancelled();

    const auto location = device::locate_app(connection, target.bundle_id);
    if (!location) {
        throw std::runtime_error(target.bundle_id + " is not installed on the device; build and "
                                                    "install it first");
    }
    cancelled();

    status("Starting debugserver...");
    std::unique_ptr<net::Stream> stream = device::open_debugserver(connection);
    {
        device::rsp::Client client(*stream);
        device::rsp::LaunchRequest request;
        request.executable = location->executable_path();
        request.arguments = target.arguments;
        status("Launching " + target.bundle_id + "...");
        try {
            device::rsp::launch(client, request);
        } catch (const device::rsp::RspError& error) {
            throw std::runtime_error(error.what());
        }
    }
    cancelled();

    auto relay = std::make_shared<device::DebugRelay>(std::move(stream), target.trace);
    debug::AttachPlan plan;
    plan.port = relay->port();
    plan.program = target.bundle / to_wide(location->executable);
    plan.keep_alive = relay;
    return plan;
}

std::vector<std::string> lldb_attach_commands(const debug::AttachPlan& plan) {
    std::vector<std::string> commands = {"platform select remote-ios"};
    commands.insert(commands.end(), plan.init_commands.begin(), plan.init_commands.end());
    if (!plan.program.empty()) {
        commands.push_back("target create \"" + to_utf8(plan.program.generic_wstring()) + "\"");
    }
    commands.push_back("gdb-remote 127.0.0.1:" + std::to_string(plan.port));
    return commands;
}

}  // namespace winx::engine
