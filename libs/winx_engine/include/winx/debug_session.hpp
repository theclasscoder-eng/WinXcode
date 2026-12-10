#pragma once

#include <filesystem>
#include <stop_token>
#include <string>
#include <vector>

#include "winx/debug_services.hpp"
#include "winx/debugger.hpp"
#include "winx/lockdown.hpp"
#include "winx/usbmux.hpp"

// Getting an installed app under a debugger: the device half of a session.
namespace winx::engine {

struct DebugTarget {
    std::string udid;  // empty: the only attached device
    device::ConnectionPreference connection = device::ConnectionPreference::Any;
    device::UsbmuxEndpoint endpoint;
    std::string bundle_id;
    std::filesystem::path bundle;  // the signed .app that was installed, for symbols
    std::vector<std::string> arguments;
    device::DebugRelay::Trace trace;  // optional: every chunk crossing the relay
};

// Why `bundle` cannot be debugged on a device, or empty when it can: the
// device only lets a debugger attach to apps signed with get-task-allow, which
// development profiles grant and distribution profiles do not.
std::string debuggable_problem(const std::filesystem::path& bundle);

// Connects to the device, starts the installed app under debugserver (held at
// its first instruction) and opens a loopback relay for lldb. Throws with a
// message to show the user.
debug::AttachPlan prepare_device_debug(const DebugTarget& target, const debug::Status& status,
                                       std::stop_token stop);

// The lldb commands that do by hand what the IDE does through lldb-dap.
std::vector<std::string> lldb_attach_commands(const debug::AttachPlan& plan);

}  // namespace winx::engine
