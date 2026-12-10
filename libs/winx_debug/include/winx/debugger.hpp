#pragma once

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <utility>
#include <vector>

// A debugging session as the IDE sees it: start, stop at breakpoints, look
// around, step. lldb-dap does the debugging; this class drives it over the
// Debug Adapter Protocol and keeps the answers where a UI can read them each
// frame. Nothing in it touches the device: the caller supplies a `prepare`
// step that makes lldb able to reach it.
namespace winx::debug {

enum class State {
    Idle,      // nothing started
    Starting,  // preparing the device and the adapter
    Running,   // the app is executing
    Stopped,   // at a breakpoint, step or pause
    Exited,    // the app ended
    Failed,    // it could not start, or the adapter died
};

struct Frame {
    std::int64_t id = 0;
    std::string name;
    std::filesystem::path file;  // empty for frames without source
    int line = 0;                // 1-based
    int column = 0;
};

struct Scope {
    std::string name;
    std::int64_t reference = 0;
};

struct Variable {
    std::string name;
    std::string value;
    std::string type;
    std::int64_t reference = 0;  // non-zero: has children to load
};

struct StopInfo {
    std::string reason;  // "breakpoint", "step", "pause", "signal", ...
    std::string description;
    std::int64_t thread = 0;
};

// What `prepare` returns once the debugger can be pointed at the device.
struct AttachPlan {
    std::uint16_t port = 0;           // loopback port speaking the GDB remote protocol
    std::filesystem::path program;    // the built executable, for symbols
    std::vector<std::string> init_commands;  // extra lldb commands before attaching
    // Whatever must stay alive for the session (the relay). Released at the end.
    std::shared_ptr<void> keep_alive;
};

using Status = std::function<void(const std::string&)>;

struct Options {
    std::filesystem::path adapter;  // lldb-dap.exe
    std::vector<std::string> adapter_arguments;
    // Runs on a background thread. Throws with a message to show the user.
    std::function<AttachPlan(const Status& status, std::stop_token stop)> prepare;
    // How long to wait for the adapter to answer each startup request.
    std::chrono::milliseconds step_timeout = std::chrono::seconds(60);
};

// lldb-dap.exe (or the older lldb-vscode.exe) beside the Swift toolchain's
// other tools, or on PATH.
std::optional<std::filesystem::path> find_debug_adapter(
    const std::optional<std::filesystem::path>& swift_executable);

class Debugger {
public:
    Debugger();
    ~Debugger();
    Debugger(const Debugger&) = delete;
    Debugger& operator=(const Debugger&) = delete;

    // Begins a session on a background thread; progress shows in message().
    // Ends a session still in progress first.
    void start(Options options);
    // Ends the session and the app with it. Safe in any state.
    void stop();
    // Applies what arrived since the last call. UI thread, once per frame;
    // true when something visible changed.
    bool poll();

    State state() const noexcept;
    bool active() const noexcept;  // Starting, Running or Stopped
    const std::string& message() const noexcept;
    // Console output of the app and the debugger, one line each.
    const std::vector<std::string>& output() const noexcept;

    // Lines (1-based) with a breakpoint in `file`. Remembered between sessions
    // and sent to a session that is running.
    void set_breakpoints(const std::filesystem::path& file, std::vector<int> lines);
    const std::map<std::filesystem::path, std::vector<int>>& breakpoints() const noexcept;

    void resume();
    void pause();
    void step_over();
    void step_in();
    void step_out();

    const StopInfo& stop_info() const noexcept;
    const std::vector<Frame>& frames() const noexcept;
    std::size_t selected_frame() const noexcept;
    void select_frame(std::size_t index);
    const std::vector<Scope>& scopes() const noexcept;
    // The children of a scope or variable; null until they have arrived (the
    // request goes out on the first call).
    const std::vector<Variable>* variables(std::int64_t reference);
    // Where the selected frame is, when it has source.
    std::optional<std::pair<std::filesystem::path, int>> location() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace winx::debug
