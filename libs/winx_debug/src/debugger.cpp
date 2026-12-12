#include <string>
#include <vector>
#include <memory>
#include <map>
#include "winx/debugger.hpp"

#include <algorithm>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>

#include "winx/dap.hpp"
#include "winx/process.hpp"
#include "winx/text.hpp"

namespace winx::debug {

namespace fs = std::filesystem;
using dap::json;
using namespace std::chrono_literals;

namespace {

struct Cancelled {};

constexpr std::size_t kMaxOutputLines = 5000;

fs::path path_from_utf8(const std::string& text) { return fs::path(to_wide(text)); }

}  // namespace

std::optional<fs::path> find_debug_adapter(const std::optional<fs::path>& swift_executable) {
    for (const wchar_t* name : {L"lldb-dap.exe", L"lldb-vscode.exe"}) {
        if (swift_executable) {
            const fs::path beside = swift_executable->parent_path() / name;
            std::error_code ec;
            if (fs::is_regular_file(beside, ec)) return beside;
        }
        if (auto found = process::find_on_path(name)) return found;
    }
    return std::nullopt;
}

struct Debugger::Impl {
    struct Event {
        std::string name;
        json body;
    };

    // ---- shared with the background threads ----
    std::mutex mutex;
    std::condition_variable wake;
    std::deque<Event> events;
    bool initialized = false;
    std::shared_ptr<dap::Client> client;
    std::shared_ptr<process::Child> child;
    std::shared_ptr<void> keep_alive;
    std::map<fs::path, std::vector<int>> breakpoints_shared;  // guarded by `mutex`
    std::jthread starter;
    Options options;

    // ---- UI thread only ----
    State state = State::Idle;
    std::string message;
    std::vector<std::string> output;
    std::string partial_line;
    std::map<fs::path, std::vector<int>> breakpoints;
    StopInfo stop;
    std::int64_t thread = 1;
    std::vector<Frame> frames;
    std::size_t selected = 0;
    std::vector<Scope> scopes;
    std::map<std::int64_t, std::vector<Variable>> variables;
    std::map<std::int64_t, dap::PendingPtr> variable_requests;
    dap::PendingPtr stack_request;
    dap::PendingPtr scopes_request;

    void post(std::string name, json body = json::object()) {
        {
            const std::lock_guard lock(mutex);
            events.push_back({std::move(name), std::move(body)});
        }
        wake.notify_all();
    }

    std::shared_ptr<dap::Client> current_client() {
        const std::lock_guard lock(mutex);
        return client;
    }

    void on_event(const std::string& name, const json& body) {
        if (name == "initialized") {
            {
                const std::lock_guard lock(mutex);
                initialized = true;
            }
            wake.notify_all();
        }
        post(name, body);
    }

    void startup(std::stop_token stop_token);
    void forget_inferior_state();
    void release_session(bool polite);
    void append_output(const std::string& text);
    void send_control(const char* command);
    void request_scopes();
    void request_stack();
};

void Debugger::Impl::startup(std::stop_token stop_token) {
    try {
        const auto status = [this](const std::string& text) { post("winx/status", {{"text", text}}); };
        status("Preparing the connection to the device...");
        AttachPlan plan = options.prepare(status, stop_token);
        if (stop_token.stop_requested()) return;
        {
            const std::lock_guard lock(mutex);
            keep_alive = plan.keep_alive;
        }

        status("Starting the debug adapter...");
        process::Child::Spawn spawn;
        spawn.on_stderr = [this](std::string_view line) {
            post("output", {{"category", "stderr"}, {"output", std::string(line) + "\n"}});
        };
        std::shared_ptr<process::Child> started =
            process::Child::start(options.adapter, options.adapter_arguments, spawn);
        auto adapter = std::make_shared<dap::Client>(
            std::shared_ptr<net::Stream>(started, started.get()),
            [this](const std::string& name, const json& body) { on_event(name, body); });
        {
            const std::lock_guard lock(mutex);
            child = started;
            client = adapter;
        }

        const auto await = [&](const dap::PendingPtr& pending, const char* what) {
            const auto deadline = std::chrono::steady_clock::now() + options.step_timeout;
            while (!pending->wait(50ms)) {
                if (stop_token.stop_requested()) throw Cancelled{};
                if (std::chrono::steady_clock::now() > deadline) {
                    throw dap::DapError(std::string("the debug adapter did not answer ") + what);
                }
            }
            return pending->take();
        };

        await(adapter->request("initialize", {{"clientID", "winxcode"},
                                              {"clientName", "WinXcode"},
                                              {"adapterID", "lldb-dap"},
                                              {"pathFormat", "path"},
                                              {"linesStartAt1", true},
                                              {"columnsStartAt1", true},
                                              {"supportsRunInTerminalRequest", false}}),
              "initialize");

        status("Attaching to the app...");
        std::vector<std::string> init = {"platform select remote-ios"};
        init.insert(init.end(), plan.init_commands.begin(), plan.init_commands.end());
        json arguments = {{"name", "WinXcode"},
                          {"initCommands", init},
                          {"attachCommands",
                           json::array({"gdb-remote 127.0.0.1:" + std::to_string(plan.port)})}};
        if (!plan.program.empty()) arguments["program"] = to_utf8(plan.program.wstring());
        const dap::PendingPtr attach = adapter->request("attach", arguments);

        // The adapter says "initialized" once it is ready for breakpoints; some
        // answer the attach request only after configurationDone.
        {
            std::unique_lock lock(mutex);
            const auto deadline = std::chrono::steady_clock::now() + options.step_timeout;
            while (!initialized) {
                if (stop_token.stop_requested()) throw Cancelled{};
                if (attach->ready()) break;
                if (std::chrono::steady_clock::now() > deadline) {
                    throw dap::DapError("the debug adapter never became ready for breakpoints");
                }
                wake.wait_for(lock, 50ms);
            }
        }
        if (attach->ready() && !initialized) attach->take();  // throws the adapter's reason

        status("Setting breakpoints...");
        std::map<fs::path, std::vector<int>> wanted;
        {
            const std::lock_guard lock(mutex);
            wanted = breakpoints_shared;
        }
        for (const auto& [file, lines] : wanted) {
            json breakpoints = json::array();
            for (const int line : lines) breakpoints.push_back({{"line", line}});
            await(adapter->request("setBreakpoints",
                                   {{"source", {{"path", to_utf8(file.wstring())}}},
                                    {"breakpoints", breakpoints},
                                    {"lines", lines}}),
                  "setBreakpoints");
        }
        await(adapter->request("configurationDone"), "configurationDone");
        await(attach, "attach");

        // The app is held at its first instruction; let it go.
        std::int64_t thread_id = 1;
        const json threads = await(adapter->request("threads"), "threads");
        if (threads.contains("threads") && threads["threads"].is_array() && !threads["threads"].empty()) {
            thread_id = threads["threads"][0].value("id", std::int64_t{1});
        }
        await(adapter->request("continue", {{"threadId", thread_id}}), "continue");
        post("winx/started", {{"thread", thread_id}});
    } catch (const Cancelled&) {
        // stop() asked for this.
    } catch (const std::exception& error) {
        post("winx/failed", {{"text", error.what()}});
    }
}

void Debugger::Impl::forget_inferior_state() {
    stop = {};
    frames.clear();
    selected = 0;
    scopes.clear();
    variables.clear();
    variable_requests.clear();
    stack_request.reset();
    scopes_request.reset();
}

void Debugger::Impl::release_session(bool polite) {
    std::shared_ptr<dap::Client> adapter;
    std::shared_ptr<process::Child> adapter_process;
    {
        const std::lock_guard lock(mutex);
        adapter = std::move(client);
        adapter_process = std::move(child);
    }
    if (adapter && adapter->alive() && polite) {
        // Ends the app too, rather than leaving it running without a debugger.
        const auto goodbye = adapter->request("disconnect", {{"terminateDebuggee", true}});
        goodbye->wait(3s);
    }
    if (adapter) adapter->close();
    if (adapter_process) {
        if (!adapter_process->wait_for_exit(polite ? 1s : 0ms)) adapter_process->terminate();
    }
    adapter.reset();
    adapter_process.reset();
    std::shared_ptr<void> relay;
    {
        const std::lock_guard lock(mutex);
        relay = std::move(keep_alive);
    }
    relay.reset();
}

void Debugger::Impl::append_output(const std::string& text) {
    partial_line += text;
    std::size_t newline;
    while ((newline = partial_line.find('\n')) != std::string::npos) {
        std::string line = partial_line.substr(0, newline);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        output.push_back(std::move(line));
        partial_line.erase(0, newline + 1);
    }
    if (output.size() > kMaxOutputLines) {
        output.erase(output.begin(), output.begin() + static_cast<std::ptrdiff_t>(output.size() - kMaxOutputLines));
    }
}

void Debugger::Impl::request_stack() {
    if (const auto adapter = current_client()) {
        stack_request = adapter->request(
            "stackTrace", {{"threadId", thread}, {"startFrame", 0}, {"levels", 64}});
    }
}

void Debugger::Impl::request_scopes() {
    scopes.clear();
    variables.clear();
    variable_requests.clear();
    scopes_request.reset();
    if (selected >= frames.size()) return;
    if (const auto adapter = current_client()) {
        scopes_request = adapter->request("scopes", {{"frameId", frames[selected].id}});
    }
}

void Debugger::Impl::send_control(const char* command) {
    if (state != State::Stopped) return;
    if (const auto adapter = current_client()) {
        adapter->request(command, {{"threadId", thread}});
        state = State::Running;
        message = "Running";
        forget_inferior_state();
    }
}

// ---- Debugger ---------------------------------------------------------------

Debugger::Debugger() : impl_(std::make_unique<Impl>()) {}

Debugger::~Debugger() { stop(); }

void Debugger::start(Options options) {
    stop();
    Impl& d = *impl_;
    d.options = std::move(options);
    {
        const std::lock_guard lock(d.mutex);
        d.initialized = false;
        d.events.clear();
        d.breakpoints_shared = d.breakpoints;
    }
    d.forget_inferior_state();
    d.output.clear();
    d.partial_line.clear();
    d.state = State::Starting;
    d.message = "Starting...";
    d.starter = std::jthread([this](std::stop_token token) { impl_->startup(token); });
}

void Debugger::stop() {
    Impl& d = *impl_;
    if (d.starter.joinable()) {
        d.starter.request_stop();
        d.starter.join();
    }
    const bool was_active = active();
    d.release_session(was_active);
    {
        const std::lock_guard lock(d.mutex);
        d.events.clear();
    }
    d.forget_inferior_state();
    if (was_active) {
        d.state = State::Idle;
        d.message = "Stopped";
    }
}

bool Debugger::poll() {
    Impl& d = *impl_;
    bool changed = false;
    std::deque<Impl::Event> events;
    {
        const std::lock_guard lock(d.mutex);
        events.swap(d.events);
    }
    const auto finish = [&](State state, std::string message) {
        d.state = state;
        d.message = std::move(message);
        d.forget_inferior_state();
        d.release_session(false);
        changed = true;
    };
    for (const Impl::Event& event : events) {
        const json& body = event.body;
        if (d.state == State::Idle || d.state == State::Exited || d.state == State::Failed) {
            if (event.name == "output") d.append_output(body.value("output", std::string()));
            continue;
        }
        if (event.name == "winx/status") {
            if (d.state == State::Starting) d.message = body.value("text", std::string());
            changed = true;
        } else if (event.name == "winx/started") {
            if (d.state == State::Starting) {
                d.state = State::Running;
                d.message = "Running";
            }
            d.thread = body.value("thread", d.thread);
            changed = true;
        } else if (event.name == "winx/failed") {
            finish(State::Failed, body.value("text", std::string("the debugger could not start")));
        } else if (event.name == "winx/closed") {
            finish(State::Failed, "The debug adapter stopped unexpectedly.");
        } else if (event.name == "output") {
            const std::string category = body.value("category", std::string("console"));
            if (category != "telemetry") d.append_output(body.value("output", std::string()));
            changed = true;
        } else if (event.name == "stopped") {
            d.forget_inferior_state();
            d.state = State::Stopped;
            d.stop.reason = body.value("reason", std::string());
            d.stop.description = body.value("description", std::string());
            d.stop.thread = body.value("threadId", d.thread);
            d.thread = d.stop.thread;
            d.message = d.stop.description.empty() ? "Paused: " + d.stop.reason : d.stop.description;
            d.request_stack();
            changed = true;
        } else if (event.name == "continued") {
            if (d.state == State::Stopped) {
                d.state = State::Running;
                d.message = "Running";
                d.forget_inferior_state();
                changed = true;
            }
        } else if (event.name == "terminated" || event.name == "exited") {
            std::string text = "The app exited";
            if (event.name == "exited" && body.contains("exitCode")) {
                text += " with code " + std::to_string(body.value("exitCode", 0));
            }
            finish(State::Exited, text + ".");
        }
    }

    if (d.stack_request && d.stack_request->ready()) {
        try {
            const json answer = d.stack_request->take();
            d.frames.clear();
            for (const json& frame : answer.value("stackFrames", json::array())) {
                Frame item;
                item.id = frame.value("id", std::int64_t{0});
                item.name = frame.value("name", std::string());
                item.line = frame.value("line", 0);
                item.column = frame.value("column", 0);
                if (frame.contains("source") && frame["source"].contains("path")) {
                    item.file = path_from_utf8(frame["source"]["path"].get<std::string>());
                }
                d.frames.push_back(std::move(item));
            }
        } catch (const std::exception&) {
            d.frames.clear();
        }
        d.stack_request.reset();
        d.selected = 0;
        d.request_scopes();
        changed = true;
    }
    if (d.scopes_request && d.scopes_request->ready()) {
        try {
            const json answer = d.scopes_request->take();
            d.scopes.clear();
            for (const json& scope : answer.value("scopes", json::array())) {
                d.scopes.push_back({scope.value("name", std::string()),
                                    scope.value("variablesReference", std::int64_t{0})});
            }
        } catch (const std::exception&) {
            d.scopes.clear();
        }
        d.scopes_request.reset();
        changed = true;
    }
    for (auto it = d.variable_requests.begin(); it != d.variable_requests.end();) {
        if (!it->second->ready()) {
            ++it;
            continue;
        }
        std::vector<Variable> loaded;
        try {
            for (const json& variable : it->second->take().value("variables", json::array())) {
                loaded.push_back({variable.value("name", std::string()),
                                  variable.value("value", std::string()),
                                  variable.value("type", std::string()),
                                  variable.value("variablesReference", std::int64_t{0})});
            }
        } catch (const std::exception& error) {
            loaded.push_back({"<error>", error.what(), "", 0});
        }
        d.variables[it->first] = std::move(loaded);
        it = d.variable_requests.erase(it);
        changed = true;
    }
    return changed;
}

State Debugger::state() const noexcept { return impl_->state; }
bool Debugger::active() const noexcept {
    return impl_->state == State::Starting || impl_->state == State::Running ||
           impl_->state == State::Stopped;
}
const std::string& Debugger::message() const noexcept { return impl_->message; }
const std::vector<std::string>& Debugger::output() const noexcept { return impl_->output; }

void Debugger::set_breakpoints(const fs::path& file, std::vector<int> lines) {
    std::sort(lines.begin(), lines.end());
    lines.erase(std::unique(lines.begin(), lines.end()), lines.end());
    Impl& d = *impl_;
    if (lines.empty()) {
        d.breakpoints.erase(file);
    } else {
        d.breakpoints[file] = lines;
    }
    {
        const std::lock_guard lock(d.mutex);
        if (lines.empty()) {
            d.breakpoints_shared.erase(file);
        } else {
            d.breakpoints_shared[file] = lines;
        }
    }
    if (d.state == State::Running || d.state == State::Stopped) {
        if (const auto adapter = d.current_client()) {
            json breakpoints = json::array();
            for (const int line : lines) breakpoints.push_back({{"line", line}});
            adapter->request("setBreakpoints", {{"source", {{"path", to_utf8(file.wstring())}}},
                                                {"breakpoints", breakpoints},
                                                {"lines", lines}});
        }
    }
}

const std::map<fs::path, std::vector<int>>& Debugger::breakpoints() const noexcept {
    return impl_->breakpoints;
}

void Debugger::resume() { impl_->send_control("continue"); }
void Debugger::step_over() { impl_->send_control("next"); }
void Debugger::step_in() { impl_->send_control("stepIn"); }
void Debugger::step_out() { impl_->send_control("stepOut"); }
void Debugger::pause() {
    Impl& d = *impl_;
    if (d.state != State::Running) return;
    if (const auto adapter = d.current_client()) adapter->request("pause", {{"threadId", d.thread}});
}

const StopInfo& Debugger::stop_info() const noexcept { return impl_->stop; }
const std::vector<Frame>& Debugger::frames() const noexcept { return impl_->frames; }
std::size_t Debugger::selected_frame() const noexcept { return impl_->selected; }
void Debugger::select_frame(std::size_t index) {
    Impl& d = *impl_;
    if (index >= d.frames.size() || index == d.selected) return;
    d.selected = index;
    d.request_scopes();
}
const std::vector<Scope>& Debugger::scopes() const noexcept { return impl_->scopes; }

const std::vector<Variable>* Debugger::variables(std::int64_t reference) {
    Impl& d = *impl_;
    if (reference == 0) return nullptr;
    if (const auto found = d.variables.find(reference); found != d.variables.end()) return &found->second;
    if (!d.variable_requests.contains(reference) && d.state == State::Stopped) {
        if (const auto adapter = d.current_client()) {
            d.variable_requests[reference] =
                adapter->request("variables", {{"variablesReference", reference}});
        }
    }
    return nullptr;
}

std::optional<std::pair<fs::path, int>> Debugger::location() const {
    const Impl& d = *impl_;
    if (d.selected >= d.frames.size() || d.frames[d.selected].file.empty()) return std::nullopt;
    return std::pair{d.frames[d.selected].file, d.frames[d.selected].line};
}

}  // namespace winx::debug
