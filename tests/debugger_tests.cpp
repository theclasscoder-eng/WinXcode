#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include <chrono>
#include <filesystem>
#include <thread>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <memory>
#include <string>
#include <vector>
#include <stdexcept>
#include "build_support.hpp"
#include "support.hpp"
#include "winx/debugger.hpp"
#include "winx/files.hpp"
#include "winx/text.hpp"

using namespace winx;
using namespace std::chrono_literals;
using Catch::Matchers::ContainsSubstring;
using test::ScopedEnv;
using test::TempDir;
namespace fs = std::filesystem;
using json = nlohmann::json;

namespace {

template <class Condition>
bool eventually(Condition condition, std::chrono::milliseconds limit = 8s) {
    const auto deadline = std::chrono::steady_clock::now() + limit;
    while (std::chrono::steady_clock::now() < deadline) {
        if (condition()) return true;
        std::this_thread::sleep_for(10ms);
    }
    return condition();
}

std::vector<json> received(const fs::path& log) {
    std::vector<json> messages;
    const auto text = read_text_file(log);
    if (!text) return messages;
    std::size_t start = 0;
    while (start < text->size()) {
        const std::size_t end = text->find('\n', start);
        const std::string line = text->substr(start, end == std::string::npos ? end : end - start);
        if (!line.empty()) {
            const json parsed = json::parse(line, nullptr, false);
            if (!parsed.is_discarded()) messages.push_back(parsed);
        }
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return messages;
}

using RelayWatch = std::shared_ptr<std::weak_ptr<int>>;

debug::Options fake_options(const std::string& mode, RelayWatch watch = nullptr) {
    debug::Options options;
    options.adapter = WINX_FAKE_SERVER_PATH;
    options.adapter_arguments = {mode};
    options.step_timeout = 10s;
    options.prepare = [watch](const debug::Status& status, std::stop_token) {
        status("Opening the fake device");
        debug::AttachPlan plan;
        plan.port = 40404;
        plan.program = L"C:\\build\\Hello.app\\Hello";
        plan.init_commands = {"settings set target.x 1"};
        if (watch) {
            auto relay = std::make_shared<int>(0);
            *watch = relay;
            plan.keep_alive = relay;
        }
        return plan;
    };
    return options;
}

// Polls the debugger until `condition` holds.
template <class Condition>
bool pump(debug::Debugger& debugger, Condition condition, std::chrono::milliseconds limit = 8s) {
    return eventually(
        [&] {
            debugger.poll();
            return condition();
        },
        limit);
}

}  // namespace

TEST_CASE("a debug session starts, stops at a breakpoint and can be inspected", "[debugger]") {
    TempDir dir{"winx_debug"};
    const fs::path log = dir.path() / "dap.log";
    ScopedEnv log_env{"WINX_FAKE_DAP_LOG", to_utf8(log.wstring())};
    const fs::path source = dir.path() / "main.swift";

    debug::Debugger debugger;
    debugger.set_breakpoints(source, {12, 7, 12});
    CHECK(debugger.breakpoints().at(source) == std::vector<int>{7, 12});

    auto relay = std::make_shared<std::weak_ptr<int>>();
    debugger.start(fake_options("dap", relay));
    CHECK(debugger.state() == debug::State::Starting);
    CHECK(debugger.active());

    // The fake adapter hits the first breakpoint as soon as the app continues.
    REQUIRE(pump(debugger, [&] { return debugger.state() == debug::State::Stopped; }));
    REQUIRE(pump(debugger, [&] { return !debugger.frames().empty() && !debugger.scopes().empty(); }));

    CHECK(debugger.stop_info().reason == "breakpoint");
    CHECK(debugger.message() == "Breakpoint 1.1");
    REQUIRE(debugger.frames().size() == 2);
    CHECK(debugger.frames()[0].name == "Hello.main()");
    CHECK(debugger.frames()[0].line == 7);
    CHECK(debugger.frames()[0].file == source);
    CHECK(debugger.frames()[1].file.empty());  // no source for `start`
    const auto where = debugger.location();
    REQUIRE(where);
    CHECK(where->first == source);
    CHECK(where->second == 7);

    // Variables arrive on request and nest.
    REQUIRE(debugger.scopes().size() == 1);
    CHECK(debugger.scopes()[0].name == "Locals");
    CHECK(debugger.variables(debugger.scopes()[0].reference) == nullptr);  // asked, not here yet
    REQUIRE(pump(debugger, [&] { return debugger.variables(10) != nullptr; }));
    const auto& locals = *debugger.variables(10);
    REQUIRE(locals.size() == 2);
    CHECK(locals[0].name == "count");
    CHECK(locals[0].value == "42");
    CHECK(locals[1].reference == 11);
    REQUIRE(pump(debugger, [&] { return debugger.variables(11) != nullptr; }));
    CHECK(debugger.variables(11)->size() == 2);

    // The app printed something while it ran.
    CHECK(std::find(debugger.output().begin(), debugger.output().end(), "hello from the app") !=
          debugger.output().end());

    SECTION("stepping resumes, then stops again further on") {
        debugger.step_over();
        CHECK(debugger.state() == debug::State::Running);
        CHECK(debugger.frames().empty());
        REQUIRE(pump(debugger, [&] { return debugger.state() == debug::State::Stopped; }));
        CHECK(debugger.stop_info().reason == "step");
        REQUIRE(pump(debugger, [&] { return !debugger.frames().empty(); }));
        CHECK(debugger.frames()[0].line == 8);
    }
    SECTION("continuing runs until paused") {
        debugger.resume();
        CHECK(debugger.state() == debug::State::Running);
        debugger.pause();
        REQUIRE(pump(debugger, [&] { return debugger.state() == debug::State::Stopped; }));
        CHECK(debugger.stop_info().reason == "pause");
    }
    SECTION("breakpoints changed while running are sent") {
        debugger.set_breakpoints(source, {20});
        REQUIRE(eventually([&] {
            for (const json& message : received(log)) {
                if (message.value("command", "") == "setBreakpoints" &&
                    message["arguments"]["lines"] == json::array({20})) {
                    return true;
                }
            }
            return false;
        }));
    }
    SECTION("stopping ends the app and releases the device connection") {
        CHECK_FALSE(relay->expired());
        debugger.stop();
        CHECK(debugger.state() == debug::State::Idle);
        CHECK_FALSE(debugger.active());
        CHECK(relay->expired());
        bool disconnected = false;
        for (const json& message : received(log)) {
            if (message.value("command", "") == "disconnect") {
                disconnected = message["arguments"].value("terminateDebuggee", false);
            }
        }
        CHECK(disconnected);
    }

    // What the adapter was asked, in order.
    std::vector<std::string> commands;
    for (const json& message : received(log)) commands.push_back(message.value("command", ""));
    const auto index = [&](const std::string& name) {
        return std::find(commands.begin(), commands.end(), name) - commands.begin();
    };
    CHECK(index("initialize") < index("attach"));
    CHECK(index("attach") < index("setBreakpoints"));
    CHECK(index("setBreakpoints") < index("configurationDone"));
    CHECK(index("configurationDone") < index("continue"));

    bool startup_breakpoints_seen = false;
    for (const json& message : received(log)) {
        if (message.value("command", "") == "attach") {
            const json& arguments = message["arguments"];
            CHECK(arguments["attachCommands"][0] == "gdb-remote 127.0.0.1:40404");
            CHECK(arguments["initCommands"][0] == "platform select remote-ios");
            CHECK(arguments["initCommands"][1] == "settings set target.x 1");
            CHECK(arguments["program"] == "C:\\build\\Hello.app\\Hello");
        }
        if (message.value("command", "") == "setBreakpoints" && !startup_breakpoints_seen) {
            startup_breakpoints_seen = true;  // later ones are the section's own changes
            CHECK(message["arguments"]["lines"] == json::array({7, 12}));
        }
    }
}

TEST_CASE("a session that cannot start says why", "[debugger]") {
    debug::Debugger debugger;

    SECTION("the adapter refuses to attach") {
        debugger.start(fake_options("dap-refuse"));
        REQUIRE(pump(debugger, [&] { return debugger.state() == debug::State::Failed; }));
        CHECK_THAT(debugger.message(), ContainsSubstring("could not connect to the remote debugserver"));
        CHECK_FALSE(debugger.active());
    }
    SECTION("the device cannot be reached") {
        debug::Options options = fake_options("dap");
        options.prepare = [](const debug::Status&, std::stop_token) -> debug::AttachPlan {
            throw std::runtime_error("no developer disk image is mounted");
        };
        debugger.start(std::move(options));
        REQUIRE(pump(debugger, [&] { return debugger.state() == debug::State::Failed; }));
        CHECK_THAT(debugger.message(), ContainsSubstring("developer disk image"));
    }
    SECTION("the adapter program is missing") {
        debug::Options options = fake_options("dap");
        options.adapter = L"C:\\definitely\\not\\here\\lldb-dap.exe";
        debugger.start(std::move(options));
        REQUIRE(pump(debugger, [&] { return debugger.state() == debug::State::Failed; }));
        CHECK_FALSE(debugger.message().empty());
    }
    SECTION("the adapter dies mid-session") {
        debugger.start(fake_options("dap"));
        REQUIRE(pump(debugger, [&] { return debugger.state() == debug::State::Stopped; }));
        // "terminate" makes the fake exit after announcing the end.
        debugger.stop();
        CHECK(debugger.state() == debug::State::Idle);
    }
    SECTION("stopping while still preparing does not hang") {
        debug::Options options = fake_options("dap");
        options.prepare = [](const debug::Status&, std::stop_token stop) -> debug::AttachPlan {
            while (!stop.stop_requested()) std::this_thread::sleep_for(5ms);
            return {};
        };
        debugger.start(std::move(options));
        std::this_thread::sleep_for(50ms);
        debugger.stop();
        CHECK(debugger.state() == debug::State::Idle);
    }
}

TEST_CASE("the debug adapter is found beside swift, or on PATH", "[debugger]") {
    TempDir dir{"winx_debug"};
    const fs::path swift = dir.path() / "swift.exe";
    write_text_file(swift, "");
    {
        const auto none = debug::find_debug_adapter(swift);
        CHECK_FALSE((none.has_value() && none->parent_path() == dir.path()));
    }
    write_text_file(dir.path() / "lldb-vscode.exe", "");
    CHECK(debug::find_debug_adapter(swift) == dir.path() / "lldb-vscode.exe");
    write_text_file(dir.path() / "lldb-dap.exe", "");
    CHECK(debug::find_debug_adapter(swift) == dir.path() / "lldb-dap.exe");
}
