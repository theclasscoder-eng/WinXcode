#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "build_support.hpp"
#include "support.hpp"
#include "winx/files.hpp"
#include "winx/lsp.hpp"
#include "winx/text.hpp"

using namespace winx;
using namespace std::chrono_literals;
using Catch::Matchers::ContainsSubstring;
using test::ScopedEnv;
namespace fs = std::filesystem;
using json = nlohmann::json;

namespace {

// Polls until `condition` holds or the time runs out.
template <class Condition>
bool eventually(Condition condition, std::chrono::milliseconds limit = 5s) {
    const auto deadline = std::chrono::steady_clock::now() + limit;
    while (std::chrono::steady_clock::now() < deadline) {
        if (condition()) return true;
        std::this_thread::sleep_for(10ms);
    }
    return condition();
}

// Everything the fake server received, one JSON object per line.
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

std::optional<json> find_message(const fs::path& log, const std::string& method) {
    for (const json& message : received(log)) {
        if (message.value("method", std::string{}) == method) return message;
    }
    return std::nullopt;
}

struct Harness {
    test::TempDir dir{"winx_lsp"};
    fs::path log = dir.path() / "server.log";
    ScopedEnv log_env{"WINX_FAKE_LSP_LOG", to_utf8((dir.path() / "server.log").wstring())};
    fs::path file = dir.path() / "Sources" / "App" / "main.swift";

    std::mutex mutex;
    std::vector<std::pair<fs::path, std::vector<lsp::Diagnostic>>> diagnostics;
    std::vector<std::string> logged;

    lsp::SessionOptions options(const std::string& mode = "lsp") {
        lsp::SessionOptions result;
        result.executable = WINX_FAKE_SERVER_PATH;
        result.arguments = {mode};
        result.root = dir.path();
        result.on_log = [this](const std::string& line) {
            const std::lock_guard lock(mutex);
            logged.push_back(line);
        };
        return result;
    }
    std::unique_ptr<lsp::Session> start(const std::string& mode = "lsp") {
        return lsp::Session::start(options(mode), [this](const fs::path& path,
                                                         std::vector<lsp::Diagnostic> items) {
            const std::lock_guard lock(mutex);
            diagnostics.emplace_back(path, std::move(items));
        });
    }
    bool logged_line(const std::string& text) {
        const std::lock_guard lock(mutex);
        for (const std::string& line : logged) {
            if (line.find(text) != std::string::npos) return true;
        }
        return false;
    }
};

}  // namespace

TEST_CASE("file URIs round-trip through paths", "[lsp][text]") {
    const fs::path path = L"C:\\Users\\Me\\My App\\caf\u00e9 100%.swift";
    const std::string uri = lsp::path_to_uri(path);
    CHECK(uri == "file:///C:/Users/Me/My%20App/caf%C3%A9%20100%25.swift");
    CHECK(lsp::uri_to_path(uri) == path.lexically_normal().generic_wstring());
    // What servers send back for the same file.
    CHECK(lsp::uri_to_path("file:///c%3A/Users/Me/a.swift") == fs::path(L"c:/Users/Me/a.swift"));
    CHECK(lsp::uri_to_path("file://localhost/C:/x/a.swift") == fs::path(L"C:/x/a.swift"));
    CHECK(lsp::uri_to_path("file://server/share/a.swift") == fs::path(L"//server/share/a.swift"));
    CHECK_THROWS_AS(lsp::uri_to_path("https://example.com/a"), lsp::LspError);
    CHECK_THROWS_AS(lsp::uri_to_path("file://noslash"), lsp::LspError);
}

TEST_CASE("columns are counted in UTF-16 units and mapped back to bytes", "[lsp][text]") {
    CHECK(lsp::utf16_length("abc") == 3);
    CHECK(lsp::utf16_length("\xC3\xA9") == 1);              // é, two bytes, one unit
    CHECK(lsp::utf16_length("\xE2\x9C\x93") == 1);          // ✓, three bytes, one unit
    CHECK(lsp::utf16_length("a\xF0\x9F\x98\x80" "b") == 4);  // 😀 is a surrogate pair
    const std::string line = "a\xF0\x9F\x98\x80" "bc";
    CHECK(lsp::utf8_offset_for_utf16(line, 0) == 0);
    CHECK(lsp::utf8_offset_for_utf16(line, 1) == 1);
    CHECK(lsp::utf8_offset_for_utf16(line, 3) == 5);  // after the emoji
    CHECK(lsp::utf8_offset_for_utf16(line, 4) == 6);
    CHECK(lsp::utf8_offset_for_utf16(line, 99) == line.size());  // clamped
}

TEST_CASE("snippets become plain text with their placeholders' defaults", "[lsp][text]") {
    CHECK(lsp::snippet_to_text("print(${1:items})") == "print(items)");
    CHECK(lsp::snippet_to_text("Text(\"${1:text}\")${0}") == "Text(\"text\")");
    CHECK(lsp::snippet_to_text("foo($1, $2)$0") == "foo(, )");
    CHECK(lsp::snippet_to_text("${1:a ${2:b}} done") == "a b done");
    CHECK(lsp::snippet_to_text("cost: \\$5 \\\\ \\}") == "cost: $5 \\ }");
    CHECK(lsp::snippet_to_text("${1|first,second|}") == "first");
    CHECK(lsp::snippet_to_text("closure { ${1:x} in ${2:body} }") == "closure { x in body }");
    CHECK(lsp::snippet_to_text("no placeholders") == "no placeholders");
    CHECK(lsp::snippet_to_text("") == "");
    CHECK(lsp::snippet_to_text("${1:unterminated") == "unterminated");
}

TEST_CASE("completion answers are parsed from every shape the protocol allows", "[lsp][text]") {
    SECTION("null and junk") {
        CHECK(lsp::parse_completion(json()).items.empty());
        CHECK(lsp::parse_completion(json(5)).items.empty());
        CHECK(lsp::parse_completion(json::object()).items.empty());
    }
    SECTION("a bare array") {
        const auto list = lsp::parse_completion(json::parse(R"([{"label":"foo"},{"nolabel":1},"x"])"));
        REQUIRE(list.items.size() == 1);
        CHECK(list.items[0].label == "foo");
        CHECK(list.items[0].insert_text == "foo");
        CHECK(list.items[0].filter_text == "foo");
        CHECK(list.items[0].sort_text == "foo");
        CHECK_FALSE(list.items[0].replace.has_value());
        CHECK_FALSE(list.incomplete);
    }
    SECTION("a list with text edits and snippets") {
        const auto list = lsp::parse_completion(json::parse(R"json({
            "isIncomplete": true,
            "items": [
              {"label":"print(_:)","kind":3,"filterText":"print","detail":"func",
               "insertTextFormat":2,
               "textEdit":{"range":{"start":{"line":2,"character":4},"end":{"line":2,"character":6}},
                           "newText":"print(${1:items})"}},
              {"label":"x","insertText":"y${1:z}"},
              {"label":"ir","textEdit":{"insert":{"start":{"line":0,"character":1},"end":{"line":0,"character":2}},
                                         "replace":{"start":{"line":0,"character":1},"end":{"line":0,"character":5}},
                                         "newText":"irr"}}
            ]})json"));
        CHECK(list.incomplete);
        REQUIRE(list.items.size() == 3);
        CHECK(list.items[0].insert_text == "print(items)");
        CHECK(list.items[0].filter_text == "print");
        CHECK(list.items[0].kind == 3);
        REQUIRE(list.items[0].replace.has_value());
        CHECK(list.items[0].replace->start == lsp::Position{2, 4});
        CHECK(list.items[0].replace->end == lsp::Position{2, 6});
        CHECK(list.items[1].insert_text == "y${1:z}");  // not marked as a snippet
        REQUIRE(list.items[2].replace.has_value());
        CHECK(list.items[2].replace->end == lsp::Position{0, 5});  // the replace range, not insert
    }
    SECTION("diagnostics") {
        const auto items = lsp::parse_diagnostics(json::parse(R"([
            {"range":{"start":{"line":1,"character":2},"end":{"line":1,"character":9}},
             "severity":2,"message":"unused","source":"sourcekitd"},
            {"message":"no range or severity"}, 7])"));
        REQUIRE(items.size() == 2);
        CHECK(items[0].severity == 2);
        CHECK(items[0].range.start == lsp::Position{1, 2});
        CHECK(items[0].source == "sourcekitd");
        CHECK(items[1].severity == 1);
        CHECK(lsp::parse_diagnostics(json()).empty());
    }
    CHECK(std::string(lsp::completion_kind_name(3)) == "func");
    CHECK(std::string(lsp::completion_kind_name(999)) == "");
}

TEST_CASE("a server is found beside swift.exe and configured for the iOS SDK", "[lsp]") {
    const test::TempDir dir("winx_lsp_find");
    write_text_file(dir.path() / "bin" / "swift.exe", "x");
    CHECK_FALSE(lsp::find_sourcekit_lsp(dir.path() / "bin" / "swift.exe") ==
                dir.path() / "bin" / "sourcekit-lsp.exe");
    write_text_file(dir.path() / "bin" / "sourcekit-lsp.exe", "x");
    CHECK(lsp::find_sourcekit_lsp(dir.path() / "bin" / "swift.exe") ==
          dir.path() / "bin" / "sourcekit-lsp.exe");

    const fs::path project = dir.path() / "Hello";
    fs::create_directories(project);
    CHECK(lsp::write_ios_config(project, dir.path() / "sdks") == lsp::ConfigResult::Written);
    const json config = json::parse(read_text_file(project / ".sourcekit-lsp" / "config.json").value());
    CHECK(config["swiftPM"]["swiftSDK"] == "arm64-apple-ios");
    CHECK(config["swiftPM"]["swiftSDKsDirectory"].get<std::string>().ends_with("/sdks"));
    // The user's own file is never replaced.
    write_text_file(project / ".sourcekit-lsp" / "config.json", "{\"mine\":true}");
    CHECK(lsp::write_ios_config(project, dir.path() / "sdks") == lsp::ConfigResult::AlreadyExists);
    CHECK(read_text_file(project / ".sourcekit-lsp" / "config.json").value() == "{\"mine\":true}");
}

TEST_CASE("a session starts, syncs documents and shuts the server down", "[lsp][session]") {
    Harness harness;
    auto session = harness.start();
    CHECK(session->alive());
    CHECK(session->server_name() == "fake-sourcekit");
    CHECK(session->supports_completion());

    // The handshake and the server's own questions were answered.
    CHECK(eventually([&] { return harness.logged_line("server is ready"); }));
    CHECK(eventually([&] { return received(harness.log).size() >= 5; }));
    const auto init = find_message(harness.log, "initialize");
    REQUIRE(init);
    const json& params = (*init)["params"];
    CHECK(params["clientInfo"]["name"] == "WinXcode");
    CHECK(params["rootUri"] == lsp::path_to_uri(harness.dir.path()));
    CHECK(params["capabilities"]["textDocument"]["completion"]["completionItem"]["snippetSupport"] == true);
    CHECK(find_message(harness.log, "initialized"));

    // Replies to "workspace/configuration" match the number of items asked for;
    // unknown requests are refused rather than ignored.
    std::optional<json> configuration, registered, unknown;
    CHECK(eventually([&] {
        for (const json& message : received(harness.log)) {
            if (message.contains("method")) continue;
            if (message["id"] == "cfg-1") configuration = message;
            if (message["id"] == 77) registered = message;
            if (message["id"] == 78) unknown = message;
        }
        return configuration && registered && unknown;
    }));
    CHECK((*configuration)["result"] == json::array({nullptr, nullptr}));
    CHECK((*registered)["result"].is_null());
    CHECK((*unknown)["error"]["code"] == -32601);

    session->open(harness.file, "let a = 1\n", 1);
    session->change(harness.file, "let a = 2\nlet b = 3\n", 2);
    session->save(harness.file);
    session->close(harness.file);
    CHECK(eventually([&] { return find_message(harness.log, "textDocument/didClose").has_value(); }));
    const auto opened = find_message(harness.log, "textDocument/didOpen");
    REQUIRE(opened);
    CHECK((*opened)["params"]["textDocument"]["languageId"] == "swift");
    CHECK((*opened)["params"]["textDocument"]["version"] == 1);
    CHECK((*opened)["params"]["textDocument"]["uri"] == lsp::path_to_uri(harness.file));
    const auto changed = find_message(harness.log, "textDocument/didChange");
    REQUIRE(changed);
    CHECK((*changed)["params"]["textDocument"]["version"] == 2);
    CHECK((*changed)["params"]["contentChanges"] ==
          json::array({json{{"text", "let a = 2\nlet b = 3\n"}}}));
    CHECK(find_message(harness.log, "textDocument/didSave"));

    session->shutdown();
    CHECK_FALSE(session->alive());
    CHECK(find_message(harness.log, "shutdown"));
    CHECK(find_message(harness.log, "exit"));
}

TEST_CASE("diagnostics from the server arrive with the file they belong to", "[lsp][session]") {
    Harness harness;
    auto session = harness.start();
    session->open(harness.file, "let ok = 1\nlet bad = ERROR\n", 1);
    REQUIRE(eventually([&] {
        const std::lock_guard lock(harness.mutex);
        return !harness.diagnostics.empty();
    }));
    {
        const std::lock_guard lock(harness.mutex);
        CHECK(harness.diagnostics.back().first == harness.file.lexically_normal());
        REQUIRE(harness.diagnostics.back().second.size() == 1);
        const lsp::Diagnostic& diagnostic = harness.diagnostics.back().second[0];
        CHECK(diagnostic.range.start == lsp::Position{1, 10});
        CHECK(diagnostic.range.end == lsp::Position{1, 15});
        CHECK(diagnostic.severity == 1);
        CHECK(diagnostic.message == "found the word ERROR");
    }
    // Fixing the code clears them.
    session->change(harness.file, "let ok = 1\nlet bad = 2\n", 2);
    CHECK(eventually([&] {
        const std::lock_guard lock(harness.mutex);
        return harness.diagnostics.back().second.empty();
    }));
}

TEST_CASE("completion asks at a position and returns plain text edits", "[lsp][session]") {
    Harness harness;
    auto session = harness.start();
    const std::string text = "import SwiftUI\nstruct V {\n    var a = VSt\n    pr\n    x.co\n    y.\n}\n";
    session->open(harness.file, text, 1);

    const auto complete = [&](int line, int character, std::optional<char> trigger = {}) {
        lsp::CompletionRequest request = session->complete(harness.file, {line, character}, trigger);
        REQUIRE(eventually([&] { return request.ready(); }));
        return request.take();
    };

    SECTION("a type prefix") {
        const auto list = complete(2, 15);  // after "VSt"
        REQUIRE(list.items.size() == 1);
        CHECK(list.items[0].label == "VStack");
        CHECK(list.items[0].insert_text == "VStack");
        REQUIRE(list.items[0].replace.has_value());
        CHECK(list.items[0].replace->start == lsp::Position{2, 12});
        CHECK(list.items[0].replace->end == lsp::Position{2, 15});
        CHECK(std::string(lsp::completion_kind_name(list.items[0].kind)) == "struct");
        const auto request = find_message(harness.log, "textDocument/completion");
        REQUIRE(request);
        CHECK((*request)["params"]["context"]["triggerKind"] == 1);
        CHECK((*request)["params"]["position"] == json({{"line", 2}, {"character", 15}}));
    }
    SECTION("a function becomes its text") {
        const auto list = complete(3, 6);  // after "pr"
        REQUIRE(list.items.size() == 1);
        CHECK(list.items[0].label == "print(_:)");
        CHECK(list.items[0].insert_text == "print(items)");
        CHECK(list.items[0].filter_text == "print");
    }
    SECTION("members after a dot, when the dot was typed") {
        const auto list = complete(5, 6, '.');
        REQUIRE(list.items.size() == 2);
        CHECK(list.items[0].label == "count");
        CHECK(list.items[1].insert_text == "map { transform }");
        const auto request = find_message(harness.log, "textDocument/completion");
        REQUIRE(request);
        CHECK((*request)["params"]["context"]["triggerKind"] == 2);
        CHECK((*request)["params"]["context"]["triggerCharacter"] == ".");
    }
    SECTION("members narrowed by a prefix") {
        const auto list = complete(4, 8);
        REQUIRE(list.items.size() == 1);
        CHECK(list.items[0].label == "count");
    }
}

TEST_CASE("a completion nobody wants any more can be cancelled", "[lsp][session]") {
    Harness harness;
    auto session = harness.start();
    session->open(harness.file, "HANG\n", 1);
    lsp::CompletionRequest request = session->complete(harness.file, {0, 0});
    std::this_thread::sleep_for(200ms);
    CHECK_FALSE(request.ready());
    session->cancel(request);
    REQUIRE(eventually([&] { return request.ready(); }));
    try {
        request.take();
        FAIL("expected the cancelled request to fail");
    } catch (const lsp::LspError& error) {
        CHECK(error.code() == -32800);
    }
    CHECK(find_message(harness.log, "$/cancelRequest"));
    CHECK(session->alive());
}

TEST_CASE("a server that dies is noticed and its requests fail", "[lsp][session]") {
    Harness harness;
    auto session = harness.start("lsp-crash");
    REQUIRE(eventually([&] { return !session->alive(); }));
    lsp::CompletionRequest request = session->complete(harness.file, {0, 0});
    REQUIRE(eventually([&] { return request.ready(); }));
    CHECK_THROWS_AS(request.take(), lsp::LspError);
    // Documents can still be "sent"; nothing throws.
    CHECK_NOTHROW(session->open(harness.file, "x", 1));
    CHECK_NOTHROW(session->shutdown());
}

TEST_CASE("a server that never answers initialize is given up on", "[lsp][session]") {
    Harness harness;
    auto options = harness.options("lsp-mute");
    options.initialize_timeout = 300ms;
    CHECK_THROWS_WITH(lsp::Session::start(options, {}), ContainsSubstring("did not answer"));
}

TEST_CASE("a missing server executable is reported", "[lsp][session]") {
    Harness harness;
    auto options = harness.options();
    options.executable = harness.dir.path() / "no-such-server.exe";
    CHECK_THROWS_AS(lsp::Session::start(options, {}), process::ProcessError);
}
