#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include <chrono>
#include <filesystem>
#include <thread>

#include "build_support.hpp"
#include "code_intelligence.hpp"
#include "support.hpp"
#include "winx/files.hpp"
#include "winx/text.hpp"

using namespace winx;
using namespace std::chrono_literals;
using Catch::Matchers::ContainsSubstring;
using ide::CodeIntelligence;
namespace fs = std::filesystem;

namespace {

template <class Condition>
bool eventually_polling(CodeIntelligence& intel, Condition condition,
                        std::chrono::milliseconds limit = 8s) {
    const auto deadline = std::chrono::steady_clock::now() + limit;
    while (std::chrono::steady_clock::now() < deadline) {
        intel.poll();
        if (condition()) return true;
        std::this_thread::sleep_for(10ms);
    }
    intel.poll();
    return condition();
}

lsp::CompletionList list_of(std::initializer_list<std::pair<const char*, const char*>> items) {
    lsp::CompletionList list;
    for (const auto& [label, sort] : items) {
        lsp::CompletionItem item;
        item.label = label;
        item.filter_text = label;
        item.sort_text = sort;
        item.insert_text = label;
        list.items.push_back(std::move(item));
    }
    return list;
}

}  // namespace

TEST_CASE("the identifier being typed is found before the cursor", "[intelligence][text]") {
    std::size_t start = 99;
    CHECK(CodeIntelligence::identifier_before("    let value = Tex", 19, &start) == "Tex");
    CHECK(start == 16);
    CHECK(CodeIntelligence::identifier_before("foo.ba", 6, &start) == "ba");
    CHECK(start == 4);
    CHECK(CodeIntelligence::identifier_before("foo.", 4, &start).empty());
    CHECK(start == 4);
    CHECK(CodeIntelligence::identifier_before("snake_case1", 11) == "snake_case1");
    CHECK(CodeIntelligence::identifier_before("caf\xC3\xA9", 5) == "caf\xC3\xA9");  // é is part of it
    CHECK(CodeIntelligence::identifier_before("abc", 99) == "abc");              // clamped
    CHECK(CodeIntelligence::identifier_before("", 0).empty());
}

TEST_CASE("completions are filtered by what has been typed since", "[intelligence][text]") {
    const auto list = list_of({{"Text", "b"}, {"TextField", "c"}, {"text", "d"}, {"Context", "a"},
                               {"VStack", "e"}});
    const auto labels = [&](std::string_view prefix, std::size_t limit = 40) {
        std::vector<std::string> out;
        for (const auto* item : CodeIntelligence::filter(list, prefix, limit)) out.push_back(item->label);
        return out;
    };
    // Empty prefix: everything, in the server's order.
    CHECK(labels("") == std::vector<std::string>{"Context", "Text", "TextField", "text", "VStack"});
    // Case-exact prefixes first, then other cases, then substrings.
    CHECK(labels("Tex") == std::vector<std::string>{"Text", "TextField", "text", "Context"});
    CHECK(labels("tex") == std::vector<std::string>{"text", "Text", "TextField", "Context"});
    CHECK(labels("VS") == std::vector<std::string>{"VStack"});
    CHECK(labels("zzz").empty());
    CHECK(labels("", 2).size() == 2);
}

TEST_CASE("editor glyph columns and LSP UTF-16 columns convert both ways", "[intelligence][text]") {
    const std::string line = "a\xC3\xA9\xF0\x9F\x98\x80z";  // a é 😀 z
    CHECK(CodeIntelligence::utf16_column(line, 0) == 0);
    CHECK(CodeIntelligence::utf16_column(line, 2) == 2);
    CHECK(CodeIntelligence::utf16_column(line, 3) == 4);  // after the emoji
    CHECK(CodeIntelligence::utf16_column(line, 4) == 5);
    CHECK(CodeIntelligence::utf16_column(line, 99) == 5);
    CHECK(CodeIntelligence::glyph_index(line, 0) == 0);
    CHECK(CodeIntelligence::glyph_index(line, 4) == 3);
    CHECK(CodeIntelligence::glyph_index(line, 5) == 4);
    CHECK(CodeIntelligence::glyph_index(line, 99) == 4);
}

TEST_CASE("an answer is reused only while it still applies", "[intelligence][text]") {
    ide::CompletionResult result;
    result.file = "C:/p/a.swift";
    result.at = {3, 9};
    result.anchor = {6, "Tex"};
    CHECK(result.covers("C:/p/a.swift", 3, 6, "Tex"));
    CHECK(result.covers("C:/p/a.swift", 3, 6, "Text"));        // typing on narrows it
    CHECK_FALSE(result.covers("C:/p/a.swift", 3, 6, "Te"));    // backspacing needs a new answer
    CHECK_FALSE(result.covers("C:/p/a.swift", 3, 6, "Tab"));
    CHECK_FALSE(result.covers("C:/p/a.swift", 4, 6, "Tex"));   // another line
    CHECK_FALSE(result.covers("C:/p/a.swift", 3, 7, "Tex"));   // another word
    CHECK_FALSE(result.covers("C:/p/b.swift", 3, 6, "Tex"));   // another file
    CHECK(result.covers("C:\\p\\a.swift", 3, 6, "Tex"));         // the same path spelled differently
    result.list.incomplete = true;
    CHECK_FALSE(result.covers("C:/p/a.swift", 3, 6, "Text"));  // the server has more
}

TEST_CASE("a completion is applied at the word, whatever range the server named", "[intelligence][text]") {
    lsp::CompletionItem item;
    item.label = "count";
    item.insert_text = "count";
    CHECK(CodeIntelligence::completion_text(item, "x.co", 0, 2) == "count");

    // The server replaces from the dot: its text repeats the dot, which is
    // already in the document.
    item.insert_text = ".count";
    item.replace = lsp::Range{{0, 1}, {0, 4}};
    CHECK(CodeIntelligence::completion_text(item, "x.co", 0, 2) == "count");
    // A range that starts before the word but whose text does not match what is
    // there cannot be applied by replacing the word alone.
    item.insert_text = "?.count";
    CHECK_FALSE(CodeIntelligence::completion_text(item, "x.co", 0, 2).has_value());
    // A range on another line is not our business.
    item.replace = lsp::Range{{4, 0}, {4, 4}};
    item.insert_text = "count";
    CHECK(CodeIntelligence::completion_text(item, "x.co", 0, 2) == "count");
}

TEST_CASE("without a server the state says so", "[intelligence]") {
    CodeIntelligence intel;
    CHECK(intel.state() == CodeIntelligence::State::Off);
    intel.start("C:/project", std::nullopt);
    CHECK(intel.state() == CodeIntelligence::State::NoServer);
    CHECK_THAT(intel.message(), ContainsSubstring("sourcekit-lsp.exe"));
    // Everything else is harmless.
    intel.opened("C:/project/a.swift", "x");
    intel.request_completion("C:/project/a.swift", {0, 0}, std::nullopt);
    CHECK_FALSE(intel.completion_pending());
    CHECK_FALSE(intel.poll());
}

TEST_CASE("a server that cannot start is a failure with a reason", "[intelligence]") {
    const test::TempDir dir("winx_intel_fail");
    CodeIntelligence intel;
    intel.start(dir.path(), dir.path() / "missing.exe");
    CHECK(intel.state() == CodeIntelligence::State::Starting);
    REQUIRE(eventually_polling(intel, [&] { return intel.state() != CodeIntelligence::State::Starting; }));
    CHECK(intel.state() == CodeIntelligence::State::Failed);
    CHECK_FALSE(intel.message().empty());
}

TEST_CASE("documents, diagnostics and completion flow through the server", "[intelligence]") {
    const test::TempDir dir("winx_intel");
    const test::ScopedEnv log("WINX_FAKE_LSP_LOG", to_utf8((dir.path() / "server.log").wstring()));
    const fs::path file = dir.path() / "Sources" / "App" / "a.swift";

    CodeIntelligence intel;
    // Opened before the server is up: remembered and sent once it is.
    intel.opened(file, "let x = ERROR\n");
    intel.start(dir.path(), fs::path(WINX_FAKE_SERVER_PATH), {"lsp"});
    CHECK(intel.state() == CodeIntelligence::State::Starting);
    REQUIRE(eventually_polling(intel, [&] { return intel.state() != CodeIntelligence::State::Starting; }));
    REQUIRE(intel.state() == CodeIntelligence::State::Ready);
    CHECK(intel.server_name() == "fake-sourcekit");

    // The text that was waiting reached the server, which found the error.
    REQUIRE(eventually_polling(intel, [&] { return intel.diagnostics(file) != nullptr; }));
    REQUIRE(intel.diagnostics(file)->size() == 1);
    CHECK(intel.diagnostics(file)->front().range.start == lsp::Position{0, 8});
    // A server that spells the path differently still matches.
    CHECK(intel.diagnostics(dir.path() / "SOURCES" / "app" / "A.swift") != nullptr);
    CHECK(eventually_polling(intel, [&] {
        return std::any_of(intel.server_log().begin(), intel.server_log().end(), [](const std::string& line) {
            return line.find("server is ready") != std::string::npos;
        });
    }));

    SECTION("editing refreshes diagnostics") {
        intel.changed(file, "let x = 1\n");
        REQUIRE(eventually_polling(intel, [&] { return intel.diagnostics(file)->empty(); }));
    }
    SECTION("completion arrives once and can be cleared") {
        intel.changed(file, "import SwiftUI\nlet v = VSt\n");
        intel.request_completion(file, {1, 11}, std::nullopt);
        CHECK(intel.completion_pending());
        REQUIRE(eventually_polling(intel, [&] { return intel.completion().has_value(); }));
        CHECK_FALSE(intel.completion_pending());
        REQUIRE(intel.completion()->list.items.size() == 1);
        CHECK(intel.completion()->list.items[0].label == "VStack");
        CHECK(intel.completion()->at == lsp::Position{1, 11});
        CHECK(intel.completion()->file == file);
        const std::size_t serial = intel.completion()->serial;
        intel.clear_completion();
        CHECK_FALSE(intel.completion().has_value());
        intel.request_completion(file, {1, 11}, std::nullopt);
        REQUIRE(eventually_polling(intel, [&] { return intel.completion().has_value(); }));
        CHECK(intel.completion()->serial > serial);
    }
    SECTION("a newer request replaces one still waiting") {
        intel.changed(file, "HANG\n");
        intel.request_completion(file, {0, 0}, std::nullopt);
        std::this_thread::sleep_for(100ms);
        intel.poll();
        CHECK(intel.completion_pending());
        intel.changed(file, "pr\n");
        intel.request_completion(file, {0, 2}, std::nullopt);
        REQUIRE(eventually_polling(intel, [&] { return intel.completion().has_value(); }));
        CHECK(intel.completion()->list.items.at(0).label == "print(_:)");
    }
    SECTION("closing a document forgets its diagnostics") {
        intel.closed(file);
        CHECK(intel.diagnostics(file) == nullptr);
    }
    SECTION("stopping returns to Off") {
        intel.stop();
        CHECK(intel.state() == CodeIntelligence::State::Off);
        CHECK(intel.diagnostics(file) == nullptr);
        CHECK_FALSE(intel.poll());
    }
}

TEST_CASE("a server that dies after starting is reported", "[intelligence]") {
    const test::TempDir dir("winx_intel_crash");
    CodeIntelligence intel;
    intel.start(dir.path(), fs::path(WINX_FAKE_SERVER_PATH), {"lsp-crash"});
    REQUIRE(eventually_polling(intel, [&] { return intel.state() != CodeIntelligence::State::Starting; }));
    REQUIRE(eventually_polling(intel, [&] { return intel.state() == CodeIntelligence::State::Failed; }));
    CHECK_THAT(intel.message(), ContainsSubstring("exited"));
}

TEST_CASE("restarting replaces the old server", "[intelligence]") {
    const test::TempDir dir("winx_intel_restart");
    CodeIntelligence intel;
    intel.start(dir.path(), fs::path(WINX_FAKE_SERVER_PATH), {"lsp-mute"}, 5s);
    CHECK(intel.state() == CodeIntelligence::State::Starting);
    // Starting again does not wait for the first one's handshake.
    intel.start(dir.path(), fs::path(WINX_FAKE_SERVER_PATH), {"lsp"});
    REQUIRE(eventually_polling(intel, [&] { return intel.state() != CodeIntelligence::State::Starting; }));
    CHECK(intel.state() == CodeIntelligence::State::Ready);
}
