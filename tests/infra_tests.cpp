#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <mutex>
#include <string>
#include <thread>

#include "memory_stream.hpp"
#include "winx/framing.hpp"
#include "winx/process.hpp"

using namespace winx;
using namespace std::chrono_literals;

TEST_CASE("framed messages round-trip, however the bytes are chunked", "[framing]") {
    auto pair = test::make_stream_pair();
    framing::write_message(*pair.client, R"({"a":1})");
    framing::write_message(*pair.client, "second");

    framing::MessageReader reader(*pair.server);
    CHECK(reader.read(1s) == R"({"a":1})");
    CHECK(reader.read(1s) == "second");
    CHECK_FALSE(reader.read(20ms).has_value());  // nothing more yet

    SECTION("a message that arrives in pieces") {
        const std::string frame = "Content-Length: 11\r\n\r\nhello world";
        for (const char c : frame) test::send_text(*pair.client, std::string(1, c));
        CHECK(reader.read(1s) == "hello world");
    }
    SECTION("extra headers and lower-case names are accepted") {
        test::send_text(*pair.client,
                        "content-type: application/vscode-jsonrpc; charset=utf-8\r\n"
                        "content-length: 2\r\n\r\nok");
        CHECK(reader.read(1s) == "ok");
    }
    SECTION("the body is counted in bytes, not characters") {
        const std::string text = "h\xC3\xA9llo";  // 6 bytes
        framing::write_message(*pair.client, text);
        CHECK(reader.read(1s) == text);
    }
}

TEST_CASE("malformed framing is rejected", "[framing]") {
    auto pair = test::make_stream_pair();
    framing::MessageReader reader(*pair.server, 100);

    SECTION("no Content-Length") {
        test::send_text(*pair.client, "Foo: bar\r\n\r\nxx");
        CHECK_THROWS_AS(reader.read(1s), framing::FramingError);
    }
    SECTION("a non-numeric length") {
        test::send_text(*pair.client, "Content-Length: abc\r\n\r\n");
        CHECK_THROWS_AS(reader.read(1s), framing::FramingError);
    }
    SECTION("a message over the limit") {
        test::send_text(*pair.client, "Content-Length: 101\r\n\r\n");
        CHECK_THROWS_AS(reader.read(1s), framing::FramingError);
    }
    SECTION("a closed peer") {
        pair.client.reset();
        CHECK_THROWS_AS(reader.read(1s), net::ConnectionClosed);
    }
}

TEST_CASE("a child process is driven over its standard streams", "[process]") {
    const std::filesystem::path server = WINX_FAKE_SERVER_PATH;

    SECTION("input comes back out, and closing input ends the child") {
        auto child = process::Child::start(server, {"echo"});
        framing::write_message(*child, "ping");
        framing::MessageReader reader(*child);
        CHECK(reader.read(5s) == "ping");
        CHECK(child->running());
        child->close_input();
        CHECK(child->wait_for_exit(5s));
        CHECK(child->exit_code() == 0);
    }
    SECTION("stderr is reported line by line") {
        std::mutex mutex;
        std::vector<std::string> lines;
        process::Child::Spawn spawn;
        spawn.on_stderr = [&](std::string_view line) {
            const std::lock_guard lock(mutex);
            lines.emplace_back(line);
        };
        auto child = process::Child::start(server, {"stderr"}, spawn);
        REQUIRE(child->wait_for_exit(5s));
        for (int i = 0; i < 100; ++i) {
            {
                const std::lock_guard lock(mutex);
                if (lines.size() == 2) break;
            }
            std::this_thread::sleep_for(20ms);
        }
        const std::lock_guard lock(mutex);
        CHECK(lines == std::vector<std::string>{"first problem", "second problem"});
    }
    SECTION("the exit code is reported and a closed stdout reads as end of stream") {
        auto child = process::Child::start(server, {"exit", "7"});
        REQUIRE(child->wait_for_exit(5s));
        CHECK(child->exit_code() == 7);
        std::uint8_t byte = 0;
        CHECK(child->wait_readable(100ms));
        CHECK(child->recv_some({&byte, 1}) == 0);
    }
    SECTION("terminate stops a child that would otherwise wait for input") {
        auto child = process::Child::start(server, {"echo"});
        CHECK(child->running());
        child->terminate();
        CHECK(child->wait_for_exit(5s));
    }
    SECTION("a missing executable is an error") {
        CHECK_THROWS_AS(process::Child::start(server.parent_path() / "no-such-tool.exe", {}),
                        process::ProcessError);
    }
}
