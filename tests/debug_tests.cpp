#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include <atomic>
#include <thread>

#include <functional>
#include <mutex>
#include <memory>
#include <string>
#include <vector>
#include <span>
#include "memory_stream.hpp"
#include "winx/debug_services.hpp"
#include "winx/device_services.hpp"
#include "winx/gdb_remote.hpp"
#include "winx/lockdown.hpp"
#include "winx/plist.hpp"

using namespace winx;
using namespace std::chrono_literals;
using Catch::Matchers::ContainsSubstring;

namespace {

std::string checksum(std::string_view body) {
    unsigned sum = 0;
    for (const char c : body) sum += static_cast<unsigned char>(c);
    static constexpr char kDigits[] = "0123456789abcdef";
    return {kDigits[(sum >> 4) & 0xf], kDigits[sum & 0xf]};
}

void send(net::Stream& stream, std::string_view text) {
    stream.send_all(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(text.data()),
                                                  text.size()));
}

// A debugserver that answers each packet from a script and records them.
class FakeDebugServer {
public:
    using Script = std::function<std::string(const std::string& request)>;

    FakeDebugServer(std::unique_ptr<net::Stream> stream, Script script)
        : stream_(std::move(stream)), script_(std::move(script)) {
        thread_ = std::jthread([this](std::stop_token stop) {
            device::rsp::PacketReader reader(*stream_);
            try {
                while (!stop.stop_requested()) {
                    const auto item = reader.read(20ms);
                    if (!item || item->kind != device::rsp::Item::Kind::Packet) continue;
                    send(*stream_, "+");
                    {
                        const std::lock_guard lock(mutex_);
                        requests_.push_back(item->payload);
                    }
                    const std::string reply = script_(item->payload);
                    if (reply == "<silence>") continue;
                    send(*stream_, reply.starts_with("$") ? reply : device::rsp::encode_packet(reply));
                }
            } catch (const std::exception&) {
            }
        });
    }
    std::vector<std::string> requests() {
        const std::lock_guard lock(mutex_);
        return requests_;
    }

private:
    std::unique_ptr<net::Stream> stream_;
    Script script_;
    std::mutex mutex_;
    std::vector<std::string> requests_;
    std::jthread thread_;
};

}  // namespace

TEST_CASE("RSP packets are framed, escaped and checked", "[rsp]") {
    using namespace device::rsp;
    CHECK(encode_packet("OK") == "$OK#9a");
    CHECK(encode_packet("") == "$#00");
    CHECK(hex_encode("A/b") == "412f62");
    CHECK(hex_decode("412f62") == "A/b");
    CHECK_THROWS_AS(hex_decode("4"), RspError);
    CHECK_THROWS_AS(hex_decode("zz"), RspError);

    auto pair = test::make_stream_pair();
    PacketReader reader(*pair.server);

    SECTION("reserved bytes survive a round trip") {
        const std::string payload = "a#b$c}d*e";
        const std::string wire = encode_packet(payload);
        CHECK(wire.find('#') == wire.size() - 3);  // only the checksum marker is bare
        send(*pair.client, wire);
        const auto item = reader.read(1s);
        REQUIRE(item);
        CHECK(item->payload == payload);
        CHECK(item->checksum_ok);
    }
    SECTION("run-length encoding is expanded") {
        const std::string raw = "0* ";  // '0' repeated 32 - 29 = 3 more times
        send(*pair.client, "$" + raw + "#" + checksum(raw));
        const auto item = reader.read(1s);
        REQUIRE(item);
        CHECK(item->payload == "0000");
        CHECK(item->checksum_ok);
    }
    SECTION("a wrong checksum is reported, acks and interrupts are separate items") {
        send(*pair.client, "+-$OK#00\x03");
        CHECK(reader.read(1s)->kind == Item::Kind::Ack);
        CHECK(reader.read(1s)->kind == Item::Kind::Nack);
        const auto packet = reader.read(1s);
        REQUIRE(packet);
        CHECK_FALSE(packet->checksum_ok);
        CHECK(reader.read(1s)->kind == Item::Kind::Interrupt);
    }
    SECTION("a packet split across reads is assembled") {
        const std::string wire = encode_packet("qSupported");
        for (const char c : wire) send(*pair.client, std::string(1, c));
        CHECK(reader.read(1s)->payload == "qSupported");
    }
    SECTION("nothing complete means no item") {
        send(*pair.client, "$abc");
        CHECK_FALSE(reader.read(30ms).has_value());
    }
}

TEST_CASE("launching an app speaks the debugserver handshake", "[rsp]") {
    using namespace device::rsp;
    auto pair = test::make_stream_pair();
    std::string console;
    Client client(*pair.client, [&](const std::string& text) { console += text; }, 2s);

    SECTION("settings, arguments and environment, in order") {
        FakeDebugServer server(std::move(pair.server), [](const std::string&) { return "OK"; });
        LaunchRequest request;
        request.executable = "/private/var/containers/Bundle/Application/X/Hello.app/Hello";
        request.arguments = {"-flag", "two words"};
        request.environment = {{"FOO", "bar"}};
        launch(client, request);

        const auto requests = server.requests();
        REQUIRE(requests.size() == 5);
        CHECK(requests[0] == "QSetDetachOnError:1");
        CHECK(requests[1] == "QSetDisableASLR:1");
        CHECK(requests[2] == "QEnvironmentHexEncoded:" + hex_encode("FOO=bar"));
        CHECK(requests[4] == "qLaunchSuccess");

        // A<hex length>,<index>,<hex>, one group per argument.
        std::string expected = "A";
        int index = 0;
        for (const std::string& argument : {request.executable, std::string("-flag"),
                                            std::string("two words")}) {
            if (index) expected += ',';
            expected += std::to_string(argument.size() * 2) + "," + std::to_string(index++) + "," +
                        hex_encode(argument);
        }
        CHECK(requests[3] == expected);
    }
    SECTION("servers that do not know a setting say so with an empty reply") {
        FakeDebugServer server(std::move(pair.server), [](const std::string& request) {
            return request.starts_with("QSet") ? std::string() : std::string("OK");
        });
        LaunchRequest request;
        request.executable = "/a.app/a";
        CHECK_NOTHROW(launch(client, request));
    }
    SECTION("a refusal carries the server's own words") {
        FakeDebugServer server(std::move(pair.server), [](const std::string& request) {
            if (request.starts_with("A")) return "E09;" + hex_encode("the app has no get-task-allow");
            return std::string("OK");
        });
        LaunchRequest request;
        request.executable = "/a.app/a";
        CHECK_THROWS_WITH(launch(client, request), ContainsSubstring("get-task-allow"));
    }
    SECTION("console output before the reply is delivered, not mistaken for it") {
        FakeDebugServer server(std::move(pair.server), [](const std::string& request) {
            if (request == "qLaunchSuccess") {
                return encode_packet("O" + hex_encode("hello\n")) + encode_packet("OK");
            }
            return std::string("OK");
        });
        LaunchRequest request;
        request.executable = "/a.app/a";
        launch(client, request);
        CHECK(console == "hello\n");
    }
    SECTION("a server that stays silent is reported") {
        FakeDebugServer server(std::move(pair.server),
                               [](const std::string&) { return std::string("<silence>"); });
        Client impatient(*pair.client, {}, 100ms);
        CHECK_THROWS_WITH(impatient.exchange("qLaunchSuccess"), ContainsSubstring("did not answer"));
    }
}

TEST_CASE("the relay passes bytes between a debugger and the device", "[relay]") {
    auto pair = test::make_stream_pair();
    std::string seen_by_device;
    std::mutex mutex;
    std::jthread device_side([&](std::stop_token stop) {
        std::uint8_t buffer[256];
        while (!stop.stop_requested()) {
            if (!pair.server->wait_readable(20ms)) continue;
            const std::size_t count = pair.server->recv_some(buffer);
            if (count == 0) return;
            {
                const std::lock_guard lock(mutex);
                seen_by_device.append(reinterpret_cast<const char*>(buffer), count);
            }
            send(*pair.server, "echo:" + std::string(reinterpret_cast<const char*>(buffer), count));
        }
    });

    std::vector<std::pair<bool, std::string>> trace;
    std::mutex trace_mutex;
    device::DebugRelay relay(std::move(pair.client), [&](bool from_device, std::string_view bytes) {
        const std::lock_guard lock(trace_mutex);
        trace.emplace_back(from_device, std::string(bytes));
    });
    REQUIRE(relay.port() != 0);
    CHECK_FALSE(relay.client_connected());

    net::Socket debugger = net::Socket::connect_tcp("127.0.0.1", relay.port());
    send(debugger, "+$qSupported#37");
    std::string reply;
    for (int i = 0; i < 100 && reply.size() < 20; ++i) {
        if (!debugger.wait_readable(50ms)) continue;
        std::uint8_t buffer[64];
        const std::size_t count = debugger.recv_some(buffer);
        if (count == 0) break;
        reply.append(reinterpret_cast<const char*>(buffer), count);
    }
    CHECK(reply == "echo:+$qSupported#37");
    CHECK(relay.client_connected());
    {
        const std::lock_guard lock(mutex);
        CHECK(seen_by_device == "+$qSupported#37");
    }
    {
        const std::lock_guard lock(trace_mutex);
        REQUIRE(trace.size() >= 2);
        CHECK_FALSE(trace.front().first);
    }

    SECTION("it finishes when the debugger hangs up") {
        debugger.close();
        for (int i = 0; i < 100 && !relay.finished(); ++i) std::this_thread::sleep_for(20ms);
        CHECK(relay.finished());
    }
    SECTION("it finishes when the device hangs up") {
        device_side.request_stop();
        device_side.join();
        pair.server.reset();
        for (int i = 0; i < 100 && !relay.finished(); ++i) std::this_thread::sleep_for(20ms);
        CHECK(relay.finished());
    }
}

TEST_CASE("the relay gives up when no debugger connects", "[relay]") {
    auto pair = test::make_stream_pair();
    device::DebugRelay relay(std::move(pair.client), {}, 150ms);
    for (int i = 0; i < 100 && !relay.finished(); ++i) std::this_thread::sleep_for(20ms);
    CHECK(relay.finished());
    CHECK_THAT(relay.failure(), ContainsSubstring("did not connect"));
}

TEST_CASE("looking up an installed app returns where it lives", "[debug]") {
    auto pair = test::make_stream_pair();
    std::jthread service([&] {
        const plist::Value request = device::lockdown_wire::read_message(*pair.server);
        CHECK(request.string_at("Command") == "Lookup");
        const bool known = request.find("ClientOptions")->find("BundleIDs")->as_array()[0].as_string() ==
                           "com.example.Hello";
        plist::Dict reply;
        if (known) {
            reply.set("LookupResult",
                      plist::Dict{{"com.example.Hello",
                                   plist::Dict{{"Path", "/private/var/containers/Bundle/Application/U/Hello.app"},
                                               {"CFBundleExecutable", "Hello"}}}});
        } else {
            reply.set("LookupResult", plist::Dict{});
        }
        device::lockdown_wire::write_message(*pair.server, reply);
        device::lockdown_wire::write_message(*pair.server, plist::Dict{{"Status", "Complete"}});
    });
    device::InstallationProxy proxy(std::move(pair.client));
    SECTION("installed") {
        const auto location = proxy.lookup("com.example.Hello");
        REQUIRE(location);
        CHECK(location->bundle_path == "/private/var/containers/Bundle/Application/U/Hello.app");
        CHECK(location->executable_path() ==
              "/private/var/containers/Bundle/Application/U/Hello.app/Hello");
    }
    SECTION("not installed") {
        CHECK_FALSE(proxy.lookup("com.example.Other").has_value());
    }
}
