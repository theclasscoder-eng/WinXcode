#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include <array>
#include <chrono>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include "fake_core_device.hpp"
#include "fake_device.hpp"
#include "memory_stream.hpp"
#include "winx/core_device_tunnel.hpp"
#include "winx/debug_services.hpp"
#include "winx/remote_xpc.hpp"
#include "winx/userspace_tcp.hpp"
#include "winx/xpc.hpp"

using namespace winx;
using namespace winx::device;
using namespace std::chrono_literals;
using Catch::Matchers::ContainsSubstring;

namespace {

using Bytes = std::vector<std::uint8_t>;

std::string to_hex(std::span<const std::uint8_t> bytes) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string text;
    for (const std::uint8_t byte : bytes) {
        text += kDigits[byte >> 4];
        text += kDigits[byte & 0xF];
    }
    return text;
}

Bytes from_hex(std::string_view hex) {
    Bytes out;
    const auto value = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
        out.push_back(static_cast<std::uint8_t>(value(hex[i]) << 4 | value(hex[i + 1])));
    }
    return out;
}

Bytes bytes_of(std::string_view text) { return Bytes(text.begin(), text.end()); }

// ---- XPC --------------------------------------------------------------------

xpc::Value sample_value() {
    using xpc::Value;
    return Value::dictionary({
        {"null", Value::null()},
        {"yes", Value::boolean(true)},
        {"no", Value::boolean(false)},
        {"signed", Value::int64(-42)},
        {"unsigned", Value::uint64(0x0100000000000006ULL)},
        {"real", Value::real(2.5)},
        {"date", Value::date(-1'000'000'000)},
        {"data", Value::data({1, 2, 3, 4, 5})},
        {"text", Value::string("héllo")},
        {"id", Value::uuid({0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15})},
        {"list", Value::array({Value::string("a"), Value::uint64(7), Value::dictionary()})},
        {"nested", Value::dictionary({{"inner", Value::dictionary({{"deep", Value::string("x")}})}})},
    });
}

}  // namespace

TEST_CASE("XPC messages survive a round trip", "[xpc]") {
    xpc::Message message;
    message.flags = xpc::flags::kAlwaysSet | xpc::flags::kDataPresent | xpc::flags::kReply;
    message.message_id = 0x1122334455667788ULL;
    message.payload = sample_value();

    const Bytes wire = xpc::encode_message(message);
    REQUIRE(xpc::message_size(wire) == wire.size());
    const xpc::Message decoded = xpc::decode_message(wire);
    CHECK(decoded.flags == message.flags);
    CHECK(decoded.message_id == message.message_id);
    REQUIRE(decoded.payload);
    CHECK(*decoded.payload == *message.payload);
    CHECK(*decoded.payload->find("unsigned")->as_uint() == 0x0100000000000006ULL);
    CHECK(*decoded.payload->find("signed")->as_int() == -42);
    CHECK(*decoded.payload->find("text")->as_string() == "héllo");
}

TEST_CASE("XPC encoding follows the documented layout", "[xpc]") {
    // {"a": uint64 1}, message id 1, flags ALWAYS_SET | DATA_PRESENT.
    xpc::Message message;
    message.flags = xpc::flags::kAlwaysSet | xpc::flags::kDataPresent;
    message.message_id = 1;
    message.payload = xpc::Value::dictionary({{"a", xpc::Value::uint64(1)}});
    const std::string expected =
        "920bb029"          // wrapper magic
        "01010000"          // flags
        "2400000000000000"  // body size: 36
        "0100000000000000"  // message id
        "42371342"          // payload magic
        "05000000"          // protocol version
        "00f00000"          // dictionary
        "14000000"          // 20 bytes follow
        "01000000"          // one entry
        "61000000"          // key "a", padded to four bytes
        "00400000"          // uint64
        "0100000000000000";
    CHECK(to_hex(xpc::encode_message(message)) == expected);

    // Strings carry their terminator in the length and are padded to four bytes.
    xpc::Message text;
    text.payload = xpc::Value::string("abcd");
    const Bytes wire = xpc::encode_message(text);
    CHECK(to_hex(std::span(wire).subspan(32)) == "00900000" "05000000" "6162636400000000");
}

TEST_CASE("a bare XPC control message has no payload", "[xpc]") {
    xpc::Message message;
    message.flags = xpc::flags::kAlwaysSet | xpc::flags::kInitHandshake;
    const Bytes wire = xpc::encode_message(message);
    CHECK(wire.size() == xpc::kWrapperHeaderSize);
    const xpc::Message decoded = xpc::decode_message(wire);
    CHECK_FALSE(decoded.payload.has_value());
    CHECK(decoded.flags == message.flags);
}

TEST_CASE("XPC message sizes are known once the header has arrived", "[xpc]") {
    xpc::Message message;
    message.payload = sample_value();
    const Bytes wire = xpc::encode_message(message);
    CHECK_FALSE(xpc::message_size(std::span(wire).first(3)).has_value());
    CHECK_FALSE(xpc::message_size(std::span(wire).first(23)).has_value());
    CHECK(xpc::message_size(std::span(wire).first(24)) == wire.size());
    CHECK_THROWS(xpc::message_size(from_hex("deadbeef")));
    // A first byte that cannot start the magic is refused at once.
    CHECK_THROWS(xpc::message_size(from_hex("00")));
    CHECK_NOTHROW(xpc::message_size(from_hex("92")));
}

TEST_CASE("malformed XPC payloads are not trusted", "[xpc]") {
    xpc::Message message;
    message.payload = xpc::Value::dictionary({{"k", xpc::Value::string("value")}});
    Bytes wire = xpc::encode_message(message);

    SECTION("a truncated message is refused") {
        wire.pop_back();
        CHECK_THROWS(xpc::decode_message(wire));
    }
    SECTION("a dictionary claiming more entries than fit yields no payload") {
        // The entry count sits right after the payload header, type and length.
        wire[xpc::kWrapperHeaderSize + 8 + 8] = 0xFF;
        CHECK_FALSE(xpc::decode_message(wire).payload.has_value());
    }
    SECTION("an unknown object type yields no payload") {
        wire[xpc::kWrapperHeaderSize + 8 + 1] = 0x77;
        CHECK_FALSE(xpc::decode_message(wire).payload.has_value());
    }
    SECTION("objects nested without bound are stopped") {
        Bytes body = from_hex("4213374205000000");
        for (int i = 0; i < 200; ++i) {
            // dictionary { "k": <next> }, length patched to a plausible value
            const Bytes layer = from_hex("00f00000" "ffffff00" "01000000" "6b000000");
            body.insert(body.end(), layer.begin(), layer.end());
        }
        Bytes message_bytes = from_hex("920bb029" "01000000");
        for (int i = 0; i < 8; ++i) message_bytes.push_back(static_cast<std::uint8_t>(body.size() >> (8 * i)));
        message_bytes.insert(message_bytes.end(), 8, 0);
        message_bytes.insert(message_bytes.end(), body.begin(), body.end());
        CHECK_FALSE(xpc::decode_message(message_bytes).payload.has_value());
    }
}

TEST_CASE("XPC values convert only to what they are", "[xpc]") {
    const xpc::Value big = xpc::Value::uint64(UINT64_MAX);
    CHECK_FALSE(big.as_int().has_value());
    CHECK(big.as_uint() == UINT64_MAX);
    CHECK_FALSE(xpc::Value::int64(-1).as_uint().has_value());
    CHECK(xpc::Value::string("x").as_string() != nullptr);
    CHECK(xpc::Value::string("x").as_data() == nullptr);
    CHECK(xpc::Value::dictionary().find("k") == nullptr);
    xpc::Value dictionary = xpc::Value::dictionary();
    dictionary.set("k", xpc::Value::boolean(true));
    dictionary.set("k", xpc::Value::boolean(false));
    CHECK(dictionary.as_dictionary()->size() == 1);
    CHECK(*dictionary.find("k")->as_bool() == false);
    CHECK_THROWS(xpc::Value::string("x").set("k", xpc::Value()));
}

// ---- IPv6 and TCP packets ------------------------------------------------------------

TEST_CASE("IPv6 addresses parse and format", "[tunnel]") {
    using namespace tunnel;
    CHECK(format_ipv6(*parse_ipv6("fd12:3456:789a::2")) == "fd12:3456:789a::2");
    CHECK(format_ipv6(*parse_ipv6("::1")) == "::1");
    CHECK(format_ipv6(*parse_ipv6("::")) == "::");
    CHECK(format_ipv6(*parse_ipv6("1::")) == "1::");
    CHECK(format_ipv6(*parse_ipv6("FE80:0:0:0:1:0:0:2")) == "fe80::1:0:0:2");
    CHECK(format_ipv6(*parse_ipv6("1:2:3:4:5:6:7:8")) == "1:2:3:4:5:6:7:8");
    CHECK(to_hex(*parse_ipv6("fd12:3456:789a::2")) == "fd123456789a00000000000000000002");
    for (const char* bad : {"", ":", ":::", "1::2::3", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "12345::",
                            "g::1", "::1%en0", "1.2.3.4", "1:2:3:4:5:6:7::8", ":1::2", "1::2:"}) {
        INFO(bad);
        CHECK_FALSE(parse_ipv6(bad).has_value());
    }
}

TEST_CASE("TCP packets match an independently computed encoding", "[tunnel]") {
    using namespace tunnel;
    const Ipv6Address client = *parse_ipv6("fd12:3456:789a::2");
    const Ipv6Address server = *parse_ipv6("fd12:3456:789a::1");

    TcpSegment data;
    data.source_port = 50000;
    data.destination_port = 49152;
    data.sequence = 0x01020304;
    data.acknowledgement = 0x0a0b0c0d;
    data.flags = tcp_flag::kPsh | tcp_flag::kAck;
    data.window = 65535;
    data.payload = bytes_of("hello");
    const Bytes packet = build_tcp_packet(client, server, data);
    CHECK(to_hex(packet) ==
          "6000000000190640fd123456789a00000000000000000002fd123456789a00000000000000000001"
          "c350c000010203040a0b0c0d5018ffff7a7c000068656c6c6f");

    TcpSegment syn;
    syn.source_port = 50000;
    syn.destination_port = 49152;
    syn.sequence = 0xFFFFF000;
    syn.flags = tcp_flag::kSyn;
    syn.window = 65535;
    syn.mss = 1220;
    CHECK(to_hex(build_tcp_packet(client, server, syn)) ==
          "6000000000180640fd123456789a00000000000000000002fd123456789a00000000000000000001"
          "c350c000fffff000000000006002ffffd1ba0000020404c4");

    SECTION("parsing recovers every field") {
        const auto parsed = parse_ipv6_packet(packet);
        REQUIRE(parsed);
        CHECK(parsed->source == client);
        CHECK(parsed->destination == server);
        const auto segment = parse_tcp_segment(*parsed);
        REQUIRE(segment);
        CHECK(segment->source_port == 50000);
        CHECK(segment->destination_port == 49152);
        CHECK(segment->sequence == 0x01020304);
        CHECK(segment->acknowledgement == 0x0a0b0c0d);
        CHECK(segment->flags == (tcp_flag::kPsh | tcp_flag::kAck));
        CHECK(segment->window == 65535);
        CHECK(segment->payload == bytes_of("hello"));
        CHECK_FALSE(segment->mss.has_value());
    }
    SECTION("the MSS option is read back") {
        const auto parsed = parse_ipv6_packet(build_tcp_packet(client, server, syn));
        REQUIRE(parsed);
        const auto segment = parse_tcp_segment(*parsed);
        REQUIRE(segment);
        CHECK(segment->mss == 1220);
    }
    SECTION("a damaged payload fails its checksum") {
        Bytes damaged = packet;
        damaged.back() ^= 0x01;
        const auto parsed = parse_ipv6_packet(damaged);
        REQUIRE(parsed);
        CHECK_FALSE(parse_tcp_segment(*parsed).has_value());
    }
    SECTION("a packet is refused when its length lies") {
        Bytes short_packet = packet;
        short_packet.pop_back();
        CHECK_FALSE(parse_ipv6_packet(short_packet).has_value());
    }
    SECTION("packet sizes are read from the header") {
        CHECK(ipv6_packet_size(packet) == packet.size());
        CHECK_FALSE(ipv6_packet_size(std::span(packet).first(39)).has_value());
        CHECK_FALSE(ipv6_packet_size({}).has_value());
        const Bytes v4 = from_hex("4500001c");
        CHECK_THROWS(ipv6_packet_size(v4));
    }
}

// ---- the TCP state machine --------------------------------------------------------------

namespace {

using namespace tunnel;

constexpr std::uint32_t kDeviceIsn = 5000;
constexpr std::uint32_t kClientIsn = 1000;

struct Link {
    Ipv6Address client = *parse_ipv6("fd12:3456:789a::2");
    Ipv6Address server = *parse_ipv6("fd12:3456:789a::1");
    Clock::time_point now = Clock::now();

    TcpConnection::Tuning tuning() const {
        TcpConnection::Tuning tuning;
        tuning.initial_sequence = kClientIsn;
        tuning.mss = 1000;
        tuning.initial_timeout = 100ms;
        tuning.max_timeout = 800ms;
        tuning.max_retransmissions = 4;
        return tuning;
    }
    TcpConnection connection(std::optional<TcpConnection::Tuning> custom = std::nullopt) const {
        return TcpConnection({client, 50000, server, 49152}, custom ? *custom : tuning());
    }
    std::vector<TcpSegment> poll(TcpConnection& connection) const {
        std::vector<TcpSegment> segments;
        for (const Bytes& packet : connection.poll(now)) {
            const auto parsed = parse_ipv6_packet(packet);
            REQUIRE(parsed);
            CHECK(parsed->source == client);
            CHECK(parsed->destination == server);
            const auto segment = parse_tcp_segment(*parsed);
            REQUIRE(segment);
            segments.push_back(*segment);
        }
        return segments;
    }
    void from_device(TcpConnection& connection, std::uint8_t flags, std::uint32_t seq, std::uint32_t ack,
                     std::string_view payload = {}, std::uint16_t window = 65535,
                     std::optional<std::uint16_t> mss = std::nullopt) const {
        TcpSegment segment;
        segment.source_port = 49152;
        segment.destination_port = 50000;
        segment.sequence = seq;
        segment.acknowledgement = ack;
        segment.flags = flags;
        segment.window = window;
        segment.mss = mss;
        segment.payload = bytes_of(payload);
        connection.receive(segment, now);
    }
    // Opens and completes the handshake, leaving the connection established.
    void establish(TcpConnection& connection, std::uint32_t client_isn = kClientIsn) const {
        connection.open(now);
        const auto syn = poll(connection);
        REQUIRE(syn.size() == 1);
        CHECK(syn[0].flags == tcp_flag::kSyn);
        CHECK(syn[0].sequence == client_isn);
        from_device(connection, tcp_flag::kSyn | tcp_flag::kAck, kDeviceIsn, client_isn + 1, {}, 65535, 1000);
        REQUIRE(connection.established());
        const auto ack = poll(connection);
        REQUIRE(ack.size() == 1);
        CHECK(ack[0].flags == tcp_flag::kAck);
        CHECK(ack[0].acknowledgement == kDeviceIsn + 1);
        CHECK(ack[0].sequence == client_isn + 1);
    }
    std::string read_all(TcpConnection& connection) const {
        std::string text(connection.readable(), '\0');
        const std::size_t count = connection.read({reinterpret_cast<std::uint8_t*>(text.data()), text.size()});
        text.resize(count);
        return text;
    }
};

std::string text_of(const TcpSegment& segment) {
    return std::string(segment.payload.begin(), segment.payload.end());
}

}  // namespace

TEST_CASE("TCP: connecting offers an MSS and completes on SYN-ACK", "[tcp]") {
    Link link;
    TcpConnection connection = link.connection();
    CHECK(connection.connecting());
    connection.open(link.now);
    const auto syn = link.poll(connection);
    REQUIRE(syn.size() == 1);
    CHECK(syn[0].flags == tcp_flag::kSyn);
    CHECK(syn[0].mss == 1000);
    CHECK(syn[0].acknowledgement == 0);
    CHECK(link.poll(connection).empty());  // nothing more until the device answers

    // A SYN-ACK that acknowledges the wrong number is not ours.
    link.from_device(connection, tcp_flag::kSyn | tcp_flag::kAck, kDeviceIsn, 12345);
    CHECK(connection.connecting());

    link.from_device(connection, tcp_flag::kSyn | tcp_flag::kAck, kDeviceIsn, kClientIsn + 1);
    CHECK(connection.established());
    const auto ack = link.poll(connection);
    REQUIRE(ack.size() == 1);
    CHECK(ack[0].flags == tcp_flag::kAck);
    CHECK(ack[0].acknowledgement == kDeviceIsn + 1);
}

TEST_CASE("TCP: data goes out in MSS-sized segments and is acknowledged", "[tcp]") {
    Link link;
    TcpConnection connection = link.connection();
    link.establish(connection);

    const std::string text(2500, 'x');
    CHECK(connection.write(bytes_of(text)) == 2500);
    const auto segments = link.poll(connection);
    REQUIRE(segments.size() == 3);
    CHECK(segments[0].payload.size() == 1000);
    CHECK(segments[1].payload.size() == 1000);
    CHECK(segments[2].payload.size() == 500);
    CHECK(segments[0].sequence == kClientIsn + 1);
    CHECK(segments[1].sequence == kClientIsn + 1001);
    CHECK(segments[2].sequence == kClientIsn + 2001);
    CHECK((segments[2].flags & tcp_flag::kPsh) != 0);
    CHECK((segments[0].flags & tcp_flag::kPsh) == 0);
    CHECK(link.poll(connection).empty());

    link.from_device(connection, tcp_flag::kAck, kDeviceIsn + 1, kClientIsn + 2501);
    CHECK(link.poll(connection).empty());
    CHECK(connection.writable() > 0);
}

TEST_CASE("TCP: the device's window limits what is in flight", "[tcp]") {
    Link link;
    TcpConnection connection = link.connection();
    link.establish(connection);
    link.from_device(connection, tcp_flag::kAck, kDeviceIsn + 1, kClientIsn + 1, {}, 1500);

    connection.write(bytes_of(std::string(4000, 'y')));
    auto segments = link.poll(connection);
    std::size_t sent = 0;
    for (const auto& segment : segments) sent += segment.payload.size();
    CHECK(sent == 1500);

    link.from_device(connection, tcp_flag::kAck, kDeviceIsn + 1, kClientIsn + 1 + 1500, {}, 1500);
    segments = link.poll(connection);
    sent = 0;
    for (const auto& segment : segments) sent += segment.payload.size();
    CHECK(sent == 1500);
}

TEST_CASE("TCP: received data is delivered in order and acknowledged", "[tcp]") {
    Link link;
    TcpConnection connection = link.connection();
    link.establish(connection);

    link.from_device(connection, tcp_flag::kAck | tcp_flag::kPsh, kDeviceIsn + 1, kClientIsn + 1, "hello ");
    auto acks = link.poll(connection);
    REQUIRE(acks.size() == 1);
    CHECK(acks[0].acknowledgement == kDeviceIsn + 1 + 6);

    link.from_device(connection, tcp_flag::kAck, kDeviceIsn + 7, kClientIsn + 1, "world");
    CHECK(link.read_all(connection) == "hello world");
    acks = link.poll(connection);
    REQUIRE(acks.size() == 1);
    CHECK(acks[0].acknowledgement == kDeviceIsn + 12);
}

TEST_CASE("TCP: out-of-order and repeated data are not delivered twice", "[tcp]") {
    Link link;
    TcpConnection connection = link.connection();
    link.establish(connection);

    // A segment that skips ahead is dropped, and a duplicate acknowledgement
    // asks for the missing bytes.
    link.from_device(connection, tcp_flag::kAck, kDeviceIsn + 1 + 5, kClientIsn + 1, "later");
    CHECK(connection.readable() == 0);
    auto acks = link.poll(connection);
    REQUIRE(acks.size() == 1);
    CHECK(acks[0].acknowledgement == kDeviceIsn + 1);

    link.from_device(connection, tcp_flag::kAck, kDeviceIsn + 1, kClientIsn + 1, "first");
    CHECK(link.read_all(connection) == "first");
    link.poll(connection);

    // A retransmission overlapping what was already read contributes only its new tail.
    link.from_device(connection, tcp_flag::kAck, kDeviceIsn + 1 + 3, kClientIsn + 1, "stlater");
    CHECK(link.read_all(connection) == "later");
    link.poll(connection);

    // And a full repeat adds nothing, but is acknowledged.
    link.from_device(connection, tcp_flag::kAck, kDeviceIsn + 1, kClientIsn + 1, "first");
    CHECK(connection.readable() == 0);
    acks = link.poll(connection);
    REQUIRE(acks.size() == 1);
    CHECK(acks[0].acknowledgement == kDeviceIsn + 1 + 10);
}

TEST_CASE("TCP: unacknowledged data is sent again, then the connection gives up", "[tcp]") {
    Link link;
    TcpConnection connection = link.connection();
    link.establish(connection);
    connection.write(bytes_of("payload"));
    auto first = link.poll(connection);
    REQUIRE(first.size() == 1);

    link.now += 50ms;
    CHECK(link.poll(connection).empty());  // not yet due

    link.now += 60ms;  // 110 ms: past the 100 ms timeout
    auto again = link.poll(connection);
    REQUIRE(again.size() == 1);
    CHECK(again[0].sequence == first[0].sequence);
    CHECK(text_of(again[0]) == "payload");

    // The wait doubles each time: 200 ms.
    link.now += 150ms;
    CHECK(link.poll(connection).empty());
    link.now += 60ms;
    CHECK(link.poll(connection).size() == 1);

    // Keep waiting until the retry budget (4) is spent.
    for (int i = 0; i < 10 && !connection.failed(); ++i) {
        link.now += 1s;
        link.poll(connection);
    }
    CHECK(connection.failed());
    CHECK_THAT(connection.error(), ContainsSubstring("stopped answering"));
    CHECK(connection.finished());
}

TEST_CASE("TCP: an acknowledgement ends the retransmission clock", "[tcp]") {
    Link link;
    TcpConnection connection = link.connection();
    link.establish(connection);
    connection.write(bytes_of("payload"));
    link.poll(connection);
    link.from_device(connection, tcp_flag::kAck, kDeviceIsn + 1, kClientIsn + 1 + 7);
    link.now += 10s;
    CHECK(link.poll(connection).empty());
    CHECK_FALSE(connection.failed());
}

TEST_CASE("TCP: the SYN is repeated, and the attempt eventually fails", "[tcp]") {
    Link link;
    TcpConnection connection = link.connection();
    connection.open(link.now);
    REQUIRE(link.poll(connection).size() == 1);
    link.now += 110ms;
    auto again = link.poll(connection);
    REQUIRE(again.size() == 1);
    CHECK(again[0].flags == tcp_flag::kSyn);
    for (int i = 0; i < 10 && !connection.failed(); ++i) {
        link.now += 1s;
        link.poll(connection);
    }
    CHECK(connection.failed());
    CHECK_THAT(connection.error(), ContainsSubstring("did not answer"));
}

TEST_CASE("TCP: a reset to the SYN means nothing is listening", "[tcp]") {
    Link link;
    TcpConnection connection = link.connection();
    connection.open(link.now);
    link.poll(connection);
    // A reset that does not acknowledge our SYN is ignored.
    link.from_device(connection, tcp_flag::kRst, 0, 0);
    CHECK_FALSE(connection.failed());
    link.from_device(connection, tcp_flag::kRst | tcp_flag::kAck, 0, kClientIsn + 1);
    REQUIRE(connection.failed());
    CHECK_THAT(connection.error(), ContainsSubstring("refused"));
    CHECK_THAT(connection.error(), ContainsSubstring("49152"));
}

TEST_CASE("TCP: a reset during a conversation is an error", "[tcp]") {
    Link link;
    TcpConnection connection = link.connection();
    link.establish(connection);
    link.from_device(connection, tcp_flag::kRst, kDeviceIsn + 1, 0);
    CHECK(connection.failed());
    CHECK_THAT(connection.error(), ContainsSubstring("reset"));
    CHECK(connection.write(bytes_of("x")) == 0);
}

TEST_CASE("TCP: the device closing first leaves its data readable", "[tcp]") {
    Link link;
    TcpConnection connection = link.connection();
    link.establish(connection);

    link.from_device(connection, tcp_flag::kAck | tcp_flag::kFin, kDeviceIsn + 1, kClientIsn + 1, "bye");
    CHECK(connection.peer_finished());
    CHECK_FALSE(connection.end_of_stream());  // "bye" is still unread
    auto acks = link.poll(connection);
    REQUIRE(acks.size() == 1);
    CHECK(acks[0].acknowledgement == kDeviceIsn + 1 + 3 + 1);  // the FIN takes a sequence number
    CHECK(link.read_all(connection) == "bye");
    CHECK(connection.end_of_stream());
    CHECK_FALSE(connection.finished());  // our side is still open

    // Closing our side sends the FIN, once.
    connection.shutdown_write();
    auto fin = link.poll(connection);
    REQUIRE(fin.size() == 1);
    CHECK((fin[0].flags & tcp_flag::kFin) != 0);
    CHECK(link.poll(connection).empty());
    CHECK_FALSE(connection.finished());
    link.from_device(connection, tcp_flag::kAck, kDeviceIsn + 1 + 3 + 1, kClientIsn + 2);
    CHECK(connection.finished());

    // The device has forgotten the connection and resets a late packet: not an error.
    link.from_device(connection, tcp_flag::kRst, 0, 0);
    CHECK_FALSE(connection.failed());
    CHECK(connection.end_of_stream());
}

TEST_CASE("TCP: closing first sends the FIN after the queued data", "[tcp]") {
    Link link;
    TcpConnection connection = link.connection();
    link.establish(connection);
    connection.write(bytes_of("last words"));
    connection.shutdown_write();
    CHECK(connection.write(bytes_of("too late")) == 0);

    const auto segments = link.poll(connection);
    REQUIRE(segments.size() == 2);
    CHECK(text_of(segments[0]) == "last words");
    CHECK((segments[1].flags & tcp_flag::kFin) != 0);
    CHECK(segments[1].sequence == kClientIsn + 1 + 10);

    link.from_device(connection, tcp_flag::kAck | tcp_flag::kFin, kDeviceIsn + 1, kClientIsn + 1 + 10 + 1);
    CHECK(connection.peer_finished());
    const auto acks = link.poll(connection);
    REQUIRE(acks.size() == 1);
    CHECK(acks[0].acknowledgement == kDeviceIsn + 2);
    CHECK(connection.finished());
}

TEST_CASE("TCP: aborting sends a reset", "[tcp]") {
    Link link;
    TcpConnection connection = link.connection();
    link.establish(connection);
    connection.abort();
    const auto segments = link.poll(connection);
    REQUIRE(segments.size() == 1);
    CHECK((segments[0].flags & tcp_flag::kRst) != 0);
    CHECK(connection.finished());
    CHECK(link.poll(connection).empty());
}

TEST_CASE("TCP: a shut window is probed with an old sequence number, never with data", "[tcp]") {
    Link link;
    TcpConnection connection = link.connection();
    link.establish(connection);
    connection.write(bytes_of("abc"));
    REQUIRE(link.poll(connection).size() == 1);
    // The device acknowledges everything and closes its window.
    link.from_device(connection, tcp_flag::kAck, kDeviceIsn + 1, kClientIsn + 1 + 3, {}, 0);
    connection.write(bytes_of("def"));
    CHECK(link.poll(connection).empty());  // nothing may be sent into a shut window

    link.now += 150ms;
    const auto probe = link.poll(connection);
    REQUIRE(probe.size() == 1);
    CHECK(probe[0].payload.empty());
    CHECK(probe[0].sequence == kClientIsn + 1 + 3 - 1);  // just before the device's next expected byte

    // The device answers with an open window and the data follows.
    link.from_device(connection, tcp_flag::kAck, kDeviceIsn + 1, kClientIsn + 1 + 3, {}, 1000);
    const auto data = link.poll(connection);
    REQUIRE(data.size() == 1);
    CHECK(text_of(data[0]) == "def");
    CHECK(data[0].sequence == kClientIsn + 1 + 3);
}

TEST_CASE("TCP: our window shrinks as data waits to be read", "[tcp]") {
    Link link;
    TcpConnection::Tuning tuning = link.tuning();
    tuning.receive_capacity = 3000;
    TcpConnection connection = link.connection(tuning);
    link.establish(connection);

    link.from_device(connection, tcp_flag::kAck, kDeviceIsn + 1, kClientIsn + 1, std::string(1000, 'a'));
    auto acks = link.poll(connection);
    REQUIRE(acks.size() == 1);
    CHECK(acks[0].window == 2000);

    // Data beyond the buffer is not accepted; it will be sent again.
    link.from_device(connection, tcp_flag::kAck, kDeviceIsn + 1001, kClientIsn + 1, std::string(2500, 'b'));
    CHECK(connection.readable() == 3000);
    acks = link.poll(connection);
    REQUIRE(acks.size() == 1);
    CHECK(acks[0].window == 0);
    CHECK(acks[0].acknowledgement == kDeviceIsn + 1 + 3000);

    // Reading reopens it, and the device is told.
    std::vector<std::uint8_t> sink(3000);
    CHECK(connection.read(sink) == 3000);
    acks = link.poll(connection);
    REQUIRE(acks.size() == 1);
    CHECK(acks[0].window == 3000);
}

TEST_CASE("TCP: sequence numbers wrap around", "[tcp]") {
    Link link;
    TcpConnection::Tuning tuning = link.tuning();
    tuning.initial_sequence = 0xFFFFFFF0u;
    TcpConnection connection = link.connection(tuning);
    link.establish(connection, 0xFFFFFFF0u);
    connection.write(bytes_of(std::string(100, 'z')));
    auto segments = link.poll(connection);
    REQUIRE(segments.size() == 1);
    CHECK(segments[0].sequence == 0xFFFFFFF1u);
    link.from_device(connection, tcp_flag::kAck, kDeviceIsn + 1, 0xFFFFFFF1u + 100);  // wraps to 0x55
    link.now += 10s;
    CHECK(link.poll(connection).empty());  // acknowledged across the wrap: no retransmission
    connection.write(bytes_of("more"));
    segments = link.poll(connection);
    REQUIRE(segments.size() == 1);
    CHECK(segments[0].sequence == 0xFFFFFFF1u + 100);
}

// ---- RemoteXPC over HTTP/2 ----------------------------------------------------------------

namespace {

struct H2Frame {
    std::uint8_t type = 0;
    std::uint8_t flags = 0;
    std::uint32_t stream = 0;
    Bytes payload;
};

H2Frame read_h2_frame(net::Stream& stream) {
    std::array<std::uint8_t, 9> header{};
    stream.recv_exact(header);
    H2Frame frame;
    frame.type = header[3];
    frame.flags = header[4];
    frame.stream = (static_cast<std::uint32_t>(header[5]) << 24 | static_cast<std::uint32_t>(header[6]) << 16 |
                    static_cast<std::uint32_t>(header[7]) << 8 | header[8]) & 0x7FFFFFFF;
    frame.payload.resize(static_cast<std::size_t>(header[0]) << 16 | static_cast<std::size_t>(header[1]) << 8 | header[2]);
    stream.recv_exact(frame.payload);
    return frame;
}

void write_h2_frame(net::Stream& stream, std::uint8_t type, std::uint8_t flags, std::uint32_t id,
                    const Bytes& payload = {}) {
    Bytes out = {static_cast<std::uint8_t>(payload.size() >> 16), static_cast<std::uint8_t>(payload.size() >> 8),
                 static_cast<std::uint8_t>(payload.size()), type, flags,
                 static_cast<std::uint8_t>(id >> 24), static_cast<std::uint8_t>(id >> 16),
                 static_cast<std::uint8_t>(id >> 8), static_cast<std::uint8_t>(id)};
    out.insert(out.end(), payload.begin(), payload.end());
    stream.send_all(out);
}

// Reads the preface and the frames a client sends to open the session.
std::vector<std::string> read_client_opening(net::Stream& stream) {
    std::string preface(24, '\0');
    stream.recv_exact({reinterpret_cast<std::uint8_t*>(preface.data()), preface.size()});
    CHECK(preface == "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    std::vector<std::string> order;
    // SETTINGS, WINDOW_UPDATE, HEADERS 1, DATA 1, HEADERS 3, DATA 1, DATA 3
    for (int i = 0; i < 7; ++i) {
        const H2Frame frame = read_h2_frame(stream);
        order.push_back(std::to_string(frame.type) + ":" + std::to_string(frame.stream));
    }
    return order;
}

xpc::Value device_handshake_reply(std::string_view port = "49152") {
    using xpc::Value;
    return Value::dictionary({
        {"MessageType", Value::string("Handshake")},
        {"Properties", Value::dictionary({{"UniqueDeviceID", Value::string("UDID-1")},
                                          {"ProductType", Value::string("iPhone15,2")},
                                          {"OSVersion", Value::string("18.1")},
                                          {"BuildVersion", Value::string("22B83")}})},
        {"Services", Value::dictionary({{"com.apple.internal.dt.remote.debugproxy",
                                         Value::dictionary({{"Port", Value::string(std::string(port))}})},
                                        {"com.example.numeric", Value::dictionary({{"Port", Value::uint64(4242)}})},
                                        {"com.example.bad", Value::dictionary({{"Port", Value::string("zero")}})},
                                        {"com.example.noport", Value::dictionary()}})},
    });
}

}  // namespace

TEST_CASE("RemoteXPC opens its two channels in the order the device requires", "[remotexpc]") {
    auto pair = test::make_stream_pair();
    std::vector<std::string> order;
    std::jthread device([&] {
        order = read_client_opening(*pair.server);
        write_h2_frame(*pair.server, 4, 0, 0);  // the device's own SETTINGS
    });
    RemoteXpcConnection connection(std::move(pair.client));
    connection.connect(2s);
    device.join();
    CHECK(order == std::vector<std::string>{"4:0", "8:0", "1:1", "0:1", "1:3", "0:1", "0:3"});
}

TEST_CASE("service discovery sends the RSD handshake and reads the service table", "[remotexpc]") {
    auto pair = test::make_stream_pair();
    const std::array<std::uint8_t, 16> host = discovery_host_uuid("11111111-2222-3333-4444-555555555555");
    xpc::Message seen;
    bool ping_answered = false;
    std::jthread device([&] {
        read_client_opening(*pair.server);
        write_h2_frame(*pair.server, 4, 0, 0);
        // The client acknowledges our SETTINGS, then sends its handshake.
        H2Frame frame = read_h2_frame(*pair.server);
        CHECK(frame.type == 4);
        CHECK((frame.flags & 1) != 0);
        frame = read_h2_frame(*pair.server);
        CHECK(frame.type == 0);
        CHECK(frame.stream == 1);
        seen = xpc::decode_message(frame.payload);

        // Housekeeping first: a PING must be answered.
        write_h2_frame(*pair.server, 6, 0, 0, {1, 2, 3, 4, 5, 6, 7, 8});
        frame = read_h2_frame(*pair.server);
        ping_answered = frame.type == 6 && (frame.flags & 1) != 0 &&
                        frame.payload == Bytes({1, 2, 3, 4, 5, 6, 7, 8});

        // The reply arrives in two DATA frames.
        xpc::Message reply;
        reply.flags = xpc::flags::kAlwaysSet | xpc::flags::kDataPresent | xpc::flags::kReply;
        reply.message_id = seen.message_id;
        reply.payload = device_handshake_reply();
        const Bytes wire = xpc::encode_message(reply);
        write_h2_frame(*pair.server, 0, 0, 1, Bytes(wire.begin(), wire.begin() + 40));
        write_h2_frame(*pair.server, 0, 0, 1, Bytes(wire.begin() + 40, wire.end()));
    });
    RemoteXpcConnection connection(std::move(pair.client));
    const RsdInfo info = discover_services(connection, host, 3s);
    device.join();

    CHECK(ping_answered);
    REQUIRE(seen.payload);
    CHECK(*seen.payload->find("MessageType")->as_string() == "Handshake");
    CHECK(*seen.payload->find("MessagingProtocolVersion")->as_uint() == 7);
    CHECK(*seen.payload->find("UUID")->as_data() == std::vector<std::uint8_t>(host.begin(), host.end()));
    CHECK(*seen.payload->find("Properties")->find("RemoteXPCVersionFlags")->as_uint() == 0x0100000000000006ULL);
    CHECK(*seen.payload->find("Properties")->find("SensitivePropertiesVisible")->as_bool());
    CHECK(seen.payload->find("Services")->is_dictionary());
    // The first request on the channel was the empty one; this one is numbered after it.
    CHECK(seen.message_id == 1);

    CHECK(info.udid == "UDID-1");
    CHECK(info.product_type == "iPhone15,2");
    CHECK(info.os_version == "18.1");
    CHECK(info.build_version == "22B83");
    REQUIRE(info.find("com.apple.internal.dt.remote.debugproxy"));
    CHECK(info.find("com.apple.internal.dt.remote.debugproxy")->port == 49152);
    REQUIRE(info.find("com.example.numeric"));
    CHECK(info.find("com.example.numeric")->port == 4242);
    // Entries without a usable port are left out rather than guessed at.
    CHECK(info.find("com.example.bad") == nullptr);
    CHECK(info.find("com.example.noport") == nullptr);
}

TEST_CASE("RemoteXPC reports a device that ends the session", "[remotexpc]") {
    auto pair = test::make_stream_pair();
    std::jthread device([&] {
        read_client_opening(*pair.server);
        write_h2_frame(*pair.server, 4, 0, 0);
        read_h2_frame(*pair.server);  // the SETTINGS acknowledgement
        write_h2_frame(*pair.server, 7, 0, 0, {0, 0, 0, 0, 0, 0, 0, 2});  // GOAWAY, error 2
    });
    RemoteXpcConnection connection(std::move(pair.client));
    connection.connect(2s);
    CHECK_THROWS_WITH(connection.receive_response(2s), ContainsSubstring("HTTP/2 error 2"));
}

TEST_CASE("RemoteXPC gives up on a silent device", "[remotexpc]") {
    auto pair = test::make_stream_pair();
    RemoteXpcConnection connection(std::move(pair.client));
    CHECK_THROWS_WITH(connection.connect(150ms), ContainsSubstring("did not answer"));
}

TEST_CASE("a service table is required in the discovery reply", "[remotexpc]") {
    CHECK_THROWS(parse_rsd_info(xpc::Value::dictionary({{"MessageType", xpc::Value::string("Handshake")}})));
    const RsdInfo info = parse_rsd_info(device_handshake_reply("1"));
    CHECK(info.services.size() == 2);
    CHECK(info.raw.find("Services") != nullptr);
}

TEST_CASE("the host identity is stable and shaped like a UUID", "[remotexpc]") {
    const auto from_uuid = discovery_host_uuid("0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9");
    CHECK(to_hex(from_uuid) == "0a1b2c3d4e5f60718293a4b5c6d7e8f9");
    CHECK(discovery_host_uuid("not a uuid") == discovery_host_uuid("not a uuid"));
    CHECK(discovery_host_uuid("not a uuid") != discovery_host_uuid("another"));
    const auto hashed = discovery_host_uuid("not a uuid");
    CHECK((hashed[6] >> 4) == 4);
    CHECK((hashed[8] & 0xC0) == 0x80);
}

// ---- the tunnel handshake ------------------------------------------------------------------

namespace {

Bytes tunnel_reply(const nlohmann::json& body) { return encode_cdtunnel_frame(body.dump()); }

nlohmann::json good_reply() {
    return {{"type", "serverHandshakeResponse"},
            {"serverAddress", "fd12:3456:789a::1"},
            {"serverRSDPort", 58783},
            {"clientParameters", {{"address", "fd12:3456:789a::2"}, {"mtu", 16000}}}};
}

}  // namespace

TEST_CASE("the tunnel handshake request is a CDTunnel frame", "[tunnel]") {
    const Bytes frame = make_tunnel_handshake_request(16000);
    REQUIRE(frame.size() > 10);
    CHECK(std::string(frame.begin(), frame.begin() + 8) == "CDTunnel");
    const std::size_t length = static_cast<std::size_t>(frame[8]) << 8 | frame[9];
    CHECK(length == frame.size() - 10);
    const auto json = nlohmann::json::parse(frame.begin() + 10, frame.end());
    CHECK(json.at("type") == "clientHandshakeRequest");
    CHECK(json.at("mtu") == 16000);
    CHECK(to_hex(encode_cdtunnel_frame("{}")) == "434454756e6e656c00027b7d");
}

TEST_CASE("the tunnel handshake reply is checked", "[tunnel]") {
    auto read = [](const Bytes& bytes) {
        auto pair = test::make_stream_pair();
        pair.server->send_all(bytes);
        return read_tunnel_handshake(*pair.client, 300ms);
    };
    SECTION("a good reply") {
        const TunnelParameters parameters = read(tunnel_reply(good_reply()));
        CHECK(tunnel::format_ipv6(parameters.server_address) == "fd12:3456:789a::1");
        CHECK(tunnel::format_ipv6(parameters.client_address) == "fd12:3456:789a::2");
        CHECK(parameters.rsd_port == 58783);
        CHECK(parameters.mtu == 16000);
    }
    SECTION("the wrong magic") {
        Bytes bytes = tunnel_reply(good_reply());
        bytes[0] = 'X';
        CHECK_THROWS_WITH(read(bytes), ContainsSubstring("CoreDevice tunnel handshake"));
    }
    SECTION("text that is not JSON") {
        CHECK_THROWS_WITH(read(encode_cdtunnel_frame("not json")), ContainsSubstring("could not be read"));
    }
    SECTION("a missing field") {
        auto reply = good_reply();
        reply.erase("serverRSDPort");
        CHECK_THROWS_WITH(read(tunnel_reply(reply)), ContainsSubstring("could not be read"));
    }
    SECTION("an address that is not IPv6") {
        auto reply = good_reply();
        reply["serverAddress"] = "10.0.0.1";
        CHECK_THROWS_WITH(read(tunnel_reply(reply)), ContainsSubstring("address"));
    }
    SECTION("an MTU too small for IPv6") {
        auto reply = good_reply();
        reply["clientParameters"]["mtu"] = 576;
        CHECK_THROWS_WITH(read(tunnel_reply(reply)), ContainsSubstring("MTU"));
    }
    SECTION("an answer that is not a handshake response") {
        auto reply = good_reply();
        reply["type"] = "error";
        CHECK_THROWS_WITH(read(tunnel_reply(reply)), ContainsSubstring("not a response"));
    }
    SECTION("no answer at all") {
        auto pair = test::make_stream_pair();
        CHECK_THROWS_WITH(read_tunnel_handshake(*pair.client, 150ms), ContainsSubstring("in time"));
    }
}

// ---- the tunnel, end to end against a fake device --------------------------------------------------

namespace {

std::string read_text(net::Stream& stream, std::size_t count, std::chrono::milliseconds timeout = 5s) {
    std::string text;
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (text.size() < count && std::chrono::steady_clock::now() < deadline) {
        if (!stream.wait_readable(50ms)) continue;
        std::array<std::uint8_t, 4096> buffer;
        const std::size_t got = stream.recv_some(buffer);
        if (got == 0) break;
        text.append(reinterpret_cast<const char*>(buffer.data()), got);
    }
    return text;
}

void write_text(net::Stream& stream, std::string_view text) {
    stream.send_all({reinterpret_cast<const std::uint8_t*>(text.data()), text.size()});
}

template <class Predicate>
bool eventually(Predicate predicate, std::chrono::milliseconds timeout = 3s) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (predicate()) return true;
        std::this_thread::sleep_for(5ms);
    }
    return predicate();
}

}  // namespace

TEST_CASE("the tunnel carries TCP to the services of a fake device", "[tunnel][integration]") {
    auto pair = test::make_stream_pair();
    test::FakeCoreDevice device;
    std::jthread serving([&] { device.serve(*pair.server); });
    auto tunnel = CoreDeviceTunnel::start(std::move(pair.client));

    CHECK(tunnel->parameters().rsd_port == 58783);
    CHECK(tunnel->parameters().mtu == 16000);
    {
        const std::lock_guard lock(device.mutex);
        const auto request = nlohmann::json::parse(device.handshake_request);
        CHECK(request.at("type") == "clientHandshakeRequest");
        CHECK(request.at("mtu") == 16000);
    }

    SECTION("bytes echo back") {
        auto stream = tunnel->connect(device.debug_port);
        write_text(*stream, "hello");
        CHECK(read_text(*stream, 5) == "hello");
        write_text(*stream, "$qSupported#37");
        CHECK(read_text(*stream, 14) == "$qSupported#37");
    }
    SECTION("a large transfer is split into segments and put back together") {
        auto stream = tunnel->connect(device.debug_port);
        // Less than the receive buffer, so this fake (which never waits for our window) cannot overrun it.
        std::string big(150'000, '\0');
        for (std::size_t i = 0; i < big.size(); ++i) big[i] = static_cast<char>('a' + (i * 7 + i / 251) % 26);
        std::jthread writer([&] { write_text(*stream, big); });
        const std::string echoed = read_text(*stream, big.size(), 20s);
        writer.join();
        CHECK(echoed.size() == big.size());
        CHECK(echoed == big);
    }
    SECTION("the device closing its side ends the stream") {
        auto stream = tunnel->connect(device.debug_port);
        write_text(*stream, "bye");
        CHECK(read_text(*stream, 3) == "bye");
        std::array<std::uint8_t, 16> buffer;
        CHECK(stream->wait_readable(2s));
        CHECK(stream->recv_some(buffer) == 0);
    }
    SECTION("dropping a stream closes the connection politely") {
        {
            auto stream = tunnel->connect(device.debug_port);
            write_text(*stream, "x");
            CHECK(read_text(*stream, 1) == "x");
        }
        CHECK(eventually([&] {
            const std::lock_guard lock(device.mutex);
            return device.debug_closed_by_client;
        }));
    }
    SECTION("a port nothing listens on is refused") {
        CHECK_THROWS_WITH(tunnel->connect(12345), ContainsSubstring("refused"));
    }
    SECTION("several connections share the tunnel") {
        auto first = tunnel->connect(device.debug_port);
        auto second = tunnel->connect(device.debug_port);
        write_text(*first, "one");
        write_text(*second, "two");
        CHECK(read_text(*first, 3) == "one");
        CHECK(read_text(*second, 3) == "two");
    }
    SECTION("a device that goes quiet fails the connect rather than hanging") {
        device.drop_all = true;
        CHECK_THROWS_WITH(tunnel->connect(device.debug_port, 400ms), ContainsSubstring("timed out"));
    }
    SECTION("service discovery works through it") {
        RemoteXpcConnection discovery(tunnel->connect(tunnel->parameters().rsd_port));
        const RsdInfo info = discover_services(discovery, discovery_host_uuid("host-1"), 5s);
        REQUIRE(info.find(kDebugProxyService));
        CHECK(info.find(kDebugProxyService)->port == device.debug_port);
        CHECK(info.os_version == "18.1");
        const auto host = discovery_host_uuid("host-1");
        const std::lock_guard lock(device.mutex);
        CHECK(device.rsd_frames.size() >= 7);
        CHECK(device.rsd_host_uuid == std::vector<std::uint8_t>(host.begin(), host.end()));
    }
}

TEST_CASE("unplugging the device fails open streams instead of hanging them", "[tunnel][integration]") {
    auto to_client = std::make_shared<test::Pipe>();
    auto to_device = std::make_shared<test::Pipe>();
    test::MemoryStream device_end(to_device, to_client);
    test::FakeCoreDevice device;
    std::jthread serving([&] { device.serve(device_end); });
    auto tunnel = CoreDeviceTunnel::start(std::make_unique<test::MemoryStream>(to_client, to_device));
    auto stream = tunnel->connect(device.debug_port);
    write_text(*stream, "hi");
    CHECK(read_text(*stream, 2) == "hi");

    to_client->close();  // the cable comes out: the tunnel's link reaches its end
    CHECK(eventually([&] { return !tunnel->failure().empty(); }));
    CHECK_THAT(tunnel->failure(), ContainsSubstring("closed the tunnel"));
    std::array<std::uint8_t, 16> buffer;
    CHECK(stream->wait_readable(1s));
    CHECK_THROWS_WITH(stream->recv_some(buffer), ContainsSubstring("closed"));
    CHECK_THROWS(write_text(*stream, "more"));
    CHECK_THROWS(tunnel->connect(device.debug_port, 200ms));
}

// ---- debugserver on iOS 17 and later, through lockdown and the tunnel ----------------------------

TEST_CASE("debugserver on iOS 17 and later is reached through the tunnel", "[debug][integration]") {
    test::FakeDevice fake;  // reports iOS 18.1
    DeviceConnection connection = DeviceConnection::open(fake.endpoint());
    CHECK(ios_major_version(connection) == 18);

    SECTION("the conversation reaches the debug service and the tunnel closes behind it") {
        {
            std::unique_ptr<net::Stream> stream = open_debugserver(connection);
            write_text(*stream, "$QStartNoAckMode#b0");
            CHECK(read_text(*stream, 19) == "$QStartNoAckMode#b0");
        }
        CHECK(eventually([&] {
            const std::lock_guard lock(fake.core_device.mutex);
            return fake.core_device.debug_closed_by_client;
        }));
        const auto host = discovery_host_uuid(connection.pair_record().host_id);
        const std::lock_guard lock(fake.core_device.mutex);
        CHECK(fake.core_device.debug_received == "$QStartNoAckMode#b0");
        CHECK(fake.core_device.rsd_host_uuid == std::vector<std::uint8_t>(host.begin(), host.end()));
    }
    SECTION("a port published as a number works too") {
        fake.core_device.debug_port_as_number = true;
        std::unique_ptr<net::Stream> stream = open_debugserver(connection);
        write_text(*stream, "ping");
        CHECK(read_text(*stream, 4) == "ping");
    }
    SECTION("a device that offers no debugging service is explained") {
        fake.core_device.offer_debug_service = false;
        CHECK_THROWS_WITH(open_debugserver(connection), ContainsSubstring("debugging service"));
    }
    SECTION("the tunnel can be opened on its own, as `winx device tunnel` does") {
        RemoteDeviceSession session = open_remote_session(connection);
        CHECK(session.info.os_version == "18.1");
        CHECK(session.tunnel->parameters().rsd_port == fake.core_device.rsd_port);
        CHECK(session.info.find(kDebugProxyService) != nullptr);
    }
}
