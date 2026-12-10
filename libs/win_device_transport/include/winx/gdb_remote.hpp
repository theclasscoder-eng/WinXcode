#pragma once

#include <chrono>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <utility>
#include "winx/socket.hpp"

// The GDB remote serial protocol, as far as it is needed to start an app under
// the device's debugserver: framing, checksums and the launch handshake. LLDB
// speaks the rest of it, through the relay in debug_services.hpp.
namespace winx::device::rsp {

class RspError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

std::string hex_encode(std::string_view bytes);
// Throws RspError on an odd length or a character that is not a hex digit.
std::string hex_decode(std::string_view hex);

// "$payload#cs", with the bytes the protocol reserves escaped.
std::string encode_packet(std::string_view payload);

// One thing read from the wire.
struct Item {
    enum class Kind { Ack, Nack, Packet, Interrupt };
    Kind kind = Kind::Packet;
    std::string payload;  // unescaped, run-length decoded; for Kind::Packet
    bool checksum_ok = true;
};

// Splits a byte stream into acknowledgements and packets. Bytes outside a
// packet that are not part of the protocol are skipped.
class PacketReader {
public:
    explicit PacketReader(net::Stream& stream) : stream_(&stream) {}
    // Nullopt if nothing complete arrived within `timeout`. Throws
    // net::ConnectionClosed when the peer closes.
    std::optional<Item> read(std::chrono::milliseconds timeout);

private:
    std::optional<Item> take();
    net::Stream* stream_;
    std::string buffer_;
};

// A request/reply conversation with a debugserver that has not been told to
// stop acknowledging yet.
class Client {
public:
    // Text the inferior printed ("O" packets), delivered while waiting for a reply.
    using OutputHandler = std::function<void(const std::string&)>;

    explicit Client(net::Stream& stream, OutputHandler on_output = {},
                    std::chrono::milliseconds timeout = std::chrono::seconds(10))
        : stream_(&stream), reader_(stream), on_output_(std::move(on_output)), timeout_(timeout) {}

    // Sends `command` and returns the reply payload. A damaged packet is
    // answered with a nack and read again; a nack from the peer resends.
    std::string exchange(std::string_view command);

private:
    net::Stream* stream_;
    PacketReader reader_;
    OutputHandler on_output_;
    std::chrono::milliseconds timeout_;
};

struct LaunchRequest {
    std::string executable;  // absolute path on the device
    std::vector<std::string> arguments;
    std::vector<std::pair<std::string, std::string>> environment;
    bool disable_aslr = true;
};

// Starts the program, which debugserver leaves stopped at its first
// instruction, ready for a debugger to attach. Throws RspError with the
// server's own error text when it refuses.
void launch(Client& client, const LaunchRequest& request);

// The text behind a debugserver "E.." reply, which is hex-encoded after the
// first three characters when there is any ("E09;<hex>" style).
std::string describe_error_reply(std::string_view reply);

}  // namespace winx::device::rsp
