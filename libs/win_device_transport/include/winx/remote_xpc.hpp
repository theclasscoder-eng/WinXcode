#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "winx/socket.hpp"
#include "winx/xpc.hpp"

// RemoteXPC: XPC messages carried in HTTP/2 DATA frames, which is how an
// iOS 17+ device's "RSD" (remote service discovery) port talks. It uses
// HTTP/2 only as a framing layer: header blocks are empty, so there is no
// HPACK, and the only streams are the two fixed channels below.
namespace winx::device {

class RemoteXpcError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

inline constexpr std::uint32_t kRootChannel = 1;   // requests and the peer's replies
inline constexpr std::uint32_t kReplyChannel = 3;  // opened empty, for replies to the device

class RemoteXpcConnection {
public:
    explicit RemoteXpcConnection(std::unique_ptr<net::Stream> stream);

    // Sends the HTTP/2 preface and the frames that open both channels, then
    // waits for the device's SETTINGS. Throws RemoteXpcError.
    void connect(std::chrono::milliseconds timeout = std::chrono::seconds(5));

    // Sends `body` (a dictionary) on the root channel. Messages are numbered
    // from this side: odd after the first empty one.
    void send_request(const xpc::Value& body, bool wanting_reply = false);

    // The next message from the device that carries a non-empty dictionary.
    // Answers the HTTP/2 housekeeping (SETTINGS, PING) on the way. Throws
    // RemoteXpcError on timeout, GOAWAY or a reset stream.
    xpc::Value receive_response(std::chrono::milliseconds timeout);

    net::Stream& stream() { return *stream_; }

private:
    struct Frame {
        std::uint8_t type = 0;
        std::uint8_t flags = 0;
        std::uint32_t stream_id = 0;
        std::vector<std::uint8_t> payload;
    };

    void send_frame(std::uint8_t type, std::uint8_t flags, std::uint32_t stream_id,
                    std::span<const std::uint8_t> payload = {});
    void send_data(std::uint32_t stream_id, std::span<const std::uint8_t> bytes);
    Frame read_frame(std::chrono::steady_clock::time_point deadline);
    void read_exact(std::span<std::uint8_t> out, std::chrono::steady_clock::time_point deadline);
    // Handles one frame; returns true when it was a SETTINGS from the peer.
    bool handle(const Frame& frame);

    std::unique_ptr<net::Stream> stream_;
    std::uint64_t next_message_id_ = 0;
    std::map<std::uint32_t, std::vector<std::uint8_t>> inbound_;  // partial messages, per stream
    std::deque<xpc::Message> messages_;
};

struct RsdService {
    std::string name;
    std::uint16_t port = 0;
};

// What a device says about itself and its services in the RSD handshake.
struct RsdInfo {
    std::string udid;
    std::string product_type;
    std::string os_version;
    std::string build_version;
    std::map<std::string, RsdService> services;
    xpc::Value raw;

    const RsdService* find(const std::string& name) const {
        const auto it = services.find(name);
        return it == services.end() ? nullptr : &it->second;
    }
};

// Pulls the service table out of the device's handshake reply.
RsdInfo parse_rsd_info(const xpc::Value& reply);

// The 16 bytes that identify this PC to a device's service discovery. They are
// derived from the pairing record's host ID, so they stay the same for every
// connection to one device (a device re-attaches, and closes its service
// ports, when the identity changes under it).
std::array<std::uint8_t, 16> discovery_host_uuid(const std::string& host_id);

// The handshake a modern client sends on the RSD port. `host_uuid` identifies
// this PC and must stay the same for every connection to one device: the
// device re-attaches (and shuts every service port) when it changes.
xpc::Value make_rsd_handshake(const std::array<std::uint8_t, 16>& host_uuid);

// connect()s, performs the RSD handshake and returns what the device reports.
RsdInfo discover_services(RemoteXpcConnection& connection,
                          const std::array<std::uint8_t, 16>& host_uuid,
                          std::chrono::milliseconds timeout = std::chrono::seconds(10));

}  // namespace winx::device
