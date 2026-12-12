#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <random>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "winx/socket.hpp"
#include "winx/userspace_tcp.hpp"

// The CoreDevice tunnel of iOS 17 and later.
//
// Developer services moved off lockdownd in iOS 17. Instead the device runs a
// private IPv6 network reachable through one lockdown service,
// `com.apple.internal.devicecompute.CoreDeviceProxy`: after a JSON handshake
// the connection carries raw IPv6 packets both ways. On that network the
// device answers on an "RSD" port with the list of its services and the TCP
// port of each (see remote_xpc.hpp), and the services are plain TCP servers.
//
// This class owns that link and runs TCP over it in user mode (see
// userspace_tcp.hpp), so no virtual network adapter is needed.
namespace winx::device {

class TunnelError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

inline constexpr const char* kCoreDeviceProxyService = "com.apple.internal.devicecompute.CoreDeviceProxy";

// What the device grants in the handshake.
struct TunnelParameters {
    tunnel::Ipv6Address client_address{};  // ours, inside the tunnel
    tunnel::Ipv6Address server_address{};  // the device's
    std::uint16_t rsd_port = 0;
    std::uint16_t mtu = 0;
};

// ---- the handshake ----------------------------------------------------------

// "CDTunnel", a big-endian 16-bit length, then that many bytes of JSON.
std::vector<std::uint8_t> encode_cdtunnel_frame(std::string_view json);

// {"type":"clientHandshakeRequest","mtu":<mtu>} in a CDTunnel frame.
std::vector<std::uint8_t> make_tunnel_handshake_request(std::uint16_t mtu);

// Reads the device's answer from `link` (exactly one frame, nothing beyond it)
// and checks it. Throws TunnelError when the answer is missing or unusable.
TunnelParameters read_tunnel_handshake(net::Stream& link, std::chrono::milliseconds timeout);

// ---- the tunnel ---------------------------------------------------------------

class CoreDeviceTunnel : public std::enable_shared_from_this<CoreDeviceTunnel> {
public:
    // Performs the handshake on `link` and starts forwarding packets. `link` is
    // the stream lockdown returned for the CoreDeviceProxy service.
    static std::shared_ptr<CoreDeviceTunnel> start(
        std::unique_ptr<net::Stream> link, std::uint16_t requested_mtu = 16000,
        std::chrono::milliseconds handshake_timeout = std::chrono::seconds(10));

    ~CoreDeviceTunnel();
    CoreDeviceTunnel(const CoreDeviceTunnel&) = delete;
    CoreDeviceTunnel& operator=(const CoreDeviceTunnel&) = delete;

    const TunnelParameters& parameters() const noexcept { return parameters_; }

    // A TCP connection to `port` on the device. The stream keeps the tunnel alive.
    std::unique_ptr<net::Stream> connect(std::uint16_t port,
                                         std::chrono::milliseconds timeout = std::chrono::seconds(10));

    // Why the tunnel stopped, empty while it runs.
    std::string failure() const;
    // Stops the tunnel; every stream fails afterwards.
    void close();

private:
    friend class TunnelStream;
    struct Entry {
        std::unique_ptr<tunnel::TcpConnection> tcp;
        bool released = false;  // the stream object is gone
        tunnel::Clock::time_point released_at{};
    };

    CoreDeviceTunnel(std::unique_ptr<net::Stream> link, TunnelParameters parameters);

    void run(std::stop_token stop);
    void dispatch(const tunnel::Ipv6Packet& packet, tunnel::Clock::time_point now);
    void fail(const std::string& message);

    std::unique_ptr<net::Stream> link_;
    TunnelParameters parameters_;
    std::mt19937 random_;

    mutable std::mutex mutex_;
    std::condition_variable changed_;
    std::map<std::uint16_t, Entry> connections_;  // by local port
    std::string failure_;
    bool stopped_ = false;

    std::vector<std::uint8_t> inbound_;  // bytes of the link not yet split into packets
    std::jthread thread_;
};

}  // namespace winx::device
