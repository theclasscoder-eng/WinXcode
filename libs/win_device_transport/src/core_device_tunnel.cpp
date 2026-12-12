#include "winx/core_device_tunnel.hpp"

#include <algorithm>
#include <array>
#include <format>
#include <thread>

#include <nlohmann/json.hpp>

namespace winx::device {

using namespace std::chrono_literals;

namespace {

constexpr std::string_view kCdTunnelMagic = "CDTunnel";
constexpr std::size_t kCdTunnelHeaderSize = 10;
// TCP segments keep clear of the IPv6 and TCP headers.
constexpr std::size_t kHeaderOverhead = tunnel::kIpv6HeaderSize + tunnel::kTcpHeaderSize;
// How long a connection whose stream is gone gets to finish politely.
constexpr auto kLinger = 2s;
// Local ports are picked from the ephemeral range.
constexpr std::uint16_t kFirstLocalPort = 49152;

void read_link_exact(net::Stream& link, std::span<std::uint8_t> out,
                     std::chrono::steady_clock::time_point deadline) {
    while (!out.empty()) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) throw TunnelError("the device did not answer the tunnel handshake in time");
        const auto wait = std::min<std::chrono::milliseconds>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now) + 1ms, 100ms);
        if (!link.wait_readable(wait)) continue;
        const std::size_t count = link.recv_some(out);
        if (count == 0) throw TunnelError("the device closed the tunnel during the handshake");
        out = out.subspan(count);
    }
}

}  // namespace

// ---- handshake ------------------------------------------------------------------

std::vector<std::uint8_t> encode_cdtunnel_frame(std::string_view json) {
    if (json.size() > 0xFFFF) throw TunnelError("tunnel handshake is too large");
    std::vector<std::uint8_t> out(kCdTunnelMagic.begin(), kCdTunnelMagic.end());
    out.push_back(static_cast<std::uint8_t>(json.size() >> 8));
    out.push_back(static_cast<std::uint8_t>(json.size()));
    out.insert(out.end(), json.begin(), json.end());
    return out;
}

std::vector<std::uint8_t> make_tunnel_handshake_request(std::uint16_t mtu) {
    const nlohmann::json request = {{"type", "clientHandshakeRequest"}, {"mtu", mtu}};
    return encode_cdtunnel_frame(request.dump());
}

TunnelParameters read_tunnel_handshake(net::Stream& link, std::chrono::milliseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    std::array<std::uint8_t, kCdTunnelHeaderSize> header{};
    read_link_exact(link, header, deadline);
    if (!std::equal(kCdTunnelMagic.begin(), kCdTunnelMagic.end(), header.begin())) {
        throw TunnelError("the device did not answer with a CoreDevice tunnel handshake");
    }
    const std::size_t length = static_cast<std::size_t>(header[8]) << 8 | header[9];
    std::string body(length, '\0');
    read_link_exact(link, {reinterpret_cast<std::uint8_t*>(body.data()), body.size()}, deadline);

    try {
        const nlohmann::json reply = nlohmann::json::parse(body);
        if (reply.contains("type") && reply.at("type").is_string() &&
            reply.at("type").get<std::string>() != "serverHandshakeResponse") {
            throw TunnelError("the device's tunnel handshake was not a response: " +
                              reply.at("type").get<std::string>());
        }
        const auto& client = reply.at("clientParameters");
        const auto server = tunnel::parse_ipv6(reply.at("serverAddress").get<std::string>());
        const auto address = tunnel::parse_ipv6(client.at("address").get<std::string>());
        if (!server || !address) throw TunnelError("the device gave an address the tunnel cannot use");
        TunnelParameters parameters;
        parameters.server_address = *server;
        parameters.client_address = *address;
        const auto port = reply.at("serverRSDPort").get<std::uint32_t>();
        const auto mtu = client.at("mtu").get<std::uint32_t>();
        if (port == 0 || port > 65535) throw TunnelError("the device gave an invalid service-discovery port");
        // A tunnel that cannot carry the IPv6 minimum MTU cannot carry TCP over IPv6 at all.
        if (mtu < 1280 || mtu > 65535) throw TunnelError(std::format("the device gave an unusable tunnel MTU ({})", mtu));
        parameters.rsd_port = static_cast<std::uint16_t>(port);
        parameters.mtu = static_cast<std::uint16_t>(mtu);
        return parameters;
    } catch (const nlohmann::json::exception& error) {
        throw TunnelError(std::string("the device's tunnel handshake could not be read: ") + error.what());
    }
}

// ---- a stream over one tunnelled TCP connection --------------------------------

class TunnelStream final : public net::Stream {
public:
    TunnelStream(std::shared_ptr<CoreDeviceTunnel> tunnel, std::uint16_t port)
        : tunnel_(std::move(tunnel)), port_(port) {}

    ~TunnelStream() override {
        const std::lock_guard lock(tunnel_->mutex_);
        const auto it = tunnel_->connections_.find(port_);
        if (it == tunnel_->connections_.end()) return;
        it->second.tcp->shutdown_write();
        it->second.released = true;
        it->second.released_at = tunnel::Clock::now();
    }

    void send_all(std::span<const std::uint8_t> data) override {
        std::unique_lock lock(tunnel_->mutex_);
        while (!data.empty()) {
            if (tunnel_->stopped_) throw TunnelError(tunnel_->failure_.empty() ? "the tunnel closed" : tunnel_->failure_);
            tunnel::TcpConnection& tcp = connection();
            if (tcp.failed()) throw TunnelError(tcp.error());
            const std::size_t count = tcp.write(data);
            data = data.subspan(count);
            if (count == 0) tunnel_->changed_.wait_for(lock, 50ms);
        }
    }

    std::size_t recv_some(std::span<std::uint8_t> out) override {
        std::unique_lock lock(tunnel_->mutex_);
        tunnel_->changed_.wait(lock, [&] { return ready(); });
        tunnel::TcpConnection& tcp = connection();
        const std::size_t count = tcp.read(out);
        if (count > 0) return count;
        if (tcp.failed()) throw TunnelError(tcp.error());
        if (tunnel_->stopped_ && !tcp.peer_finished()) throw TunnelError(tunnel_->failure_.empty() ? "the tunnel closed" : tunnel_->failure_);
        return 0;  // the device closed its side
    }

    bool wait_readable(std::chrono::milliseconds timeout) override {
        std::unique_lock lock(tunnel_->mutex_);
        return tunnel_->changed_.wait_for(lock, timeout, [&] { return ready(); });
    }

private:
    // Caller holds the tunnel's lock.
    tunnel::TcpConnection& connection() {
        const auto it = tunnel_->connections_.find(port_);
        if (it == tunnel_->connections_.end()) throw net::ConnectionClosed();
        return *it->second.tcp;
    }
    // Something for a reader to act on: bytes, an end of stream, or an error.
    bool ready() {
        const auto it = tunnel_->connections_.find(port_);
        if (it == tunnel_->connections_.end()) return true;
        const tunnel::TcpConnection& tcp = *it->second.tcp;
        return tcp.readable() > 0 || tcp.peer_finished() || tcp.failed() || tunnel_->stopped_;
    }

    std::shared_ptr<CoreDeviceTunnel> tunnel_;
    std::uint16_t port_;
};

// ---- the tunnel -------------------------------------------------------------------

std::shared_ptr<CoreDeviceTunnel> CoreDeviceTunnel::start(std::unique_ptr<net::Stream> link,
                                                          std::uint16_t requested_mtu,
                                                          std::chrono::milliseconds handshake_timeout) {
    const std::vector<std::uint8_t> request = make_tunnel_handshake_request(requested_mtu);
    link->send_all(request);
    TunnelParameters parameters = read_tunnel_handshake(*link, handshake_timeout);
    std::shared_ptr<CoreDeviceTunnel> tunnel(new CoreDeviceTunnel(std::move(link), parameters));
    return tunnel;
}

CoreDeviceTunnel::CoreDeviceTunnel(std::unique_ptr<net::Stream> link, TunnelParameters parameters)
    : link_(std::move(link)), parameters_(parameters), random_(std::random_device{}()) {
    thread_ = std::jthread([this](std::stop_token stop) { run(stop); });
}

CoreDeviceTunnel::~CoreDeviceTunnel() { close(); }

void CoreDeviceTunnel::close() {
    {
        const std::lock_guard lock(mutex_);
        if (failure_.empty()) failure_ = "the tunnel was closed";
        stopped_ = true;
    }
    changed_.notify_all();
    if (thread_.joinable()) {
        thread_.request_stop();
        // close() may run on the I/O thread itself if a stream is released there.
        if (thread_.get_id() != std::this_thread::get_id()) thread_.join();
    }
}

std::string CoreDeviceTunnel::failure() const {
    const std::lock_guard lock(mutex_);
    return failure_;
}

void CoreDeviceTunnel::fail(const std::string& message) {
    {
        const std::lock_guard lock(mutex_);
        if (failure_.empty()) failure_ = message;
        stopped_ = true;
    }
    changed_.notify_all();
}

std::unique_ptr<net::Stream> CoreDeviceTunnel::connect(std::uint16_t port,
                                                       std::chrono::milliseconds timeout) {
    std::uint16_t local_port = 0;
    {
        std::unique_lock lock(mutex_);
        if (stopped_) throw TunnelError(failure_);
        do {
            local_port = static_cast<std::uint16_t>(kFirstLocalPort + random_() % (65536 - kFirstLocalPort));
        } while (connections_.contains(local_port));

        tunnel::TcpConnection::Endpoints endpoints;
        endpoints.local_address = parameters_.client_address;
        endpoints.local_port = local_port;
        endpoints.remote_address = parameters_.server_address;
        endpoints.remote_port = port;
        tunnel::TcpConnection::Tuning tuning;
        tuning.initial_sequence = static_cast<std::uint32_t>(random_());
        tuning.mss = parameters_.mtu > kHeaderOverhead ? parameters_.mtu - kHeaderOverhead : 1220;
        Entry entry;
        entry.tcp = std::make_unique<tunnel::TcpConnection>(endpoints, tuning);
        entry.tcp->open(tunnel::Clock::now());
        connections_.emplace(local_port, std::move(entry));
    }

    std::unique_lock lock(mutex_);
    const bool settled = changed_.wait_for(lock, timeout, [&] {
        const auto it = connections_.find(local_port);
        return stopped_ || it == connections_.end() || !it->second.tcp->connecting();
    });
    const auto it = connections_.find(local_port);
    if (stopped_ || it == connections_.end()) throw TunnelError(failure_.empty() ? "the tunnel closed" : failure_);
    tunnel::TcpConnection& tcp = *it->second.tcp;
    if (tcp.failed()) {
        const std::string error = tcp.error();
        connections_.erase(it);
        throw TunnelError(error);
    }
    if (!settled || !tcp.established()) {
        tcp.abort();
        it->second.released = true;
        it->second.released_at = tunnel::Clock::now();
        throw TunnelError(std::format("timed out connecting to port {} on the device", port));
    }
    lock.unlock();
    return std::make_unique<TunnelStream>(shared_from_this(), local_port);
}

void CoreDeviceTunnel::dispatch(const tunnel::Ipv6Packet& packet, tunnel::Clock::time_point now) {
    const auto segment = tunnel::parse_tcp_segment(packet);
    if (!segment) return;  // not TCP, damaged, or something this client ignores (ICMPv6, ...)
    const std::lock_guard lock(mutex_);
    const auto it = connections_.find(segment->destination_port);
    if (it == connections_.end()) return;
    const auto& endpoints = it->second.tcp->endpoints();
    if (segment->source_port != endpoints.remote_port || packet.source != endpoints.remote_address) return;
    it->second.tcp->receive(*segment, now);
}

void CoreDeviceTunnel::run(std::stop_token stop) {
    std::array<std::uint8_t, 65536> buffer;
    try {
        while (!stop.stop_requested()) {
            if (link_->wait_readable(2ms)) {
                const std::size_t count = link_->recv_some(buffer);
                if (count == 0) throw TunnelError("the device closed the tunnel");
                inbound_.insert(inbound_.end(), buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(count));
                const auto now = tunnel::Clock::now();
                std::size_t consumed = 0;
                while (true) {
                    const std::span<const std::uint8_t> rest(inbound_.data() + consumed,
                                                             inbound_.size() - consumed);
                    const auto size = tunnel::ipv6_packet_size(rest);
                    if (!size || rest.size() < *size) break;
                    if (const auto packet = tunnel::parse_ipv6_packet(rest.first(*size))) dispatch(*packet, now);
                    consumed += *size;
                }
                inbound_.erase(inbound_.begin(), inbound_.begin() + static_cast<std::ptrdiff_t>(consumed));
                changed_.notify_all();
            }

            std::vector<tunnel::Bytes> outgoing;
            {
                const std::lock_guard lock(mutex_);
                const auto now = tunnel::Clock::now();
                for (auto it = connections_.begin(); it != connections_.end();) {
                    Entry& entry = it->second;
                    if (entry.released && !entry.tcp->finished() && now - entry.released_at > kLinger) {
                        entry.tcp->abort();
                    }
                    for (tunnel::Bytes& packet : entry.tcp->poll(now)) outgoing.push_back(std::move(packet));
                    // An entry stays until its stream is gone, so buffered data and the end of
                    // stream can still be read after the connection finished.
                    if (entry.released && entry.tcp->finished()) {
                        it = connections_.erase(it);
                    } else {
                        ++it;
                    }
                }
            }
            for (const tunnel::Bytes& packet : outgoing) link_->send_all(packet);
            if (!outgoing.empty()) changed_.notify_all();
        }
    } catch (const std::exception& error) {
        fail(error.what());
        return;
    }
    // Stopped on request: wake anyone still waiting.
    {
        const std::lock_guard lock(mutex_);
        stopped_ = true;
    }
    changed_.notify_all();
}

}  // namespace winx::device
