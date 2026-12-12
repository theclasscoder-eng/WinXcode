#pragma once

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "winx/core_device_tunnel.hpp"
#include "winx/remote_xpc.hpp"
#include "winx/socket.hpp"
#include "winx/userspace_tcp.hpp"
#include "winx/xpc.hpp"

namespace winx::test {

// The device end of a CoreDevice tunnel: answers the CDTunnel handshake, then
// terminates TCP for a few services behind an IPv6 address. Its TCP is written
// independently of the library's client (a plain in-order server on a reliable
// link) so the two check each other.
//
//   RSD port    HTTP/2 + RemoteXPC service discovery
//   debug port  stands in for debugserver: echoes every byte; closes on "bye"
class FakeCoreDevice {
public:
    std::string client_address = "fd12:3456:789a::2";
    std::string server_address = "fd12:3456:789a::1";
    std::uint16_t rsd_port = 58783;
    std::uint16_t debug_port = 49152;
    std::uint16_t mtu = 16000;
    std::size_t segment_size = 900;  // small, so replies span several segments
    bool offer_debug_service = true;
    bool debug_port_as_number = false;  // the Port value as an integer, not a string

    // What was observed. Guard with `mutex` while serving.
    mutable std::mutex mutex;
    std::vector<std::string> rsd_frames;        // "type:stream" in arrival order
    std::vector<std::uint8_t> rsd_host_uuid;    // UUID of the last handshake
    std::string handshake_request;              // the JSON the client sent
    int debug_connections = 0;
    std::string debug_received;
    bool debug_closed_by_client = false;
    std::atomic<bool> drop_all{false};          // stop answering (the device went quiet)

    // Serves one link until it closes. Returns when the peer hangs up.
    void serve(net::Stream& link) {
        link_ = &link;
        connections_.clear();
        try {
            handshake();
            std::vector<std::uint8_t> pending;
            std::array<std::uint8_t, 65536> buffer;
            while (true) {
                const std::size_t count = link.recv_some(buffer);
                if (count == 0) return;
                pending.insert(pending.end(), buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(count));
                while (true) {
                    const auto size = device::tunnel::ipv6_packet_size(pending);
                    if (!size || pending.size() < *size) break;
                    if (const auto packet = device::tunnel::parse_ipv6_packet(
                            std::span<const std::uint8_t>(pending.data(), *size))) {
                        on_packet(*packet);
                    }
                    pending.erase(pending.begin(), pending.begin() + static_cast<std::ptrdiff_t>(*size));
                }
            }
        } catch (const std::exception&) {
            // the link went away
        }
    }

private:
    using Bytes = std::vector<std::uint8_t>;

    struct Connection {
        std::uint16_t server_port = 0;
        std::uint32_t snd_nxt = 0;
        std::uint32_t rcv_nxt = 0;
        bool fin_sent = false;
        Bytes inbound;  // unparsed bytes of the service's protocol
        bool preface_seen = false;
        bool established = false;
    };

    void handshake() {
        std::array<std::uint8_t, 10> header{};
        link_->recv_exact(header);
        const std::size_t length = static_cast<std::size_t>(header[8]) << 8 | header[9];
        std::string body(length, '\0');
        link_->recv_exact({reinterpret_cast<std::uint8_t*>(body.data()), body.size()});
        {
            const std::lock_guard lock(mutex);
            handshake_request = body;
        }
        const nlohmann::json reply = {
            {"type", "serverHandshakeResponse"},
            {"protocol", "CDTunnel"},
            {"serverAddress", server_address},
            {"serverRSDPort", rsd_port},
            {"clientParameters", {{"address", client_address}, {"netmask", "ffff:ffff:ffff:ffff::"}, {"mtu", mtu}}},
        };
        link_->send_all(device::encode_cdtunnel_frame(reply.dump()));
    }

    void send_segment(const device::tunnel::Ipv6Address& client, std::uint16_t client_port,
                      Connection& connection, std::uint8_t flags, const Bytes& payload = {},
                      bool with_mss = false) {
        if (drop_all) return;
        device::tunnel::TcpSegment segment;
        segment.source_port = connection.server_port;
        segment.destination_port = client_port;
        segment.sequence = connection.snd_nxt;
        segment.acknowledgement = connection.rcv_nxt;
        segment.flags = flags;
        segment.window = 65535;
        if (with_mss) segment.mss = static_cast<std::uint16_t>(segment_size);
        segment.payload = payload;
        link_->send_all(device::tunnel::build_tcp_packet(*device::tunnel::parse_ipv6(server_address), client, segment));
        connection.snd_nxt += static_cast<std::uint32_t>(payload.size());
        if (flags & (device::tunnel::tcp_flag::kSyn | device::tunnel::tcp_flag::kFin)) ++connection.snd_nxt;
    }

    void send_data(const device::tunnel::Ipv6Address& client, std::uint16_t client_port,
                   Connection& connection, const Bytes& data) {
        namespace flag = device::tunnel::tcp_flag;
        for (std::size_t offset = 0; offset < data.size(); offset += segment_size) {
            const std::size_t count = std::min(segment_size, data.size() - offset);
            send_segment(client, client_port, connection, flag::kAck | flag::kPsh,
                         Bytes(data.begin() + static_cast<std::ptrdiff_t>(offset),
                               data.begin() + static_cast<std::ptrdiff_t>(offset + count)));
        }
    }

    void on_packet(const device::tunnel::Ipv6Packet& packet) {
        namespace flag = device::tunnel::tcp_flag;
        const auto segment = device::tunnel::parse_tcp_segment(packet);
        if (!segment || packet.destination != *device::tunnel::parse_ipv6(server_address)) return;
        const std::uint16_t client_port = segment->source_port;
        const auto key = std::pair{packet.source, client_port};

        if (segment->flags & flag::kSyn) {
            Connection connection;
            connection.server_port = segment->destination_port;
            const bool known = connection.server_port == rsd_port || connection.server_port == debug_port;
            connection.rcv_nxt = segment->sequence + 1;
            connection.snd_nxt = 7000;
            if (!known) {
                send_segment(packet.source, client_port, connection, flag::kRst | flag::kAck);
                return;
            }
            connection.established = true;
            auto& stored = connections_[key] = connection;
            send_segment(packet.source, client_port, stored, flag::kSyn | flag::kAck, {}, true);
            if (stored.server_port == debug_port) {
                const std::lock_guard lock(mutex);
                ++debug_connections;
            }
            if (stored.server_port == rsd_port) send_settings(packet.source, client_port, stored);
            return;
        }
        const auto it = connections_.find(key);
        if (it == connections_.end()) return;
        Connection& connection = it->second;
        if (segment->flags & flag::kRst) {
            connections_.erase(it);
            return;
        }
        bool needs_ack = false;
        if (!segment->payload.empty()) {
            if (segment->sequence == connection.rcv_nxt) {
                connection.rcv_nxt += static_cast<std::uint32_t>(segment->payload.size());
                needs_ack = true;
                // Acknowledge before answering, as a real stack's immediate ACK would.
                send_segment(packet.source, client_port, connection, flag::kAck);
                needs_ack = false;
                deliver(packet.source, client_port, connection, segment->payload);
            } else {
                needs_ack = true;  // out of order: a duplicate acknowledgement
            }
        }
        if (segment->flags & flag::kFin) {
            if (segment->sequence + segment->payload.size() == connection.rcv_nxt) {
                ++connection.rcv_nxt;
                if (connection.server_port == debug_port) {
                    const std::lock_guard lock(mutex);
                    debug_closed_by_client = true;
                }
                send_segment(packet.source, client_port, connection, flag::kAck);
                if (!connection.fin_sent) {
                    connection.fin_sent = true;
                    send_segment(packet.source, client_port, connection, flag::kFin | flag::kAck);
                }
                needs_ack = false;
            }
        }
        if (needs_ack) send_segment(packet.source, client_port, connection, flag::kAck);
    }

    void deliver(const device::tunnel::Ipv6Address& client, std::uint16_t client_port,
                 Connection& connection, const Bytes& data) {
        namespace flag = device::tunnel::tcp_flag;
        if (connection.server_port == debug_port) {
            {
                const std::lock_guard lock(mutex);
                debug_received.append(data.begin(), data.end());
            }
            send_data(client, client_port, connection, data);
            if (std::string(data.begin(), data.end()) == "bye" && !connection.fin_sent) {
                connection.fin_sent = true;
                send_segment(client, client_port, connection, flag::kFin | flag::kAck);
            }
            return;
        }
        // RSD: HTTP/2.
        connection.inbound.insert(connection.inbound.end(), data.begin(), data.end());
        constexpr std::string_view kPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        if (!connection.preface_seen) {
            if (connection.inbound.size() < kPreface.size()) return;
            connection.preface_seen = true;
            connection.inbound.erase(connection.inbound.begin(),
                                     connection.inbound.begin() + static_cast<std::ptrdiff_t>(kPreface.size()));
        }
        while (connection.inbound.size() >= 9) {
            const std::size_t length = static_cast<std::size_t>(connection.inbound[0]) << 16 |
                                       static_cast<std::size_t>(connection.inbound[1]) << 8 | connection.inbound[2];
            if (connection.inbound.size() < 9 + length) return;
            const std::uint8_t type = connection.inbound[3];
            const std::uint32_t stream_id = (static_cast<std::uint32_t>(connection.inbound[5]) << 24 |
                                             static_cast<std::uint32_t>(connection.inbound[6]) << 16 |
                                             static_cast<std::uint32_t>(connection.inbound[7]) << 8 |
                                             connection.inbound[8]) & 0x7FFFFFFF;
            const Bytes payload(connection.inbound.begin() + 9,
                                connection.inbound.begin() + 9 + static_cast<std::ptrdiff_t>(length));
            connection.inbound.erase(connection.inbound.begin(),
                                     connection.inbound.begin() + 9 + static_cast<std::ptrdiff_t>(length));
            {
                const std::lock_guard lock(mutex);
                rsd_frames.push_back(std::to_string(type) + ":" + std::to_string(stream_id));
            }
            if (type == 0 && stream_id == 1 && !payload.empty()) on_xpc(client, client_port, connection, payload);
        }
    }

    // A frame: 3-byte length, type, flags, 4-byte stream id.
    static Bytes frame(std::uint8_t type, std::uint8_t flags, std::uint32_t stream, const Bytes& payload) {
        Bytes out = {static_cast<std::uint8_t>(payload.size() >> 16), static_cast<std::uint8_t>(payload.size() >> 8),
                     static_cast<std::uint8_t>(payload.size()), type, flags,
                     static_cast<std::uint8_t>(stream >> 24), static_cast<std::uint8_t>(stream >> 16),
                     static_cast<std::uint8_t>(stream >> 8), static_cast<std::uint8_t>(stream)};
        out.insert(out.end(), payload.begin(), payload.end());
        return out;
    }

    void send_settings(const device::tunnel::Ipv6Address& client, std::uint16_t client_port, Connection& connection) {
        send_data(client, client_port, connection, frame(4, 0, 0, {}));
    }

    void on_xpc(const device::tunnel::Ipv6Address& client, std::uint16_t client_port, Connection& connection,
                const Bytes& data) {
        if (data.size() < device::xpc::kWrapperHeaderSize) return;
        const auto size = device::xpc::message_size(data);
        if (!size || data.size() < *size) return;
        const device::xpc::Message message = device::xpc::decode_message(std::span<const std::uint8_t>(data.data(), *size));
        if (!message.payload || !message.payload->find("MessageType")) return;
        if (const device::xpc::Value* uuid = message.payload->find("UUID")) {
            const std::lock_guard lock(mutex);
            rsd_host_uuid = *uuid->as_data();
        }
        using device::xpc::Value;
        std::vector<Value::Entry> services = {
            {"com.apple.mobile.installation_proxy.shim.remote",
             Value::dictionary({{"Port", Value::string("49300")}})},
        };
        if (offer_debug_service) {
            services.emplace_back(
                "com.apple.internal.dt.remote.debugproxy",
                Value::dictionary(
                    {{"Port", debug_port_as_number ? Value::uint64(debug_port) : Value::string(std::to_string(debug_port))},
                     {"Properties", Value::dictionary({{"UsesRemoteXPC", Value::boolean(false)}})}}));
        }
        device::xpc::Message reply;
        reply.flags = device::xpc::flags::kAlwaysSet | device::xpc::flags::kDataPresent | device::xpc::flags::kReply;
        reply.message_id = message.message_id;
        reply.payload = Value::dictionary({
            {"MessageType", Value::string("Handshake")},
            {"Properties", Value::dictionary({{"UniqueDeviceID", Value::string("00008110-001A2B3C4D5E6F78")},
                                              {"ProductType", Value::string("iPhone15,2")},
                                              {"OSVersion", Value::string("18.1")},
                                              {"BuildVersion", Value::string("22B83")}})},
            {"Services", Value::dictionary(std::move(services))},
        });
        const Bytes wire = device::xpc::encode_message(reply);
        // Two DATA frames: a message may arrive in pieces.
        const std::size_t split = wire.size() / 2;
        send_data(client, client_port, connection,
                  frame(0, 0, 1, Bytes(wire.begin(), wire.begin() + static_cast<std::ptrdiff_t>(split))));
        send_data(client, client_port, connection,
                  frame(0, 0, 1, Bytes(wire.begin() + static_cast<std::ptrdiff_t>(split), wire.end())));
    }

    net::Stream* link_ = nullptr;
    std::map<std::pair<device::tunnel::Ipv6Address, std::uint16_t>, Connection> connections_;
};

}  // namespace winx::test
