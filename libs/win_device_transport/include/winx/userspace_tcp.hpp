#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <deque>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// A small TCP client that lives entirely in this process, for reaching the
// services of an iOS 17+ device through its CoreDevice tunnel.
//
// The tunnel is a stream of raw IPv6 packets. Windows would need a virtual
// network adapter (a driver, and administrator rights) to hand those packets
// to its own TCP stack; doing TCP here instead keeps the tool a plain
// user-mode program. The price is that this is a deliberately plain TCP:
// one window of at most 64 KiB (no window scaling), no selective
// acknowledgements, go-back-N retransmission. The link is a USB or Wi-Fi hop
// to one peer, where that is plenty for a debugger's small messages.
//
// Nothing here touches a socket or a clock of its own: callers pass in the
// time, and collect packets to send, so the logic can be tested exactly.
namespace winx::device::tunnel {

using Ipv6Address = std::array<std::uint8_t, 16>;
using Bytes = std::vector<std::uint8_t>;
using Clock = std::chrono::steady_clock;

// "fd12:3456::2" and the like. Nullopt for anything that is not an IPv6 literal
// (no zone ids, no embedded IPv4 forms).
std::optional<Ipv6Address> parse_ipv6(std::string_view text);
std::string format_ipv6(const Ipv6Address& address);

inline constexpr std::size_t kIpv6HeaderSize = 40;
inline constexpr std::size_t kTcpHeaderSize = 20;
inline constexpr std::uint8_t kNextHeaderTcp = 6;

namespace tcp_flag {
inline constexpr std::uint8_t kFin = 0x01;
inline constexpr std::uint8_t kSyn = 0x02;
inline constexpr std::uint8_t kRst = 0x04;
inline constexpr std::uint8_t kPsh = 0x08;
inline constexpr std::uint8_t kAck = 0x10;
}  // namespace tcp_flag

struct TcpSegment {
    std::uint16_t source_port = 0;
    std::uint16_t destination_port = 0;
    std::uint32_t sequence = 0;
    std::uint32_t acknowledgement = 0;
    std::uint8_t flags = 0;
    std::uint16_t window = 0;
    std::optional<std::uint16_t> mss;  // the MSS option, SYN segments only
    Bytes payload;
};

// A parsed IPv6 packet. Extension headers are not followed: a device that
// sends them is not behaving like the CoreDevice tunnel.
struct Ipv6Packet {
    Ipv6Address source{};
    Ipv6Address destination{};
    std::uint8_t next_header = 0;
    Bytes payload;
};

// Total length of the IPv6 packet that starts at `bytes` (header included),
// or nullopt until the 40-byte header has arrived. Throws std::runtime_error
// when the bytes are not an IPv6 header.
std::optional<std::size_t> ipv6_packet_size(std::span<const std::uint8_t> bytes);

// Nullopt for a malformed packet. `bytes` must hold exactly one packet.
std::optional<Ipv6Packet> parse_ipv6_packet(std::span<const std::uint8_t> bytes);

// Nullopt when the packet is not TCP, is truncated, or fails its checksum.
std::optional<TcpSegment> parse_tcp_segment(const Ipv6Packet& packet);

// A complete IPv6 packet carrying the segment, checksum filled in.
Bytes build_tcp_packet(const Ipv6Address& source, const Ipv6Address& destination,
                       const TcpSegment& segment);

// The Internet checksum of a TCP segment (header with a zero checksum field,
// plus payload) under the IPv6 pseudo-header.
std::uint16_t tcp_checksum(const Ipv6Address& source, const Ipv6Address& destination,
                           std::span<const std::uint8_t> segment);

// One client connection. Every method must be called under one lock.
class TcpConnection {
public:
    struct Endpoints {
        Ipv6Address local_address{};
        std::uint16_t local_port = 0;
        Ipv6Address remote_address{};
        std::uint16_t remote_port = 0;
    };
    struct Tuning {
        std::uint32_t initial_sequence = 0;
        // The largest payload to put in one segment: the tunnel MTU less the
        // IPv6 and TCP headers.
        std::size_t mss = 1220;
        std::size_t receive_capacity = 256 * 1024;
        std::size_t send_capacity = 256 * 1024;
        std::chrono::milliseconds initial_timeout{300};
        std::chrono::milliseconds max_timeout{4000};
        int max_retransmissions = 8;
    };

    TcpConnection(Endpoints endpoints, Tuning tuning);

    const Endpoints& endpoints() const noexcept { return endpoints_; }

    // Starts the handshake; the SYN goes out with the next poll().
    void open(Clock::time_point now);
    // A segment that belongs to this connection (addresses and ports already matched).
    void receive(const TcpSegment& segment, Clock::time_point now);
    // Packets to transmit now: the SYN, new data, retransmissions, a FIN, or a
    // bare acknowledgement.
    std::vector<Bytes> poll(Clock::time_point now);

    // Queues up to the free space in the send buffer; returns how many bytes were taken.
    std::size_t write(std::span<const std::uint8_t> data);
    std::size_t writable() const;
    // Copies out received bytes.
    std::size_t read(std::span<std::uint8_t> out);
    std::size_t readable() const noexcept { return received_.size(); }

    // No more data will be sent; a FIN follows what is queued.
    void shutdown_write();
    // Abandons the connection and queues a reset.
    void abort();

    bool established() const noexcept { return state_ == State::Established; }
    bool connecting() const noexcept { return state_ == State::Idle || state_ == State::SynSent; }
    // The device sent FIN and everything it sent has been read.
    bool end_of_stream() const noexcept { return peer_finished_ && received_.empty(); }
    bool peer_finished() const noexcept { return peer_finished_; }
    bool failed() const noexcept { return !error_.empty(); }
    const std::string& error() const noexcept { return error_; }
    // Both directions are finished, or the connection failed or was abandoned,
    // and nothing is left to send. The tunnel drops finished connections.
    bool finished() const;

private:
    enum class State { Idle, SynSent, Established, Closed };

    std::size_t effective_mss() const noexcept;
    std::uint16_t advertised_window() const;
    Bytes emit(std::uint8_t flags, std::uint32_t sequence, std::span<const std::uint8_t> payload,
               bool with_mss = false);
    void acknowledge(std::uint32_t ack, std::uint16_t window, Clock::time_point now);
    void fail(std::string message);

    Endpoints endpoints_;
    Tuning tuning_;
    State state_ = State::Idle;
    std::string error_;

    // Send side. `send_buffer_` holds the bytes from `snd_una_` on (data only:
    // the SYN and FIN each take a sequence number but no buffer space).
    std::uint32_t iss_ = 0;
    std::uint32_t snd_una_ = 0;
    std::uint32_t snd_nxt_ = 0;
    std::deque<std::uint8_t> send_buffer_;
    std::size_t peer_window_ = 0;
    std::size_t peer_mss_ = 1220;  // the IPv6 minimum, until the device says otherwise
    bool syn_sent_ = false;
    bool fin_requested_ = false;
    bool fin_sent_ = false;
    bool fin_acked_ = false;
    bool reset_queued_ = false;

    // Receive side.
    std::uint32_t rcv_nxt_ = 0;
    std::deque<std::uint8_t> received_;
    bool ack_pending_ = false;
    bool peer_finished_ = false;
    std::uint16_t last_advertised_window_ = 0;

    // Retransmission.
    std::chrono::milliseconds timeout_{300};
    std::optional<Clock::time_point> deadline_;
    int retransmissions_ = 0;
};

}  // namespace winx::device::tunnel
