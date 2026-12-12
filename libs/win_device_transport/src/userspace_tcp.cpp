#include "winx/userspace_tcp.hpp"

#include <algorithm>
#include <cstring>
#include <format>
#include <stdexcept>

namespace winx::device::tunnel {

namespace {

constexpr std::uint8_t kHopLimit = 64;

void put16(Bytes& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>(value >> 8));
    out.push_back(static_cast<std::uint8_t>(value));
}
void put32(Bytes& out, std::uint32_t value) {
    out.push_back(static_cast<std::uint8_t>(value >> 24));
    out.push_back(static_cast<std::uint8_t>(value >> 16));
    out.push_back(static_cast<std::uint8_t>(value >> 8));
    out.push_back(static_cast<std::uint8_t>(value));
}
std::uint16_t get16(std::span<const std::uint8_t> bytes, std::size_t at) {
    return static_cast<std::uint16_t>(bytes[at] << 8 | bytes[at + 1]);
}
std::uint32_t get32(std::span<const std::uint8_t> bytes, std::size_t at) {
    return static_cast<std::uint32_t>(bytes[at]) << 24 | static_cast<std::uint32_t>(bytes[at + 1]) << 16 |
           static_cast<std::uint32_t>(bytes[at + 2]) << 8 | static_cast<std::uint32_t>(bytes[at + 3]);
}

// Sequence numbers wrap; comparisons are on the signed distance.
bool seq_lt(std::uint32_t a, std::uint32_t b) { return static_cast<std::int32_t>(a - b) < 0; }
bool seq_le(std::uint32_t a, std::uint32_t b) { return static_cast<std::int32_t>(a - b) <= 0; }

std::uint32_t sum_words(std::uint32_t sum, std::span<const std::uint8_t> bytes) {
    std::size_t i = 0;
    for (; i + 1 < bytes.size(); i += 2) sum += static_cast<std::uint32_t>(bytes[i] << 8 | bytes[i + 1]);
    if (i < bytes.size()) sum += static_cast<std::uint32_t>(bytes[i] << 8);
    return sum;
}

}  // namespace

// ---- addresses ------------------------------------------------------------------

std::optional<Ipv6Address> parse_ipv6(std::string_view text) {
    if (text.empty()) return std::nullopt;
    // Groups before and after a "::".
    std::vector<std::uint16_t> head;
    std::vector<std::uint16_t> tail;
    bool compressed = false;
    std::vector<std::uint16_t>* current = &head;

    std::size_t i = 0;
    if (text.starts_with("::")) {
        compressed = true;
        current = &tail;
        i = 2;
    } else if (text.front() == ':') {
        return std::nullopt;
    }
    while (i < text.size()) {
        std::size_t digits = 0;
        std::uint32_t group = 0;
        while (i < text.size() && text[i] != ':') {
            const char c = text[i];
            std::uint32_t digit = 0;
            if (c >= '0' && c <= '9') {
                digit = static_cast<std::uint32_t>(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                digit = static_cast<std::uint32_t>(c - 'a' + 10);
            } else if (c >= 'A' && c <= 'F') {
                digit = static_cast<std::uint32_t>(c - 'A' + 10);
            } else {
                return std::nullopt;
            }
            group = group << 4 | digit;
            if (++digits > 4) return std::nullopt;
            ++i;
        }
        if (digits == 0) return std::nullopt;
        current->push_back(static_cast<std::uint16_t>(group));
        if (i == text.size()) break;
        ++i;  // the ':'
        if (i < text.size() && text[i] == ':') {
            if (compressed) return std::nullopt;
            compressed = true;
            current = &tail;
            ++i;
            if (i == text.size()) break;
        } else if (i == text.size()) {
            return std::nullopt;  // a trailing single ':'
        }
    }
    const std::size_t groups = head.size() + tail.size();
    if (compressed ? groups > 7 : groups != 8) return std::nullopt;

    Ipv6Address address{};
    std::size_t index = 0;
    for (const std::uint16_t group : head) {
        address[index * 2] = static_cast<std::uint8_t>(group >> 8);
        address[index * 2 + 1] = static_cast<std::uint8_t>(group);
        ++index;
    }
    index = 8 - tail.size();
    for (const std::uint16_t group : tail) {
        address[index * 2] = static_cast<std::uint8_t>(group >> 8);
        address[index * 2 + 1] = static_cast<std::uint8_t>(group);
        ++index;
    }
    return address;
}

std::string format_ipv6(const Ipv6Address& address) {
    std::array<std::uint16_t, 8> groups{};
    for (std::size_t i = 0; i < 8; ++i) groups[i] = get16(address, i * 2);

    // The longest run of zero groups (at least two) becomes "::".
    std::size_t best_start = 8;
    std::size_t best_length = 0;
    for (std::size_t i = 0; i < 8;) {
        if (groups[i] != 0) {
            ++i;
            continue;
        }
        std::size_t j = i;
        while (j < 8 && groups[j] == 0) ++j;
        if (j - i > best_length) {
            best_start = i;
            best_length = j - i;
        }
        i = j;
    }
    if (best_length < 2) best_start = 8;

    std::string text;
    for (std::size_t i = 0; i < 8; ++i) {
        if (i == best_start) {
            text += "::";
            i += best_length - 1;
            continue;
        }
        if (!text.empty() && text.back() != ':') text += ':';
        text += std::format("{:x}", groups[i]);
    }
    return text;
}

// ---- packets ------------------------------------------------------------------

std::optional<std::size_t> ipv6_packet_size(std::span<const std::uint8_t> bytes) {
    if (bytes.empty()) return std::nullopt;
    if ((bytes[0] >> 4) != 6) throw std::runtime_error("the tunnel carried something that is not an IPv6 packet");
    if (bytes.size() < kIpv6HeaderSize) return std::nullopt;
    return kIpv6HeaderSize + get16(bytes, 4);
}

std::optional<Ipv6Packet> parse_ipv6_packet(std::span<const std::uint8_t> bytes) {
    if (bytes.size() < kIpv6HeaderSize || (bytes[0] >> 4) != 6) return std::nullopt;
    if (kIpv6HeaderSize + get16(bytes, 4) != bytes.size()) return std::nullopt;
    Ipv6Packet packet;
    packet.next_header = bytes[6];
    std::copy_n(bytes.begin() + 8, 16, packet.source.begin());
    std::copy_n(bytes.begin() + 24, 16, packet.destination.begin());
    packet.payload.assign(bytes.begin() + kIpv6HeaderSize, bytes.end());
    return packet;
}

std::uint16_t tcp_checksum(const Ipv6Address& source, const Ipv6Address& destination,
                           std::span<const std::uint8_t> segment) {
    std::uint32_t sum = 0;
    sum = sum_words(sum, source);
    sum = sum_words(sum, destination);
    Bytes tail;
    put32(tail, static_cast<std::uint32_t>(segment.size()));
    tail.insert(tail.end(), {0, 0, 0, kNextHeaderTcp});
    sum = sum_words(sum, tail);
    sum = sum_words(sum, segment);
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return static_cast<std::uint16_t>(~sum);
}

Bytes build_tcp_packet(const Ipv6Address& source, const Ipv6Address& destination,
                       const TcpSegment& segment) {
    Bytes tcp;
    tcp.reserve(kTcpHeaderSize + 4 + segment.payload.size());
    put16(tcp, segment.source_port);
    put16(tcp, segment.destination_port);
    put32(tcp, segment.sequence);
    put32(tcp, segment.acknowledgement);
    const std::size_t header_words = segment.mss ? 6 : 5;
    tcp.push_back(static_cast<std::uint8_t>(header_words << 4));
    tcp.push_back(segment.flags);
    put16(tcp, segment.window);
    put16(tcp, 0);  // checksum, filled in below
    put16(tcp, 0);  // urgent pointer
    if (segment.mss) {
        tcp.push_back(2);  // kind: maximum segment size
        tcp.push_back(4);
        put16(tcp, *segment.mss);
    }
    tcp.insert(tcp.end(), segment.payload.begin(), segment.payload.end());
    const std::uint16_t checksum = tcp_checksum(source, destination, tcp);
    tcp[16] = static_cast<std::uint8_t>(checksum >> 8);
    tcp[17] = static_cast<std::uint8_t>(checksum);

    Bytes packet;
    packet.reserve(kIpv6HeaderSize + tcp.size());
    packet.push_back(0x60);  // version 6, traffic class and flow label zero
    packet.insert(packet.end(), {0, 0, 0});
    put16(packet, static_cast<std::uint16_t>(tcp.size()));
    packet.push_back(kNextHeaderTcp);
    packet.push_back(kHopLimit);
    packet.insert(packet.end(), source.begin(), source.end());
    packet.insert(packet.end(), destination.begin(), destination.end());
    packet.insert(packet.end(), tcp.begin(), tcp.end());
    return packet;
}

std::optional<TcpSegment> parse_tcp_segment(const Ipv6Packet& packet) {
    if (packet.next_header != kNextHeaderTcp) return std::nullopt;
    const Bytes& raw = packet.payload;
    if (raw.size() < kTcpHeaderSize) return std::nullopt;
    const std::size_t header_size = static_cast<std::size_t>(raw[12] >> 4) * 4;
    if (header_size < kTcpHeaderSize || header_size > raw.size()) return std::nullopt;

    Bytes check = raw;
    check[16] = 0;
    check[17] = 0;
    if (tcp_checksum(packet.source, packet.destination, check) != get16(raw, 16)) return std::nullopt;

    TcpSegment segment;
    segment.source_port = get16(raw, 0);
    segment.destination_port = get16(raw, 2);
    segment.sequence = get32(raw, 4);
    segment.acknowledgement = get32(raw, 8);
    segment.flags = raw[13];
    segment.window = get16(raw, 14);
    for (std::size_t i = kTcpHeaderSize; i < header_size;) {
        const std::uint8_t kind = raw[i];
        if (kind == 0) break;
        if (kind == 1) {
            ++i;
            continue;
        }
        if (i + 1 >= header_size) break;
        const std::size_t length = raw[i + 1];
        if (length < 2 || i + length > header_size) break;
        if (kind == 2 && length == 4) segment.mss = get16(raw, i + 2);
        i += length;
    }
    segment.payload.assign(raw.begin() + static_cast<std::ptrdiff_t>(header_size), raw.end());
    return segment;
}

// ---- TcpConnection ------------------------------------------------------------

TcpConnection::TcpConnection(Endpoints endpoints, Tuning tuning)
    : endpoints_(endpoints), tuning_(tuning), timeout_(tuning.initial_timeout) {}

std::size_t TcpConnection::effective_mss() const noexcept {
    return std::max<std::size_t>(1, std::min(tuning_.mss, peer_mss_));
}

std::uint16_t TcpConnection::advertised_window() const {
    const std::size_t free =
        tuning_.receive_capacity > received_.size() ? tuning_.receive_capacity - received_.size() : 0;
    return static_cast<std::uint16_t>(std::min<std::size_t>(free, 65535));
}

Bytes TcpConnection::emit(std::uint8_t flags, std::uint32_t sequence,
                          std::span<const std::uint8_t> payload, bool with_mss) {
    TcpSegment segment;
    segment.source_port = endpoints_.local_port;
    segment.destination_port = endpoints_.remote_port;
    segment.sequence = sequence;
    segment.flags = flags;
    if (flags & tcp_flag::kAck) segment.acknowledgement = rcv_nxt_;
    segment.window = advertised_window();
    last_advertised_window_ = segment.window;
    if (with_mss) segment.mss = static_cast<std::uint16_t>(std::min<std::size_t>(tuning_.mss, 65535));
    segment.payload.assign(payload.begin(), payload.end());
    return build_tcp_packet(endpoints_.local_address, endpoints_.remote_address, segment);
}

void TcpConnection::fail(std::string message) {
    if (error_.empty()) error_ = std::move(message);
    state_ = State::Closed;
    deadline_.reset();
}

void TcpConnection::open(Clock::time_point) {
    if (state_ != State::Idle) return;
    state_ = State::SynSent;
    iss_ = tuning_.initial_sequence;
    snd_una_ = iss_;
    snd_nxt_ = iss_;
    timeout_ = tuning_.initial_timeout;
}

void TcpConnection::acknowledge(std::uint32_t ack, std::uint16_t window, Clock::time_point now) {
    if (window > 0 && peer_window_ == 0) timeout_ = tuning_.initial_timeout;
    peer_window_ = window;
    if (!(seq_lt(snd_una_, ack) && seq_le(ack, snd_nxt_))) return;
    std::size_t advance = ack - snd_una_;
    if (fin_sent_ && ack == snd_nxt_) {
        fin_acked_ = true;
        --advance;  // the FIN's own sequence number holds no data
    }
    const std::size_t data = std::min(advance, send_buffer_.size());
    send_buffer_.erase(send_buffer_.begin(), send_buffer_.begin() + static_cast<std::ptrdiff_t>(data));
    snd_una_ = ack;
    timeout_ = tuning_.initial_timeout;
    if (snd_una_ == snd_nxt_) {
        deadline_.reset();
    } else {
        deadline_ = now + timeout_;
    }
}

void TcpConnection::receive(const TcpSegment& segment, Clock::time_point now) {
    if (failed() || state_ == State::Idle || state_ == State::Closed) return;

    if (segment.flags & tcp_flag::kRst) {
        if (state_ == State::SynSent) {
            // Only a reset that answers our SYN is believed.
            if ((segment.flags & tcp_flag::kAck) && segment.acknowledgement == iss_ + 1) {
                fail(std::format("the device refused the connection (nothing is listening on port {})",
                                 endpoints_.remote_port));
            }
        } else if (peer_finished_) {
            // The device closed its side politely and has since forgotten the
            // connection (it answers a late acknowledgement with a reset). What
            // it sent is still readable; nothing more is coming.
            state_ = State::Closed;
            deadline_.reset();
        } else {
            fail("the device reset the connection");
        }
        return;
    }

    if (state_ == State::SynSent) {
        if ((segment.flags & tcp_flag::kSyn) && (segment.flags & tcp_flag::kAck) &&
            segment.acknowledgement == iss_ + 1) {
            rcv_nxt_ = segment.sequence + 1;
            snd_una_ = snd_nxt_ = iss_ + 1;
            peer_window_ = segment.window;
            if (segment.mss) peer_mss_ = std::max<std::size_t>(*segment.mss, 1);
            state_ = State::Established;
            ack_pending_ = true;
            deadline_.reset();
            timeout_ = tuning_.initial_timeout;
            retransmissions_ = 0;
        }
        return;
    }

    // Established. Anything that arrives shows the device is alive.
    retransmissions_ = 0;
    if (segment.flags & tcp_flag::kSyn) {
        ack_pending_ = true;  // a repeated SYN-ACK: our ACK was lost
        return;
    }
    if (segment.flags & tcp_flag::kAck) acknowledge(segment.acknowledgement, segment.window, now);

    std::uint32_t data_sequence = segment.sequence;
    std::span<const std::uint8_t> data(segment.payload);
    if (!data.empty()) {
        ack_pending_ = true;
        if (seq_lt(data_sequence, rcv_nxt_)) {
            const std::size_t skip = rcv_nxt_ - data_sequence;
            if (skip >= data.size()) {
                data = {};
            } else {
                data = data.subspan(skip);
                data_sequence = rcv_nxt_;
            }
        }
        if (!data.empty() && data_sequence == rcv_nxt_) {
            const std::size_t space = tuning_.receive_capacity > received_.size()
                                          ? tuning_.receive_capacity - received_.size()
                                          : 0;
            const std::size_t take = std::min(space, data.size());
            received_.insert(received_.end(), data.begin(), data.begin() + static_cast<std::ptrdiff_t>(take));
            rcv_nxt_ += static_cast<std::uint32_t>(take);
        }
        // A segment that starts beyond rcv_nxt_ left a gap: it is dropped and
        // the duplicate acknowledgement asks the device to resend.
    }
    if (segment.flags & tcp_flag::kFin) {
        ack_pending_ = true;
        if (segment.sequence + segment.payload.size() == rcv_nxt_) {
            ++rcv_nxt_;
            peer_finished_ = true;
        }
    }
}

std::vector<Bytes> TcpConnection::poll(Clock::time_point now) {
    std::vector<Bytes> out;
    if (reset_queued_) {
        out.push_back(emit(tcp_flag::kRst | tcp_flag::kAck, snd_nxt_, {}));
        reset_queued_ = false;
        return out;
    }
    if (failed() || state_ == State::Idle || state_ == State::Closed) return out;

    if (state_ == State::SynSent) {
        if (!syn_sent_) {
            out.push_back(emit(tcp_flag::kSyn, iss_, {}, true));
            syn_sent_ = true;
            snd_nxt_ = iss_ + 1;
            deadline_ = now + timeout_;
        } else if (deadline_ && now >= *deadline_) {
            if (++retransmissions_ > tuning_.max_retransmissions) {
                fail("the device did not answer the connection request");
                return out;
            }
            out.push_back(emit(tcp_flag::kSyn, iss_, {}, true));
            timeout_ = std::min(timeout_ * 2, tuning_.max_timeout);
            deadline_ = now + timeout_;
        }
        return out;
    }

    // Established.
    if (deadline_ && now >= *deadline_ && snd_nxt_ != snd_una_) {
        if (++retransmissions_ > tuning_.max_retransmissions) {
            fail("the device stopped answering");
            return out;
        }
        // Go back and send everything that is still unacknowledged again.
        snd_nxt_ = snd_una_;
        fin_sent_ = false;
        timeout_ = std::min(timeout_ * 2, tuning_.max_timeout);
        deadline_.reset();
    }

    const std::size_t mss = effective_mss();
    const bool was_idle = snd_nxt_ == snd_una_;
    bool timer_armed = false;
    while (!fin_sent_) {
        const std::size_t in_flight = snd_nxt_ - snd_una_;
        const std::size_t unsent = send_buffer_.size() - in_flight;
        if (unsent == 0) break;
        const std::size_t room = peer_window_ > in_flight ? peer_window_ - in_flight : 0;
        const std::size_t count = std::min({unsent, room, mss});
        if (count == 0) break;
        Bytes payload(send_buffer_.begin() + static_cast<std::ptrdiff_t>(in_flight),
                      send_buffer_.begin() + static_cast<std::ptrdiff_t>(in_flight + count));
        const std::uint8_t flags =
            tcp_flag::kAck | (count == unsent ? static_cast<std::uint8_t>(tcp_flag::kPsh) : std::uint8_t{0});
        out.push_back(emit(flags, snd_nxt_, payload));
        snd_nxt_ += static_cast<std::uint32_t>(count);
        ack_pending_ = false;
        if (!timer_armed) {
            // The first segment out of an idle connection starts the clock afresh;
            // a deadline left over from probing a closed window no longer applies.
            if (was_idle || !deadline_) deadline_ = now + timeout_;
            timer_armed = true;
        }
    }

    if (fin_requested_ && !fin_sent_ && snd_nxt_ - snd_una_ == send_buffer_.size()) {
        out.push_back(emit(tcp_flag::kFin | tcp_flag::kAck, snd_nxt_, {}));
        fin_sent_ = true;
        ++snd_nxt_;
        ack_pending_ = false;
        if (!deadline_) deadline_ = now + timeout_;
    }

    // Nothing outstanding, but the device's window is shut and data is waiting. A
    // window update from the device can be lost, so ask for a fresh one now and
    // then. The probe carries no data and sits just before the device's
    // expected sequence number: it is "old", so the device answers with an
    // acknowledgement and its current window. (A probe byte beyond the window
    // would instead make the device discard our later segments as out of window.)
    if (snd_nxt_ == snd_una_ && peer_window_ == 0 && !send_buffer_.empty()) {
        if (!deadline_) {
            deadline_ = now + timeout_;
        } else if (now >= *deadline_) {
            out.push_back(emit(tcp_flag::kAck, snd_una_ - 1, {}));
            ack_pending_ = false;
            timeout_ = std::min(timeout_ * 2, tuning_.max_timeout);
            deadline_ = now + timeout_;
        }
    } else if (snd_nxt_ == snd_una_) {
        deadline_.reset();
    }

    if (ack_pending_) {
        out.push_back(emit(tcp_flag::kAck, snd_nxt_, {}));
        ack_pending_ = false;
    }
    return out;
}

std::size_t TcpConnection::writable() const {
    if (failed() || fin_requested_ || state_ == State::Closed) return 0;
    return tuning_.send_capacity > send_buffer_.size() ? tuning_.send_capacity - send_buffer_.size() : 0;
}

std::size_t TcpConnection::write(std::span<const std::uint8_t> data) {
    const std::size_t count = std::min(writable(), data.size());
    send_buffer_.insert(send_buffer_.end(), data.begin(), data.begin() + static_cast<std::ptrdiff_t>(count));
    return count;
}

std::size_t TcpConnection::read(std::span<std::uint8_t> out) {
    const std::size_t count = std::min(out.size(), received_.size());
    std::copy_n(received_.begin(), count, out.begin());
    received_.erase(received_.begin(), received_.begin() + static_cast<std::ptrdiff_t>(count));
    // Tell the device when a window it saw as nearly shut has opened up.
    if (state_ == State::Established && count > 0 && !peer_finished_) {
        const std::size_t opened = advertised_window() > last_advertised_window_
                                       ? advertised_window() - last_advertised_window_
                                       : 0;
        if (opened >= std::min<std::size_t>(tuning_.mss, 4096)) ack_pending_ = true;
    }
    return count;
}

void TcpConnection::shutdown_write() {
    if (state_ == State::Idle) {
        state_ = State::Closed;
        return;
    }
    fin_requested_ = true;
}

void TcpConnection::abort() {
    if (state_ == State::SynSent && syn_sent_) reset_queued_ = true;
    if (state_ == State::Established) reset_queued_ = true;
    if (state_ != State::Closed) state_ = State::Closed;
    deadline_.reset();
}

bool TcpConnection::finished() const {
    if (reset_queued_) return false;
    if (state_ == State::Idle) return false;
    if (failed() || state_ == State::Closed) return true;
    return fin_acked_ && peer_finished_ && !ack_pending_;
}

}  // namespace winx::device::tunnel
