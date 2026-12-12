#include "winx/remote_xpc.hpp"

#include <algorithm>
#include <charconv>
#include <format>

#include "winx/crypto.hpp"

namespace winx::device {

namespace {

namespace frame_type {
constexpr std::uint8_t kData = 0x0;
constexpr std::uint8_t kHeaders = 0x1;
constexpr std::uint8_t kRstStream = 0x3;
constexpr std::uint8_t kSettings = 0x4;
constexpr std::uint8_t kPing = 0x6;
constexpr std::uint8_t kGoAway = 0x7;
constexpr std::uint8_t kWindowUpdate = 0x8;
}  // namespace frame_type

namespace frame_flag {
constexpr std::uint8_t kAck = 0x1;         // SETTINGS, PING
constexpr std::uint8_t kEndHeaders = 0x4;  // HEADERS
constexpr std::uint8_t kPadded = 0x8;      // DATA, HEADERS
}  // namespace frame_flag

constexpr std::string_view kPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
constexpr std::size_t kFrameHeaderSize = 9;
// The HTTP/2 default for the largest frame a peer must accept.
constexpr std::size_t kMaxFramePayload = 16384;
// What the device sees in our SETTINGS: a window big enough that the small
// RSD conversation never needs window updates.
constexpr std::uint32_t kMaxConcurrentStreams = 100;
constexpr std::uint32_t kInitialWindow = 16 * 1024 * 1024;

constexpr std::uint64_t kMessagingProtocolVersion = 7;
constexpr std::uint64_t kRemoteXpcVersionFlags = 0x0100000000000006ULL;

std::vector<std::uint8_t> settings_payload() {
    std::vector<std::uint8_t> out;
    const auto put = [&](std::uint16_t id, std::uint32_t value) {
        out.push_back(static_cast<std::uint8_t>(id >> 8));
        out.push_back(static_cast<std::uint8_t>(id));
        for (int shift = 24; shift >= 0; shift -= 8) out.push_back(static_cast<std::uint8_t>(value >> shift));
    };
    put(0x3, kMaxConcurrentStreams);  // SETTINGS_MAX_CONCURRENT_STREAMS
    put(0x4, kInitialWindow);         // SETTINGS_INITIAL_WINDOW_SIZE
    return out;
}

std::vector<std::uint8_t> window_update_payload(std::uint32_t increment) {
    return {static_cast<std::uint8_t>(increment >> 24), static_cast<std::uint8_t>(increment >> 16),
            static_cast<std::uint8_t>(increment >> 8), static_cast<std::uint8_t>(increment)};
}

int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

}  // namespace

RemoteXpcConnection::RemoteXpcConnection(std::unique_ptr<net::Stream> stream)
    : stream_(std::move(stream)) {}

void RemoteXpcConnection::send_frame(std::uint8_t type, std::uint8_t flags, std::uint32_t stream_id,
                                     std::span<const std::uint8_t> payload) {
    std::vector<std::uint8_t> out;
    out.reserve(kFrameHeaderSize + payload.size());
    const std::size_t length = payload.size();
    out.push_back(static_cast<std::uint8_t>(length >> 16));
    out.push_back(static_cast<std::uint8_t>(length >> 8));
    out.push_back(static_cast<std::uint8_t>(length));
    out.push_back(type);
    out.push_back(flags);
    for (int shift = 24; shift >= 0; shift -= 8) {
        out.push_back(static_cast<std::uint8_t>((stream_id & 0x7FFFFFFF) >> shift));
    }
    out.insert(out.end(), payload.begin(), payload.end());
    stream_->send_all(out);
}

void RemoteXpcConnection::send_data(std::uint32_t stream_id, std::span<const std::uint8_t> bytes) {
    // An empty message is still one (empty) DATA frame.
    std::size_t offset = 0;
    do {
        const std::size_t count = std::min(kMaxFramePayload, bytes.size() - offset);
        send_frame(frame_type::kData, 0, stream_id, bytes.subspan(offset, count));
        offset += count;
    } while (offset < bytes.size());
}

void RemoteXpcConnection::read_exact(std::span<std::uint8_t> out,
                                     std::chrono::steady_clock::time_point deadline) {
    while (!out.empty()) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) throw RemoteXpcError("the device did not answer in time");
        const auto wait = std::min<std::chrono::milliseconds>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now) +
                std::chrono::milliseconds(1),
            std::chrono::milliseconds(100));
        if (!stream_->wait_readable(wait)) continue;
        const std::size_t count = stream_->recv_some(out);
        if (count == 0) throw RemoteXpcError("the device closed the connection");
        out = out.subspan(count);
    }
}

RemoteXpcConnection::Frame RemoteXpcConnection::read_frame(
    std::chrono::steady_clock::time_point deadline) {
    std::array<std::uint8_t, kFrameHeaderSize> header{};
    read_exact(header, deadline);
    const std::size_t length = static_cast<std::size_t>(header[0]) << 16 |
                               static_cast<std::size_t>(header[1]) << 8 | header[2];
    // Our SETTINGS never raised the maximum frame size, so a larger frame is a protocol error.
    if (length > kMaxFramePayload) {
        throw RemoteXpcError(std::format("the device sent an HTTP/2 frame of {} bytes", length));
    }
    Frame frame;
    frame.type = header[3];
    frame.flags = header[4];
    frame.stream_id = (static_cast<std::uint32_t>(header[5]) << 24 | static_cast<std::uint32_t>(header[6]) << 16 |
                       static_cast<std::uint32_t>(header[7]) << 8 | header[8]) &
                      0x7FFFFFFF;
    frame.payload.resize(length);
    read_exact(frame.payload, deadline);
    return frame;
}

bool RemoteXpcConnection::handle(const Frame& frame) {
    switch (frame.type) {
        case frame_type::kSettings:
            if (frame.flags & frame_flag::kAck) return false;
            send_frame(frame_type::kSettings, frame_flag::kAck, 0);
            return true;
        case frame_type::kPing:
            if (!(frame.flags & frame_flag::kAck)) {
                send_frame(frame_type::kPing, frame_flag::kAck, 0, frame.payload);
            }
            return false;
        case frame_type::kGoAway: {
            std::uint32_t code = 0;
            if (frame.payload.size() >= 8) {
                for (std::size_t i = 4; i < 8; ++i) code = code << 8 | frame.payload[i];
            }
            throw RemoteXpcError(std::format("the device ended the RemoteXPC session (HTTP/2 error {})", code));
        }
        case frame_type::kRstStream:
            throw RemoteXpcError(std::format("the device reset RemoteXPC stream {}", frame.stream_id));
        case frame_type::kData: {
            std::span<const std::uint8_t> body(frame.payload);
            if (frame.flags & frame_flag::kPadded) {
                if (body.empty() || body[0] >= body.size()) throw RemoteXpcError("malformed padded DATA frame");
                body = body.subspan(1, body.size() - 1 - body[0]);
            }
            std::vector<std::uint8_t>& buffer = inbound_[frame.stream_id];
            buffer.insert(buffer.end(), body.begin(), body.end());
            // A frame may hold several messages, or part of one.
            while (!buffer.empty()) {
                std::optional<std::size_t> size;
                try {
                    size = xpc::message_size(buffer);
                } catch (const xpc::XpcError& error) {
                    throw RemoteXpcError(error.what());
                }
                if (!size || buffer.size() < *size) break;
                messages_.push_back(xpc::decode_message(std::span<const std::uint8_t>(buffer.data(), *size)));
                buffer.erase(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(*size));
            }
            return false;
        }
        default:
            // HEADERS (empty, from the device), WINDOW_UPDATE and the rest need no answer.
            return false;
    }
}

void RemoteXpcConnection::connect(std::chrono::milliseconds timeout) {
    stream_->send_all({reinterpret_cast<const std::uint8_t*>(kPreface.data()), kPreface.size()});
    send_frame(frame_type::kSettings, 0, 0, settings_payload());
    send_frame(frame_type::kWindowUpdate, 0, 0, window_update_payload(kInitialWindow - 65535));
    send_frame(frame_type::kHeaders, frame_flag::kEndHeaders, kRootChannel);

    // The order matters: the device checks it at the discovery layer and
    // drops the connection if the reply channel is not opened before the root
    // channel's closing message.
    //   HEADERS 1, DATA 1 (empty request), HEADERS 3,
    //   DATA 1 (flags 0x201, no body), DATA 3 (init handshake, no body)
    send_request(xpc::Value::dictionary());
    send_frame(frame_type::kHeaders, frame_flag::kEndHeaders, kReplyChannel);
    xpc::Message root_close;
    root_close.flags = 0x0201;
    send_data(kRootChannel, xpc::encode_message(root_close));
    xpc::Message reply_open;
    reply_open.flags = xpc::flags::kAlwaysSet | xpc::flags::kInitHandshake;
    send_data(kReplyChannel, xpc::encode_message(reply_open));

    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (!handle(read_frame(deadline))) {
    }
}

void RemoteXpcConnection::send_request(const xpc::Value& body, bool wanting_reply) {
    xpc::Message message;
    message.flags = xpc::flags::kAlwaysSet;
    const auto* entries = body.as_dictionary();
    if (entries && !entries->empty()) message.flags |= xpc::flags::kDataPresent;
    if (wanting_reply) message.flags |= xpc::flags::kWantingReply;
    message.message_id = next_message_id_;
    message.payload = body;
    send_data(kRootChannel, xpc::encode_message(message));
    // This side numbers its messages odd after the empty first one.
    next_message_id_ = (next_message_id_ + 1) | 1;
}

xpc::Value RemoteXpcConnection::receive_response(std::chrono::milliseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (true) {
        while (!messages_.empty()) {
            xpc::Message message = std::move(messages_.front());
            messages_.pop_front();
            if (!message.payload || !message.payload->is_dictionary()) continue;
            if (message.payload->as_dictionary()->empty()) continue;
            return std::move(*message.payload);
        }
        handle(read_frame(deadline));
    }
}

// ---- RSD ----------------------------------------------------------------------

std::array<std::uint8_t, 16> discovery_host_uuid(const std::string& host_id) {
    std::array<std::uint8_t, 16> uuid{};
    // A host ID is normally a UUID: use it as it is.
    std::size_t count = 0;
    bool valid = host_id.size() == 36;
    for (std::size_t i = 0; valid && i < host_id.size(); ++i) {
        const char c = host_id[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            valid = c == '-';
        } else {
            const int digit = hex_digit(c);
            if (digit < 0) {
                valid = false;
            } else if (count % 2 == 0) {
                uuid[count / 2] = static_cast<std::uint8_t>(digit << 4);
                ++count;
            } else {
                uuid[count / 2] |= static_cast<std::uint8_t>(digit);
                ++count;
            }
        }
    }
    if (valid && count == 32) return uuid;

    // Anything else is hashed into a version-4-shaped identifier.
    const crypto::Bytes digest = crypto::sha256(
        {reinterpret_cast<const std::uint8_t*>(host_id.data()), host_id.size()});
    std::copy_n(digest.begin(), 16, uuid.begin());
    uuid[6] = static_cast<std::uint8_t>((uuid[6] & 0x0F) | 0x40);
    uuid[8] = static_cast<std::uint8_t>((uuid[8] & 0x3F) | 0x80);
    return uuid;
}


xpc::Value make_rsd_handshake(const std::array<std::uint8_t, 16>& host_uuid) {
    using xpc::Value;
    return Value::dictionary({
        {"MessageType", Value::string("Handshake")},
        {"MessagingProtocolVersion", Value::uint64(kMessagingProtocolVersion)},
        {"UUID", Value::uuid(host_uuid)},
        {"Properties",
         Value::dictionary({
             {"RemoteXPCVersionFlags", Value::uint64(kRemoteXpcVersionFlags)},
             {"SensitivePropertiesVisible", Value::boolean(true)},
         })},
        {"Services", Value::dictionary()},
    });
}

namespace {

std::string string_at(const xpc::Value& dictionary, std::string_view key) {
    if (const xpc::Value* value = dictionary.find(key)) {
        if (const std::string* text = value->as_string()) return *text;
    }
    return {};
}

}  // namespace

RsdInfo parse_rsd_info(const xpc::Value& reply) {
    RsdInfo info;
    info.raw = reply;
    if (const xpc::Value* properties = reply.find("Properties"); properties && properties->is_dictionary()) {
        info.udid = string_at(*properties, "UniqueDeviceID");
        info.product_type = string_at(*properties, "ProductType");
        info.os_version = string_at(*properties, "OSVersion");
        info.build_version = string_at(*properties, "BuildVersion");
    }
    const xpc::Value* services = reply.find("Services");
    if (!services || !services->is_dictionary()) {
        throw RemoteXpcError("the device's reply lists no services");
    }
    for (const auto& [name, entry] : *services->as_dictionary()) {
        const xpc::Value* port = entry.find("Port");
        if (!port) continue;
        unsigned long number = 0;
        if (const std::string* text = port->as_string()) {
            const auto [end, error] = std::from_chars(text->data(), text->data() + text->size(), number);
            if (error != std::errc() || end != text->data() + text->size()) continue;
        } else if (const auto value = port->as_uint()) {
            number = static_cast<unsigned long>(*value);
        } else {
            continue;
        }
        if (number == 0 || number > 65535) continue;
        info.services[name] = RsdService{name, static_cast<std::uint16_t>(number)};
    }
    return info;
}

RsdInfo discover_services(RemoteXpcConnection& connection, const std::array<std::uint8_t, 16>& host_uuid,
                          std::chrono::milliseconds timeout) {
    connection.connect(std::min(timeout, std::chrono::milliseconds(5000)));
    connection.send_request(make_rsd_handshake(host_uuid));
    return parse_rsd_info(connection.receive_response(timeout));
}

}  // namespace winx::device
