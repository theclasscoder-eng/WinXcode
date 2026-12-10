#include <span>
#include <cstdint>
#include "winx/gdb_remote.hpp"

#include <cctype>

namespace winx::device::rsp {

namespace {

int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

unsigned char checksum_of(std::string_view bytes) {
    unsigned sum = 0;
    for (const char c : bytes) sum += static_cast<unsigned char>(c);
    return static_cast<unsigned char>(sum & 0xff);
}

// Undoes escaping and run-length encoding in a received payload.
std::string unpack(std::string_view raw) {
    std::string out;
    for (std::size_t i = 0; i < raw.size(); ++i) {
        const char c = raw[i];
        if (c == '}' && i + 1 < raw.size()) {
            out.push_back(static_cast<char>(raw[++i] ^ 0x20));
        } else if (c == '*' && i + 1 < raw.size() && !out.empty()) {
            const int repeat = static_cast<unsigned char>(raw[++i]) - 29;
            if (repeat > 0) out.append(static_cast<std::size_t>(repeat), out.back());
        } else {
            out.push_back(c);
        }
    }
    return out;
}

}  // namespace

std::string hex_encode(std::string_view bytes) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const char c : bytes) {
        const auto byte = static_cast<unsigned char>(c);
        out.push_back(kDigits[byte >> 4]);
        out.push_back(kDigits[byte & 0xf]);
    }
    return out;
}

std::string hex_decode(std::string_view hex) {
    if (hex.size() % 2 != 0) throw RspError("odd-length hex string in a debugserver reply");
    std::string out;
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const int high = hex_value(hex[i]);
        const int low = hex_value(hex[i + 1]);
        if (high < 0 || low < 0) throw RspError("invalid hex digit in a debugserver reply");
        out.push_back(static_cast<char>(high << 4 | low));
    }
    return out;
}

std::string encode_packet(std::string_view payload) {
    std::string body;
    body.reserve(payload.size());
    for (const char c : payload) {
        if (c == '#' || c == '$' || c == '}' || c == '*') {
            body.push_back('}');
            body.push_back(static_cast<char>(c ^ 0x20));
        } else {
            body.push_back(c);
        }
    }
    static constexpr char kDigits[] = "0123456789abcdef";
    const unsigned char sum = checksum_of(body);
    std::string packet = "$" + body + "#";
    packet.push_back(kDigits[sum >> 4]);
    packet.push_back(kDigits[sum & 0xf]);
    return packet;
}

std::optional<Item> PacketReader::take() {
    while (!buffer_.empty()) {
        const char first = buffer_.front();
        if (first == '+' || first == '-') {
            buffer_.erase(0, 1);
            return Item{first == '+' ? Item::Kind::Ack : Item::Kind::Nack, {}, true};
        }
        if (first == '\x03') {
            buffer_.erase(0, 1);
            return Item{Item::Kind::Interrupt, {}, true};
        }
        if (first != '$') {
            buffer_.erase(0, 1);
            continue;
        }
        // The payload never contains a bare '#': it is escaped.
        const std::size_t hash = buffer_.find('#', 1);
        if (hash == std::string::npos || buffer_.size() < hash + 3) return std::nullopt;
        const std::string_view raw(buffer_.data() + 1, hash - 1);
        const int high = hex_value(buffer_[hash + 1]);
        const int low = hex_value(buffer_[hash + 2]);
        Item item;
        item.kind = Item::Kind::Packet;
        item.checksum_ok = high >= 0 && low >= 0 &&
                           checksum_of(raw) == static_cast<unsigned char>(high << 4 | low);
        item.payload = unpack(raw);
        buffer_.erase(0, hash + 3);
        return item;
    }
    return std::nullopt;
}

std::optional<Item> PacketReader::read(std::chrono::milliseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    for (;;) {
        if (auto item = take()) return item;
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return std::nullopt;
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        if (!stream_->wait_readable(remaining)) return std::nullopt;
        std::uint8_t chunk[4096];
        const std::size_t count = stream_->recv_some(chunk);
        if (count == 0) throw net::ConnectionClosed();
        buffer_.append(reinterpret_cast<const char*>(chunk), count);
    }
}

std::string Client::exchange(std::string_view command) {
    const std::string packet = encode_packet(command);
    const auto send = [&](std::string_view bytes) {
        stream_->send_all(std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size()));
    };
    int resends = 0;
    send(packet);
    for (;;) {
        const auto item = reader_.read(timeout_);
        if (!item) {
            throw RspError("the debugserver did not answer `" + std::string(command.substr(0, 40)) +
                           "`");
        }
        switch (item->kind) {
            case Item::Kind::Ack:
            case Item::Kind::Interrupt:
                break;
            case Item::Kind::Nack:
                if (++resends > 3) throw RspError("the debugserver keeps rejecting our packets");
                send(packet);
                break;
            case Item::Kind::Packet:
                if (!item->checksum_ok) {
                    send("-");
                    break;
                }
                send("+");
                // "O<hex>" is console output from the program, not the reply.
                if (item->payload.size() > 1 && item->payload[0] == 'O' &&
                    item->payload.find_first_not_of("0123456789abcdefABCDEF", 1) ==
                        std::string::npos) {
                    if (on_output_) on_output_(hex_decode(std::string_view(item->payload).substr(1)));
                    break;
                }
                return item->payload;
        }
    }
}

std::string describe_error_reply(std::string_view reply) {
    if (reply.size() < 3 || reply[0] != 'E') return std::string(reply);
    // debugserver appends a hex-encoded message after a ';' on newer versions.
    const std::size_t semicolon = reply.find(';');
    if (semicolon != std::string_view::npos) {
        try {
            return hex_decode(reply.substr(semicolon + 1));
        } catch (const RspError&) {
        }
    }
    return std::string(reply);
}

void launch(Client& client, const LaunchRequest& request) {
    // Settings first. An empty reply means "not supported", which is fine.
    const auto setting = [&](const std::string& packet) {
        const std::string reply = client.exchange(packet);
        if (!reply.empty() && reply != "OK") {
            throw RspError("the debugserver refused `" + packet.substr(0, 32) +
                           "`: " + describe_error_reply(reply));
        }
    };
    setting("QSetDetachOnError:1");
    if (request.disable_aslr) setting("QSetDisableASLR:1");
    for (const auto& [name, value] : request.environment) {
        setting("QEnvironmentHexEncoded:" + hex_encode(name + "=" + value));
    }

    // A<hex length>,<argument number>,<hex argument>, repeated.
    std::string packet = "A";
    int index = 0;
    const auto append = [&](const std::string& argument) {
        if (index > 0) packet += ',';
        const std::string hex = hex_encode(argument);
        packet += std::to_string(hex.size()) + "," + std::to_string(index++) + "," + hex;
    };
    append(request.executable);
    for (const std::string& argument : request.arguments) append(argument);
    const std::string reply = client.exchange(packet);
    if (reply != "OK") {
        throw RspError("the device would not start the app: " + describe_error_reply(reply));
    }
    const std::string launched = client.exchange("qLaunchSuccess");
    if (launched != "OK") {
        throw RspError("the app did not start: " + describe_error_reply(launched));
    }
}

}  // namespace winx::device::rsp
