#include "winx/framing.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <format>

namespace winx::framing {
namespace {

std::string lower(std::string_view text) {
    std::string out(text);
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

}  // namespace

void write_message(net::Stream& stream, std::string_view body) {
    std::string frame = std::format("Content-Length: {}\r\n\r\n", body.size());
    frame.append(body);
    stream.send_all({reinterpret_cast<const std::uint8_t*>(frame.data()), frame.size()});
}

bool MessageReader::fill(std::chrono::milliseconds timeout) {
    if (!stream_->wait_readable(timeout)) return false;
    std::array<std::uint8_t, 16384> chunk{};
    const std::size_t received = stream_->recv_some(chunk);
    if (received == 0) throw net::ConnectionClosed();
    buffer_.append(reinterpret_cast<const char*>(chunk.data()), received);
    return true;
}

std::optional<std::string> MessageReader::take() {
    const auto header_end = buffer_.find("\r\n\r\n");
    if (header_end == std::string::npos) {
        if (buffer_.size() > 8192) throw FramingError("message header is too long");
        return std::nullopt;
    }
    std::optional<std::size_t> length;
    std::size_t start = 0;
    while (start < header_end + 2) {
        const auto end = buffer_.find("\r\n", start);
        const std::string_view line(buffer_.data() + start, end - start);
        start = end + 2;
        const auto colon = line.find(':');
        if (colon == std::string_view::npos) {
            if (line.empty()) continue;
            throw FramingError("malformed message header line");
        }
        if (lower(line.substr(0, colon)) != "content-length") continue;
        std::string_view value = line.substr(colon + 1);
        while (!value.empty() && value.front() == ' ') value.remove_prefix(1);
        std::size_t parsed = 0;
        const auto [ptr, ec] = std::from_chars(value.data(), value.data() + value.size(), parsed);
        if (ec != std::errc{} || ptr != value.data() + value.size()) {
            throw FramingError("invalid Content-Length");
        }
        length = parsed;
    }
    if (!length) throw FramingError("message has no Content-Length header");
    if (*length > max_message_) throw FramingError("message is too large");

    const std::size_t body_start = header_end + 4;
    if (buffer_.size() < body_start + *length) return std::nullopt;
    std::string body = buffer_.substr(body_start, *length);
    buffer_.erase(0, body_start + *length);
    return body;
}

std::optional<std::string> MessageReader::read(std::chrono::milliseconds timeout) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    for (;;) {
        if (auto message = take()) return message;
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (remaining.count() <= 0) return std::nullopt;
        if (!fill(remaining)) return std::nullopt;
    }
}

}  // namespace winx::framing
