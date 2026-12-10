#pragma once

#include <chrono>
#include <optional>
#include <string>
#include <string_view>

#include "winx/socket.hpp"

// "Content-Length" message framing, shared by the Language Server Protocol and
// the Debug Adapter Protocol: a header block, a blank line, then that many
// bytes of JSON.
namespace winx::framing {

class FramingError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// Writes one message. The stream sees a single send_all, so concurrent
// writers need their own lock.
void write_message(net::Stream& stream, std::string_view body);

class MessageReader {
public:
    explicit MessageReader(net::Stream& stream, std::size_t max_message = 64u * 1024 * 1024)
        : stream_(&stream), max_message_(max_message) {}

    // The next complete message body, or nullopt if none finished arriving
    // within `timeout`. Throws net::ConnectionClosed when the peer closes and
    // FramingError on a malformed header.
    std::optional<std::string> read(std::chrono::milliseconds timeout);

private:
    // Fills `buffer_` with whatever is available; false on timeout.
    bool fill(std::chrono::milliseconds timeout);
    // Extracts a message from `buffer_` if a whole one is there.
    std::optional<std::string> take();

    net::Stream* stream_;
    std::size_t max_message_;
    std::string buffer_;
};

}  // namespace winx::framing
