#pragma once

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <memory>
#include <mutex>

#include "winx/socket.hpp"

// In-process byte pipes, so protocol clients can be tested against a scripted
// peer without sockets or TLS.
namespace winx::test {

class Pipe {
public:
    void write(std::span<const std::uint8_t> data) {
        {
            const std::lock_guard lock(mutex_);
            bytes_.insert(bytes_.end(), data.begin(), data.end());
        }
        wake_.notify_all();
    }
    void close() {
        {
            const std::lock_guard lock(mutex_);
            closed_ = true;
        }
        wake_.notify_all();
    }
    bool wait(std::chrono::milliseconds timeout) {
        std::unique_lock lock(mutex_);
        return wake_.wait_for(lock, timeout, [&] { return !bytes_.empty() || closed_; });
    }
    std::size_t read(std::span<std::uint8_t> out) {
        std::unique_lock lock(mutex_);
        wake_.wait(lock, [&] { return !bytes_.empty() || closed_; });
        const std::size_t count = std::min(out.size(), bytes_.size());
        std::copy_n(bytes_.begin(), count, out.begin());
        bytes_.erase(bytes_.begin(), bytes_.begin() + static_cast<std::ptrdiff_t>(count));
        return count;
    }

private:
    std::mutex mutex_;
    std::condition_variable wake_;
    std::deque<std::uint8_t> bytes_;
    bool closed_ = false;
};

// One end of a duplex connection: writes go to the peer's pipe, reads come
// from our own.
class MemoryStream : public net::Stream {
public:
    MemoryStream(std::shared_ptr<Pipe> inbound, std::shared_ptr<Pipe> outbound)
        : inbound_(std::move(inbound)), outbound_(std::move(outbound)) {}
    ~MemoryStream() override { outbound_->close(); }

    void send_all(std::span<const std::uint8_t> data) override { outbound_->write(data); }
    std::size_t recv_some(std::span<std::uint8_t> out) override { return inbound_->read(out); }
    bool wait_readable(std::chrono::milliseconds timeout) override {
        return inbound_->wait(timeout);
    }

private:
    std::shared_ptr<Pipe> inbound_;
    std::shared_ptr<Pipe> outbound_;
};

struct StreamPair {
    std::unique_ptr<MemoryStream> client;
    std::unique_ptr<MemoryStream> server;
};

inline StreamPair make_stream_pair() {
    auto a = std::make_shared<Pipe>();
    auto b = std::make_shared<Pipe>();
    return {std::make_unique<MemoryStream>(a, b), std::make_unique<MemoryStream>(b, a)};
}

inline void send_text(net::Stream& stream, std::string_view text) {
    stream.send_all({reinterpret_cast<const std::uint8_t*>(text.data()), text.size()});
}

}  // namespace winx::test
