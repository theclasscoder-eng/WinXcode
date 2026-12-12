#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <thread>

#include <nlohmann/json.hpp>

#include "winx/socket.hpp"

// A client for the Debug Adapter Protocol: JSON requests, responses and events
// in Content-Length frames, as spoken by lldb-dap.
namespace winx::dap {

using json = nlohmann::json;

class DapError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// The outcome of one request, filled in by the reader thread.
class Pending {
public:
    explicit Pending(std::int64_t seq) : seq_(seq) {}
    std::int64_t seq() const noexcept { return seq_; }
    bool ready() const;
    // Waits up to `timeout`; true once the answer (or a failure) is in.
    bool wait(std::chrono::milliseconds timeout) const;
    // The response body. Throws DapError if the adapter refused or went away.
    // Call once ready().
    json take() const;

    void fulfil(json body);
    void fail(std::string message);

private:
    std::int64_t seq_;
    mutable std::mutex mutex_;
    mutable std::condition_variable changed_;
    bool done_ = false;
    json body_;
    std::optional<DapError> error_;
};
using PendingPtr = std::shared_ptr<Pending>;

class Client {
public:
    // Runs on the reader thread, so it must be quick.
    using EventHandler = std::function<void(const std::string& event, const json& body)>;

    Client(std::shared_ptr<net::Stream> stream, EventHandler on_event);
    ~Client();
    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;

    PendingPtr request(const std::string& command, json arguments = json::object());
    // False once the stream ended; every pending request has then failed.
    bool alive() const noexcept { return alive_; }
    void close();

private:
    void run(std::stop_token stop);
    void dispatch(const std::string& body);
    void send(const json& message);
    void fail_all(const std::string& why);

    std::shared_ptr<net::Stream> stream_;
    EventHandler on_event_;
    std::mutex write_mutex_;
    std::mutex pending_mutex_;
    std::map<std::int64_t, PendingPtr> pending_;
    std::int64_t next_seq_ = 1;
    std::atomic<bool> alive_{true};
    std::jthread reader_;
};

}  // namespace winx::dap
