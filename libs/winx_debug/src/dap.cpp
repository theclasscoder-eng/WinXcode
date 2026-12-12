#include "winx/dap.hpp"

#include "winx/framing.hpp"

namespace winx::dap {

bool Pending::ready() const {
    const std::lock_guard lock(mutex_);
    return done_;
}

bool Pending::wait(std::chrono::milliseconds timeout) const {
    std::unique_lock lock(mutex_);
    return changed_.wait_for(lock, timeout, [&] { return done_; });
}

json Pending::take() const {
    const std::lock_guard lock(mutex_);
    if (!done_) throw DapError("the request has not been answered yet");
    if (error_) throw *error_;
    return body_;
}

void Pending::fulfil(json body) {
    {
        const std::lock_guard lock(mutex_);
        if (done_) return;
        body_ = std::move(body);
        done_ = true;
    }
    changed_.notify_all();
}

void Pending::fail(std::string message) {
    {
        const std::lock_guard lock(mutex_);
        if (done_) return;
        error_ = DapError(message);
        done_ = true;
    }
    changed_.notify_all();
}

Client::Client(std::shared_ptr<net::Stream> stream, EventHandler on_event)
    : stream_(std::move(stream)), on_event_(std::move(on_event)) {
    reader_ = std::jthread([this](std::stop_token stop) { run(stop); });
}

Client::~Client() { close(); }

void Client::close() {
    if (reader_.joinable()) {
        reader_.request_stop();
        reader_.join();
    }
    alive_ = false;
    fail_all("the debug adapter connection was closed");
}

void Client::send(const json& message) {
    const std::string body = message.dump();
    const std::lock_guard lock(write_mutex_);
    framing::write_message(*stream_, body);
}

PendingPtr Client::request(const std::string& command, json arguments) {
    PendingPtr pending;
    json message;
    {
        const std::lock_guard lock(pending_mutex_);
        pending = std::make_shared<Pending>(next_seq_++);
        if (!alive_) {
            pending->fail("the debug adapter is not running");
            return pending;
        }
        pending_[pending->seq()] = pending;
        message = {{"seq", pending->seq()}, {"type", "request"}, {"command", command}};
    }
    if (!arguments.is_null()) message["arguments"] = std::move(arguments);
    try {
        send(message);
    } catch (const std::exception& error) {
        {
            const std::lock_guard lock(pending_mutex_);
            pending_.erase(pending->seq());
        }
        pending->fail(std::string("cannot reach the debug adapter: ") + error.what());
    }
    return pending;
}

void Client::fail_all(const std::string& why) {
    std::map<std::int64_t, PendingPtr> stranded;
    {
        const std::lock_guard lock(pending_mutex_);
        stranded.swap(pending_);
    }
    for (auto& [seq, pending] : stranded) pending->fail(why);
}

void Client::run(std::stop_token stop) {
    framing::MessageReader reader(*stream_);
    try {
        while (!stop.stop_requested()) {
            const auto message = reader.read(std::chrono::milliseconds(100));
            if (message) dispatch(*message);
        }
    } catch (const std::exception&) {
        // A closed pipe or a garbled header both mean the adapter is finished.
    }
    {
        const std::lock_guard lock(pending_mutex_);
        alive_ = false;
    }
    fail_all("the debug adapter exited");
    if (on_event_) on_event_("winx/closed", json::object());
}

void Client::dispatch(const std::string& body) {
    json message;
    try {
        message = json::parse(body);
    } catch (const json::exception&) {
        return;
    }
    if (!message.is_object()) return;
    const std::string type = message.value("type", std::string());

    if (type == "event") {
        if (on_event_) {
            on_event_(message.value("event", std::string()),
                      message.contains("body") ? message["body"] : json::object());
        }
    } else if (type == "request") {
        // Reverse requests (runInTerminal, startDebugging): nothing here supports them.
        try {
            send({{"seq", 0},
                  {"type", "response"},
                  {"request_seq", message.value("seq", 0)},
                  {"command", message.value("command", std::string())},
                  {"success", false},
                  {"message", "not supported by this client"}});
        } catch (const std::exception&) {
        }
    } else if (type == "response") {
        PendingPtr pending;
        {
            const std::lock_guard lock(pending_mutex_);
            const auto found = pending_.find(message.value("request_seq", std::int64_t{0}));
            if (found == pending_.end()) return;
            pending = found->second;
            pending_.erase(found);
        }
        if (message.value("success", false)) {
            pending->fulfil(message.contains("body") ? message["body"] : json::object());
        } else {
            pending->fail(message.value("message", std::string("the debug adapter reported an error")));
        }
    }
}

}  // namespace winx::dap
