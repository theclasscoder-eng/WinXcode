#include "winx/framing.hpp"
#include "winx/lsp.hpp"

namespace winx::lsp {

// ---- Pending --------------------------------------------------------------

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
    if (!done_) throw LspError("the request has not been answered yet");
    if (error_) throw *error_;
    return result_;
}

void Pending::fulfil(json result) {
    {
        const std::lock_guard lock(mutex_);
        if (done_) return;
        result_ = std::move(result);
        done_ = true;
    }
    changed_.notify_all();
}

void Pending::fail(std::string message, int code) {
    {
        const std::lock_guard lock(mutex_);
        if (done_) return;
        error_ = LspError(message, code);
        done_ = true;
    }
    changed_.notify_all();
}

// ---- Client ---------------------------------------------------------------

Client::Client(std::shared_ptr<net::Stream> stream, NotificationHandler on_notification,
               RequestHandler on_request)
    : stream_(std::move(stream)),
      on_notification_(std::move(on_notification)),
      on_request_(std::move(on_request)) {
    reader_ = std::jthread([this](std::stop_token stop) { run(stop); });
}

Client::~Client() { close(); }

void Client::close() {
    if (reader_.joinable()) {
        reader_.request_stop();
        reader_.join();
    }
    alive_ = false;
    fail_all("the language server connection was closed");
}

void Client::send(const json& message) {
    const std::string body = message.dump();
    const std::lock_guard lock(write_mutex_);
    framing::write_message(*stream_, body);
}

PendingPtr Client::request(const std::string& method, json params) {
    PendingPtr pending;
    {
        const std::lock_guard lock(pending_mutex_);
        pending = std::make_shared<Pending>(next_id_++);
        if (!alive_) {
            pending->fail("the language server is not running");
            return pending;
        }
        pending_[pending->id()] = pending;
    }
    json message = {{"jsonrpc", "2.0"}, {"id", pending->id()}, {"method", method}};
    if (!params.is_null()) message["params"] = std::move(params);
    try {
        send(message);
    } catch (const std::exception& error) {
        {
            const std::lock_guard lock(pending_mutex_);
            pending_.erase(pending->id());
        }
        pending->fail(std::string("cannot reach the language server: ") + error.what());
    }
    return pending;
}

void Client::notify(const std::string& method, json params) {
    if (!alive_) return;
    json message = {{"jsonrpc", "2.0"}, {"method", method}};
    if (!params.is_null()) message["params"] = std::move(params);
    try {
        send(message);
    } catch (const std::exception&) {
        // The reader notices a dead server and fails what is pending.
    }
}

void Client::cancel(const PendingPtr& pending) {
    if (!pending || pending->ready()) return;
    notify("$/cancelRequest", {{"id", pending->id()}});
}

void Client::fail_all(const std::string& why) {
    std::map<std::int64_t, PendingPtr> stranded;
    {
        const std::lock_guard lock(pending_mutex_);
        stranded.swap(pending_);
    }
    for (auto& [id, pending] : stranded) pending->fail(why);
}

void Client::run(std::stop_token stop) {
    framing::MessageReader reader(*stream_);
    try {
        while (!stop.stop_requested()) {
            const auto message = reader.read(std::chrono::milliseconds(100));
            if (message) dispatch(*message);
        }
    } catch (const std::exception&) {
        // A closed pipe or a garbled header both mean the server is finished.
    }
    {
        const std::lock_guard lock(pending_mutex_);
        alive_ = false;
    }
    fail_all("the language server exited");
}

void Client::dispatch(const std::string& body) {
    json message;
    try {
        message = json::parse(body);
    } catch (const json::exception&) {
        return;  // not for us to judge; carry on with the next message
    }
    if (!message.is_object()) return;

    const auto method = message.find("method");
    if (method != message.end() && method->is_string()) {
        const std::string name = method->get<std::string>();
        const json params = message.contains("params") ? message["params"] : json();
        if (message.contains("id")) {
            // The server asks us something and waits for the answer.
            json reply = {{"jsonrpc", "2.0"}, {"id", message["id"]}};
            try {
                const auto answer = on_request_ ? on_request_(name, params) : std::nullopt;
                if (answer) {
                    reply["result"] = *answer;
                } else {
                    reply["error"] = {{"code", -32601}, {"message", "method not found: " + name}};
                }
            } catch (const std::exception& error) {
                reply["error"] = {{"code", -32603}, {"message", error.what()}};
            }
            try {
                send(reply);
            } catch (const std::exception&) {
            }
        } else if (on_notification_) {
            on_notification_(name, params);
        }
        return;
    }

    // A response to one of ours.
    const auto id = message.find("id");
    if (id == message.end() || !id->is_number_integer()) return;
    PendingPtr pending;
    {
        const std::lock_guard lock(pending_mutex_);
        const auto found = pending_.find(id->get<std::int64_t>());
        if (found == pending_.end()) return;
        pending = found->second;
        pending_.erase(found);
    }
    if (const auto error = message.find("error"); error != message.end() && error->is_object()) {
        pending->fail(error->value("message", std::string("the server reported an error")),
                      error->value("code", 0));
    } else {
        pending->fulfil(message.contains("result") ? message["result"] : json());
    }
}

}  // namespace winx::lsp
