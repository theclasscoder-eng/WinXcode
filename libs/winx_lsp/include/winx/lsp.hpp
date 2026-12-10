#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <nlohmann/json.hpp>

#include "winx/process.hpp"
#include "winx/socket.hpp"

// A Language Server Protocol client, enough of it to drive sourcekit-lsp from
// an editor: document sync, completion and diagnostics.
namespace winx::lsp {

using json = nlohmann::json;

class LspError : public std::runtime_error {
public:
    explicit LspError(const std::string& message, int code = 0)
        : std::runtime_error(message), code_(code) {}
    // The JSON-RPC error code when the server sent one, otherwise 0.
    int code() const noexcept { return code_; }

private:
    int code_;
};

// ---- text and positions ---------------------------------------------------

// "file:///C:/Users/me/My%20App/a.swift" and back.
std::string path_to_uri(const std::filesystem::path& path);
// Throws LspError for anything that is not a file: URI.
std::filesystem::path uri_to_path(std::string_view uri);

// LSP counts columns in UTF-16 code units; the editor holds UTF-8.
std::size_t utf16_length(std::string_view utf8);
// The byte offset in `line` of UTF-16 column `column`, clamped to the line.
std::size_t utf8_offset_for_utf16(std::string_view line, std::size_t column);

// Plain text from an LSP snippet: placeholders become their default text,
// tab stops disappear, escapes are resolved.
std::string snippet_to_text(std::string_view snippet);

struct Position {
    int line = 0;
    int character = 0;  // UTF-16 code units
    bool operator==(const Position&) const = default;
};
struct Range {
    Position start;
    Position end;
    bool operator==(const Range&) const = default;
};

struct Diagnostic {
    Range range;
    int severity = 1;  // 1 error, 2 warning, 3 information, 4 hint
    std::string message;
    std::string source;
};
std::vector<Diagnostic> parse_diagnostics(const json& array);

struct CompletionItem {
    std::string label;
    std::string detail;
    std::string filter_text;  // what the typed prefix is matched against
    std::string sort_text;
    std::string insert_text;  // what to put in the document, already plain text
    int kind = 0;
    // The range the server wants replaced; absent when the client decides.
    std::optional<Range> replace;
};
struct CompletionList {
    std::vector<CompletionItem> items;
    bool incomplete = false;
};
// Accepts a bare array or a {isIncomplete, items} object, and null.
CompletionList parse_completion(const json& result);
// LSP's CompletionItemKind as a short word for the list.
const char* completion_kind_name(int kind);

// ---- connection -----------------------------------------------------------

// The outcome of one request, filled in by the reader thread.
class Pending {
public:
    explicit Pending(std::int64_t id) : id_(id) {}
    std::int64_t id() const noexcept { return id_; }
    bool ready() const;
    // Waits up to `timeout`; true once the answer (or a failure) is in.
    bool wait(std::chrono::milliseconds timeout) const;
    // The result. Throws LspError if the server answered with an error or went away.
    // Call once ready().
    json take() const;

    void fulfil(json result);
    void fail(std::string message, int code = 0);

private:
    std::int64_t id_;
    mutable std::mutex mutex_;
    mutable std::condition_variable changed_;
    bool done_ = false;
    json result_;
    std::optional<LspError> error_;
};
using PendingPtr = std::shared_ptr<Pending>;

class Client {
public:
    using NotificationHandler = std::function<void(const std::string& method, const json& params)>;
    // Answers a request from the server. Returning nullopt replies
    // "method not found". Runs on the reader thread, so it must be quick.
    using RequestHandler =
        std::function<std::optional<json>(const std::string& method, const json& params)>;

    Client(std::shared_ptr<net::Stream> stream, NotificationHandler on_notification,
           RequestHandler on_request);
    ~Client();
    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;

    PendingPtr request(const std::string& method, json params);
    void notify(const std::string& method, json params);
    // Asks the server to drop an answer nobody wants any more.
    void cancel(const PendingPtr& pending);
    // False once the stream ended; every pending request has then failed.
    bool alive() const noexcept { return alive_; }
    // Stops reading. Pending requests fail.
    void close();

private:
    void run(std::stop_token stop);
    void dispatch(const std::string& body);
    void send(const json& message);
    void fail_all(const std::string& why);

    std::shared_ptr<net::Stream> stream_;
    NotificationHandler on_notification_;
    RequestHandler on_request_;
    std::mutex write_mutex_;
    std::mutex pending_mutex_;
    std::map<std::int64_t, PendingPtr> pending_;
    std::int64_t next_id_ = 1;
    std::atomic<bool> alive_{true};
    std::jthread reader_;
};

// ---- a running server -----------------------------------------------------

// sourcekit-lsp.exe next to swift.exe, or the first one on PATH.
std::optional<std::filesystem::path> find_sourcekit_lsp(
    const std::optional<std::filesystem::path>& swift_executable);

enum class ConfigResult { Written, AlreadyExists };
// Writes <project>/.sourcekit-lsp/config.json pointing sourcekit-lsp at the
// iOS SDK, the way `winx build` does. An existing file is never touched.
ConfigResult write_ios_config(const std::filesystem::path& project,
                              const std::filesystem::path& sdk_bundles_dir);

struct SessionOptions {
    std::filesystem::path executable;
    std::vector<std::string> arguments;
    std::filesystem::path root;  // the project directory
    std::chrono::milliseconds initialize_timeout = std::chrono::seconds(30);
    // The server's own messages and its stderr, one line each.
    std::function<void(const std::string&)> on_log;
};

class CompletionRequest {
public:
    explicit CompletionRequest(PendingPtr pending) : pending_(std::move(pending)) {}
    bool ready() const { return pending_->ready(); }
    // Throws LspError if the server failed the request.
    CompletionList take() const { return parse_completion(pending_->take()); }
    const PendingPtr& pending() const { return pending_; }

private:
    PendingPtr pending_;
};

class Session {
public:
    using DiagnosticsHandler =
        std::function<void(const std::filesystem::path& file, std::vector<Diagnostic> diagnostics)>;

    // Starts the server and completes the initialize handshake. Throws
    // LspError or process::ProcessError.
    static std::unique_ptr<Session> start(const SessionOptions& options,
                                          DiagnosticsHandler on_diagnostics);
    ~Session();
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    bool alive() const noexcept { return client_->alive(); }
    const std::string& server_name() const noexcept { return server_name_; }
    bool supports_completion() const noexcept { return completion_; }

    // Whole-document sync. Versions only need to increase.
    void open(const std::filesystem::path& file, const std::string& text, int version);
    void change(const std::filesystem::path& file, const std::string& text, int version);
    void save(const std::filesystem::path& file);
    void close(const std::filesystem::path& file);

    // `trigger` is the character just typed, when one triggered this.
    CompletionRequest complete(const std::filesystem::path& file, Position position,
                               std::optional<char> trigger = {});
    void cancel(const CompletionRequest& request) { client_->cancel(request.pending()); }

    // Asks the server to exit, then ends it if it does not.
    void shutdown();

private:
    Session() = default;

    std::shared_ptr<process::Child> child_;
    std::unique_ptr<Client> client_;
    std::string server_name_;
    bool completion_ = false;
    bool shut_down_ = false;
};

}  // namespace winx::lsp
