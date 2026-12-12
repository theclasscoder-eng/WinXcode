#pragma once

#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "winx/lsp.hpp"

namespace winx::ide {

// What a completion request was asked about, so a later keystroke can tell
// whether the answer still applies.
struct CompletionAnchor {
    int word_start = 0;   // UTF-16 column where the word being completed begins
    std::string prefix;   // what had been typed of it
};

struct CompletionResult {
    std::filesystem::path file;
    lsp::Position at;  // where the completion was requested
    CompletionAnchor anchor;
    std::size_t serial = 0;
    lsp::CompletionList list;

    // Whether this answer can serve a word that starts at `word_start` and has
    // had `prefix` typed: the server filtered by the shorter prefix it saw, so
    // longer ones can be narrowed locally, but shorter ones need a new request.
    bool covers(const std::filesystem::path& other_file, int line, int word_start,
                std::string_view prefix) const;
};

// Code completion and diagnostics from sourcekit-lsp. Knows nothing about the
// editor widget: the IDE feeds it document text and reads results back, once a
// frame. Starting the server happens on a background thread because launching
// it and its initialize handshake can take several seconds.
class CodeIntelligence {
public:
    enum class State {
        Off,        // not started
        Starting,   // launching sourcekit-lsp
        Ready,
        NoServer,   // the toolchain has no sourcekit-lsp.exe
        Failed,     // it did not start, or it exited
    };

    CodeIntelligence();
    ~CodeIntelligence();
    CodeIntelligence(const CodeIntelligence&) = delete;
    CodeIntelligence& operator=(const CodeIntelligence&) = delete;

    // (Re)starts the server for a project. An empty `server` means none was found.
    void start(const std::filesystem::path& project, const std::optional<std::filesystem::path>& server,
               std::vector<std::string> arguments = {},
               std::chrono::milliseconds timeout = std::chrono::seconds(30));
    void stop();

    State state() const noexcept { return state_; }
    // What to show the user when the state is not Ready.
    const std::string& message() const noexcept { return message_; }
    const std::string& server_name() const noexcept { return server_name_; }
    // The server's own log lines, newest last.
    const std::vector<std::string>& server_log() const noexcept { return server_log_; }

    // Applies what the background threads produced. Call once per frame;
    // returns true when something the UI shows has changed.
    bool poll();

    // Document sync. Safe to call in any state; texts are remembered and sent
    // once the server is ready.
    void opened(const std::filesystem::path& file, std::string text);
    void changed(const std::filesystem::path& file, std::string text);
    void saved(const std::filesystem::path& file);
    void closed(const std::filesystem::path& file);

    // Asks for completions at `at`. Replaces a request still in flight. The
    // document's latest text must have been passed to changed() first.
    void request_completion(const std::filesystem::path& file, lsp::Position at,
                            std::optional<char> trigger, CompletionAnchor anchor = {});
    bool completion_pending() const noexcept { return static_cast<bool>(request_); }
    const std::optional<CompletionResult>& completion() const noexcept { return completion_; }
    void clear_completion();

    // Latest diagnostics for a file; null when the server has said nothing.
    const std::vector<lsp::Diagnostic>* diagnostics(const std::filesystem::path& file) const;

    // ---- pure helpers, used by the UI and tested on their own ----

    // The identifier being typed that ends at byte `cursor` of `line`, and
    // where it starts. Unicode letters count as identifier characters.
    static std::string_view identifier_before(std::string_view line, std::size_t cursor,
                                              std::size_t* start = nullptr);
    // Items matching the typed prefix, best first: case-exact prefix, then
    // case-insensitive prefix, then substring.
    static std::vector<const lsp::CompletionItem*> filter(const lsp::CompletionList& list,
                                                          std::string_view prefix,
                                                          std::size_t limit = 40);
    // The editor counts glyphs (code points); the server counts UTF-16 units.
    // What to type for `item` when the word being completed starts at UTF-16
    // column `word_start` of `line`. Servers sometimes want a few characters
    // before the word replaced too (a leading dot); when the item's text does
    // not repeat them it cannot be applied and nothing is returned.
    static std::optional<std::string> completion_text(const lsp::CompletionItem& item,
                                                      std::string_view line, int line_number,
                                                      int word_start);
    static int utf16_column(std::string_view line, std::size_t glyph_index);
    static std::size_t glyph_index(std::string_view line, int utf16_column);

private:
    struct Shared;
    struct Document {
        std::filesystem::path file;
        std::string text;
        int version = 1;
    };
    static std::string key_of(const std::filesystem::path& file);
    void send_all_documents();

    std::shared_ptr<Shared> shared_;
    std::unique_ptr<lsp::Session> session_;
    State state_ = State::Off;
    std::string message_;
    std::string server_name_;
    std::vector<std::string> server_log_;
    std::map<std::string, Document> documents_;
    std::map<std::string, std::vector<lsp::Diagnostic>> diagnostics_;
    std::optional<lsp::CompletionRequest> request_;
    std::optional<CompletionResult> completion_;
    std::optional<std::filesystem::path> request_file_;
    lsp::Position request_position_;
    CompletionAnchor request_anchor_;
    std::size_t serial_ = 0;
};

}  // namespace winx::ide
