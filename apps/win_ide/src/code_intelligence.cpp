#include "code_intelligence.hpp"

#include <algorithm>
#include <cctype>

#include "winx/text.hpp"

namespace winx::ide {

namespace fs = std::filesystem;

struct CodeIntelligence::Shared {
    std::mutex mutex;
    // Written by the start thread.
    std::unique_ptr<lsp::Session> session;
    std::string error;
    bool finished = false;
    // Written by the server's reader thread.
    std::vector<std::pair<fs::path, std::vector<lsp::Diagnostic>>> diagnostics;
    std::vector<std::string> log;
    std::jthread starter;
};

namespace {

bool is_identifier_byte(unsigned char c) { return std::isalnum(c) || c == '_' || c >= 0x80; }

std::string lower(std::string_view text) {
    std::string out(text);
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

std::size_t sequence_length(unsigned char lead) {
    if (lead < 0x80) return 1;
    if ((lead >> 5) == 0x6) return 2;
    if ((lead >> 4) == 0xE) return 3;
    if ((lead >> 3) == 0x1E) return 4;
    return 1;
}

}  // namespace

CodeIntelligence::CodeIntelligence() : shared_(std::make_shared<Shared>()) {}

CodeIntelligence::~CodeIntelligence() { stop(); }

std::string CodeIntelligence::key_of(const fs::path& file) {
    // Windows paths compare without regard to case, and servers may spell the
    // drive letter differently.
    return lower(to_utf8(file.lexically_normal().generic_wstring()));
}

void CodeIntelligence::stop() {
    // A start still in progress holds only a weak reference, so replacing
    // `shared_` orphans it: its session is shut down when it finishes.
    if (shared_->starter.joinable()) {
        std::jthread orphan = std::move(shared_->starter);
        orphan.request_stop();
        orphan.detach();
    }
    shared_ = std::make_shared<Shared>();
    request_.reset();
    completion_.reset();
    session_.reset();
    diagnostics_.clear();
    state_ = State::Off;
    message_.clear();
    server_name_.clear();
}

void CodeIntelligence::start(const fs::path& project, const std::optional<fs::path>& server,
                             std::vector<std::string> arguments, std::chrono::milliseconds timeout) {
    stop();
    if (!server) {
        state_ = State::NoServer;
        message_ = "sourcekit-lsp.exe was not found next to swift.exe or on PATH";
        return;
    }
    state_ = State::Starting;
    message_ = "Starting sourcekit-lsp...";
    lsp::SessionOptions options;
    options.executable = *server;
    options.arguments = std::move(arguments);
    options.root = project;
    options.initialize_timeout = timeout;

    const std::shared_ptr<Shared> shared = shared_;
    // Weak: the session lives inside `shared` until the UI takes it, and its
    // callbacks must not keep `shared` alive in turn.
    const std::weak_ptr<Shared> weak = shared;
    options.on_log = [weak](const std::string& line) {
        const auto shared = weak.lock();
        if (!shared) return;
        const std::lock_guard lock(shared->mutex);
        shared->log.push_back(line);
        if (shared->log.size() > 500) shared->log.erase(shared->log.begin(), shared->log.begin() + 100);
    };
    shared->starter = std::jthread([weak, options]() mutable {
        std::unique_ptr<lsp::Session> session;
        std::string error;
        try {
            session = lsp::Session::start(
                options, [weak](const fs::path& file, std::vector<lsp::Diagnostic> items) {
                    const auto shared = weak.lock();
                    if (!shared) return;
                    const std::lock_guard lock(shared->mutex);
                    shared->diagnostics.emplace_back(file, std::move(items));
                });
        } catch (const std::exception& problem) {
            error = problem.what();
        }
        const auto shared = weak.lock();
        if (!shared) return;  // stopped meanwhile: the session shuts down here
        const std::lock_guard lock(shared->mutex);
        shared->session = std::move(session);
        shared->error = std::move(error);
        shared->finished = true;
    });
}

bool CodeIntelligence::poll() {
    bool changed = false;
    std::vector<std::pair<fs::path, std::vector<lsp::Diagnostic>>> diagnostics;
    {
        const std::lock_guard lock(shared_->mutex);
        if (state_ == State::Starting && shared_->finished) {
            if (shared_->session) {
                session_ = std::move(shared_->session);
                server_name_ = session_->server_name();
                state_ = session_->supports_completion() ? State::Ready : State::Failed;
                message_ = state_ == State::Ready
                               ? std::string{}
                               : "the language server does not offer completion";
            } else {
                state_ = State::Failed;
                message_ = shared_->error.empty() ? "the language server did not start" : shared_->error;
            }
            changed = true;
        }
        diagnostics.swap(shared_->diagnostics);
        if (!shared_->log.empty()) {
            server_log_.insert(server_log_.end(), shared_->log.begin(), shared_->log.end());
            shared_->log.clear();
            if (server_log_.size() > 500) server_log_.erase(server_log_.begin(), server_log_.begin() + 100);
        }
    }
    if (changed && state_ == State::Ready) send_all_documents();

    for (auto& [file, items] : diagnostics) {
        diagnostics_[key_of(file)] = std::move(items);
        changed = true;
    }

    if (state_ == State::Ready && !session_->alive()) {
        state_ = State::Failed;
        message_ = "sourcekit-lsp exited";
        request_.reset();
        changed = true;
    }
    if (request_ && request_->ready()) {
        try {
            CompletionResult result;
            result.list = request_->take();
            result.file = *request_file_;
            result.at = request_position_;
            result.anchor = request_anchor_;
            result.serial = ++serial_;
            completion_ = std::move(result);
        } catch (const lsp::LspError&) {
            // Cancelled or failed: the popup simply does not appear.
            completion_.reset();
        }
        request_.reset();
        changed = true;
    }
    return changed;
}

void CodeIntelligence::send_all_documents() {
    for (auto& [key, document] : documents_) session_->open(document.file, document.text, document.version);
}

void CodeIntelligence::opened(const fs::path& file, std::string text) {
    Document& document = documents_[key_of(file)];
    document.file = file;
    document.text = std::move(text);
    document.version = 1;
    if (state_ == State::Ready) session_->open(file, document.text, document.version);
}

void CodeIntelligence::changed(const fs::path& file, std::string text) {
    const auto found = documents_.find(key_of(file));
    if (found == documents_.end()) {
        opened(file, std::move(text));
        return;
    }
    found->second.text = std::move(text);
    ++found->second.version;
    if (state_ == State::Ready) session_->change(file, found->second.text, found->second.version);
}

void CodeIntelligence::saved(const fs::path& file) {
    if (state_ == State::Ready && documents_.contains(key_of(file))) session_->save(file);
}

void CodeIntelligence::closed(const fs::path& file) {
    if (documents_.erase(key_of(file)) > 0 && state_ == State::Ready) session_->close(file);
    diagnostics_.erase(key_of(file));
}

bool CompletionResult::covers(const fs::path& other_file, int line, int other_word_start,
                              std::string_view prefix) const {
    if (list.incomplete || at.line != line || anchor.word_start != other_word_start) return false;
    if (to_utf8(file.lexically_normal().generic_wstring()) !=
        to_utf8(other_file.lexically_normal().generic_wstring())) {
        return false;
    }
    return prefix.starts_with(anchor.prefix);
}

std::optional<std::string> CodeIntelligence::completion_text(const lsp::CompletionItem& item,
                                                             std::string_view line, int line_number,
                                                             int word_start) {
    std::string text = item.insert_text;
    if (item.replace && item.replace->start.line == line_number &&
        item.replace->start.character < word_start) {
        const std::size_t from = lsp::utf8_offset_for_utf16(line, static_cast<std::size_t>(item.replace->start.character));
        const std::size_t to = lsp::utf8_offset_for_utf16(line, static_cast<std::size_t>(word_start));
        const std::string_view existing = line.substr(from, to - from);
        if (!text.starts_with(existing)) return std::nullopt;
        text.erase(0, existing.size());
    }
    return text;
}

void CodeIntelligence::request_completion(const fs::path& file, lsp::Position at,
                                          std::optional<char> trigger, CompletionAnchor anchor) {
    if (state_ != State::Ready) return;
    if (request_) session_->cancel(*request_);
    request_file_ = file;
    request_position_ = at;
    request_anchor_ = std::move(anchor);
    request_ = session_->complete(file, at, trigger);
}

void CodeIntelligence::clear_completion() {
    completion_.reset();
    if (request_ && session_) session_->cancel(*request_);
    request_.reset();
}

const std::vector<lsp::Diagnostic>* CodeIntelligence::diagnostics(const fs::path& file) const {
    const auto found = diagnostics_.find(key_of(file));
    return found == diagnostics_.end() ? nullptr : &found->second;
}

std::string_view CodeIntelligence::identifier_before(std::string_view line, std::size_t cursor,
                                                     std::size_t* start) {
    cursor = std::min(cursor, line.size());
    std::size_t begin = cursor;
    while (begin > 0 && is_identifier_byte(static_cast<unsigned char>(line[begin - 1]))) --begin;
    if (start) *start = begin;
    return line.substr(begin, cursor - begin);
}

std::vector<const lsp::CompletionItem*> CodeIntelligence::filter(const lsp::CompletionList& list,
                                                                 std::string_view prefix,
                                                                 std::size_t limit) {
    struct Ranked {
        int rank;
        const lsp::CompletionItem* item;
    };
    const std::string wanted = lower(prefix);
    std::vector<Ranked> ranked;
    for (const lsp::CompletionItem& item : list.items) {
        int rank = 0;
        if (!prefix.empty()) {
            if (item.filter_text.starts_with(prefix)) {
                rank = 0;
            } else {
                const std::string text = lower(item.filter_text);
                if (text.starts_with(wanted)) rank = 1;
                else if (text.find(wanted) != std::string::npos) rank = 2;
                else continue;
            }
        }
        ranked.push_back({rank, &item});
    }
    std::stable_sort(ranked.begin(), ranked.end(), [](const Ranked& a, const Ranked& b) {
        if (a.rank != b.rank) return a.rank < b.rank;
        if (a.item->sort_text != b.item->sort_text) return a.item->sort_text < b.item->sort_text;
        return a.item->label < b.item->label;
    });
    std::vector<const lsp::CompletionItem*> result;
    for (const Ranked& entry : ranked) {
        if (result.size() >= limit) break;
        result.push_back(entry.item);
    }
    return result;
}

int CodeIntelligence::utf16_column(std::string_view line, std::size_t glyph_index) {
    int units = 0;
    std::size_t i = 0;
    for (std::size_t glyph = 0; glyph < glyph_index && i < line.size(); ++glyph) {
        const std::size_t length = sequence_length(static_cast<unsigned char>(line[i]));
        units += length == 4 ? 2 : 1;
        i += length;
    }
    return units;
}

std::size_t CodeIntelligence::glyph_index(std::string_view line, int utf16_column) {
    int units = 0;
    std::size_t i = 0;
    std::size_t glyph = 0;
    while (i < line.size() && units < utf16_column) {
        const std::size_t length = sequence_length(static_cast<unsigned char>(line[i]));
        units += length == 4 ? 2 : 1;
        i += length;
        ++glyph;
    }
    return glyph;
}

}  // namespace winx::ide
