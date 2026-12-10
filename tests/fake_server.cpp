// A stand-in for long-running tools that are driven over stdin/stdout.
//
//   fake_server echo        copies stdin to stdout until stdin closes
//   fake_server stderr      writes two lines to stderr, then exits
//   fake_server exit N      exits with code N
//   fake_server lsp         a small scripted language server
//   fake_server lsp-crash   answers initialize, then dies
//   fake_server lsp-mute    never answers anything
//   fake_server dap         a small scripted debug adapter (lldb-dap stand-in)
//   fake_server dap-refuse  answers initialize, then fails the attach request
//
// The language server appends one JSON line per message it receives to the
// file named by WINX_FAKE_LSP_LOG, so tests can see what the client sent; the
// debug adapter does the same with WINX_FAKE_DAP_LOG.

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <string>

#include <fcntl.h>
#include <io.h>

#include <nlohmann/json.hpp>

namespace {

using json = nlohmann::json;

// Reads exactly `size` bytes; false on end of input.
bool read_exact(char* out, std::size_t size) {
    std::size_t done = 0;
    while (done < size) {
        const int count = _read(0, out + done, static_cast<unsigned>(size - done));
        if (count <= 0) return false;
        done += static_cast<std::size_t>(count);
    }
    return true;
}

bool read_message(std::string& body) {
    std::string header;
    char c;
    // Header block ends at a blank line.
    while (header.find("\r\n\r\n") == std::string::npos) {
        if (!read_exact(&c, 1)) return false;
        header += c;
    }
    const auto at = header.find("Content-Length:");
    if (at == std::string::npos) return false;
    const std::size_t length = std::strtoull(header.c_str() + at + 15, nullptr, 10);
    body.assign(length, '\0');
    return read_exact(body.data(), length);
}

void write_message(const json& message) {
    const std::string body = message.dump();
    const std::string header = "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n";
    std::fwrite(header.data(), 1, header.size(), stdout);
    std::fwrite(body.data(), 1, body.size(), stdout);
    std::fflush(stdout);
}

void reply(const json& id, json result) {
    write_message({{"jsonrpc", "2.0"}, {"id", id}, {"result", std::move(result)}});
}

void reply_error(const json& id, int code, const std::string& message) {
    write_message({{"jsonrpc", "2.0"}, {"id", id}, {"error", {{"code", code}, {"message", message}}}});
}

std::string line_of(const std::string& text, int line) {
    std::size_t start = 0;
    for (int i = 0; i < line; ++i) {
        start = text.find('\n', start);
        if (start == std::string::npos) return {};
        ++start;
    }
    const std::size_t end = text.find('\n', start);
    return text.substr(start, end == std::string::npos ? std::string::npos : end - start);
}

int run_lsp(const std::string& mode) {
    std::ofstream log;
    if (const char* path = std::getenv("WINX_FAKE_LSP_LOG")) log.open(path, std::ios::app);
    std::map<std::string, std::string> documents;
    std::map<std::string, json> hung;  // request id -> id, for requests we never answer

    std::string body;
    while (read_message(body)) {
        json message = json::parse(body, nullptr, false);
        if (message.is_discarded()) continue;
        if (log) log << body << '\n' << std::flush;
        const std::string method = message.value("method", std::string{});
        const json id = message.contains("id") ? message["id"] : json();
        if (mode == "lsp-mute") continue;

        if (method == "initialize") {
            reply(id, {{"capabilities",
                        {{"textDocumentSync", 1},
                         {"completionProvider", {{"triggerCharacters", json::array({"."})}}}}},
                       {"serverInfo", {{"name", "fake-sourcekit"}, {"version", "1"}}}});
        } else if (method == "initialized") {
            if (mode == "lsp-crash") return 3;
            // The server asks the client things too.
            write_message({{"jsonrpc", "2.0"},
                           {"id", "cfg-1"},
                           {"method", "workspace/configuration"},
                           {"params", {{"items", json::array({{{"section", "a"}}, {{"section", "b"}}})}}}});
            write_message({{"jsonrpc", "2.0"},
                           {"id", 77},
                           {"method", "client/registerCapability"},
                           {"params", {{"registrations", json::array()}}}});
            write_message({{"jsonrpc", "2.0"},
                           {"id", 78},
                           {"method", "something/unheardOf"},
                           {"params", json::object()}});
            write_message({{"jsonrpc", "2.0"},
                           {"method", "window/logMessage"},
                           {"params", {{"type", 3}, {"message", "server is ready"}}}});
        } else if (method == "textDocument/didOpen" || method == "textDocument/didChange") {
            const json& params = message["params"];
            const std::string uri = params["textDocument"]["uri"];
            if (method == "textDocument/didOpen") {
                documents[uri] = params["textDocument"]["text"];
            } else {
                documents[uri] = params["contentChanges"].back()["text"];
            }
            // An "ERROR" anywhere on a line is a diagnostic on that word.
            json diagnostics = json::array();
            int line = 0;
            std::size_t start = 0;
            const std::string& text = documents[uri];
            while (start <= text.size()) {
                const std::size_t end = text.find('\n', start);
                const std::string current =
                    text.substr(start, end == std::string::npos ? std::string::npos : end - start);
                const auto at = current.find("ERROR");
                if (at != std::string::npos) {
                    diagnostics.push_back({{"range",
                                            {{"start", {{"line", line}, {"character", at}}},
                                             {"end", {{"line", line}, {"character", at + 5}}}}},
                                           {"severity", 1},
                                           {"source", "fake"},
                                           {"message", "found the word ERROR"}});
                }
                if (end == std::string::npos) break;
                start = end + 1;
                ++line;
            }
            write_message({{"jsonrpc", "2.0"},
                           {"method", "textDocument/publishDiagnostics"},
                           {"params", {{"uri", uri}, {"diagnostics", diagnostics}}}});
        } else if (method == "textDocument/completion") {
            const json& params = message["params"];
            const std::string uri = params["textDocument"]["uri"];
            const int line = params["position"]["line"];
            const int character = params["position"]["character"];
            const std::string text = line_of(documents[uri], line);
            if (documents[uri].find("HANG") != std::string::npos) {
                hung[id.dump()] = id;  // answered only with a cancellation
                continue;
            }
            const std::string before = text.substr(0, static_cast<std::size_t>(character));
            std::size_t word = before.size();
            while (word > 0 && (std::isalnum(static_cast<unsigned char>(before[word - 1])) || before[word - 1] == '_')) --word;
            const std::string prefix = before.substr(word);
            const bool member = word > 0 && before[word - 1] == '.';

            json items = json::array();
            const auto range = json{{"start", {{"line", line}, {"character", word}}},
                                    {"end", {{"line", line}, {"character", character}}}};
            const auto add = [&](const std::string& label, const std::string& filter, int kind,
                                 const std::string& new_text, bool snippet) {
                if (filter.rfind(prefix, 0) != 0) return;
                json item = {{"label", label},
                             {"kind", kind},
                             {"filterText", filter},
                             {"detail", "from the fake server"},
                             {"sortText", filter},
                             {"textEdit", {{"range", range}, {"newText", new_text}}}};
                if (snippet) item["insertTextFormat"] = 2;
                items.push_back(std::move(item));
            };
            if (member) {
                add("count", "count", 10, "count", false);
                add("map(_:)", "map", 2, "map { ${1:transform} }", true);
            } else {
                add("print(_:)", "print", 3, "print(${1:items})", true);
                add("Text(_:)", "Text", 4, "Text(\"${1:text}\")${0}", true);
                add("VStack", "VStack", 22, "VStack", false);
                add("var", "var", 14, "var", false);
            }
            reply(id, {{"isIncomplete", false}, {"items", items}});
        } else if (method == "$/cancelRequest") {
            const json target = message["params"]["id"];
            if (hung.erase(target.dump()) > 0) reply_error(target, -32800, "cancelled");
        } else if (method == "shutdown") {
            reply(id, nullptr);
        } else if (method == "exit") {
            return 0;
        } else if (!id.is_null() && !method.empty()) {
            reply_error(id, -32601, "method not found: " + method);
        }
    }
    return 0;
}

// ---- debug adapter --------------------------------------------------------

int next_dap_seq = 1;

void dap_send(json message) {
    message["seq"] = next_dap_seq++;
    write_message(message);
}

void dap_respond(const json& request, json body = json::object(), bool success = true,
                 const std::string& error = {}) {
    json response = {{"type", "response"},
                     {"request_seq", request["seq"]},
                     {"command", request["command"]},
                     {"success", success},
                     {"body", std::move(body)}};
    if (!success) response["message"] = error;
    dap_send(std::move(response));
}

void dap_event(const std::string& name, json body = json::object()) {
    dap_send({{"type", "event"}, {"event", name}, {"body", std::move(body)}});
}

int run_dap(const std::string& mode) {
    std::ofstream log;
    if (const char* path = std::getenv("WINX_FAKE_DAP_LOG")) log.open(path, std::ios::app);
    json attach_request;  // answered once configuration is done
    int hits = 0;
    int line = 0;
    std::string file;

    std::string body;
    while (read_message(body)) {
        json request = json::parse(body, nullptr, false);
        if (request.is_discarded() || request.value("type", "") != "request") continue;
        if (log) log << body << '\n' << std::flush;
        const std::string command = request.value("command", "");

        if (command == "initialize") {
            dap_respond(request, {{"supportsConfigurationDoneRequest", true}});
        } else if (command == "attach" || command == "launch") {
            if (mode == "dap-refuse") {
                dap_respond(request, {}, false, "could not connect to the remote debugserver");
                continue;
            }
            attach_request = request;
            dap_event("initialized");
        } else if (command == "setBreakpoints") {
            json verified = json::array();
            const json lines = request["arguments"].value("lines", json::array());
            for (const json& wanted : lines) {
                verified.push_back({{"verified", wanted != 999}, {"line", wanted}});
                if (wanted != 999 && line == 0) {
                    line = wanted.get<int>();
                    file = request["arguments"]["source"].value("path", "");
                }
            }
            dap_respond(request, {{"breakpoints", verified}});
        } else if (command == "configurationDone") {
            dap_respond(request);
            if (!attach_request.is_null()) dap_respond(attach_request);
            dap_event("process", {{"name", "Hello"}, {"systemProcessId", 1234}});
            // Like a process held at its first instruction.
            dap_event("stopped", {{"reason", "signal"}, {"threadId", 1}, {"allThreadsStopped", true}});
        } else if (command == "threads") {
            dap_respond(request, {{"threads", json::array({{{"id", 1}, {"name", "main"}}})}});
        } else if (command == "continue") {
            dap_respond(request, {{"allThreadsContinued", true}});
            dap_event("continued", {{"threadId", 1}, {"allThreadsContinued", true}});
            dap_event("output", {{"category", "stdout"}, {"output", "hello from the app\n"}});
            if (line > 0 && hits == 0) {
                ++hits;
                dap_event("stopped", {{"reason", "breakpoint"},
                                      {"description", "Breakpoint 1.1"},
                                      {"threadId", 1},
                                      {"allThreadsStopped", true}});
            }
        } else if (command == "next" || command == "stepIn" || command == "stepOut") {
            dap_respond(request);
            ++line;
            dap_event("stopped", {{"reason", "step"}, {"threadId", 1}, {"allThreadsStopped", true}});
        } else if (command == "pause") {
            dap_respond(request);
            dap_event("stopped", {{"reason", "pause"}, {"threadId", 1}, {"allThreadsStopped", true}});
        } else if (command == "stackTrace") {
            json frames = json::array();
            frames.push_back({{"id", 1000},
                              {"name", "Hello.main()"},
                              {"source", {{"name", "main.swift"}, {"path", file}}},
                              {"line", line},
                              {"column", 5}});
            frames.push_back({{"id", 1001}, {"name", "start"}, {"line", 0}, {"column", 0}});
            dap_respond(request, {{"stackFrames", frames}, {"totalFrames", 2}});
        } else if (command == "scopes") {
            dap_respond(request, {{"scopes", json::array({{{"name", "Locals"},
                                                          {"variablesReference", 10},
                                                          {"expensive", false}}})}});
        } else if (command == "variables") {
            const int ref = request["arguments"].value("variablesReference", 0);
            json variables = json::array();
            if (ref == 10) {
                variables.push_back({{"name", "count"}, {"value", "42"}, {"type", "Int"},
                                     {"variablesReference", 0}});
                variables.push_back({{"name", "origin"}, {"value", "(x: 1, y: 2)"}, {"type", "Point"},
                                     {"variablesReference", 11}});
            } else if (ref == 11) {
                variables.push_back({{"name", "x"}, {"value", "1"}, {"type", "Int"}, {"variablesReference", 0}});
                variables.push_back({{"name", "y"}, {"value", "2"}, {"type", "Int"}, {"variablesReference", 0}});
            }
            dap_respond(request, {{"variables", variables}});
        } else if (command == "evaluate") {
            dap_respond(request, {{"result", "42"}, {"variablesReference", 0}});
        } else if (command == "disconnect" || command == "terminate") {
            dap_respond(request);
            dap_event("terminated");
            return 0;
        } else {
            dap_respond(request, {}, false, "unsupported request " + command);
        }
    }
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    _setmode(0, _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
    const std::string mode = argc > 1 ? argv[1] : "";
    if (mode == "echo") {
        // read() returns as soon as anything is available; fread would wait for
        // a full buffer.
        char buffer[4096];
        int count;
        while ((count = _read(0, buffer, sizeof(buffer))) > 0) {
            std::fwrite(buffer, 1, static_cast<std::size_t>(count), stdout);
            std::fflush(stdout);
        }
        return 0;
    }
    if (mode == "stderr") {
        std::cerr << "first problem\nsecond problem\n";
        return 0;
    }
    if (mode == "exit") return argc > 2 ? std::atoi(argv[2]) : 0;
    if (mode == "lsp" || mode == "lsp-crash" || mode == "lsp-mute") return run_lsp(mode);
    if (mode == "dap" || mode == "dap-refuse") return run_dap(mode);
    return 64;
}
