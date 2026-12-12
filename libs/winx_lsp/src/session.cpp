#include <fstream>

#include "winx/files.hpp"
#include "winx/lsp.hpp"
#include "winx/text.hpp"

namespace winx::lsp {
namespace {

namespace fs = std::filesystem;

json file_params(const fs::path& file) { return {{"textDocument", {{"uri", path_to_uri(file)}}}}; }

json folder_list(const fs::path& root) {
    return json::array({{{"uri", path_to_uri(root)}, {"name", to_utf8(root.filename().wstring())}}});
}

}  // namespace

std::optional<fs::path> find_sourcekit_lsp(const std::optional<fs::path>& swift_executable) {
    if (swift_executable) {
        const fs::path beside = swift_executable->parent_path() / L"sourcekit-lsp.exe";
        if (fs::is_regular_file(beside)) return beside;
    }
    return process::find_on_path(L"sourcekit-lsp.exe");
}

ConfigResult write_ios_config(const fs::path& project, const fs::path& sdk_bundles_dir) {
    const fs::path file = project / L".sourcekit-lsp" / L"config.json";
    if (fs::exists(file)) return ConfigResult::AlreadyExists;
    const json config = {
        {"swiftPM",
         {{"swiftSDK", "arm64-apple-ios"},
          {"swiftSDKsDirectory", to_utf8(sdk_bundles_dir.generic_wstring())}}}};
    write_text_file(file, config.dump(2) + "\n");
    return ConfigResult::Written;
}

std::unique_ptr<Session> Session::start(const SessionOptions& options,
                                        DiagnosticsHandler on_diagnostics) {
    std::unique_ptr<Session> session(new Session());
    const auto log = options.on_log ? options.on_log : [](const std::string&) {};

    process::Child::Spawn spawn;
    spawn.working_directory = options.root;
    spawn.on_stderr = [log](std::string_view line) { log(std::string(line)); };
    session->child_ = process::Child::start(options.executable, options.arguments, spawn);

    const fs::path root = options.root;
    session->client_ = std::make_unique<Client>(
        session->child_,
        [on_diagnostics, log](const std::string& method, const json& params) {
            if (method == "textDocument/publishDiagnostics" && on_diagnostics &&
                params.is_object() && params.contains("uri")) {
                try {
                    on_diagnostics(uri_to_path(params["uri"].get<std::string>()),
                                   parse_diagnostics(params.value("diagnostics", json::array())));
                } catch (const std::exception&) {
                    // A URI we cannot map back is for a file we do not show.
                }
            } else if ((method == "window/logMessage" || method == "window/showMessage") &&
                       params.is_object() && params.contains("message") &&
                       params["message"].is_string()) {
                log(params["message"].get<std::string>());
            }
        },
        [root](const std::string& method, const json& params) -> std::optional<json> {
            if (method == "workspace/configuration") {
                // One answer per item; null means "use your defaults".
                json answers = json::array();
                if (params.is_object() && params.contains("items") && params["items"].is_array()) {
                    for (std::size_t i = 0; i < params["items"].size(); ++i) answers.push_back(nullptr);
                }
                return answers;
            }
            if (method == "workspace/workspaceFolders") return folder_list(root);
            if (method == "client/registerCapability" || method == "client/unregisterCapability" ||
                method == "window/workDoneProgress/create" || method == "window/showMessageRequest" ||
                method == "workspace/diagnostic/refresh" || method == "workspace/semanticTokens/refresh") {
                return json(nullptr);
            }
            return std::nullopt;
        });

    const json capabilities = {
        {"textDocument",
         {{"synchronization", {{"didSave", true}, {"dynamicRegistration", false}}},
          {"completion",
           {{"contextSupport", true},
            {"completionItem",
             {{"snippetSupport", true}, {"documentationFormat", json::array({"plaintext"})}}}}},
          {"publishDiagnostics", {{"relatedInformation", false}}}}},
        {"workspace", {{"configuration", true}, {"workspaceFolders", true}}}};
    const json params = {{"processId", nullptr},
                         {"clientInfo", {{"name", "WinXcode"}}},
                         {"rootUri", path_to_uri(root)},
                         {"workspaceFolders", folder_list(root)},
                         {"capabilities", capabilities}};
    const PendingPtr init = session->client_->request("initialize", params);
    if (!init->wait(options.initialize_timeout)) {
        session->shutdown();
        throw LspError("the language server did not answer initialize in time");
    }
    json result;
    try {
        result = init->take();
    } catch (const LspError&) {
        session->shutdown();
        throw;
    }
    if (result.is_object()) {
        if (result.contains("serverInfo") && result["serverInfo"].is_object()) {
            session->server_name_ = result["serverInfo"].value("name", std::string{});
        }
        session->completion_ = result.contains("capabilities") && result["capabilities"].is_object() &&
                               result["capabilities"].contains("completionProvider");
    }
    session->client_->notify("initialized", json::object());
    return session;
}

Session::~Session() {
    try {
        shutdown();
    } catch (const std::exception&) {
    }
}

void Session::open(const fs::path& file, const std::string& text, int version) {
    client_->notify("textDocument/didOpen",
                    {{"textDocument",
                      {{"uri", path_to_uri(file)},
                       {"languageId", "swift"},
                       {"version", version},
                       {"text", text}}}});
}

void Session::change(const fs::path& file, const std::string& text, int version) {
    client_->notify("textDocument/didChange",
                    {{"textDocument", {{"uri", path_to_uri(file)}, {"version", version}}},
                     {"contentChanges", json::array({json::object({{"text", text}})})}});
}

void Session::save(const fs::path& file) { client_->notify("textDocument/didSave", file_params(file)); }

void Session::close(const fs::path& file) { client_->notify("textDocument/didClose", file_params(file)); }

CompletionRequest Session::complete(const fs::path& file, Position position,
                                    std::optional<char> trigger) {
    json params = file_params(file);
    params["position"] = {{"line", position.line}, {"character", position.character}};
    json context = {{"triggerKind", trigger ? 2 : 1}};
    if (trigger) context["triggerCharacter"] = std::string(1, *trigger);
    params["context"] = std::move(context);
    return CompletionRequest(client_->request("textDocument/completion", std::move(params)));
}

void Session::shutdown() {
    if (shut_down_ || !client_) return;
    shut_down_ = true;
    if (client_->alive()) {
        const PendingPtr pending = client_->request("shutdown", nullptr);
        pending->wait(std::chrono::seconds(2));
        client_->notify("exit", nullptr);
    }
    child_->close_input();
    if (!child_->wait_for_exit(std::chrono::seconds(2))) child_->terminate();
    client_->close();
}

}  // namespace winx::lsp
