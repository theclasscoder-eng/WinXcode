#include <cctype>
#include <format>

#include "winx/lsp.hpp"
#include "winx/text.hpp"

namespace winx::lsp {
namespace {

bool is_unreserved(unsigned char c) {
    return std::isalnum(c) || c == '-' || c == '.' || c == '_' || c == '~' || c == '/' || c == ':';
}

int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Bytes in the UTF-8 sequence that starts with `lead`.
std::size_t sequence_length(unsigned char lead) {
    if (lead < 0x80) return 1;
    if ((lead >> 5) == 0x6) return 2;
    if ((lead >> 4) == 0xE) return 3;
    if ((lead >> 3) == 0x1E) return 4;
    return 1;  // a stray continuation byte counts as one unit
}

}  // namespace

std::string path_to_uri(const std::filesystem::path& path) {
    const std::string text = to_utf8(path.generic_wstring());
    // "C:/x" needs a slash in front; "/x" has one; "//host/share" is a UNC
    // path whose host becomes the URI's authority.
    std::string uri = "file:";
    if (text.starts_with("//")) {
        // already "//host/..."
    } else if (text.starts_with('/')) {
        uri += "//";
    } else {
        uri += "///";
    }
    for (const char c : text) {
        if (is_unreserved(static_cast<unsigned char>(c))) {
            uri += c;
        } else {
            uri += std::format("%{:02X}", static_cast<unsigned char>(c));
        }
    }
    return uri;
}

std::filesystem::path uri_to_path(std::string_view uri) {
    if (!uri.starts_with("file://")) throw LspError("not a file URI: " + std::string(uri));
    std::string_view rest = uri.substr(7);
    // Skip the authority ("localhost" or empty).
    const std::size_t slash = rest.find('/');
    if (slash == std::string_view::npos) throw LspError("not a file URI: " + std::string(uri));
    const std::string_view authority = rest.substr(0, slash);
    rest = rest.substr(slash);

    std::string decoded;
    for (std::size_t i = 0; i < rest.size(); ++i) {
        if (rest[i] == '%' && i + 2 < rest.size() && hex_value(rest[i + 1]) >= 0 &&
            hex_value(rest[i + 2]) >= 0) {
            decoded += static_cast<char>(hex_value(rest[i + 1]) * 16 + hex_value(rest[i + 2]));
            i += 2;
        } else {
            decoded += rest[i];
        }
    }
    // "/C:/x" -> "C:/x"; "/c%3A/x" decodes to the same.
    if (decoded.size() >= 3 && decoded[0] == '/' && decoded[2] == ':') decoded.erase(0, 1);
    if (!authority.empty() && authority != "localhost") decoded = "//" + std::string(authority) + decoded;
    return std::filesystem::path(to_wide(decoded));
}

std::size_t utf16_length(std::string_view utf8) {
    std::size_t units = 0;
    for (std::size_t i = 0; i < utf8.size();) {
        const std::size_t length = sequence_length(static_cast<unsigned char>(utf8[i]));
        units += length == 4 ? 2 : 1;
        i += length;
    }
    return units;
}

std::size_t utf8_offset_for_utf16(std::string_view line, std::size_t column) {
    std::size_t units = 0;
    std::size_t i = 0;
    while (i < line.size() && units < column) {
        const std::size_t length = sequence_length(static_cast<unsigned char>(line[i]));
        units += length == 4 ? 2 : 1;
        i += length;
    }
    return std::min(i, line.size());
}

std::string snippet_to_text(std::string_view snippet) {
    std::string out;
    // Each ${n:default} nests; `depth` counts the open ones.
    int depth = 0;
    for (std::size_t i = 0; i < snippet.size(); ++i) {
        const char c = snippet[i];
        if (c == '\\' && i + 1 < snippet.size() &&
            (snippet[i + 1] == '$' || snippet[i + 1] == '}' || snippet[i + 1] == '\\')) {
            out += snippet[++i];
        } else if (c == '$' && i + 1 < snippet.size() && snippet[i + 1] == '{') {
            // ${1:default} keeps "default"; ${1} and ${1|a,b|} keep nothing/first choice.
            std::size_t j = i + 2;
            while (j < snippet.size() && std::isdigit(static_cast<unsigned char>(snippet[j]))) ++j;
            if (j < snippet.size() && snippet[j] == ':') {
                ++depth;
                i = j;
            } else if (j < snippet.size() && snippet[j] == '|') {
                const std::size_t end = snippet.find('|', j + 1);
                if (end == std::string_view::npos) {
                    out += snippet[i];
                    continue;
                }
                const std::string_view choices = snippet.substr(j + 1, end - j - 1);
                out += choices.substr(0, choices.find(','));
                i = snippet.find('}', end);
                if (i == std::string_view::npos) break;
            } else if (j < snippet.size() && snippet[j] == '}') {
                i = j;
            } else {
                out += c;
            }
        } else if (c == '$' && i + 1 < snippet.size() &&
                   std::isdigit(static_cast<unsigned char>(snippet[i + 1]))) {
            ++i;
            while (i + 1 < snippet.size() && std::isdigit(static_cast<unsigned char>(snippet[i + 1]))) ++i;
        } else if (c == '}' && depth > 0) {
            --depth;
        } else {
            out += c;
        }
    }
    return out;
}

namespace {

Position parse_position(const json& value) {
    Position position;
    position.line = value.value("line", 0);
    position.character = value.value("character", 0);
    return position;
}

Range parse_range(const json& value) {
    Range range;
    if (value.contains("start")) range.start = parse_position(value["start"]);
    if (value.contains("end")) range.end = parse_position(value["end"]);
    return range;
}

std::string text_of(const json& object, const char* key) {
    const auto it = object.find(key);
    return it != object.end() && it->is_string() ? it->get<std::string>() : std::string{};
}

}  // namespace

std::vector<Diagnostic> parse_diagnostics(const json& array) {
    std::vector<Diagnostic> diagnostics;
    if (!array.is_array()) return diagnostics;
    for (const json& item : array) {
        if (!item.is_object()) continue;
        Diagnostic diagnostic;
        if (item.contains("range")) diagnostic.range = parse_range(item["range"]);
        diagnostic.severity = item.contains("severity") && item["severity"].is_number_integer()
                                  ? item["severity"].get<int>()
                                  : 1;
        diagnostic.message = text_of(item, "message");
        diagnostic.source = text_of(item, "source");
        diagnostics.push_back(std::move(diagnostic));
    }
    return diagnostics;
}

CompletionList parse_completion(const json& result) {
    CompletionList list;
    const json* items = nullptr;
    if (result.is_array()) {
        items = &result;
    } else if (result.is_object() && result.contains("items") && result["items"].is_array()) {
        items = &result["items"];
        list.incomplete = result.value("isIncomplete", false);
    }
    if (!items) return list;

    for (const json& item : *items) {
        if (!item.is_object()) continue;
        CompletionItem entry;
        entry.label = text_of(item, "label");
        if (entry.label.empty()) continue;
        entry.detail = text_of(item, "detail");
        entry.filter_text = text_of(item, "filterText");
        if (entry.filter_text.empty()) entry.filter_text = entry.label;
        entry.sort_text = text_of(item, "sortText");
        if (entry.sort_text.empty()) entry.sort_text = entry.label;
        entry.kind = item.contains("kind") && item["kind"].is_number_integer() ? item["kind"].get<int>() : 0;

        std::string text = text_of(item, "insertText");
        if (const auto edit = item.find("textEdit"); edit != item.end() && edit->is_object()) {
            if (edit->contains("newText")) text = text_of(*edit, "newText");
            // TextEdit has "range"; InsertReplaceEdit has "replace" and "insert".
            if (edit->contains("range")) {
                entry.replace = parse_range((*edit)["range"]);
            } else if (edit->contains("replace")) {
                entry.replace = parse_range((*edit)["replace"]);
            }
        }
        if (text.empty()) text = entry.label;
        const bool snippet = item.value("insertTextFormat", 1) == 2;
        entry.insert_text = snippet ? snippet_to_text(text) : text;
        list.items.push_back(std::move(entry));
    }
    return list;
}

const char* completion_kind_name(int kind) {
    switch (kind) {
        case 2: return "method";
        case 3: return "func";
        case 4: return "init";
        case 5: return "field";
        case 6: return "var";
        case 7: return "class";
        case 8: return "protocol";
        case 9: return "module";
        case 10: return "property";
        case 13: return "enum";
        case 14: return "keyword";
        case 15: return "snippet";
        case 20: return "case";
        case 22: return "struct";
        case 25: return "type";
        default: return "";
    }
}

}  // namespace winx::lsp
