#pragma once
#include "json.hpp"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <iostream>
#include <string_view>
#include <type_traits>
#include <utility>

// The C ABI keeps allocations and exceptions inside their originating runtime.
extern "C" const char* shgrep_cpp_bridge(const char* method, const char* arguments);

namespace shgrep::cpp {
enum class CellResultKind : int { value, string, value_vector };

struct IndexWarmingError : std::runtime_error {
    Json details;
    IndexWarmingError(std::string message, Json value)
        : std::runtime_error(std::move(message)), details(std::move(value)) {}
};
struct SymbolLookupError : std::runtime_error {
    Json details;
    SymbolLookupError(std::string message, Json value)
        : std::runtime_error(std::move(message)), details(std::move(value)) {}
};

class Value {
public:
    Json data;
    Value() = default;
    Value(Json value) : data(std::move(value)) {}
    Value operator[](std::string_view key) const {
        const Json* found = data.get(std::string(key));
        if (!found) throw std::runtime_error("missing result field: " + std::string(key));
        return *found;
    }
    Value operator[](size_t index) const { return data.array().at(index); }
    Value get(const std::string& key, Value fallback = {}) const {
        const Json* found = data.get(key);
        return found ? Value(*found) : std::move(fallback);
    }
    std::vector<Value> array() const {
        std::vector<Value> values;
        values.reserve(data.array().size());
        for (const auto& value : data.array()) values.emplace_back(value);
        return values;
    }
    std::string string() const { return data.string(); }
    operator std::string() const { return data.string(); }
    int64_t integer() const { return data.integer(); }
    // Any JSON number as double (integers included); other types throw like integer().
    double number() const {
        if (const auto* real = std::get_if<double>(&data.value)) return *real;
        return static_cast<double>(data.integer());
    }
    bool boolean() const { return data.boolean(); }
    // Type tests, named as in nlohmann::json so habitual checks compile.
    bool is_null() const { return std::holds_alternative<std::nullptr_t>(data.value); }
    bool is_boolean() const { return std::holds_alternative<bool>(data.value); }
    bool is_number_integer() const { return std::holds_alternative<int64_t>(data.value); }
    bool is_number_float() const { return std::holds_alternative<double>(data.value); }
    bool is_number() const { return is_number_integer() || is_number_float(); }
    bool is_string() const { return std::holds_alternative<std::string>(data.value); }
    bool is_array() const { return std::holds_alternative<Json::Array>(data.value); }
    bool is_object() const { return std::holds_alternative<Json::Object>(data.value); }
    bool contains(const std::string& key) const { return data.get(key) != nullptr; }
    // dump(2) and dump(4) indent like nlohmann::json, for printing; dump() stays compact. Agents write dump(2) by habit,
    //   and a cell that fails to compile costs a round trip.
    std::string dump(int indent = -1) const {
        const std::string flat = data.dump();
        if (indent < 0) return flat;
        std::string out;
        out.reserve(flat.size() * 2);
        int depth = 0;
        bool quoted = false, escaped = false;
        const auto line = [&](int level) { out += '\n'; out.append(static_cast<size_t>(level > 0 ? level * indent : 0), ' '); };
        for (size_t i = 0; i < flat.size(); ++i) {
            const char c = flat[i];
            if (quoted) {
                out += c;
                if (escaped) escaped = false;
                else if (c == '\\') escaped = true;
                else if (c == '"') quoted = false;
                continue;
            }
            if (c == '"') { quoted = true; out += c; }
            else if (c == '{' || c == '[') {
                const char close = c == '{' ? '}' : ']';
                out += c;
                if (i + 1 < flat.size() && flat[i + 1] == close) { out += close; ++i; }
                else line(++depth);
            }
            else if (c == '}' || c == ']') { line(--depth); out += c; }
            else if (c == ',') { out += c; line(depth); }
            else if (c == ':') out += ": ";
            else out += c;
        }
        return out;
    }
    size_t size() const {
        if (const auto* a = std::get_if<Json::Array>(&data.value)) return a->size();
        if (const auto* o = std::get_if<Json::Object>(&data.value)) return o->size();
        return data.string().size();
    }
    friend std::ostream& operator<<(std::ostream& out, const Value& value) {
        return out << value.dump();
    }
};
inline Value call(const std::string& method, const Json::Object& arguments = {}) {
    const std::string encoded = Json(arguments).dump();
    const char* reply = shgrep_cpp_bridge(method.c_str(), encoded.c_str());
    if (!reply) throw std::runtime_error("C++ facade bridge returned no response");
    const Json response = Json::parse(reply);
    if (!response.get("ok")->boolean()) {
        const std::string message = response.get("error") ? response.get("error")->string() : "C++ facade call failed";
        const Json* code = response.get("error_code");
        if (code && std::holds_alternative<std::string>(code->value) && code->string() == "index_warming") {
            const Json* details = response.get("error_data");
            throw IndexWarmingError(message, details ? *details : Json(Json::Object{}));
        }
        if (code && std::holds_alternative<std::string>(code->value) && code->string() == "symbol_lookup") {
            const Json* details = response.get("error_data");
            throw SymbolLookupError(message, details ? *details : Json(Json::Object{}));
        }
        throw std::runtime_error(message);
    }
    return *response.get("value");
}
#define SHGREP_CPP_METHOD(group, name) \
    Value name(const Json::Object& arguments = {}) const { return call(#group "." #name, arguments); }
struct Lsp {
    SHGREP_CPP_METHOD(lsp, get_symbols_overview)
    SHGREP_CPP_METHOD(lsp, find_symbol)
    SHGREP_CPP_METHOD(lsp, search_by_meaning)
    SHGREP_CPP_METHOD(lsp, navigate)
    SHGREP_CPP_METHOD(lsp, find_callers)
    SHGREP_CPP_METHOD(lsp, find_callees)
    SHGREP_CPP_METHOD(lsp, trace_flow)
    SHGREP_CPP_METHOD(lsp, find_referencing_symbols)
    SHGREP_CPP_METHOD(lsp, find_implementations)
    SHGREP_CPP_METHOD(lsp, find_declaration)
    SHGREP_CPP_METHOD(lsp, find_definition)
    SHGREP_CPP_METHOD(lsp, find_type_definition)
    SHGREP_CPP_METHOD(lsp, hover)
    SHGREP_CPP_METHOD(lsp, read_symbol)
    SHGREP_CPP_METHOD(lsp, list_symbols)
    SHGREP_CPP_METHOD(lsp, find_files)
    SHGREP_CPP_METHOD(lsp, get_diagnostics_for_file)
    SHGREP_CPP_METHOD(lsp, get_diagnostics_for_symbol)
    SHGREP_CPP_METHOD(lsp, restart_language_server)
    SHGREP_CPP_METHOD(lsp, status)
    SHGREP_CPP_METHOD(lsp, availability)
    SHGREP_CPP_METHOD(lsp, rename_symbol)
    SHGREP_CPP_METHOD(lsp, safe_delete_symbol)
    SHGREP_CPP_METHOD(lsp, move_file)
};
struct Edit {
    SHGREP_CPP_METHOD(edit, replace_symbol_body)
    SHGREP_CPP_METHOD(edit, replace_in_symbol)
    SHGREP_CPP_METHOD(edit, insert_in_symbol)
    SHGREP_CPP_METHOD(edit, replace_outside_symbols)
    SHGREP_CPP_METHOD(edit, insert_outside_symbols)
    SHGREP_CPP_METHOD(edit, insert_before_symbol)
    SHGREP_CPP_METHOD(edit, insert_after_symbol)
    SHGREP_CPP_METHOD(edit, replace_content)
    SHGREP_CPP_METHOD(edit, replace_in_files)
    SHGREP_CPP_METHOD(edit, delete_lines)
    SHGREP_CPP_METHOD(edit, replace_lines)
    SHGREP_CPP_METHOD(edit, insert_at_line)
    SHGREP_CPP_METHOD(edit, edit_file)
};
struct Fs {
    SHGREP_CPP_METHOD(fs, read_file)
    SHGREP_CPP_METHOD(fs, list_dir)
    SHGREP_CPP_METHOD(fs, find_file)
    SHGREP_CPP_METHOD(fs, find_files)
    SHGREP_CPP_METHOD(fs, search_for_pattern)
    // Alias: agents look for text search as s.fs.search or s.search, the name of the plain search tool.
    Value search(const Json::Object& arguments = {}) const { return call("fs.search_for_pattern", arguments); }
    template<class Pattern> requires std::is_convertible_v<const Pattern&, std::string_view>
    Value search(const Pattern& pattern) const {
        return search({{"pattern", std::string(std::string_view(pattern))}});
    }
    // s.search("Foo", "the task in words"): code searches need intent by default, and the one-argument form had no way
    //   to pass it (src-audit finding 66).
    template<class Pattern, class Intent>
        requires std::is_convertible_v<const Pattern&, std::string_view> && std::is_convertible_v<const Intent&, std::string_view>
    Value search(const Pattern& pattern, const Intent& intent) const {
        return search({{"pattern", std::string(std::string_view(pattern))}, {"intent", std::string(std::string_view(intent))}});
    }
    Value help() const { return call("s.info", {{"topic", "fs"}}); }
    // Alias: the plain edit_file tool's name; the method lives at s.edit.edit_file.
    Value edit_file(const Json::Object& arguments = {}) const { return call("edit.edit_file", arguments); }
    SHGREP_CPP_METHOD(fs, search_bytes)
    SHGREP_CPP_METHOD(fs, file_info)
    SHGREP_CPP_METHOD(fs, create_text_file)
    SHGREP_CPP_METHOD(fs, write_file)
    SHGREP_CPP_METHOD(fs, delete_file)
    SHGREP_CPP_METHOD(fs, move_file)
    SHGREP_CPP_METHOD(fs, create_directory)
};
#undef SHGREP_CPP_METHOD
struct Root {
    Lsp lsp;
    Edit edit;
    Fs fs;
    // s.search is s.fs.search_for_pattern (see Fs::search).
    Value search(const Json::Object& arguments = {}) const { return fs.search(arguments); }
    template<class Pattern> requires std::is_convertible_v<const Pattern&, std::string_view>
    Value search(const Pattern& pattern) const { return fs.search(pattern); }
    template<class Pattern, class Intent>
        requires std::is_convertible_v<const Pattern&, std::string_view> && std::is_convertible_v<const Intent&, std::string_view>
    Value search(const Pattern& pattern, const Intent& intent) const { return fs.search(pattern, intent); }
    Value batch() const { return call("s.batch"); }
    Value investigate(const Json::Object& arguments) const { return call("investigate", arguments); }
    Value help(const std::string& topic = "") const { return info(topic); }
    // Agents also use s.info to print a result. Text that cannot be a topic name (a dump, a sentence) is printed and
    //   returned, and an unknown topic returns the error text instead of failing the whole cell.
    Value info(const std::string& topic = "") const {
        if (topic.starts_with("discover:") && topic.size() <= 265)
            return call("s.info", {{"topic", topic}});
        const bool name = topic.size() <= 64 && std::all_of(topic.begin(), topic.end(), [](unsigned char c) {
            return std::isalnum(c) || c == '.' || c == '_';
        });
        if (!name) return Json(print(topic));
        try {
            return call("s.info", {{"topic", topic}});
        } catch (const std::runtime_error& error) {
            return Json(std::string(error.what()) + "\nTopics: quick, manual, lsp, edit, fs, Value, or a method such as fs.read_file.");
        }
    }
    Value info(const Value& value) const { return Json(print(value.dump(2))); }
    static std::string print(const std::string& text) {
        std::fwrite(text.data(), 1, text.size(), stdout);
        std::fputc('\n', stdout);
        return text;
    }
    std::string vars() const { return call("s.vars").string(); }
    std::string clear() const { return call("s.clear").string(); }
};
} // namespace shgrep::cpp
inline const shgrep::cpp::Root s;
