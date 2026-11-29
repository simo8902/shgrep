#include "cpp_outline.hpp"
#include <tree_sitter/api.h>
#include <algorithm>
#include <cstdint>
#include <exception>
#include <limits>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

extern "C" const TSLanguage* tree_sitter_cpp();

namespace shgrep {
namespace {
using J = Json;
std::string_view type(TSNode node) { return ts_node_is_null(node) ? std::string_view{} : ts_node_type(node); }
TSNode field(TSNode node, std::string_view name) {
    return ts_node_child_by_field_name(node, name.data(), static_cast<uint32_t>(name.size()));
}
struct Input {
    std::string_view text;
    const std::function<void()>& check;
    std::exception_ptr error;
    bool stopped() noexcept {
        if (error) return true;
        try { check(); return false; }
        catch (...) { error = std::current_exception(); return true; }
    }
    static const char* read(void* payload, uint32_t at, TSPoint, uint32_t* count) noexcept {
        auto& input = *static_cast<Input*>(payload);
        *count = 0;
        if (input.stopped() || at >= input.text.size()) return nullptr;
        *count = static_cast<uint32_t>(std::min<size_t>(4096, input.text.size() - at));
        return input.text.data() + at;
    }
    static bool progress(TSParseState* state) noexcept {
        return static_cast<Input*>(state->payload)->stopped();
    }
};
struct Cursor {
    TSTreeCursor value;
    explicit Cursor(TSNode node) : value(ts_tree_cursor_new(node)) {}
    ~Cursor() { ts_tree_cursor_delete(&value); }
    Cursor(const Cursor&) = delete;
    Cursor& operator=(const Cursor&) = delete;
};
class Outline {
    std::string_view text_;
    const std::function<void()>& check_;
    std::vector<size_t> lines_{0}, line_extras_{0};
    std::vector<std::pair<size_t, size_t>> unicode_;  // cumulative UTF-8 bytes minus UTF-16 units, at code point ends
    size_t count_ = 0;
    bool complete_ = true;
    std::string reason_;
    void reject(TSNode node, std::string_view reason) {
        complete_ = false;
        if (!reason_.empty()) return;
        reason_ = std::string(reason);
        if (ts_node_is_null(node)) { reason_ += " node=<missing>"; return; }
        const auto point = ts_node_start_point(node);
        reason_ += " node=" + std::string(type(node)) +
            " line=" + std::to_string(point.row + 1) + " byte_column=" + std::to_string(point.column + 1);
    }
    static constexpr unsigned kMaxDepth = 256;
    static constexpr size_t kMaxSymbols = 1'000'000;
    std::string text(TSNode node) const {
        if (ts_node_is_null(node)) return {};
        const size_t begin = ts_node_start_byte(node), end = ts_node_end_byte(node);
        return std::string(text_.substr(begin, end - begin));
    }
    J position(uint32_t at) const {
        const auto line = std::upper_bound(lines_.begin(), lines_.end(), at) - lines_.begin() - 1;
        size_t extra = 0;
        // Sparse prefix sums avoid re-scanning long lines for every symbol; ASCII needs no extra table.
        const auto end = std::upper_bound(unicode_.begin(), unicode_.end(),
            std::pair<size_t, size_t>{at, std::numeric_limits<size_t>::max()});
        if (end != unicode_.begin()) extra = std::prev(end)->second;
        const size_t row = static_cast<size_t>(line);
        const auto column = static_cast<int64_t>(at - lines_[row] - (extra - line_extras_[row]));
        return J::Object{{"line", static_cast<int64_t>(line)}, {"character", column}};
    }
    J range(TSNode node) const {
        return J::Object{{"start", position(ts_node_start_byte(node))}, {"end", position(ts_node_end_byte(node))}};
    }
    void add(J::Array& out, TSNode extent, TSNode name, int64_t kind, J::Array children = {},
             std::string label = {}) {
        if (ts_node_is_null(name) && label.empty()) return;
        if (++count_ > kMaxSymbols) { reject(extent, "symbol_limit"); return; }
        if (label.empty()) label = text(name);
        out.emplace_back(J::Object{{"name", std::move(label)}, {"kind", kind},
            {"range", range(extent)}, {"selectionRange", range(ts_node_is_null(name) ? extent : name)},
            {"children", std::move(children)}});
    }
    // Follow only declarator links, never parameter types, initializers or function bodies.
    // The binding nearest the name distinguishes int *f() from int (*f)().
    TSNode declarator_name(TSNode node, bool& function) {
        for (unsigned depth = 0; !ts_node_is_null(node) && depth < kMaxDepth; ++depth) {
            check_();
            const auto kind = type(node);
            if (kind == "identifier" || kind == "field_identifier" || kind == "type_identifier" ||
                kind == "qualified_identifier" || kind == "destructor_name" || kind == "operator_name" ||
                kind == "template_function" || kind == "template_method") return node;
            if (kind == "operator_cast") { function = true; return node; }
            if (kind == "function_declarator") function = true;
            else if (kind == "pointer_declarator" || kind == "reference_declarator" || kind == "array_declarator")
                function = false;
            TSNode next = field(node, "declarator");
            if (ts_node_is_null(next) && (kind == "parenthesized_declarator" || kind == "reference_declarator") &&
                ts_node_named_child_count(node) == 1) next = ts_node_named_child(node, 0);
            if (ts_node_is_null(next)) { reject(node, "unsupported_declarator"); return {}; }
            node = next;
        }
        reject(node, "declarator_depth_limit");
        return {};
    }
    int64_t function_kind(TSNode name, std::string_view owner, bool member) const {
        const std::string spelling = text(name);
        if (type(name) == "operator_name" || type(name) == "operator_cast") return 25;
        if (member && (spelling == owner || spelling == "~" + std::string(owner))) return 9;
        return member ? 6 : 12;
    }
    void declarations(TSNode node, TSNode extent, J::Array& out, std::string_view owner,
                      bool member, unsigned depth, bool alias = false) {
        TSNode declared_type = field(node, "type");
        const auto type_kind = type(declared_type);
        if (type_kind == "class_specifier" || type_kind == "struct_specifier" ||
            type_kind == "union_specifier" || type_kind == "enum_specifier")
            visit(declared_type, declared_type, out, owner, member, depth + 1);
        Cursor owned(node);
        auto& cursor = owned.value;
        if (!ts_tree_cursor_goto_first_child(&cursor)) return;
        do {
            check_();
            const char* name = ts_tree_cursor_current_field_name(&cursor);
            if (!name || std::string_view(name) != "declarator") continue;
            bool function = false;
            const TSNode identifier = declarator_name(ts_tree_cursor_current_node(&cursor), function);
            if (ts_node_is_null(identifier)) continue;
            const int64_t kind = alias ? 26 : function ? function_kind(identifier, owner, member) :
                                 member ? 8 : 13;
            add(out, extent, identifier, kind);
        } while (ts_tree_cursor_goto_next_sibling(&cursor));
    }
    void children(TSNode node, J::Array& out, std::string_view owner, bool member, unsigned depth) {
        if (ts_node_is_null(node)) return;
        const uint32_t count = ts_node_named_child_count(node);
        for (uint32_t i = 0; i < count && complete_; ++i) {
            check_();
            const TSNode child = ts_node_named_child(node, i);
            visit(child, child, out, owner, member, depth);
        }
    }
    void visit(TSNode node, TSNode extent, J::Array& out, std::string_view owner, bool member, unsigned depth) {
        check_();
        if (depth > kMaxDepth) { reject(node, "outline_depth_limit"); return; }
        const auto kind = type(node);
        if (kind == "namespace_definition") {
            const TSNode name = field(node, "name"), body = field(node, "body");
            J::Array nested;
            children(body, nested, {}, false, depth + 1);
            add(out, extent, name, 3, std::move(nested), ts_node_is_null(name) ? "(anonymous namespace)" : "");
        } else if (kind == "class_specifier" || kind == "struct_specifier" || kind == "union_specifier") {
            const TSNode name = field(node, "name"), body = field(node, "body");
            const std::string label = text(name);
            J::Array nested;
            children(body, nested, label, true, depth + 1);
            if (ts_node_is_null(name)) {
                // Unnamed records have no stable name path; do not silently discard their members.
                reject(node, "unnamed_record");
                return;
            }
            add(out, extent, name, kind == "class_specifier" ? 5 : 23, std::move(nested));
        } else if (kind == "enum_specifier") {
            const TSNode name = field(node, "name"), body = field(node, "body");
            J::Array nested;
            for (uint32_t i = 0; !ts_node_is_null(body) && i < ts_node_named_child_count(body); ++i) {
                check_();
                const TSNode item = ts_node_named_child(body, i);
                if (type(item) == "enumerator") add(nested, item, field(item, "name"), 22);
            }
            if (ts_node_is_null(name)) for (auto& item : nested) out.push_back(std::move(item));
            else add(out, extent, name, 10, std::move(nested));
        } else if (kind == "function_definition") {
            bool function = false;
            const TSNode name = declarator_name(field(node, "declarator"), function);
            if (!function || ts_node_is_null(name)) { reject(node, "unsupported_function"); return; }
            add(out, extent, name, function_kind(name, owner, member));
        } else if (kind == "declaration" || kind == "field_declaration" || kind == "type_definition") {
            declarations(node, extent, out, owner, member, depth, kind == "type_definition");
        } else if (kind == "alias_declaration") {
            add(out, extent, field(node, "name"), 26);
        } else if (kind == "friend_declaration" && ts_node_named_child_count(node) == 1 &&
                   type(ts_node_named_child(node, 0)) == "type_identifier") {
            // A friend type name grants access; it is not a member declaration.
        } else if (kind == "namespace_alias_definition") {
            add(out, extent, field(node, "name"), 3);
        } else if (kind == "concept_definition") {
            add(out, extent, field(node, "name"), 11);
        } else if (kind == "preproc_def" || kind == "preproc_function_def") {
            add(out, extent, field(node, "name"), kind == "preproc_function_def" ? 12 : 14);
        } else if (kind == "template_declaration") {
            // Keep template parameters and requires clauses in the symbol's body.
            for (uint32_t i = 0; i < ts_node_named_child_count(node); ++i) {
                const TSNode child = ts_node_named_child(node, i);
                const auto child_kind = type(child);
                if (child_kind != "template_parameter_list" && child_kind != "requires_clause" &&
                    child_kind != "comment" && child_kind != "attribute_declaration")
                    visit(child, extent, out, owner, member, depth + 1);
            }
        } else if (kind == "translation_unit" || kind == "declaration_list" || kind == "field_declaration_list" ||
                   kind == "linkage_specification" || kind == "export_declaration") {
            children(node, out, owner, member, depth + 1);
        } else if (kind == "preproc_if" || kind == "preproc_ifdef" || kind == "preproc_else" || kind == "preproc_elif" ||
                   kind == "preproc_elifdef") {
            // Syntax outlines include every conditional branch; no macro environment is guessed.
            Cursor owned(node);
            auto& cursor = owned.value;
            if (ts_tree_cursor_goto_first_child(&cursor)) do {
                const TSNode child = ts_tree_cursor_current_node(&cursor);
                const char* label = ts_tree_cursor_current_field_name(&cursor);
                if (ts_node_is_named(child) && (!label || (std::string_view(label) != "condition" &&
                    std::string_view(label) != "name"))) visit(child, child, out, owner, member, depth + 1);
            } while (ts_tree_cursor_goto_next_sibling(&cursor));
        } else if (kind == "comment" || kind == "preproc_include" || kind == "preproc_call" ||
                   kind == "access_specifier" || kind == "using_declaration" || kind == "static_assert_declaration" ||
                   kind == "attribute_declaration" || kind == "empty_declaration" || kind == "primitive_type" ||
                   kind == "string_literal" || kind == "system_lib_string" || kind == "type_identifier") {
            // These declarations introduce no document symbol themselves.
        } else {
            // A clean parse can still contain a new grammar form this extractor does not understand.
            reject(node, "unsupported_declaration");
        }
    }
public:
    Outline(std::string_view text, const std::function<void()>& check) : text_(text), check_(check) {
        size_t extra = 0, next_check = 0;
        for (size_t i = 0; i < text.size(); ++i) {
            if (i >= next_check) { check_(); next_check = i + 4096; }
            const auto c = static_cast<unsigned char>(text[i]);
            if (c >= 0xc0) {
                const size_t bytes = c >= 0xf0 ? 4 : c >= 0xe0 ? 3 : 2;
                extra += bytes - (bytes == 4 ? 2 : 1);
                unicode_.emplace_back(i + bytes, extra);
                i += bytes - 1;  // SourceText was validated as UTF-8 before reaching this parser.
            } else if (text[i] == '\n') {
                lines_.push_back(i + 1);
                line_extras_.push_back(extra);
            }
        }
    }
    std::optional<J> run(TSNode root, std::string* reason) {
        J::Array out;
        visit(root, root, out, {}, false, 0);
        if (!complete_) { if (reason) *reason = reason_; return std::nullopt; }
        return J(std::move(out));
    }
};
}
bool cpp_outline_supported(std::string_view extension) {
    return extension == ".c" || extension == ".cc" || extension == ".cpp" || extension == ".cxx" ||
           extension == ".h" || extension == ".hh" || extension == ".hpp" || extension == ".hxx" ||
           extension == ".inl" || extension == ".ipp" || extension == ".ixx" || extension == ".cppm";
}
std::string_view cpp_outline_version() { return SHGREP_CPP_OUTLINE_VERSION; }
std::optional<Json> cpp_document_symbols(std::string_view text, const std::function<void()>& check,
                                         std::string* reason) {
    check();
    if (reason) reason->clear();
    if (text.size() > std::numeric_limits<uint32_t>::max()) {
        if (reason) *reason = "source_size_limit";
        return std::nullopt;
    }
    // Normalize lone CR bytes only when present; CRLF already works in Tree-sitter, so most files skip the copy.
    std::string normalized;
    std::string_view source = text;
    for (size_t i = 0; i < text.size(); ++i) {
        if ((i & 4095) == 0) check();
        if (text[i] == '\r' && (i + 1 == text.size() || text[i + 1] != '\n')) {
            normalized.assign(text);
            for (size_t j = i; j < normalized.size(); ++j) {
                if ((j & 4095) == 0) check();
                if (normalized[j] == '\r' && (j + 1 == normalized.size() || normalized[j + 1] != '\n'))
                    normalized[j] = '\n';
            }
            source = normalized;
            break;
        }
    }
    using Parser = std::unique_ptr<TSParser, decltype(&ts_parser_delete)>;
    using Tree = std::unique_ptr<TSTree, decltype(&ts_tree_delete)>;
    // One parser per thread: batch outlines reuse it instead of allocating and resetting a parser per file.
    thread_local Parser parser(nullptr, ts_parser_delete);
    if (!parser) {
        parser.reset(ts_parser_new());
        if (!parser) throw std::runtime_error("cannot allocate the C++ syntax parser");
        if (!ts_parser_set_language(parser.get(), tree_sitter_cpp())) {
            parser.reset();
            throw std::runtime_error("Tree-sitter runtime and C++ grammar have incompatible ABI versions");
        }
    }
    Input input{source, check, {}};
    TSInput stream{&input, Input::read, TSInputEncodingUTF8, nullptr};
    TSParseOptions options{&input, Input::progress};
    Tree tree(ts_parser_parse_with_options(parser.get(), nullptr, stream, options), ts_tree_delete);
    if (input.error) std::rethrow_exception(input.error);
    check();
    if (!tree) throw std::runtime_error("C++ syntax parsing stopped without a tree");
    const TSNode root = ts_tree_root_node(tree.get());
    if (ts_node_has_error(root)) {
        if (reason) {
            *reason = "parse_error";
            Cursor cursor(root);
            for (;;) {
                check();
                const TSNode node = ts_tree_cursor_current_node(&cursor.value);
                if (ts_node_is_error(node) || ts_node_is_missing(node)) {
                    const auto point = ts_node_start_point(node);
                    *reason += " node=" + std::string(type(node)) + " line=" + std::to_string(point.row + 1) +
                        " byte_column=" + std::to_string(point.column + 1);
                    break;
                }
                if (ts_node_has_error(node) && ts_tree_cursor_goto_first_child(&cursor.value)) continue;
                while (!ts_tree_cursor_goto_next_sibling(&cursor.value)) {
                    if (!ts_tree_cursor_goto_parent(&cursor.value)) return std::nullopt;
                }
            }
        }
        return std::nullopt;
    }
    return Outline(source, check).run(root, reason);
}
}
