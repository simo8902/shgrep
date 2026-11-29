#pragma once
#include "json.hpp"
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace shgrep {
// Syntax outlines only. nullopt leaves unsupported or damaged syntax to the language server.
// check() can throw for deadlines/cancellation; no exception crosses a Tree-sitter C callback.
bool cpp_outline_supported(std::string_view extension);
std::string_view cpp_outline_version();
// reason, when provided, receives the first syntax/extraction fallback and its source position.
std::optional<Json> cpp_document_symbols(std::string_view text, const std::function<void()>& check,
                                         std::string* reason = nullptr);
}
