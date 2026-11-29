#pragma once

#include "json.hpp"

namespace shgrep {
// Renders the selected cell output using Cloudflare MCP's result formatter.
std::string format_code_output(const Json& value, bool truncate, const std::function<void()>& check);
}
