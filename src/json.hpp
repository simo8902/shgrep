#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace shgrep {
struct Json {
    using Object = std::map<std::string, Json>;
    using Array = std::vector<Json>;
    std::variant<std::nullptr_t, bool, int64_t, double, std::string, Array, Object> value;

    Json() : value(nullptr) {}
    Json(std::nullptr_t) : value(nullptr) {}
    Json(bool v) : value(v) {}
    Json(int v) : value(static_cast<int64_t>(v)) {}
    Json(int64_t v) : value(v) {}
    Json(double v) : value(v) {}
    Json(uint64_t v) : value(static_cast<int64_t>(v)) {
        if (v > INT64_MAX) throw std::runtime_error("JSON integer overflow");
    }
    Json(std::string v) : value(std::move(v)) {}
    Json(const char* v) : value(std::string(v)) {}
    Json(Array v) : value(std::move(v)) {}
    Json(Object v) : value(std::move(v)) {}

    const Object& object() const;
    const Array& array() const;
    const std::string& string() const;
    int64_t integer() const;
    bool boolean() const;
    const Json* get(const std::string& key) const;
    std::string dump(const std::function<void()>& check = {}) const;
    static Json parse(const std::string& input);
    // Length of Json(std::string(s)).dump() without building it.
    static size_t escaped_size(std::string_view s, const std::function<void()>& check = {});
};

// Response-local, self-describing JSON codec. Small results remain ordinary JSON.
// unpack_json accepts either form and rejects malformed shgrep-rowpack envelopes.
Json pack_json(const Json& value, const std::function<void()>& check = {});
std::string pack_json_text(const Json& value, size_t min_savings, const std::function<void()>& check = {});
Json unpack_json(const Json& value);
}
