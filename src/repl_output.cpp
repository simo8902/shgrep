#include "repl_output.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <numeric>
#include <optional>
#include <unordered_map>

// SPDX-License-Identifier: Apache-2.0
// Modified for shgrep from the result shaping in Cloudflare MCP's src/truncate.ts.
// Reference: https://github.com/cloudflare/mcp/blob/main/src/truncate.ts
// See LICENSE.cloudflare-mcp.

namespace shgrep {
namespace {
using Count = int64_t;
constexpr Count chars_per_token = 4;
constexpr Count max_tokens = 6000;
constexpr Count max_chars = max_tokens * chars_per_token;
constexpr Count min_slot = 128;
constexpr std::string_view marker = "--- TRUNCATED ---";

std::string grouped(Count number) {
    std::string digits = std::to_string(number);
    for (auto i = static_cast<Count>(digits.size()) - 3; i > 0; i -= 3)
        digits.insert(static_cast<size_t>(i), 1, ',');
    return digits;
}

struct Utf16Prefix {
    std::string_view text;
    char16_t lead_surrogate = 0;
};

// shgrep stores UTF-8. Count UTF-16 units to match JavaScript's string.length.
size_t utf8_width(std::string_view text, size_t at) {
    const auto lead = static_cast<unsigned char>(text[at]);
    if (lead < 0x80) return 1;
    const size_t width = lead < 0xe0 ? 2 : lead < 0xf0 ? 3 : 4;
    if (lead < 0xc2 || lead > 0xf4 || width > text.size() - at) return 1;
    const auto next = static_cast<unsigned char>(text[at + 1]);
    if ((lead == 0xe0 && next < 0xa0) || (lead == 0xed && next >= 0xa0) ||
        (lead == 0xf0 && next < 0x90) || (lead == 0xf4 && next >= 0x90)) return 1;
    for (size_t i = 1; i < width; ++i)
        if ((static_cast<unsigned char>(text[at + i]) & 0xc0) != 0x80) return 1;
    return width;
}

Count utf16_size(std::string_view text, const std::function<void()>& check) {
    Count units = 0;
    for (size_t at = 0; at < text.size();) {
        if ((at & 1023) < 4 && check) check();
        const auto width = utf8_width(text, at);
        units += width == 4 ? 2 : 1;
        at += width;
    }
    return units;
}

Utf16Prefix prefix(std::string_view text, Count units) {
    size_t at = 0;
    while (at < text.size() && units > 0) {
        const auto width = utf8_width(text, at);
        if (width == 4 && units == 1) {
            uint32_t cp = static_cast<unsigned char>(text[at]) & 7;
            for (size_t i = 1; i < 4; ++i)
                cp = (cp << 6) | (static_cast<unsigned char>(text[at + i]) & 63);
            if (cp >= 0x10000 && cp <= 0x10ffff)
                return {text.substr(0, at), static_cast<char16_t>(0xd800 + ((cp - 0x10000) >> 10))};
            break;
        }
        units -= width == 4 ? 2 : 1;
        at += width;
    }
    return {text.substr(0, at)};
}

void escape_unit(std::string& out, uint16_t unit) {
    constexpr std::string_view hex = "0123456789abcdef";
    out += "\\u";
    for (unsigned shift : {12u, 8u, 4u, 0u})
        out += hex[(unit >> shift) & 15];
}

char short_escape(unsigned char byte) {
    switch (byte) {
    case '"': return '"';
    case '\\': return '\\';
    case '\b': return 'b';
    case '\f': return 'f';
    case '\n': return 'n';
    case '\r': return 'r';
    case '\t': return 't';
    default: return 0;
    }
}

void append_escaped(std::string& out, std::string_view text, const std::function<void()>& check) {
    size_t start = 0;
    for (size_t i = 0; i < text.size(); ++i) {
        if ((i & 1023) == 0 && check) check();
        const auto c = static_cast<unsigned char>(text[i]);
        const auto escape = short_escape(c);
        if (!escape && c >= 32) continue;
        out.append(text.substr(start, i - start));
        if (escape) {
            out += '\\';
            out += escape;
        } else {
            escape_unit(out, c);
        }
        start = i + 1;
    }
    out.append(text.substr(start));
}

Count quoted_size(std::string_view text, const std::function<void()>& check) {
    Count size = 2;
    for (size_t at = 0; at < text.size();) {
        if ((at & 1023) < 4 && check) check();
        const auto c = static_cast<unsigned char>(text[at]);
        const auto width = utf8_width(text, at);
        size += short_escape(c) ? 2 : c < 32 ? 6 : width == 4 ? 2 : 1;
        at += width;
    }
    return size;
}

std::string render_scalar(const Json& value) {
    const auto* number = std::get_if<double>(&value.value);
    if (!number) return value.dump();
    if (!std::isfinite(*number)) return "null";
    if (*number == 0) return "0";
    // Match JSON.stringify's decimal range and unpadded exponents.
    char buffer[64];
    const auto [end, error] = std::to_chars(buffer, buffer + sizeof(buffer), *number, std::chars_format::scientific);
    if (error != std::errc{}) throw std::runtime_error("cannot format code result number");
    const std::string_view scientific(buffer, static_cast<size_t>(end - buffer));
    const size_t e = scientific.find('e');
    const char sign = scientific[e + 1];
    int exponent = 0;
    const auto [exponent_end, exponent_error] = std::from_chars(buffer + e + 2, end, exponent);
    if (exponent_error != std::errc{} || exponent_end != end)
        throw std::runtime_error("cannot format code result exponent");
    if (sign == '-') exponent = -exponent;
    if (exponent < -6 || exponent >= 21)
        return std::string(scientific.substr(0, e + 1)) + (exponent >= 0 ? "+" : "") + std::to_string(exponent);

    const bool negative = scientific.front() == '-';
    std::string digits(scientific.substr(negative ? 1 : 0, e - (negative ? 1 : 0)));
    if (digits.size() > 1) digits.erase(1, 1);
    const int point = exponent + 1;
    if (point <= 0)
        digits = "0." + std::string(static_cast<size_t>(-point), '0') + digits;
    else if (static_cast<size_t>(point) >= digits.size())
        digits.resize(static_cast<size_t>(point), '0');
    else
        digits.insert(static_cast<size_t>(point), 1, '.');
    if (negative) digits.insert(0, 1, '-');
    return digits;
}

Count skeleton(Count count) {
    return 2 + std::max<Count>(0, count - 1);
}

Count sum(const std::vector<Count>& values) {
    return std::accumulate(values.begin(), values.end(), Count{0});
}

// Give every child its floor, then share available space among unmet demands.
std::vector<Count> allocate(const std::vector<Count>& sizes, std::vector<Count> floors, Count available) {
    std::vector<Count> wants;
    wants.reserve(sizes.size());
    std::vector<size_t> order(sizes.size());
    std::iota(order.begin(), order.end(), size_t{0});
    for (size_t i = 0; i < sizes.size(); ++i) wants.push_back(sizes[i] - floors[i]);
    std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) { return wants[a] < wants[b]; });
    Count remaining = available - sum(floors);
    auto count = static_cast<Count>(order.size());
    for (const auto i : order) {
        // The reference uses floor, including the small-budget fallback cases.
        const Count share = remaining / count - (remaining % count < 0 ? 1 : 0);
        const auto extra = std::min(wants[i], share);
        floors[i] += extra;
        remaining -= extra;
        --count;
    }
    return floors;
}

class Formatter {
    const std::function<void()>& check_;
    using Entry = Json::Object::value_type;
    // Serialized sizes of the arrays and objects of the value being formatted, by address. Every level of shrinking
    // asks again for the sizes of its subtrees (key_floor, allocation, the shrink of each child), which made a deep
    // result cost its depth times its size; the reference recomputes them the same way. Only containers of the input
    // tree are cached: they live for the whole format() call, unlike the note strings built while shrinking.
    mutable std::unordered_map<const Json*, Count> container_sizes_;

    void check() const { if (check_) check_(); }

    Count size(const Json& value) const {
        check();
        if (const auto* text = std::get_if<std::string>(&value.value)) return quoted_size(*text, check_);
        const bool container = std::holds_alternative<Json::Array>(value.value) ||
                               std::holds_alternative<Json::Object>(value.value);
        if (!container) return static_cast<Count>(render_scalar(value).size());
        if (const auto found = container_sizes_.find(&value); found != container_sizes_.end()) return found->second;
        Count length = 0;
        if (const auto* array = std::get_if<Json::Array>(&value.value)) {
            length = skeleton(static_cast<Count>(array->size()));
            for (const auto& item : *array) length += size(item);
        } else {
            const auto& object = std::get<Json::Object>(value.value);
            length = skeleton(static_cast<Count>(object.size()));
            for (const auto& [key, item] : object) length += key_cost(key) + size(item);
        }
        container_sizes_.emplace(&value, length);
        return length;
    }

    Count key_cost(std::string_view key) const { return quoted_size(key, check_) + 1; }

    static Count string_floor(Count length, Count budget) {
        return std::min({length, min_slot, std::max<Count>(2, budget / 2)});
    }

    Count floor_size(const Json& value, Count full_size, Count budget) const {
        return std::holds_alternative<std::string>(value.value) ||
               std::holds_alternative<Json::Array>(value.value) ||
               std::holds_alternative<Json::Object>(value.value)
            ? string_floor(full_size, budget) : full_size;
    }

    Count key_floor(const Json& value, Count full_size, Count budget) const {
        if (const auto* object = std::get_if<Json::Object>(&value.value)) {
            Count length = skeleton(static_cast<Count>(object->size()));
            for (const auto& [key, item] : *object)
                length += key_cost(key) + key_floor(item, size(item), budget);
            return length;
        }
        return floor_size(value, full_size, budget);
    }

    static uint64_t index_key(std::string_view key) {
        constexpr uint64_t limit = UINT32_MAX;
        if (key.empty() || key.size() > 10 || (key.size() > 1 && key.front() == '0')) return limit;
        uint64_t value = 0;
        for (const auto c : key) {
            if (c < '0' || c > '9') return limit;
            value = value * 10 + static_cast<unsigned>(c - '0');
        }
        return std::min(value, limit);
    }

    std::vector<const Entry*> ordered_entries(const Json::Object& object) const {
        std::vector<const Entry*> entries;
        entries.reserve(object.size());
        bool has_index_keys = false;
        for (const auto& entry : object) {
            entries.push_back(&entry);
            has_index_keys |= index_key(entry.first) != UINT32_MAX;
        }
        if (has_index_keys)
            std::stable_sort(entries.begin(), entries.end(), [](const Entry* a, const Entry* b) {
                return index_key(a->first) < index_key(b->first);
            });
        return entries;
    }

    void quote(std::string& out, std::string_view text) const {
        out += '"';
        append_escaped(out, text, check_);
        out += '"';
    }

    void render(std::string& out, const Json& value, bool pretty, size_t depth = 0) const {
        check();
        if (const auto* text = std::get_if<std::string>(&value.value)) {
            quote(out, *text);
        } else if (const auto* array = std::get_if<Json::Array>(&value.value)) {
            out += '[';
            for (size_t i = 0; i < array->size(); ++i) {
                if (i) out += ',';
                if (pretty) { out += '\n'; out.append((depth + 1) * 2, ' '); }
                render(out, (*array)[i], pretty, depth + 1);
            }
            if (pretty && !array->empty()) { out += '\n'; out.append(depth * 2, ' '); }
            out += ']';
        } else if (const auto* object = std::get_if<Json::Object>(&value.value)) {
            out += '{';
            bool first = true;
            for (const auto* entry : ordered_entries(*object)) {
                if (!first) out += ',';
                first = false;
                if (pretty) { out += '\n'; out.append((depth + 1) * 2, ' '); }
                quote(out, entry->first);
                out += pretty ? ": " : ":";
                render(out, entry->second, pretty, depth + 1);
            }
            if (pretty && !object->empty()) { out += '\n'; out.append(depth * 2, ' '); }
            out += '}';
        } else {
            out += render_scalar(value);
        }
    }

    void shrink_string(std::string& out, std::string_view text, Count budget) const {
        const std::string suffix = " " + std::string(marker) + " " + grouped(utf16_size(text, check_)) + " chars";
        Count keep = std::max<Count>(0, budget - static_cast<Count>(suffix.size()) - 2);
        auto kept = prefix(text, keep);
        const auto length = [&] {
            return quoted_size(kept.text, check_) + static_cast<Count>(suffix.size()) + (kept.lead_surrogate ? 6 : 0);
        };
        auto needed = length();
        while (keep > 0 && needed > budget) {
            keep = std::max<Count>(0, keep - (needed - budget));
            kept = prefix(text, keep);
            needed = length();
        }
        if (needed > budget) {
            quote(out, marker.substr(0, static_cast<size_t>(std::max<Count>(0, budget - 2))));
            return;
        }
        out += '"';
        append_escaped(out, kept.text, check_);
        if (kept.lead_surrogate) escape_unit(out, kept.lead_surrogate);
        out += suffix;
        out += '"';
    }

    void shrink_array(std::string& out, const Json::Array& items, Count budget) const {
        const auto tail_marker = [](Count dropped) {
            return std::string(marker) + " " + grouped(dropped) + " more items";
        };
        std::vector<Count> sizes, floors;
        const auto count = static_cast<Count>(items.size());
        sizes.reserve(items.size());
        floors.reserve(items.size());
        for (const auto& item : items) {
            const auto full = size(item);
            sizes.push_back(full);
            floors.push_back(key_floor(item, full, budget));
        }
        Count keep = count;
        if (sum(floors) + skeleton(keep) > budget) {
            Count used = skeleton(0) + quoted_size(tail_marker(count), check_) + 1;
            keep = 0;
            while (keep < count && used + floors[keep] + 1 <= budget) {
                used += floors[keep] + 1;
                ++keep;
            }
            const Count room = budget - used - 1;
            if (keep < count && (keep == 0 || room * 4 >= budget)) {
                const auto cut_down = floor_size(items[keep], sizes[keep], budget);
                if (cut_down <= room) floors[keep++] = cut_down;
            }
        }
        const auto dropped = count - keep;
        const auto note = tail_marker(dropped);
        const auto tail = dropped ? quoted_size(note, check_) + (keep > 0 ? 1 : 0) : 0;
        sizes.resize(static_cast<size_t>(keep));
        floors.resize(static_cast<size_t>(keep));
        const auto budgets = allocate(sizes, std::move(floors), budget - skeleton(keep) - tail);
        const auto start = out.size();
        out += '[';
        for (Count i = 0; i < keep; ++i) {
            if (i) out += ',';
            shrink(out, items[i], sizes[i], budgets[i]);
        }
        if (dropped && utf16_size(std::string_view(out).substr(start), check_) + tail + 1 <= budget) {
            if (keep) out += ',';
            quote(out, note);
        }
        out += ']';
    }

    void shrink_object(std::string& out, const Json::Object& object, Count budget) const {
        const auto entries = ordered_entries(object);
        std::vector<Count> sizes, floors, key_costs;
        sizes.reserve(entries.size());
        floors.reserve(entries.size());
        key_costs.reserve(entries.size());
        for (const auto* entry : entries) {
            const auto full = size(entry->second);
            sizes.push_back(full);
            floors.push_back(key_floor(entry->second, full, budget));
            key_costs.push_back(key_cost(entry->first));
        }
        const auto count = static_cast<Count>(entries.size());
        const auto fixed = skeleton(count) + sum(key_costs);
        const auto emit = [&](const std::vector<const Entry*>& kept, const std::vector<Count>& full,
                              const std::vector<Count>& budgets) {
            out += '{';
            for (size_t i = 0; i < kept.size(); ++i) {
                if (i) out += ',';
                quote(out, kept[i]->first);
                out += ':';
                shrink(out, kept[i]->second, full[i], budgets[i]);
            }
            out += '}';
        };
        if (fixed + sum(floors) <= budget) {
            emit(entries, sizes, allocate(sizes, std::move(floors), budget - fixed));
            return;
        }

        std::string note_key(marker);
        while (object.contains(note_key)) note_key += ' ';
        const auto note_key_cost = key_cost(note_key);
        std::vector<size_t> largest(entries.size());
        std::iota(largest.begin(), largest.end(), size_t{0});
        std::stable_sort(largest.begin(), largest.end(), [&](size_t a, size_t b) { return sizes[a] > sizes[b]; });
        for (size_t i = 0; i < entries.size(); ++i)
            floors[i] = floor_size(entries[i]->second, sizes[i], budget);
        auto present_cost = sum(key_costs) + sum(floors);
        Count dropped_count = 0;
        Count names_length = 0;
        const auto cost = [&] {
            const auto note_length = static_cast<Count>(grouped(dropped_count).size()) +
                                     15 + names_length + 2 * (dropped_count - 1) + 2;
            const auto note_floor = dropped_count ? note_key_cost + string_floor(note_length, budget) : 0;
            return skeleton(count - dropped_count + (dropped_count > 0 ? 1 : 0)) + present_cost + note_floor;
        };
        std::vector<bool> dropped(entries.size());
        for (const auto i : largest) {
            if (cost() <= budget) break;
            dropped[i] = true;
            ++dropped_count;
            present_cost -= key_costs[i] + floors[i];
            names_length += key_costs[i] - 3;
        }

        std::vector<const Entry*> kept;
        std::vector<Count> kept_sizes, kept_floors;
        Count kept_keys = 0;
        std::string note = grouped(dropped_count) + " keys omitted: ";
        bool first_omitted = true;
        for (size_t i = 0; i < entries.size(); ++i) {
            if (dropped[i]) {
                if (!first_omitted) note += ", ";
                first_omitted = false;
                note += entries[i]->first;
            } else {
                kept.push_back(entries[i]);
                kept_sizes.push_back(sizes[i]);
                kept_floors.push_back(floors[i]);
                kept_keys += key_costs[i];
            }
        }
        const Entry note_entry(note_key, Json(std::move(note)));
        const auto note_size = size(note_entry.second);
        if (cost() > budget) {
            const auto room = budget - 2 - note_key_cost;
            if (room >= 2) emit({&note_entry}, {note_size}, {room});
            else out += "{}";
            return;
        }
        if (dropped_count) {
            kept.push_back(&note_entry);
            kept_sizes.push_back(note_size);
            kept_floors.push_back(floor_size(note_entry.second, note_size, budget));
            kept_keys += note_key_cost;
        }
        const auto available = budget - skeleton(static_cast<Count>(kept.size())) - kept_keys;
        emit(kept, kept_sizes, allocate(kept_sizes, std::move(kept_floors), available));
    }

    void shrink(std::string& out, const Json& value, Count full_size, Count budget) const {
        check();
        if (full_size <= budget) render(out, value, false);
        else if (const auto* string = std::get_if<std::string>(&value.value)) shrink_string(out, *string, budget);
        else if (const auto* array = std::get_if<Json::Array>(&value.value)) shrink_array(out, *array, budget);
        else if (const auto* object = std::get_if<Json::Object>(&value.value)) shrink_object(out, *object, budget);
        else render(out, value, false);
    }

public:
    explicit Formatter(const std::function<void()>& check) : check_(check) {}

    std::string format(const Json& value, bool truncate) const {
        std::string out;
        if (const auto* text = std::get_if<std::string>(&value.value)) {
            if (!truncate) return *text;
            const auto length = utf16_size(*text, check_);
            if (length <= max_chars) return *text;
            const auto first = text->find_first_not_of(" \t\r\n");
            if (first != std::string::npos && ((*text)[first] == '[' || (*text)[first] == '{')) {
                std::optional<Json> parsed;
                try { parsed = Json::parse(*text); } catch (const std::runtime_error&) {}
                if (parsed) {
                    shrink(out, *parsed, size(*parsed), max_chars);
                    return out;
                }
            }
            const auto clipped = prefix(*text, max_chars);
            out = clipped.text;
            // A lone high surrogate cannot be written as a UTF-8 MCP text block.
            if (clipped.lead_surrogate) out += "\xef\xbf\xbd";
            out += "\n\n";
            out += marker;
            out += "\nResponse was ~" + grouped((length + chars_per_token - 1) / chars_per_token) +
                   " tokens (limit: " + grouped(max_tokens) + "). Use more specific queries to reduce response size.";
        } else if (truncate) {
            const auto length = size(value);
            if (length > max_chars) shrink(out, value, length, max_chars);
            else {
                render(out, value, true);
                if (utf16_size(out, check_) > max_chars) {
                    out.clear();
                    render(out, value, false);
                }
            }
        } else {
            render(out, value, true);
        }
        return out;
    }
};
} // namespace

std::string format_code_output(const Json& value, bool truncate, const std::function<void()>& check) {
    return Formatter(check).format(value, truncate);
}
} // namespace shgrep
