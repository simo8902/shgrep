#pragma once
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>

namespace shgrep::unicode {
// Strict Unicode scalar decoding: rejects overlong encodings, surrogates,
// truncated sequences and values above U+10FFFF.
inline std::u32string decode(std::string_view text) {
    std::u32string result;
    for (size_t at = 0; at < text.size();) {
        const auto first = static_cast<unsigned char>(text[at]);
        size_t length = 0;
        uint32_t value = 0, minimum = 0;
        if (first < 0x80) { length = 1; value = first; }
        else if (first >= 0xc2 && first <= 0xdf) { length = 2; value = first & 0x1f; minimum = 0x80; }
        else if (first >= 0xe0 && first <= 0xef) { length = 3; value = first & 0x0f; minimum = 0x800; }
        else if (first >= 0xf0 && first <= 0xf4) { length = 4; value = first & 0x07; minimum = 0x10000; }
        else throw std::runtime_error("invalid UTF-8");
        if (length > text.size() - at) throw std::runtime_error("truncated UTF-8");
        for (size_t index = 1; index < length; ++index) {
            const auto next = static_cast<unsigned char>(text[at + index]);
            if ((next & 0xc0) != 0x80) throw std::runtime_error("invalid UTF-8 continuation");
            value = (value << 6) | (next & 0x3f);
        }
        if (value < minimum || value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff))
            throw std::runtime_error("invalid Unicode scalar");
        result.push_back(static_cast<char32_t>(value));
        at += length;
    }
    return result;
}
inline std::string encode(std::u32string_view text) {
    std::string result;
    for (const uint32_t value : text) {
        if (value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff))
            throw std::runtime_error("invalid Unicode scalar");
        if (value < 0x80) result.push_back(static_cast<char>(value));
        else if (value < 0x800) {
            result.push_back(static_cast<char>(0xc0 | (value >> 6)));
            result.push_back(static_cast<char>(0x80 | (value & 0x3f)));
        } else if (value < 0x10000) {
            result.push_back(static_cast<char>(0xe0 | (value >> 12)));
            result.push_back(static_cast<char>(0x80 | ((value >> 6) & 0x3f)));
            result.push_back(static_cast<char>(0x80 | (value & 0x3f)));
        } else {
            result.push_back(static_cast<char>(0xf0 | (value >> 18)));
            result.push_back(static_cast<char>(0x80 | ((value >> 12) & 0x3f)));
            result.push_back(static_cast<char>(0x80 | ((value >> 6) & 0x3f)));
            result.push_back(static_cast<char>(0x80 | (value & 0x3f)));
        }
    }
    return result;
}
inline std::wstring wide(std::string_view text) {
    std::wstring result;
    for (uint32_t value : decode(text)) {
        if constexpr (sizeof(wchar_t) == 2) {
            if (value > 0xffff) {
                value -= 0x10000;
                result.push_back(static_cast<wchar_t>(0xd800 | (value >> 10)));
                result.push_back(static_cast<wchar_t>(0xdc00 | (value & 0x3ff)));
                continue;
            }
        }
        result.push_back(static_cast<wchar_t>(value));
    }
    return result;
}
inline std::string utf8(std::wstring_view text) {
    std::u32string values;
    for (size_t index = 0; index < text.size(); ++index) {
        uint32_t value = static_cast<uint32_t>(text[index]);
        if constexpr (sizeof(wchar_t) == 2) {
            if (value >= 0xd800 && value <= 0xdbff) {
                if (++index == text.size()) throw std::runtime_error("truncated UTF-16");
                const uint32_t low = static_cast<uint32_t>(text[index]);
                if (low < 0xdc00 || low > 0xdfff) throw std::runtime_error("invalid UTF-16 surrogate");
                value = 0x10000 + ((value - 0xd800) << 10) + (low - 0xdc00);
            }
        }
        values.push_back(static_cast<char32_t>(value));
    }
    return encode(values);
}
}
