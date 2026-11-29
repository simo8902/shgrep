#pragma once
#if defined(__linux__)
#include <array>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <openssl/evp.h>

namespace shgrep::crypto {
using Digest = std::array<unsigned char, 32>;
using DigestContext = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

class Sha256 {
    DigestContext context_{EVP_MD_CTX_new(), EVP_MD_CTX_free};
public:
    Sha256() {
        if (!context_ || EVP_DigestInit_ex(context_.get(), EVP_sha256(), nullptr) != 1)
            throw std::runtime_error("SHA-256 is unavailable");
    }
    Sha256(const Sha256&) = delete;
    Sha256& operator=(const Sha256&) = delete;
    void add(std::string_view bytes) {
        if (EVP_DigestUpdate(context_.get(), bytes.data(), bytes.size()) != 1)
            throw std::runtime_error("SHA-256 update failed");
    }
    std::string hex() {
        Digest digest{};
        unsigned length = 0;
        if (EVP_DigestFinal_ex(context_.get(), digest.data(), &length) != 1 || length != digest.size())
            throw std::runtime_error("SHA-256 finish failed");
        constexpr char digits[] = "0123456789abcdef";
        std::string result;
        result.reserve(64);
        for (const auto byte : digest) { result += digits[byte >> 4]; result += digits[byte & 15]; }
        return result;
    }
};

inline Digest hmac_sha256(const Digest& key, std::string_view header, std::string_view body) {
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> secret(
        EVP_PKEY_new_raw_private_key(EVP_PKEY_HMAC, nullptr, key.data(), key.size()), EVP_PKEY_free);
    DigestContext context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!secret || !context ||
        EVP_DigestSignInit(context.get(), nullptr, EVP_sha256(), nullptr, secret.get()) != 1 ||
        EVP_DigestSignUpdate(context.get(), header.data(), header.size()) != 1 ||
        EVP_DigestSignUpdate(context.get(), body.data(), body.size()) != 1)
        throw std::runtime_error("HMAC-SHA256 update failed");
    Digest result{};
    size_t length = result.size();
    if (EVP_DigestSignFinal(context.get(), result.data(), &length) != 1 || length != result.size())
        throw std::runtime_error("HMAC-SHA256 finish failed");
    return result;
}
}
#endif
