#pragma once
// caramel/fortify/two_factor.hpp — TOTP (RFC 6238) two-factor authentication
//
// Usage:
//   auto secret = TwoFactor::generate_secret();
//   std::string uri = TwoFactor::totp_uri(secret, "user@example.com", "MyApp");
//   bool ok = TwoFactor::verify(secret, otp_code);
//   auto codes = TwoFactor::generate_recovery_codes();

#include <caramel/encryption/encrypter.hpp>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace caramel::fortify {

class TwoFactor {
public:
    static constexpr int kDigits    = 6;
    static constexpr int kPeriod    = 30;   // seconds
    static constexpr int kWindow    = 1;    // ± windows to allow clock skew
    static constexpr int kSecretLen = 20;   // bytes for the secret
    static constexpr int kRecoveryCodes = 8;
    static constexpr int kRecoveryCodeLen = 10; // chars per code

    // ---- secret generation ------------------------------------------------

    // Generate a random base32-encoded secret (20 bytes → 32 base32 chars)
    static std::string generate_secret() {
        std::array<uint8_t, kSecretLen> raw{};
        if (RAND_bytes(raw.data(), kSecretLen) != 1)
            throw std::runtime_error("RAND_bytes failed");
        return base32_encode(raw.data(), kSecretLen);
    }

    // ---- TOTP verification ------------------------------------------------

    // Generate a 6-digit TOTP code for the current time window
    static std::string generate_code(const std::string& secret, int64_t time_step = -1) {
        if (time_step < 0) {
            auto now = std::chrono::system_clock::now().time_since_epoch();
            time_step = std::chrono::duration_cast<std::chrono::seconds>(now).count() / kPeriod;
        }
        auto key = base32_decode(secret);
        return hotp(key, static_cast<uint64_t>(time_step));
    }

    // Verify an OTP code, checking ±kWindow time steps
    static bool verify(const std::string& secret, const std::string& code) {
        auto now = std::chrono::system_clock::now().time_since_epoch();
        int64_t step = std::chrono::duration_cast<std::chrono::seconds>(now).count() / kPeriod;
        auto key = base32_decode(secret);
        for (int delta = -kWindow; delta <= kWindow; ++delta) {
            if (hotp(key, static_cast<uint64_t>(step + delta)) == code)
                return true;
        }
        return false;
    }

    // ---- QR code URI (otpauth://) -----------------------------------------
    static std::string totp_uri(const std::string& secret,
                                const std::string& account,
                                const std::string& issuer = "Caramel") {
        return "otpauth://totp/" + url_encode(issuer) + ":" + url_encode(account)
             + "?secret=" + secret
             + "&issuer=" + url_encode(issuer)
             + "&algorithm=SHA1"
             + "&digits=" + std::to_string(kDigits)
             + "&period=" + std::to_string(kPeriod);
    }

    // ---- recovery codes ---------------------------------------------------
    static std::vector<std::string> generate_recovery_codes() {
        std::vector<std::string> codes;
        codes.reserve(kRecoveryCodes);
        static constexpr char kAlphabet[] = "abcdefghijkmnopqrstuvwxyz23456789";
        static constexpr int kAlphaLen = sizeof(kAlphabet) - 1;
        for (int i = 0; i < kRecoveryCodes; ++i) {
            std::array<uint8_t, kRecoveryCodeLen> raw{};
            if (RAND_bytes(raw.data(), kRecoveryCodeLen) != 1)
                throw std::runtime_error("RAND_bytes failed");
            std::string code;
            code.reserve(kRecoveryCodeLen + 1);
            for (int j = 0; j < kRecoveryCodeLen / 2; ++j)
                code += kAlphabet[raw[j] % kAlphaLen];
            code += '-';
            for (int j = kRecoveryCodeLen / 2; j < kRecoveryCodeLen; ++j)
                code += kAlphabet[raw[j] % kAlphaLen];
            codes.push_back(std::move(code));
        }
        return codes;
    }

    // ---- encrypt/decrypt secret for storage --------------------------------
    static std::string encrypt_secret(const std::string& secret, const std::string& key) {
        caramel::Encrypter enc(key);
        return enc.encrypt(secret);
    }

    static std::string decrypt_secret(const std::string& cipher, const std::string& key) {
        caramel::Encrypter enc(key);
        return enc.decrypt(cipher);
    }

private:
    // ---- HOTP (RFC 4226) --------------------------------------------------
    static std::string hotp(const std::vector<uint8_t>& key, uint64_t counter) {
        // counter as big-endian 8 bytes
        uint8_t msg[8];
        for (int i = 7; i >= 0; --i) {
            msg[i] = counter & 0xFF;
            counter >>= 8;
        }
        uint8_t hmac_buf[EVP_MAX_MD_SIZE];
        unsigned int hmac_len = 0;
        HMAC(EVP_sha1(), key.data(), static_cast<int>(key.size()),
             msg, 8, hmac_buf, &hmac_len);

        // Dynamic truncation
        int offset = hmac_buf[hmac_len - 1] & 0x0F;
        uint32_t code = ((uint32_t(hmac_buf[offset])     & 0x7F) << 24)
                      | ((uint32_t(hmac_buf[offset + 1]) & 0xFF) << 16)
                      | ((uint32_t(hmac_buf[offset + 2]) & 0xFF) << 8)
                      |  (uint32_t(hmac_buf[offset + 3]) & 0xFF);

        static const uint32_t pow10[7] = {1,10,100,1000,10000,100000,1000000};
        uint32_t otp = code % pow10[kDigits];

        std::ostringstream oss;
        oss << std::setw(kDigits) << std::setfill('0') << otp;
        return oss.str();
    }

    // ---- base32 -----------------------------------------------------------
    static constexpr const char* kBase32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    static std::string base32_encode(const uint8_t* data, size_t len) {
        std::string out;
        out.reserve(((len + 4) / 5) * 8);
        uint32_t buf = 0;
        int bits = 0;
        for (size_t i = 0; i < len; ++i) {
            buf = (buf << 8) | data[i];
            bits += 8;
            while (bits >= 5) {
                bits -= 5;
                out += kBase32[(buf >> bits) & 0x1F];
            }
        }
        if (bits > 0) {
            out += kBase32[(buf << (5 - bits)) & 0x1F];
        }
        // Pad to multiple of 8
        while (out.size() % 8) out += '=';
        return out;
    }

    static std::vector<uint8_t> base32_decode(const std::string& s) {
        std::array<int8_t, 256> rev{};
        rev.fill(-1);
        for (int i = 0; i < 32; ++i)
            rev[static_cast<uint8_t>(kBase32[i])] = static_cast<int8_t>(i);

        std::vector<uint8_t> out;
        uint32_t buf = 0;
        int bits = 0;
        for (unsigned char c : s) {
            if (c == '=' || c == ' ') continue;
            char uc = static_cast<char>(toupper(static_cast<unsigned char>(c)));
            int8_t v = rev[static_cast<uint8_t>(uc)];
            if (v < 0) throw std::runtime_error("invalid base32 char");
            buf = (buf << 5) | uint32_t(v);
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                out.push_back(static_cast<uint8_t>((buf >> bits) & 0xFF));
            }
        }
        return out;
    }

    // ---- URL encoding (simple, only encodes non-unreserved chars) ----------
    static std::string url_encode(const std::string& s) {
        std::string out;
        out.reserve(s.size() * 3);
        for (unsigned char c : s) {
            if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
                out += static_cast<char>(c);
            } else {
                char hex[4];
                std::snprintf(hex, sizeof(hex), "%%%02X", c);
                out += hex;
            }
        }
        return out;
    }
};

} // namespace caramel::fortify
