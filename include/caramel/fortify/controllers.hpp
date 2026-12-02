#pragma once
// caramel/fortify/controllers.hpp — Fortify route handlers (headless controllers)
//
// These are lightweight structs that hold the action objects and implement
// the route handling logic. In a real application they receive Request/Response
// from the router. Here they expose synchronous methods for testability.

#include "actions.hpp"
#include "features.hpp"
#include "two_factor.hpp"

#include <chrono>
#include <cstdint>
#include <optional>
#include <random>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace caramel::fortify {

// ---------------------------------------------------------------------------
// LoginResult / RegisterResult — simple response objects
// ---------------------------------------------------------------------------
struct LoginResult {
    bool        success = false;
    std::string error;
    bool        requires_2fa = false;
};

struct RegisterResult {
    bool        success = false;
    std::string error;
};

struct PasswordResetResult {
    bool        success = false;
    std::string error;
    std::string token;   // populated after sendResetLink
};

struct TwoFactorResult {
    bool        success = false;
    std::string error;
    std::string secret;
    std::string qr_uri;
    std::vector<std::string> recovery_codes;
};

// ---------------------------------------------------------------------------
// AuthenticatedSessionController — login / logout
// ---------------------------------------------------------------------------
class AuthenticatedSessionController {
public:
    explicit AuthenticatedSessionController(AuthenticateUser action = {})
        : action_(std::move(action)) {}

    LoginResult store(const Data& credentials) {
        if (!Features::instance().enabled(Features::Registration)
         && credentials.count("_login_check") == 0) {
            // login is always enabled — just checking feature flag plumbing
        }
        if (!action_(credentials)) {
            ++failed_attempts_;
            if (failed_attempts_ >= rate_limit_) {
                return {false, "Too many login attempts. Please try again later.", false};
            }
            return {false, "These credentials do not match our records.", false};
        }
        failed_attempts_ = 0;
        return {true, {}, false};
    }

    void destroy() { /* clear session */ }

    // ---- rate limiting helpers (simplified in-process) -------------------
    void set_rate_limit(int limit) { rate_limit_ = limit; }
    int failed_attempts() const { return failed_attempts_; }
    void reset_attempts() { failed_attempts_ = 0; }

private:
    AuthenticateUser action_;
    int rate_limit_     = 5;
    int failed_attempts_ = 0;
};

// ---------------------------------------------------------------------------
// RegisteredUserController — registration
// ---------------------------------------------------------------------------
class RegisteredUserController {
public:
    explicit RegisteredUserController(CreateNewUser action = {})
        : action_(std::move(action)) {}

    RegisterResult store(const Data& data) {
        if (!Features::instance().enabled(Features::Registration))
            return {false, "Registration is disabled."};
        if (!action_(data))
            return {false, "The given data was invalid."};
        return {true, {}};
    }

private:
    CreateNewUser action_;
};

// ---------------------------------------------------------------------------
// PasswordResetLinkController — forgot password (send reset link)
// ---------------------------------------------------------------------------
class PasswordResetLinkController {
public:
    // Store a reset token for email (would normally email a signed URL)
    PasswordResetResult store(const std::string& email) {
        if (!Features::instance().enabled(Features::ResetPasswords))
            return {false, "Password reset is disabled.", {}};
        if (email.empty())
            return {false, "Email is required.", {}};
        // Generate token
        std::string token = generate_token();
        tokens_[email] = token;
        return {true, {}, token};
    }

    bool has_token(const std::string& email, const std::string& token) const {
        auto it = tokens_.find(email);
        return it != tokens_.end() && it->second == token;
    }

    void clear_token(const std::string& email) { tokens_.erase(email); }

private:
    std::unordered_map<std::string, std::string> tokens_;

    static std::string generate_token() {
        static constexpr char kHex[] = "0123456789abcdef";
        std::mt19937_64 rng(std::chrono::steady_clock::now().time_since_epoch().count());
        std::string tok(64, '0');
        for (char& c : tok)
            c = kHex[rng() & 0xF];
        return tok;
    }
};

// ---------------------------------------------------------------------------
// NewPasswordController — apply the reset
// ---------------------------------------------------------------------------
class NewPasswordController {
public:
    explicit NewPasswordController(ResetUserPassword  action = {},
                                   PasswordResetLinkController* link_ctrl = nullptr)
        : action_(std::move(action)), link_ctrl_(link_ctrl) {}

    PasswordResetResult store(const Data& data) {
        if (!Features::instance().enabled(Features::ResetPasswords))
            return {false, "Password reset is disabled.", {}};
        // Verify token if link controller is available
        if (link_ctrl_) {
            auto email_it = data.find("email");
            auto token_it = data.find("token");
            if (email_it == data.end() || token_it == data.end())
                return {false, "Missing email or token.", {}};
            if (!link_ctrl_->has_token(email_it->second, token_it->second))
                return {false, "This password reset token is invalid.", {}};
            link_ctrl_->clear_token(email_it->second);
        }
        if (!action_(data))
            return {false, "The given data was invalid.", {}};
        return {true, {}, {}};
    }

private:
    ResetUserPassword  action_;
    PasswordResetLinkController* link_ctrl_ = nullptr;
};

// ---------------------------------------------------------------------------
// EmailVerificationController — verify email via signed token
// ---------------------------------------------------------------------------
class EmailVerificationController {
public:
    // Create a signed verification token for a user ID + email
    std::string create_signed_url(const std::string& user_id, const std::string& email) {
        std::string payload = user_id + "|" + email;
        // Simple token: hash of payload + secret (conceptual)
        tokens_[user_id] = payload;
        return "verify?id=" + user_id + "&hash=" + simple_hash(payload);
    }

    bool verify(const std::string& user_id, const std::string& hash) {
        if (!Features::instance().enabled(Features::EmailVerification))
            return false;
        auto it = tokens_.find(user_id);
        if (it == tokens_.end()) return false;
        return simple_hash(it->second) == hash;
    }

    void mark_verified(const std::string& user_id) {
        verified_.insert(user_id);
    }

    bool is_verified(const std::string& user_id) const {
        return verified_.count(user_id) > 0;
    }

private:
    std::unordered_map<std::string, std::string> tokens_;
    std::unordered_set<std::string> verified_;

    static std::string simple_hash(const std::string& s) {
        // Simple deterministic hash for testing (not cryptographic)
        uint64_t h = 0xcbf29ce484222325ULL;
        for (unsigned char c : s) {
            h ^= c;
            h *= 0x100000001b3ULL;
        }
        std::ostringstream oss;
        oss << std::hex << h;
        return oss.str();
    }
};

// ---------------------------------------------------------------------------
// ConfirmablePasswordController — re-auth check for sensitive actions
// ---------------------------------------------------------------------------
class ConfirmablePasswordController {
public:
    // Record that a user has confirmed their password (timestamp-based)
    void confirm(const std::string& user_id) {
        confirmed_at_[user_id] = std::chrono::system_clock::now();
    }

    // Check if confirmation is still valid within timeout_seconds
    bool is_confirmed(const std::string& user_id, int timeout_seconds = 10800) const {
        if (!Features::instance().enabled(Features::ConfirmPassword))
            return true; // feature off → always confirmed
        auto it = confirmed_at_.find(user_id);
        if (it == confirmed_at_.end()) return false;
        auto elapsed = std::chrono::system_clock::now() - it->second;
        return std::chrono::duration_cast<std::chrono::seconds>(elapsed).count()
               < timeout_seconds;
    }

    void clear(const std::string& user_id) { confirmed_at_.erase(user_id); }

private:
    std::unordered_map<std::string,
        std::chrono::time_point<std::chrono::system_clock>> confirmed_at_;
};

// ---------------------------------------------------------------------------
// TwoFactorAuthController — enable, disable, verify 2FA
// ---------------------------------------------------------------------------
class TwoFactorAuthController {
public:
    // Enable 2FA for a user: generates secret + recovery codes
    TwoFactorResult enable(const std::string& user_id, const std::string& account) {
        if (!Features::instance().enabled(Features::TwoFactor))
            return {false, "Two-factor authentication is disabled.", {}, {}, {}};
        std::string secret = TwoFactor::generate_secret();
        secrets_[user_id] = secret;
        std::string uri = TwoFactor::totp_uri(secret, account);
        auto codes = TwoFactor::generate_recovery_codes();
        recovery_[user_id] = codes;
        return {true, {}, secret, uri, codes};
    }

    // Verify a TOTP code for a user
    bool verify_code(const std::string& user_id, const std::string& code) {
        auto it = secrets_.find(user_id);
        if (it == secrets_.end()) return false;
        return TwoFactor::verify(it->second, code);
    }

    // Verify using a recovery code (single-use)
    bool use_recovery_code(const std::string& user_id, const std::string& code) {
        auto it = recovery_.find(user_id);
        if (it == recovery_.end()) return false;
        auto& codes = it->second;
        for (auto ci = codes.begin(); ci != codes.end(); ++ci) {
            if (*ci == code) {
                codes.erase(ci);
                return true;
            }
        }
        return false;
    }

    // Disable 2FA
    void disable(const std::string& user_id) {
        secrets_.erase(user_id);
        recovery_.erase(user_id);
    }

    bool has_2fa(const std::string& user_id) const {
        return secrets_.count(user_id) > 0;
    }

    std::optional<std::string> secret(const std::string& user_id) const {
        auto it = secrets_.find(user_id);
        if (it == secrets_.end()) return std::nullopt;
        return it->second;
    }

private:
    std::unordered_map<std::string, std::string>              secrets_;
    std::unordered_map<std::string, std::vector<std::string>> recovery_;
};

// ---------------------------------------------------------------------------
// ProfileInformationController — update profile + password
// ---------------------------------------------------------------------------
class ProfileInformationController {
public:
    explicit ProfileInformationController(
        UpdateUserProfileInformation profile_action = {},
        UpdateUserPassword           password_action = {})
        : profile_action_(std::move(profile_action))
        , password_action_(std::move(password_action)) {}

    bool update_profile(const Data& data) {
        if (!Features::instance().enabled(Features::UpdateProfileInfo))
            return false;
        return profile_action_(data);
    }

    bool update_password(const Data& data) {
        if (!Features::instance().enabled(Features::UpdatePasswords))
            return false;
        return password_action_(data);
    }

private:
    UpdateUserProfileInformation profile_action_;
    UpdateUserPassword           password_action_;
};

} // namespace caramel::fortify
