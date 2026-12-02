#pragma once
// caramel/fortify/features.hpp — Feature toggles for Fortify
//
// Usage:
//   auto& cfg = Features::instance();
//   cfg.enable(Features::Registration);
//   cfg.enable(Features::TwoFactor);
//   if (cfg.enabled(Features::EmailVerification)) { ... }

#include <string>
#include <unordered_set>

namespace caramel::fortify {

class Features {
public:
    // ---- feature constants ------------------------------------------------
    static constexpr const char* Registration      = "registration";
    static constexpr const char* ResetPasswords    = "reset-passwords";
    static constexpr const char* EmailVerification = "email-verification";
    static constexpr const char* UpdatePasswords   = "update-passwords";
    static constexpr const char* UpdateProfileInfo = "update-profile-information";
    static constexpr const char* TwoFactor         = "two-factor-authentication";
    static constexpr const char* ConfirmPassword   = "password-confirmation";

    // ---- singleton --------------------------------------------------------
    static Features& instance() {
        static Features inst;
        return inst;
    }

    void enable(const std::string& feature) {
        enabled_.insert(feature);
    }

    void disable(const std::string& feature) {
        enabled_.erase(feature);
    }

    bool enabled(const std::string& feature) const {
        return enabled_.count(feature) > 0;
    }

    void reset() { enabled_.clear(); }

    // Enable default set (all features)
    void enable_all() {
        enable(Registration);
        enable(ResetPasswords);
        enable(EmailVerification);
        enable(UpdatePasswords);
        enable(UpdateProfileInfo);
        enable(TwoFactor);
        enable(ConfirmPassword);
    }

    // ---- fluent static helpers (for config file use) ---------------------
    static std::string registration()       { return Registration; }
    static std::string reset_passwords()    { return ResetPasswords; }
    static std::string email_verification() { return EmailVerification; }
    static std::string update_passwords()   { return UpdatePasswords; }
    static std::string update_profile_information() { return UpdateProfileInfo; }
    static std::string two_factor_authentication()  { return TwoFactor; }

private:
    Features() = default;
    std::unordered_set<std::string> enabled_;
};

} // namespace caramel::fortify
