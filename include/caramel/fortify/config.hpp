#pragma once
// caramel/fortify/config.hpp — Fortify default configuration
//
// Published to user's config/fortify.hpp on `caramel install fortify`.
// Users edit config/fortify.hpp freely; this file is the default template.
//
// Usage:
//   auto cfg = caramel::fortify::default_config();

#include "features.hpp"

#include <string>
#include <unordered_map>
#include <vector>

namespace caramel::fortify {

struct FortifyConfig {
    // Authentication guard to use (e.g. "web")
    std::string guard = "web";

    // Redirect paths
    std::string home              = "/dashboard";
    std::string login             = "/login";
    std::string password_reset    = "/reset-password";
    std::string email_verification = "/email/verify";

    // Rate limiting (login attempts before lockout)
    int max_attempts = 5;
    int decay_minutes = 1;

    // Password confirmation timeout in seconds (3 hours = 10800)
    int password_timeout = 10800;

    // Enabled features (populated from Features singleton)
    std::vector<std::string> features = {
        Features::Registration,
        Features::ResetPasswords,
        Features::EmailVerification,
        Features::UpdatePasswords,
        Features::UpdateProfileInfo,
        Features::TwoFactor,
        Features::ConfirmPassword,
    };

    // Username field (column used for credential lookup)
    std::string username = "email";
};

// Returns the default Fortify configuration and applies features to singleton
inline FortifyConfig default_config() {
    FortifyConfig cfg;
    // Apply all default features to the global Features singleton
    for (const auto& f : cfg.features)
        Features::instance().enable(f);
    return cfg;
}

} // namespace caramel::fortify
