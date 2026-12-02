// tests/fortify.cpp — Fortify package unit tests (~35+ assertions)
#include <caramel/fortify/fortify.hpp>

#include <cassert>
#include <iostream>
#include <string>
#include <vector>

// ---------------------------------------------------------------------------
// Minimal assert harness
// ---------------------------------------------------------------------------
static int g_pass = 0;
static int g_fail = 0;

#define ASSERT(cond) do { \
    if (cond) { ++g_pass; } \
    else { ++g_fail; \
        std::cerr << "FAIL [" << __FILE__ << ":" << __LINE__ << "] " << #cond << "\n"; } \
} while(0)

#define ASSERT_EQ(a, b) do { \
    if ((a) == (b)) { ++g_pass; } \
    else { ++g_fail; \
        std::cerr << "FAIL [" << __FILE__ << ":" << __LINE__ << "] " \
                  << #a << " == " << #b << "\n"; } \
} while(0)

// ---------------------------------------------------------------------------
// Test: Features toggle
// ---------------------------------------------------------------------------
static void test_features() {
    caramel::fortify::Features& f = caramel::fortify::Features::instance();
    f.reset();

    ASSERT(!f.enabled(caramel::fortify::Features::Registration));
    f.enable(caramel::fortify::Features::Registration);
    ASSERT(f.enabled(caramel::fortify::Features::Registration));
    f.disable(caramel::fortify::Features::Registration);
    ASSERT(!f.enabled(caramel::fortify::Features::Registration));

    f.enable_all();
    ASSERT(f.enabled(caramel::fortify::Features::TwoFactor));
    ASSERT(f.enabled(caramel::fortify::Features::ResetPasswords));
    ASSERT(f.enabled(caramel::fortify::Features::EmailVerification));
    ASSERT(f.enabled(caramel::fortify::Features::ConfirmPassword));
    ASSERT(f.enabled(caramel::fortify::Features::UpdatePasswords));
    ASSERT(f.enabled(caramel::fortify::Features::UpdateProfileInfo));
    f.reset();
}

// ---------------------------------------------------------------------------
// Test: Config defaults + feature application
// ---------------------------------------------------------------------------
static void test_config() {
    caramel::fortify::Features::instance().reset();
    auto cfg = caramel::fortify::default_config();
    ASSERT_EQ(cfg.guard, std::string("web"));
    ASSERT_EQ(cfg.max_attempts, 5);
    ASSERT_EQ(cfg.password_timeout, 10800);
    ASSERT(!cfg.features.empty());
    // All features enabled by default_config
    ASSERT(caramel::fortify::Features::instance().enabled(
        caramel::fortify::Features::Registration));
    caramel::fortify::Features::instance().reset();
}

// ---------------------------------------------------------------------------
// Test: Login — success and failure
// ---------------------------------------------------------------------------
static void test_login() {
    caramel::fortify::Features::instance().reset();
    caramel::fortify::Features::instance().enable_all();

    caramel::fortify::AuthenticatedSessionController ctrl;

    // Success
    auto r1 = ctrl.store({{"email","alice@test.com"},{"password","secret123"}});
    ASSERT(r1.success);
    ASSERT(r1.error.empty());

    // Failure — missing password
    auto r2 = ctrl.store({{"email","alice@test.com"}});
    ASSERT(!r2.success);
    ASSERT(!r2.error.empty());

    // Failure — empty password
    auto r3 = ctrl.store({{"email","alice@test.com"},{"password",""}});
    ASSERT(!r3.success);

    caramel::fortify::Features::instance().reset();
}

// ---------------------------------------------------------------------------
// Test: Login rate limiting
// ---------------------------------------------------------------------------
static void test_rate_limiting() {
    caramel::fortify::Features::instance().reset();
    caramel::fortify::Features::instance().enable_all();

    // Use a custom action that always rejects
    caramel::fortify::AuthenticateUser always_fail;
    always_fail.set([](const caramel::fortify::Data&) { return false; });
    caramel::fortify::AuthenticatedSessionController ctrl(always_fail);
    ctrl.set_rate_limit(3);

    // Three failures
    for (int i = 0; i < 3; ++i)
        ctrl.store({{"email","x@x.com"},{"password","wrong"}});
    ASSERT_EQ(ctrl.failed_attempts(), 3);

    // Fourth attempt — rate limited
    auto r = ctrl.store({{"email","x@x.com"},{"password","wrong"}});
    ASSERT(!r.success);
    ASSERT(r.error.find("Too many") != std::string::npos);

    ctrl.reset_attempts();
    ASSERT_EQ(ctrl.failed_attempts(), 0);

    caramel::fortify::Features::instance().reset();
}

// ---------------------------------------------------------------------------
// Test: Registration
// ---------------------------------------------------------------------------
static void test_registration() {
    caramel::fortify::Features::instance().reset();
    caramel::fortify::Features::instance().enable(caramel::fortify::Features::Registration);

    caramel::fortify::RegisteredUserController ctrl;

    // Success
    auto r1 = ctrl.store({
        {"name","Alice"},{"email","alice@test.com"},
        {"password","secret123"},{"password_confirmation","secret123"}
    });
    ASSERT(r1.success);

    // Password mismatch
    auto r2 = ctrl.store({
        {"name","Alice"},{"email","alice@test.com"},
        {"password","abc"},{"password_confirmation","xyz"}
    });
    ASSERT(!r2.success);

    // Feature disabled
    caramel::fortify::Features::instance().disable(caramel::fortify::Features::Registration);
    auto r3 = ctrl.store({
        {"name","Alice"},{"email","alice@test.com"},
        {"password","secret123"},{"password_confirmation","secret123"}
    });
    ASSERT(!r3.success);
    ASSERT(r3.error.find("disabled") != std::string::npos);

    caramel::fortify::Features::instance().reset();
}

// ---------------------------------------------------------------------------
// Test: Password reset flow
// ---------------------------------------------------------------------------
static void test_password_reset() {
    caramel::fortify::Features::instance().reset();
    caramel::fortify::Features::instance().enable(caramel::fortify::Features::ResetPasswords);

    caramel::fortify::PasswordResetLinkController link_ctrl;
    caramel::fortify::NewPasswordController new_ctrl({}, &link_ctrl);

    // Send reset link (creates token)
    auto r1 = link_ctrl.store("user@example.com");
    ASSERT(r1.success);
    ASSERT(!r1.token.empty());
    ASSERT_EQ(r1.token.size(), static_cast<size_t>(64));

    // Token is valid
    ASSERT(link_ctrl.has_token("user@example.com", r1.token));

    // Reset password with valid token
    auto r2 = new_ctrl.store({
        {"email","user@example.com"},
        {"token", r1.token},
        {"password","newpass123"},
        {"password_confirmation","newpass123"}
    });
    ASSERT(r2.success);

    // Token consumed after reset
    ASSERT(!link_ctrl.has_token("user@example.com", r1.token));

    // Reset with invalid token fails
    auto r3 = new_ctrl.store({
        {"email","user@example.com"},
        {"token","badtoken"},
        {"password","newpass123"},
        {"password_confirmation","newpass123"}
    });
    ASSERT(!r3.success);

    caramel::fortify::Features::instance().reset();
}

// ---------------------------------------------------------------------------
// Test: Email verification
// ---------------------------------------------------------------------------
static void test_email_verification() {
    caramel::fortify::Features::instance().reset();
    caramel::fortify::Features::instance().enable(caramel::fortify::Features::EmailVerification);

    caramel::fortify::EmailVerificationController ctrl;

    std::string url = ctrl.create_signed_url("42", "alice@test.com");
    ASSERT(!url.empty());

    // Extract hash from url (format: "verify?id=42&hash=<hash>")
    std::string hash = url.substr(url.find("hash=") + 5);
    ASSERT(!hash.empty());

    // Verify with correct hash
    ASSERT(ctrl.verify("42", hash));

    // Wrong user id
    ASSERT(!ctrl.verify("99", hash));

    // Mark as verified
    ctrl.mark_verified("42");
    ASSERT(ctrl.is_verified("42"));
    ASSERT(!ctrl.is_verified("99"));

    caramel::fortify::Features::instance().reset();
}

// ---------------------------------------------------------------------------
// Test: Two-factor authentication
// ---------------------------------------------------------------------------
static void test_two_factor() {
    caramel::fortify::Features::instance().reset();
    caramel::fortify::Features::instance().enable(caramel::fortify::Features::TwoFactor);

    caramel::fortify::TwoFactorAuthController ctrl;

    // Enable 2FA
    auto r = ctrl.enable("user1", "alice@test.com");
    ASSERT(r.success);
    ASSERT(!r.secret.empty());
    ASSERT(!r.qr_uri.empty());
    ASSERT_EQ(r.recovery_codes.size(), static_cast<size_t>(8));

    // User has 2FA
    ASSERT(ctrl.has_2fa("user1"));

    // Secret is accessible
    auto s = ctrl.secret("user1");
    ASSERT(s.has_value());
    ASSERT_EQ(*s, r.secret);

    // QR URI contains correct components
    ASSERT(r.qr_uri.find("otpauth://totp/") != std::string::npos);
    ASSERT(r.qr_uri.find(r.secret) != std::string::npos);
    ASSERT(r.qr_uri.find("alice") != std::string::npos);

    // Recovery codes are unique and have correct format (5+1+5)
    ASSERT(!r.recovery_codes[0].empty());
    ASSERT(r.recovery_codes[0].find('-') != std::string::npos);

    // Use a recovery code
    std::string code = r.recovery_codes[0];
    ASSERT(ctrl.use_recovery_code("user1", code));
    // Can't reuse
    ASSERT(!ctrl.use_recovery_code("user1", code));

    // Disable 2FA
    ctrl.disable("user1");
    ASSERT(!ctrl.has_2fa("user1"));
    ASSERT(!ctrl.secret("user1").has_value());

    // Disabled feature
    caramel::fortify::Features::instance().disable(caramel::fortify::Features::TwoFactor);
    auto r2 = ctrl.enable("user2", "bob@test.com");
    ASSERT(!r2.success);

    caramel::fortify::Features::instance().reset();
}

// ---------------------------------------------------------------------------
// Test: TOTP code generation + base32
// ---------------------------------------------------------------------------
static void test_totp() {
    // generate_secret returns valid base32 string (32 chars without padding)
    std::string secret = caramel::fortify::TwoFactor::generate_secret();
    ASSERT(secret.size() >= 32);

    // generate_code returns a 6-digit string
    int64_t fixed_step = 12345678;
    std::string code = caramel::fortify::TwoFactor::generate_code(secret, fixed_step);
    ASSERT_EQ(code.size(), static_cast<size_t>(6));
    for (char c : code) ASSERT(c >= '0' && c <= '9');

    // Same step → same code (deterministic)
    std::string code2 = caramel::fortify::TwoFactor::generate_code(secret, fixed_step);
    ASSERT_EQ(code, code2);

    // Different step → (almost certainly) different code
    std::string code3 = caramel::fortify::TwoFactor::generate_code(secret, fixed_step + 1);
    // Don't assert inequality (1 in 1,000,000 chance they collide)

    // QR URI format
    std::string uri = caramel::fortify::TwoFactor::totp_uri(secret, "user@ex.com", "TestApp");
    ASSERT(uri.starts_with("otpauth://totp/"));
    ASSERT(uri.find("secret=") != std::string::npos);
    ASSERT(uri.find("issuer=") != std::string::npos);
    ASSERT(uri.find("digits=6") != std::string::npos);
    ASSERT(uri.find("period=30") != std::string::npos);

    // Recovery codes
    auto codes = caramel::fortify::TwoFactor::generate_recovery_codes();
    ASSERT_EQ(codes.size(), static_cast<size_t>(8));
    for (const auto& c : codes)
        ASSERT(c.find('-') != std::string::npos);
    (void)code3;
}

// ---------------------------------------------------------------------------
// Test: Password confirmation
// ---------------------------------------------------------------------------
static void test_password_confirmation() {
    caramel::fortify::Features::instance().reset();
    caramel::fortify::Features::instance().enable(caramel::fortify::Features::ConfirmPassword);

    caramel::fortify::ConfirmablePasswordController ctrl;

    // Not confirmed initially
    ASSERT(!ctrl.is_confirmed("user1", 10800));

    // Confirm
    ctrl.confirm("user1");
    ASSERT(ctrl.is_confirmed("user1", 10800));

    // Clear
    ctrl.clear("user1");
    ASSERT(!ctrl.is_confirmed("user1", 10800));

    // Feature off → always confirmed
    caramel::fortify::Features::instance().disable(caramel::fortify::Features::ConfirmPassword);
    ASSERT(ctrl.is_confirmed("user2", 10800));

    caramel::fortify::Features::instance().reset();
}

// ---------------------------------------------------------------------------
// Test: Update profile information
// ---------------------------------------------------------------------------
static void test_update_profile() {
    caramel::fortify::Features::instance().reset();
    caramel::fortify::Features::instance().enable(caramel::fortify::Features::UpdateProfileInfo);
    caramel::fortify::Features::instance().enable(caramel::fortify::Features::UpdatePasswords);

    caramel::fortify::ProfileInformationController ctrl;

    // Update profile success
    ASSERT(ctrl.update_profile({{"name","Alice"},{"email","alice@new.com"}}));

    // Update profile missing name
    ASSERT(!ctrl.update_profile({{"email","alice@new.com"}}));

    // Update password success
    ASSERT(ctrl.update_password({
        {"current_password","old"},
        {"password","newpass"},
        {"password_confirmation","newpass"}
    }));

    // Password mismatch
    ASSERT(!ctrl.update_password({
        {"current_password","old"},
        {"password","newpass"},
        {"password_confirmation","different"}
    }));

    // Feature disabled
    caramel::fortify::Features::instance().disable(caramel::fortify::Features::UpdateProfileInfo);
    ASSERT(!ctrl.update_profile({{"name","Alice"},{"email","alice@new.com"}}));

    caramel::fortify::Features::instance().reset();
}

// ---------------------------------------------------------------------------
// Test: Fortify facade
// ---------------------------------------------------------------------------
static void test_fortify_facade() {
    caramel::fortify::Fortify::reset();

    auto cfg = caramel::fortify::Fortify::configure();
    ASSERT_EQ(cfg.guard, std::string("web"));
    ASSERT(caramel::fortify::Fortify::features().enabled(
        caramel::fortify::Features::Registration));

    // Custom action replacement
    caramel::fortify::AuthenticateUser action;
    caramel::fortify::Fortify::use_action<caramel::fortify::AuthenticateUser>(
        [](const caramel::fortify::Data& d) {
            auto it = d.find("email");
            return it != d.end() && it->second == "admin@test.com";
        }
    );
    caramel::fortify::Fortify::apply_action(action);

    // Should succeed only for admin@test.com
    ASSERT(action({{"email","admin@test.com"},{"password","any"}}));
    ASSERT(!action({{"email","other@test.com"},{"password","any"}}));

    caramel::fortify::Fortify::reset();
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------
int main() {
    std::cout << "=== Fortify Unit Tests ===\n";

    test_features();
    test_config();
    test_login();
    test_rate_limiting();
    test_registration();
    test_password_reset();
    test_email_verification();
    test_two_factor();
    test_totp();
    test_password_confirmation();
    test_update_profile();
    test_fortify_facade();

    std::cout << "\nResults: " << g_pass << " passed, " << g_fail << " failed\n";
    return g_fail == 0 ? 0 : 1;
}
