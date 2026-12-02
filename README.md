# Caramel Fortify

Headless authentication backend for Caramel — C++ port of [Laravel Fortify](https://laravel.com/docs/fortify).

Fortify provides the backend logic for authentication without views: login, registration, password reset, email verification, two-factor authentication (TOTP), and profile updates. It is fully customizable via action callbacks.

## Install

```bash
caramel install fortify
```

This registers `FortifyServiceProvider`, publishes `config/fortify.hpp`, and re-wires the CMake build.

## Quick Start

```cpp
#include <caramel/fortify/fortify.hpp>

// 1. Configure (enables all features)
auto cfg = caramel::fortify::Fortify::configure();

// 2. Login
caramel::fortify::AuthenticatedSessionController session;
auto result = session.store({{"email", "alice@example.com"}, {"password", "secret"}});
if (result.success) { /* redirect to dashboard */ }

// 3. Register
caramel::fortify::RegisteredUserController reg;
auto reg_result = reg.store({
    {"name", "Alice"},
    {"email", "alice@example.com"},
    {"password", "secret123"},
    {"password_confirmation", "secret123"},
});

// 4. Two-Factor Auth
caramel::fortify::TwoFactorAuthController tfa;
auto tfa_result = tfa.enable("user_id_42", "alice@example.com");
// tfa_result.secret   — base32 secret
// tfa_result.qr_uri   — otpauth:// URI for QR code
// tfa_result.recovery_codes — 8 single-use recovery codes

bool verified = tfa.verify_code("user_id_42", user_provided_otp);
```

## Customizing Actions

Replace the default action logic with your own:

```cpp
// Custom login: check against your DB
caramel::fortify::Fortify::use_action<caramel::fortify::AuthenticateUser>(
    [&db](const caramel::fortify::Data& creds) {
        auto user = db.find_by_email(creds.at("email"));
        return user && caramel::Hash::check(creds.at("password"), user->password_hash);
    }
);

// Custom registration: create user in DB
caramel::fortify::Fortify::use_action<caramel::fortify::CreateNewUser>(
    [&db](const caramel::fortify::Data& data) {
        db.create_user({
            {"name",  data.at("name")},
            {"email", data.at("email")},
            {"password", caramel::Hash::make(data.at("password"))},
        });
        return true;
    }
);
```

## Feature Toggles

```cpp
auto& features = caramel::fortify::Fortify::features();
features.disable(caramel::fortify::Features::Registration);
features.disable(caramel::fortify::Features::TwoFactor);
```

## Configuration

After install, edit `config/fortify.hpp`:

```cpp
inline void configure_fortify(caramel::fortify::FortifyConfig& cfg) {
    cfg.guard        = "web";
    cfg.max_attempts = 5;
    cfg.home         = "/dashboard";
}
```

## Components

| Component | Description |
|-----------|-------------|
| `Features` | Toggle login, registration, 2FA, etc. |
| `AuthenticatedSessionController` | Login / logout with rate limiting |
| `RegisteredUserController` | User registration |
| `PasswordResetLinkController` | Forgot-password token generation |
| `NewPasswordController` | Apply password reset |
| `EmailVerificationController` | Signed URL email verification |
| `ConfirmablePasswordController` | Re-auth for sensitive actions |
| `TwoFactorAuthController` | TOTP enable/verify/disable + recovery codes |
| `ProfileInformationController` | Update profile + password |
| `TwoFactor` | TOTP generation (RFC 6238), base32, QR URI |
