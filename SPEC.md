# Caramel Fortify

C++ port of Laravel Fortify — headless authentication backend.

## Overview
Fortify provides the backend logic for authentication without views:
login, registration, password reset, email verification, two-factor auth, profile updates.

## Dependencies
- `caramel::auth`, `caramel::hashing`, `caramel::session`
- `caramel::validation`, `caramel::http`, `caramel::routing`
- `caramel::mail` (password reset, email verification)
- `caramel::encryption` (2FA secrets)

## Public API

### Actions (customizable via closures/callbacks)
- `AuthenticateUser` — validate credentials
- `CreateNewUser` — registration logic
- `ResetUserPassword` — password reset
- `UpdateUserPassword` — change password
- `UpdateUserProfileInformation` — profile update

### Controllers (route handlers)
- `AuthenticatedSessionController` — login/logout
- `RegisteredUserController` — registration
- `PasswordResetLinkController` — forgot password
- `NewPasswordController` — reset password
- `EmailVerificationController` — verify email
- `ConfirmablePasswordController` — confirm password
- `TwoFactorAuthController` — enable/disable/verify 2FA
- `ProfileInformationController` — update profile

### Features Toggle
- `Fortify::features()` — enable/disable features at config level

### Two-Factor Auth
- TOTP (RFC 6238) implementation
- Recovery codes generation
- QR code URI generation

## Components
1. **login** — credential validation, rate limiting, pipeline
2. **register** — user creation with validation
3. **reset_password** — token generation, email, reset flow
4. **email_verify** — signed URL verification
5. **two_factor** — TOTP, recovery codes, enable/disable
6. **confirm_password** — re-auth for sensitive actions
7. **update_profile** — profile + password update actions
8. **config** — features toggle, redirects, guards
9. **tests** — full coverage

## File Structure
```
include/caramel/fortify/
  fortify.hpp
  actions.hpp
  controllers.hpp
  two_factor.hpp
  features.hpp
  service_provider.hpp
  config.hpp

tests/fortify.cpp → fortify_unit
```

## Test Plan (~35 assertions)
- Login success/failure, rate limiting
- Registration with validation
- Password reset flow (token create, verify, reset)
- Email verification signed URL
- 2FA enable, verify, recovery codes
- Password confirmation
- Feature toggles
