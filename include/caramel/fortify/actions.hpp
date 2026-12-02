#pragma once
// caramel/fortify/actions.hpp — Customizable authentication actions
//
// Each action is a callable wrapper that can be replaced with a custom
// implementation via Fortify::use_action<ActionType>(custom_callable).
//
// Usage:
//   // Default actions work out of the box.
//   // Replace with custom logic:
//   Fortify::use_action<CreateNewUser>([](auto& data) { ... });

#include <caramel/hashing/hash.hpp>
#include <caramel/validation/validator.hpp>

#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_map>

namespace caramel::fortify {

using Data = std::unordered_map<std::string, std::string>;

// ---------------------------------------------------------------------------
// AuthenticateUser — validate credentials, returns true if authenticated
// ---------------------------------------------------------------------------
struct AuthenticateUser {
    using Fn = std::function<bool(const Data& credentials)>;

    // Default: validates that email and password are non-empty.
    // Real app: replace with actual DB lookup + hash check.
    bool operator()(const Data& credentials) const {
        if (fn_) return fn_(credentials);
        // Default: requires email and password to be non-empty strings
        auto e = credentials.find("email");
        auto p = credentials.find("password");
        return e != credentials.end() && p != credentials.end()
            && !e->second.empty() && !p->second.empty();
    }

    void set(Fn f) { fn_ = std::move(f); }

private:
    Fn fn_;
};

// ---------------------------------------------------------------------------
// CreateNewUser — registration: validates and creates a user record
// ---------------------------------------------------------------------------
struct CreateNewUser {
    using Fn = std::function<bool(const Data& data)>;

    bool operator()(const Data& data) const {
        if (fn_) return fn_(data);
        // Default: require name, email, password, password_confirmation
        auto name  = data.find("name");
        auto email = data.find("email");
        auto pw    = data.find("password");
        auto pw2   = data.find("password_confirmation");
        if (name == data.end() || email == data.end()
         || pw == data.end() || pw2 == data.end())
            return false;
        if (name->second.empty() || email->second.empty() || pw->second.empty())
            return false;
        return pw->second == pw2->second;
    }

    void set(Fn f) { fn_ = std::move(f); }

private:
    Fn fn_;
};

// ---------------------------------------------------------------------------
// ResetUserPassword — apply a password reset token and new password
// ---------------------------------------------------------------------------
struct ResetUserPassword {
    using Fn = std::function<bool(const Data& data)>;

    bool operator()(const Data& data) const {
        if (fn_) return fn_(data);
        auto email = data.find("email");
        auto token = data.find("token");
        auto pw    = data.find("password");
        auto pw2   = data.find("password_confirmation");
        if (email == data.end() || token == data.end()
         || pw == data.end()   || pw2 == data.end())
            return false;
        if (token->second.empty() || pw->second.empty())
            return false;
        return pw->second == pw2->second;
    }

    void set(Fn f) { fn_ = std::move(f); }

private:
    Fn fn_;
};

// ---------------------------------------------------------------------------
// UpdateUserPassword — change authenticated user's password
// ---------------------------------------------------------------------------
struct UpdateUserPassword {
    using Fn = std::function<bool(const Data& data)>;

    bool operator()(const Data& data) const {
        if (fn_) return fn_(data);
        auto cur  = data.find("current_password");
        auto pw   = data.find("password");
        auto pw2  = data.find("password_confirmation");
        if (cur == data.end() || pw == data.end() || pw2 == data.end())
            return false;
        if (cur->second.empty() || pw->second.empty())
            return false;
        return pw->second == pw2->second;
    }

    void set(Fn f) { fn_ = std::move(f); }

private:
    Fn fn_;
};

// ---------------------------------------------------------------------------
// UpdateUserProfileInformation — update name/email
// ---------------------------------------------------------------------------
struct UpdateUserProfileInformation {
    using Fn = std::function<bool(const Data& data)>;

    bool operator()(const Data& data) const {
        if (fn_) return fn_(data);
        auto name  = data.find("name");
        auto email = data.find("email");
        if (name == data.end() || email == data.end())
            return false;
        return !name->second.empty() && !email->second.empty();
    }

    void set(Fn f) { fn_ = std::move(f); }

private:
    Fn fn_;
};

} // namespace caramel::fortify
