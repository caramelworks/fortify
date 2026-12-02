#pragma once
// caramel/fortify/fortify.hpp — Main Fortify API (umbrella header)
//
// Include this single header to get everything:
//   #include <caramel/fortify/fortify.hpp>
//
// Quick-start:
//   // 1. Load default config (enables all features)
//   auto cfg = caramel::fortify::Fortify::configure();
//
//   // 2. Toggle features
//   caramel::fortify::Fortify::features()
//       .enable(caramel::fortify::Features::TwoFactor);
//
//   // 3. Use controllers
//   caramel::fortify::AuthenticatedSessionController session_ctrl;
//   auto result = session_ctrl.store({{"email","a@b.com"},{"password","secret"}});
//   if (result.success) { /* logged in */ }

#include "features.hpp"
#include "actions.hpp"
#include "two_factor.hpp"
#include "controllers.hpp"
#include "config.hpp"
#include "service_provider.hpp"

#include <functional>
#include <memory>
#include <string>
#include <typeindex>
#include <typeinfo>
#include <unordered_map>

namespace caramel::fortify {

// ---------------------------------------------------------------------------
// Fortify — static facade for configuring the package
// ---------------------------------------------------------------------------
class Fortify {
public:
    // Configure with defaults (enable all features)
    static FortifyConfig configure() {
        return default_config();
    }

    // Access the global Features singleton
    static Features& features() {
        return Features::instance();
    }

    // ---- action replacement (type-erased registry) -----------------------
    // In a full app, these would be injected into controllers via the container.
    // Here we provide a simple global registry for customization hooks.

    template<typename Action>
    static void use_action(typename Action::Fn fn) {
        action_registry_()[typeid(Action).name()] =
            [f = std::move(fn)](void* action_ptr) {
                static_cast<Action*>(action_ptr)->set(f);
            };
    }

    template<typename Action>
    static void apply_action(Action& action) {
        auto& reg = action_registry_();
        auto it = reg.find(typeid(Action).name());
        if (it != reg.end())
            it->second(&action);
    }

    static void reset() {
        Features::instance().reset();
        action_registry_().clear();
    }

private:
    using ApplyFn = std::function<void(void*)>;
    static std::unordered_map<std::string, ApplyFn>& action_registry_() {
        static std::unordered_map<std::string, ApplyFn> reg;
        return reg;
    }
};

} // namespace caramel::fortify
