#pragma once
// caramel/fortify/service_provider.hpp — auto-registered Fortify service provider
//
// Auto-registered by `caramel install fortify` into bootstrap/providers.cpp:
//   app.provider<caramel::fortify::FortifyServiceProvider>();

#include <caramel/service_provider.hpp>
#include <caramel/container.hpp>

#include "config.hpp"
#include "features.hpp"
#include "actions.hpp"
#include "controllers.hpp"

#include <string>
#include <vector>

namespace caramel::fortify {

class FortifyServiceProvider : public caramel::ServiceProvider {
public:
    void register_services(caramel::Container& /*container*/) override {
        // Apply default config which enables all features
        config_ = default_config();

        // Bind the FortifyConfig into the container (conceptual; real app uses IoC)
        // container.bind<FortifyConfig>([this]() { return config_; });
    }

    void boot(caramel::Application& /*app*/) override {
        // Register Fortify's action bindings (users can override via Fortify::use_action)
        // Register routes (conceptual — real app registers via router)
    }

    std::vector<std::string> provides() const override {
        return {
            "fortify.config",
            "fortify.login",
            "fortify.register",
            "fortify.two-factor",
        };
    }

    // Accessors for the registered config
    const FortifyConfig& config() const { return config_; }

private:
    FortifyConfig config_;
};

} // namespace caramel::fortify
