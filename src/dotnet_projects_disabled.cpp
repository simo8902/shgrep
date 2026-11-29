// Linux thin deliberately excludes the Windows C# project evaluator.
#include "dotnet_projects.hpp"
#include <stdexcept>

namespace shgrep {
struct DotnetProjects::State {
    std::vector<std::filesystem::path> requested;
};
DotnetProjects::DotnetProjects() : state_(std::make_unique<State>()) {}
DotnetProjects::~DotnetProjects() = default;
DotnetProjects::Plan DotnetProjects::prepare(const SearchContext&, const SourceText*, bool, bool,
    const Evaluate&, const std::function<bool(const SourceText&)>&, const Check&,
    const std::shared_ptr<std::atomic_bool>&, std::chrono::milliseconds, size_t,
    Clock::time_point, bool, const std::string&) {
    throw std::runtime_error("C# project support is deferred and unavailable in Linux thin");
}
std::string DotnetProjects::revision(const std::filesystem::path&) const { return {}; }
bool DotnetProjects::contains_source(const std::filesystem::path&) const { return false; }
std::vector<std::string> DotnetProjects::sources() const { return {}; }
bool DotnetProjects::expire_idle(Clock::time_point, std::chrono::milliseconds) { return false; }
void DotnetProjects::unloaded() {}
size_t DotnetProjects::unevaluated() const { return 0; }
const std::vector<std::filesystem::path>& DotnetProjects::requested() const { return state_->requested; }
Json DotnetProjects::status() const {
    return Json::Object{{"available", false}, {"projects", Json::Array{}}, {"partial", true},
        {"error", "C# project support is deferred and unavailable in Linux thin"}};
}
} // namespace shgrep
