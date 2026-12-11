#include "niao_core.hpp"

#include <cstdio>
#include <string>

static const char* okText(bool v) { return v ? "PASS" : "FAIL"; }

int main() {
    std::printf("=== niao.JS launch logic : C++ reference ===\n\n");
    niao::printModeTable();
    std::printf("\n");

    niao::Config cfg;
    cfg.instance  = "26";
    cfg.mcVersion = "1.20.1";
    cfg.memoryMB  = 2048;
    cfg.hostUrl   = "http://127.0.0.1:8791/";

    int failed = 0;

    // 1) offline: validate + build plan
    {
        niao::LaunchResult r = niao::launch(niao::Mode::Offline, cfg);
        std::printf("[1] offline mode\n");
        std::printf("    result : %s  %s\n", okText(r.ok), r.message.c_str());
        std::printf("    plan   : %s\n", r.planId.c_str());
        if (!r.ok) ++failed;
    }

    // 2) web: 1.20.1 has no web client -> must fail
    {
        niao::LaunchResult r = niao::launch(niao::Mode::Web, cfg);
        std::printf("\n[2] web mode / 1.20.1\n");
        std::printf("    result : %s  code=%s  %s\n", okText(r.ok), r.code.c_str(), r.message.c_str());
        if (r.ok) ++failed;
    }

    // 3) web: 1.8.8 has a web client -> must succeed
    {
        niao::Config c = cfg;
        c.mcVersion = "1.8.8";
        niao::LaunchResult r = niao::launch(niao::Mode::Web, c);
        std::printf("\n[3] web mode / 1.8.8\n");
        std::printf("    result : %s  %s\n", okText(r.ok), r.message.c_str());
        std::printf("    target : %s\n", r.target.c_str());
        if (!r.ok) ++failed;
    }

    // 4) local: trailing slash must be stripped
    {
        niao::LaunchResult r = niao::launch(niao::Mode::Local, cfg);
        std::printf("\n[4] local mode\n");
        std::printf("    result : %s  %s\n", okText(r.ok), r.message.c_str());
        std::printf("    target : %s\n", r.target.c_str());
        if (!r.ok) ++failed;
        if (r.target != "http://127.0.0.1:8791/launch") {
            std::printf("    assertion failed: trailing slash not stripped\n");
            ++failed;
        }
    }

    // 5) memory below limit must be rejected
    {
        niao::Config c = cfg;
        c.memoryMB = 100;
        niao::LaunchResult r = niao::launch(niao::Mode::Offline, c);
        std::printf("\n[5] memory too small must fail\n");
        std::printf("    result : %s  %s\n", okText(!r.ok), r.message.c_str());
        if (r.ok) ++failed;
    }

    // 6) print plan json
    {
        niao::LaunchPlan p = niao::buildPlan(cfg, niao::Mode::Offline);
        std::printf("\n[6] launch plan json\n%s\n", niao::toJson(p).c_str());
    }

    std::printf("\n=== summary: %s ===\n", failed == 0 ? "ALL PASS" : "HAS FAILURES");
    return failed == 0 ? 0 : 1;
}
