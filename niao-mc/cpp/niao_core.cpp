#include "niao_core.hpp"

#include <cstdio>
#include <sstream>

namespace niao {

namespace {

const char* const MIN_MEMORY_NOTE = "内存至少 512MB";

struct WebEntry {
    const char* version;
    const char* url;
};

const WebEntry WEB_TABLE[] = {
    { "1.8.8",  "https://eaglercraft.playclassicgame.com/games/1.8.8/hicraft_1.8.8.html" },
    { "1.5.2",  "https://eaglercraft.playclassicgame.com/games/1.5.2/hicraft_1.5.2.html" },
    { "1.12.2", "https://eaglercraft.playclassicgame.com/games/1.12.2/hicraft_1.12.2.html" },
    { "26.2",   "https://eaglercraft.playclassicgame.com/games/26.2/hicraft_26.2.html" },
    { "26.3",   "https://eaglercraft.playclassicgame.com/games/26.3/hicraft_26.3.html" }
};

const int WEB_TABLE_SIZE = static_cast<int>(sizeof(WEB_TABLE) / sizeof(WEB_TABLE[0]));

std::string trimRightSlash(std::string s) {
    while (!s.empty() && s.back() == '/') s.pop_back();
    return s;
}

} // namespace

std::string modeName(Mode m) {
    switch (m) {
        case Mode::Web:     return "web";
        case Mode::Local:   return "local";
        case Mode::Offline: return "offline";
    }
    return "unknown";
}

bool parseMode(const std::string& s, Mode& out) {
    if (s == "web")     { out = Mode::Web;     return true; }
    if (s == "local")   { out = Mode::Local;   return true; }
    if (s == "offline") { out = Mode::Offline; return true; }
    return false;
}

bool hasWebClient(const std::string& mcVersion, std::vector<std::string>* supported) {
    bool found = false;
    for (int i = 0; i < WEB_TABLE_SIZE; ++i) {
        if (supported) supported->push_back(WEB_TABLE[i].version);
        if (mcVersion == WEB_TABLE[i].version) found = true;
    }
    return found;
}

std::string webClientUrl(const std::string& mcVersion) {
    for (int i = 0; i < WEB_TABLE_SIZE; ++i) {
        if (mcVersion == WEB_TABLE[i].version) return WEB_TABLE[i].url;
    }
    return std::string();
}

LaunchPlan buildPlan(const Config& cfg, Mode mode) {
    LaunchPlan p;
    p.format    = "niao-launch-plan/1";
    p.id        = "niao-" + cfg.mcVersion;
    p.name      = "niao site " + cfg.mcVersion;
    p.mcVersion = cfg.mcVersion;
    p.mainClass = "net.minecraft.client.main.Main";
    p.jar       = "versions/" + cfg.mcVersion + "/" + cfg.mcVersion + ".jar";
    p.instance  = cfg.instance;
    p.memoryMB  = cfg.memoryMB;
    (void)mode;
    return p;
}

ProbeResult validate(const LaunchPlan& plan) {
    ProbeResult r;
    std::vector<std::string> errors;

    if (plan.mcVersion.empty()) errors.push_back("missing mcVersion");
    if (plan.memoryMB < 512)    errors.push_back(MIN_MEMORY_NOTE);
    if (plan.mainClass.empty()) errors.push_back("missing mainClass");
    if (plan.instance.empty())  errors.push_back("missing instance");

    r.ok = errors.empty();
    if (r.ok) {
        r.message = "plan ok";
    } else {
        r.code = "E_PLAN";
        for (size_t i = 0; i < errors.size(); ++i) {
            if (i) r.message += " | ";
            r.message += errors[i];
        }
    }
    return r;
}

ProbeResult probe(Mode mode, const Config& cfg) {
    ProbeResult r;

    if (mode == Mode::Web) {
        std::vector<std::string> sup;
        bool has = hasWebClient(cfg.mcVersion, &sup);
        r.ok        = has;
        r.supported = sup;
        r.code      = has ? "" : "E_NO_CLIENT";
        r.message   = has ? ("web client available: " + webClientUrl(cfg.mcVersion))
                          : ("no web client for " + cfg.mcVersion);
        return r;
    }

    if (mode == Mode::Local) {
        std::string base = trimRightSlash(cfg.hostUrl);
        r.ok      = !base.empty();
        r.code    = r.ok ? "" : "E_HOST_CFG";
        r.message = r.ok ? ("will request " + base + "/launch") : "empty host url";
        return r;
    }

    LaunchPlan plan = buildPlan(cfg, mode);
    r = validate(plan);
    r.message = "offline: " + r.message;
    return r;
}

LaunchResult launch(Mode mode, const Config& cfg) {
    LaunchResult out;
    out.mode = mode;

    LaunchPlan plan = buildPlan(cfg, mode);
    ProbeResult v = validate(plan);
    if (!v.ok) {
        out.ok      = false;
        out.code    = "E_PLAN";
        out.message = v.message;
        return out;
    }

    if (mode == Mode::Web) {
        std::string url = webClientUrl(cfg.mcVersion);
        if (url.empty()) {
            out.ok      = false;
            out.code    = "E_NO_CLIENT";
            out.message = cfg.mcVersion + " has no web client";
            return out;
        }
        out.ok      = true;
        out.planId  = plan.id;
        out.target  = url;
        out.message = "open web client";
        return out;
    }

    if (mode == Mode::Local) {
        std::string base = trimRightSlash(cfg.hostUrl);
        if (base.empty()) {
            out.ok      = false;
            out.code    = "E_HOST_CFG";
            out.message = "empty host url";
            return out;
        }
        out.ok      = true;
        out.planId  = plan.id;
        out.target  = base + "/launch";
        out.message = "request host to launch instance " + plan.instance;
        return out;
    }

    out.ok      = true;
    out.planId  = plan.id;
    out.target  = plan.instance;
    out.message = "plan generated (offline, no process)";
    return out;
}

void printModeTable() {
    std::printf("+----------+----------------------------+--------+------------------+\n");
    std::printf("| mode     | purpose                    | net    | entry file       |\n");
    std::printf("+----------+----------------------------+--------+------------------+\n");
    std::printf("| web      | web client orchestration   | yes    | niao-web.js      |\n");
    std::printf("| local    | launch local instance      | local  | niao-local.js    |\n");
    std::printf("| offline  | validate + build plan      | no     | niao-offline.js  |\n");
    std::printf("+----------+----------------------------+--------+------------------+\n");
}

std::string toJson(const LaunchPlan& plan) {
    std::ostringstream os;
    os << "{\n"
       << "  \"format\": \""    << plan.format    << "\",\n"
       << "  \"id\": \""        << plan.id        << "\",\n"
       << "  \"name\": \""      << plan.name      << "\",\n"
       << "  \"mcVersion\": \"" << plan.mcVersion << "\",\n"
       << "  \"mainClass\": \"" << plan.mainClass << "\",\n"
       << "  \"jar\": \""       << plan.jar       << "\",\n"
       << "  \"instance\": \""  << plan.instance  << "\",\n"
       << "  \"memoryMB\": "    << plan.memoryMB  << "\n"
       << "}";
    return os.str();
}

} // namespace niao
