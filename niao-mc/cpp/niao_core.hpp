#ifndef NIAO_CORE_HPP
#define NIAO_CORE_HPP

#include <string>
#include <vector>

namespace niao {

enum class Mode { Web, Local, Offline };

struct Config {
    std::string instance   = "26";
    std::string mcVersion  = "1.8.8";
    int         memoryMB   = 2048;
    std::string hostUrl    = "http://127.0.0.1:8791";
};

struct ProbeResult {
    bool        ok = false;
    std::string code;
    std::string message;
    std::vector<std::string> supported;
};

struct LaunchResult {
    bool        ok = false;
    Mode        mode = Mode::Offline;
    std::string code;
    std::string message;
    std::string planId;
    std::string target;
    int         pid = 0;
};

struct LaunchPlan {
    std::string format;
    std::string id;
    std::string name;
    std::string mcVersion;
    std::string mainClass;
    std::string jar;
    std::string instance;
    int         memoryMB;
};

// 模式与字符串互转
std::string modeName(Mode m);
bool        parseMode(const std::string& s, Mode& out);

// 网页客户端地址表是否包含该版本
bool                hasWebClient(const std::string& mcVersion, std::vector<std::string>* supported);
std::string         webClientUrl(const std::string& mcVersion);

// 构造启动计划（与 niao-offline 的 buildPlan 同构）
LaunchPlan          buildPlan(const Config& cfg, Mode mode);

// 校验：内存下限、版本、主类
ProbeResult         validate(const LaunchPlan& plan);

// 探测
ProbeResult         probe(Mode mode, const Config& cfg);

// 启动（本地模式只给出请求目标，其余模式做校验与计划生成）
LaunchResult        launch(Mode mode, const Config& cfg);

// 辅助
void                printModeTable();
std::string         toJson(const LaunchPlan& plan);

} // namespace niao

#endif // NIAO_CORE_HPP
