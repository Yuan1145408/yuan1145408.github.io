niao.JS 启动器 · 运行说明
================================

一、文件结构
niao-mc/
  index.html              入口页（版本选择 + 启动）
  niao.js                 核心：启动协调器，挂载 window.Niao
  versions/niao-web.js    Web 版适配器
  versions/niao-local.js  Local 版适配器（对接 niao-host.js）
  versions/niao-offline.js Offline 版适配器（纯本地）
  styles.css              页面样式
  cpp/niao_core.hpp       C++ 核心声明
  cpp/niao_core.cpp       C++ 核心实现
  cpp/niao_demo.cpp       C++ 演示程序（6 项断言）
  build.bat               Windows 一键编译
  build.sh                Linux/macOS 一键编译
  README.txt              本文件

二、运行前置
  1. 浏览器需支持 fetch / AbortController / Promise（现代 Chrome、Edge、Firefox、Safari 均可）
  2. Local 版需本机先运行 niao-host.js，默认地址 http://127.0.0.1:8791
  3. C++ 部分需 g++（C++17）或 MSVC（C++17）

三、网页端运行
  方式 A：直接双击 index.html
    file:// 下 fetch 会被拦截，只有 Local 版受影响；Web 版与 Offline 版正常。
  方式 B（推荐）：
    python -m http.server 8000
    浏览器打开 http://127.0.0.1:8000/niao-mc/

四、调用方式
  Niao.init({ onLog: console.log })
  Niao.useMode('web' | 'local' | 'offline')
  Niao.configure({ instance, mcVersion, memoryMB, hostUrl })
  Niao.probe()   -> Promise<{ ok, message, ... }>
  Niao.launch()  -> Promise<{ ok, mode, message, ... }>
  Niao.getState()

五、C++ 运行
  Windows:      build.bat
  Linux/macOS:  chmod +x build.sh && ./build.sh
  手动编译:
    g++ -std=c++17 -O2 -o niao_demo cpp/niao_core.cpp cpp/niao_demo.cpp

六、验证步骤
  网页端（已实测通过）
    1. 打开 index.html，日志出现 "niao.JS 1.0.0 已加载"
    2. 点 Web 版 -> 探测环境，mcVersion=1.8.8 返回 ok:true，supported 列出 5 个版本
    3. 改 mcVersion=1.20.1 再探测，返回 ok:false、E_NO_CLIENT
    4. 点 Offline 版 -> 开始启动，输出 format=niao-launch-plan/1 的完整计划
    5. 内存填 100 启动，返回 E_PLAN 并提示「内存至少 512MB」
    6. Local 版在无服务时返回 E_HOST_DOWN

  C++ 端（需编译）
    运行 niao_demo，六段输出，末尾 "=== summary: ALL PASS ==="，退出码 0。
    六项断言：离线计划生成、无客户端版本应失败、有客户端版本应成功、
              URL 末尾斜杠清理、内存下限拦截、计划 JSON 完整。

七、能力边界
  niao.JS 是启动协调器：负责模式分发、参数管理、适配器注册、状态回传。
  Web 版可玩的网页客户端仅 1.5.2 / 1.8.8 / 1.12.2 / 26.2 / 26.3 五个版本。
  Local 版启动的是本机真实实例，靠 niao-host.js 常驻服务，不由 JS 直接运行。
  包内不含游戏本体、资源文件与客户端 jar。
