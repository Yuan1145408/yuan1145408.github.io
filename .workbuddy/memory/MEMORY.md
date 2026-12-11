# 项目长期约定

## 交付流程
- **每次改动完成后都要推送到 GitHub**（仓库 `yuan1145408/yuan1145408.github.io`，分支 `main`），用户已明确要求“以后每次都上传 github”。
- 推送后必须验证：Pages 状态为 `built`、关键文件线上 200、线上页面无 JS 报错。
- 本机 `git clone/push` 走代理常被拦（CONNECT tunnel 502），可改用 GitHub Git Data API 提交：
  `POST /git/blobs` → `POST /git/trees`（base_tree）→ `POST /git/commits` → `PATCH /git/refs/heads/main`。
  脚本样例：`C:/Users/Admin/AppData/Local/Temp/deploy.py`（按需重建）。
- 仓库正文以 **LF** 为主（个别文件为 CRLF）；对比差异时两种换行都算一遍，避免整文件重写。

## 设计规范
- 设计变量集中在 `styles.css` 顶部 `:root`（颜色/字号/间距/圆角/阴影/动效）。
- 新增页面只引用 `styles.css`，不要写死颜色与像素；文章页会自动限制 80ch 阅读宽度。
- 动效只用 opacity/transform，必须支持 `prefers-reduced-motion`。

## 关键模块
- `arcade.html` + `arcade-games.js`：站内小游戏 20 个（2048/俄罗斯方块/贪吃蛇/扫雷/吃豆人/像素鸟/数独/国际象棋/西洋跳棋/四子棋/井字棋/黑白棋/记忆翻牌/打砖块/乒乓/十五拼图/太空侵略者/恐龙跑酷/接龙/麻将连连看），统一单人(AI)/双人(同屏)模式（`?g=<key>&mode=2p`），扩展游戏经 `window.ArcadeGames` 注册、`window.ArcadeAPI` 桥接；不要用 iframe 嵌外站小游戏。
- `download-core.js` + `download.html`：链接解析、网盘识别、Range 多线程下载、进度滑条。
- `app-settings.js` + `settings.html`：`niao.settings.v1`，搜索/下载页读取同一份设置。
- 无网页客户端的版本由 `mc-resolver.js` 后台静默准备资源（HMCL→PCL→MC百科→官方；依赖库走 Sponge/Forge/代理），校验后写实例目录并走 `niao-mc://` 桥启动；浏览器直连 BMCLAPI 与 libraries.minecraft.net 无 CORS，这是硬约束。
- Mod 搜索在 `mod-search.html` + `mod-search.js`（Modrinth + MC百科，依赖展开/去重/循环检测/校验后写入 mods 目录）。
- 我的世界网页版在 `minecraft-web.html` + `minecraft-web.js`（版本选择/启动向导/启动器与模组管理，localStorage `niao.mc.*`）。
- 网页版直接开玩在 `mc-online.html` + `mc-online.js`：站内 iframe 嵌现成 Eaglercraft 客户端（1.8.8/1.5.2/26.2/26.3，源 `eaglercraft.playclassicgame.com`），不做自研简化版；`WEB_CLIENTS` 一律指 `mc-online.html?v=`。
- 我的世界实例管理在 `mc-instances.html` + `mc-gh.js`/`mc-sync.js`/`mc-instances.js`：实例存 GitHub（Git Data API、git blob SHA 去重、16MB 分块），浏览器三方差异同步 + Cache Storage 缓存 + 生成启动脚本；页面内含实现要求。
- 小游戏数据在 `games-extra.json`，`category: minigame`，字段 `modes`/`play1p`/`play2p` 指向 arcade（embedUrl 已废弃）。网页游戏条目在 `webgames.json`（`embeddable: true` 可站内 iframe 畅玩）。

## 搜索
- 搜索源集中在 `search-sources.js`；聚合引擎 `search-web.js`；站内索引由 `python build_search_index.py` 生成。
