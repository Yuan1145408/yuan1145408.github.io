/*! niao-web.js — Web 版适配器 */
(function () {
  'use strict';
  if (!window.Niao) throw new Error('请先引入 niao.js');

  // 网页客户端地址表：与站点 mc-online.js 的版本表保持一致
  var CLIENT = {
    '1.8.8': 'https://eaglercraft.playclassicgame.com/games/1.8.8/hicraft_1.8.8.html',
    '1.5.2': 'https://eaglercraft.playclassicgame.com/games/1.5.2/hicraft_1.5.2.html',
    '1.12.2': 'https://eaglercraft.playclassicgame.com/games/1.12.2/hicraft_1.12.2.html',
    '26.2': 'https://eaglercraft.playclassicgame.com/games/26.2/hicraft_26.2.html',
    '26.3': 'https://eaglercraft.playclassicgame.com/games/26.3/hicraft_26.3.html'
  };

  Niao.register('web', {
    probe: function (cfg) {
      var url = CLIENT[cfg.mcVersion];
      return {
        ok: !!url,
        mode: 'web',
        mcVersion: cfg.mcVersion,
        clientUrl: url || null,
        supported: Object.keys(CLIENT),
        message: url ? '该版本有网页客户端' : '该版本没有网页客户端，请改用 Local 版'
      };
    },
    launch: function (cfg) {
      var url = CLIENT[cfg.mcVersion];
      if (!url) {
        return { ok: false, code: 'E_NO_CLIENT', message: cfg.mcVersion + ' 没有可用的网页客户端' };
      }
      var w = window.open(url, '_blank', 'noopener');
      return {
        ok: true,
        mode: 'web',
        mcVersion: cfg.mcVersion,
        url: url,
        opened: !!w,
        message: w ? '已在新标签页打开网页客户端' : '弹窗被拦截，请允许弹窗后重试'
      };
    }
  });
})();
