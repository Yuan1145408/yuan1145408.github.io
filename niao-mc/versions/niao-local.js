/*! niao-local.js — Local 版适配器（对接 niao-host.js） */
(function () {
  'use strict';
  if (!window.Niao) throw new Error('请先引入 niao.js');

  function probeHost(base) {
    var ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var timer = setTimeout(function () { if (ctrl) ctrl.abort(); }, 1500);
    return fetch(base + '/health', { cache: 'no-store', signal: ctrl ? ctrl.signal : undefined })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (j) { return !!(j && j.ok); })
      .catch(function () { return false; })
      .then(function (v) { clearTimeout(timer); return v; });
  }

  Niao.register('local', {
    probe: function (cfg) {
      var base = String(cfg.hostUrl || '').replace(/\/+$/, '');
      return probeHost(base).then(function (on) {
        return {
          ok: on,
          mode: 'local',
          hostUrl: base,
          message: on ? '本地服务在线' : '本地服务未运行（先执行 node niao-host.js）'
        };
      });
    },
    launch: function (cfg) {
      var base = String(cfg.hostUrl || '').replace(/\/+$/, '');
      return probeHost(base).then(function (on) {
        if (!on) {
          return { ok: false, code: 'E_HOST_DOWN', message: '本地服务未运行：' + base };
        }
        return fetch(base + '/launch', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ instance: String(cfg.instance), version: cfg.mcVersion })
        }).then(function (r) {
          return r.json().then(function (d) {
            return r.ok && d.ok !== false
              ? { ok: true, mode: 'local', pid: d.pid || null, instance: d.instance, dir: d.dir, message: '已启动实例 ' + d.instance }
              : { ok: false, code: d.code || 'E_HOST_LAUNCH', message: d.message || ('HTTP ' + r.status) };
          });
        });
      });
    }
  });
})();
