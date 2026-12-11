/*!
 * niao.js — 启动协调器 v1.0.0
 * 统一接口：init / useMode / configure / probe / launch / getState
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.Niao = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var VERSION = '1.0.0';
  var MODES = ['web', 'local', 'offline'];

  var state = {
    mode: null,
    cfg: { instance: '26', mcVersion: '1.8.8', memoryMB: 2048, hostUrl: 'http://127.0.0.1:8791' },
    adapters: {},
    onLog: function () {},
    lastResult: null
  };

  function log(msg) {
    try { state.onLog('[niao] ' + msg); } catch (e) {}
  }

  function init(opts) {
    opts = opts || {};
    if (typeof opts.onLog === 'function') state.onLog = opts.onLog;
    log('初始化完成');
    return api;
  }

  function register(mode, adapter) {
    if (MODES.indexOf(mode) < 0) throw new Error('未知模式：' + mode);
    if (!adapter || typeof adapter.launch !== 'function') throw new Error('适配器缺少 launch：' + mode);
    state.adapters[mode] = adapter;
    log('注册适配器：' + mode);
    return api;
  }

  function useMode(mode) {
    if (MODES.indexOf(mode) < 0) throw new Error('未知模式：' + mode);
    if (!state.adapters[mode]) throw new Error('适配器未加载：' + mode + '（先引入 versions/niao-' + mode + '.js）');
    state.mode = mode;
    log('当前模式：' + mode);
    return api;
  }

  function configure(cfg) {
    cfg = cfg || {};
    Object.keys(cfg).forEach(function (k) {
      if (cfg[k] !== undefined && cfg[k] !== null && cfg[k] !== '') state.cfg[k] = cfg[k];
    });
    if (typeof state.cfg.memoryMB === 'string') state.cfg.memoryMB = parseInt(state.cfg.memoryMB, 10) || 2048;
    log('参数：' + JSON.stringify(state.cfg));
    return api;
  }

  function getState() {
    return {
      version: VERSION,
      mode: state.mode,
      cfg: JSON.parse(JSON.stringify(state.cfg)),
      adapters: Object.keys(state.adapters),
      lastResult: state.lastResult
    };
  }

  function probe() {
    if (!state.mode) return Promise.resolve({ ok: false, code: 'E_NO_MODE', message: '尚未选择版本' });
    var a = state.adapters[state.mode];
    if (typeof a.probe !== 'function') return Promise.resolve({ ok: true, mode: state.mode, note: '该版本无探测函数' });
    return Promise.resolve(a.probe(state.cfg)).catch(function (e) {
      return { ok: false, code: 'E_PROBE', message: e.message };
    });
  }

  function launch() {
    if (!state.mode) return Promise.resolve({ ok: false, code: 'E_NO_MODE', message: '尚未选择版本' });
    var a = state.adapters[state.mode];
    log('开始启动：' + state.mode);
    return Promise.resolve()
      .then(function () { return a.launch(state.cfg); })
      .then(function (r) {
        state.lastResult = r;
        log('启动返回：' + JSON.stringify(r));
        return r;
      })
      .catch(function (e) {
        var r = { ok: false, code: 'E_LAUNCH', message: e.message };
        state.lastResult = r;
        log('启动失败：' + e.message);
        return r;
      });
  }

  var api = {
    version: VERSION,
    MODES: MODES.slice(),
    init: init,
    register: register,
    useMode: useMode,
    configure: configure,
    probe: probe,
    launch: launch,
    getState: getState
  };
  return api;
});
