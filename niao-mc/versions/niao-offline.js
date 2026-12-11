/*! niao-offline.js — Offline 版适配器（纯本地，零网络） */
(function () {
  'use strict';
  if (!window.Niao) throw new Error('请先引入 niao.js');

  // 与 mc-sync.js 的 buildLaunchPlan 同构的最小计划结构
  function buildPlan(cfg) {
    return {
      format: 'niao-launch-plan/1',
      id: 'niao-' + cfg.mcVersion,
      name: '鸟国网站 ' + cfg.mcVersion,
      mcVersion: cfg.mcVersion,
      mainClass: 'net.minecraft.client.main.Main',
      jar: 'versions/' + cfg.mcVersion + '/' + cfg.mcVersion + '.jar',
      memoryMB: cfg.memoryMB,
      instance: String(cfg.instance),
      generatedAt: new Date().toISOString(),
      source: 'niao-offline'
    };
  }

  function validate(plan) {
    var errors = [];
    if (!plan.mcVersion) errors.push('缺少游戏版本');
    if (!plan.memoryMB || plan.memoryMB < 512) errors.push('内存至少 512MB');
    if (!plan.mainClass) errors.push('缺少主类');
    return { ok: errors.length === 0, errors: errors };
  }

  Niao.register('offline', {
    probe: function (cfg) {
      var plan = buildPlan(cfg);
      var v = validate(plan);
      return {
        ok: v.ok,
        mode: 'offline',
        errors: v.errors,
        message: v.ok ? '参数校验通过（离线模式不联网）' : '参数有误：' + v.errors.join('；')
      };
    },
    launch: function (cfg) {
      var plan = buildPlan(cfg);
      var v = validate(plan);
      if (!v.ok) return { ok: false, code: 'E_PLAN', message: v.errors.join('；') };
      return {
        ok: true,
        mode: 'offline',
        plan: plan,
        message: '已生成启动计划（离线模式不启动进程）'
      };
    }
  });
})();
