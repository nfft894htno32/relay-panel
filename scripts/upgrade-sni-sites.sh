#!/usr/bin/env bash

set -Eeuo pipefail

# ==============================================================================
# 已部署节点免交互一键升级脚本（升级为方案 A：零刷流风险的轻量级延迟探测伪装页）
#
# 执行动作（全程免交互，3 秒完成，不断连、不改证书、不改 DNS）：
#   1. 物理删除 /var/www/edge-speedtest/chunk.bin 测速大文件
#   2. 将 /var/www/edge-speedtest/index.html 升级为方案 A（仅 <1KB 延迟/抖动探测 + 运维口令拦截压测）
#   3. 自动备份并清理 /etc/nginx/sites-available/* 中的 /chunk.bin location 块
#   4. 执行 nginx -t 校验并平滑 reload nginx，失败自动回滚
# ==============================================================================

GREEN="\033[32m"
YELLOW="\033[33m"
RED="\033[31m"
NC="\033[0m"

info()  { echo -e "${GREEN}[+]${NC} $*"; }
warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
error() { echo -e "${RED}[×]${NC} $*" >&2; exit 1; }

if [[ $EUID -ne 0 ]]; then
    error "请使用 root 用户运行此升级脚本"
fi

WEB_ROOT="/var/www/edge-speedtest"
if [[ ! -d "$WEB_ROOT" ]]; then
    mkdir -p "$WEB_ROOT"
fi
chmod 755 /var /var/www "$WEB_ROOT"

# 1. 物理删除旧版 1MiB 测速文件
if [[ -f "${WEB_ROOT}/chunk.bin" ]]; then
    rm -f "${WEB_ROOT}/chunk.bin"
    info "已物理删除大体积测速载荷文件：${WEB_ROOT}/chunk.bin"
else
    info "未发现残留的 chunk.bin 文件，无需清理"
fi

# 2. 更新 index.html 为方案 A（仅开放 <1KB 真实 RTT 延迟探测 + 压测口令保护）
cat > "${WEB_ROOT}/index.html" <<'HTML_EOF'
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>爱测速-免费公益的网速测试 | lovespeedtest.com</title>
<style>
  :root {
    --ls-sky: #f0f7ff;
    --ls-rose-tint: #fff1f4;
    --ls-card: #ffffff;
    --ls-soft: #f8fafc;
    --ls-border: #e4ebf5;
    --ls-ink: #132238;
    --ls-sub: #54667e;
    --ls-muted: #7b8da6;
    --ls-rose: #e11d48;
    --ls-rose-soft: #ffe4e8;
    --ls-blue: #0284c7;
    --ls-blue-soft: #e0f2fe;
    --ls-green: #059669;
    --ls-green-soft: #d1fae5;
    --ls-amber: #d97706;
    --ls-amber-soft: #fef3c7;
  }
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    min-height: 100vh;
    font-family: "PingFang SC", "HarmonyOS Sans SC", "Microsoft YaHei", -apple-system, BlinkMacSystemFont, sans-serif;
    color: var(--ls-ink);
    background:
      radial-gradient(680px 360px at 18% 0%, var(--ls-rose-tint), transparent 65%),
      radial-gradient(740px 420px at 88% 8%, #dbeafe, transparent 62%),
      var(--ls-sky);
    line-height: 1.55;
    -webkit-font-smoothing: antialiased;
  }
  .ls-page {
    max-width: 880px;
    margin: 0 auto;
    padding: 32px 18px 42px;
    display: flex;
    flex-direction: column;
    gap: 20px;
  }
  .ls-head {
    text-align: center;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 10px;
  }
  .ls-brand-pill {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 6px 14px;
    border-radius: 999px;
    background: var(--ls-card);
    border: 1px solid var(--ls-border);
    box-shadow: 0 4px 14px rgba(19, 34, 56, 0.05);
    font-size: 12.5px;
    font-weight: 600;
    color: var(--ls-rose);
  }
  .ls-head h1 {
    font-size: 26px;
    font-weight: 800;
    letter-spacing: -0.02em;
    color: var(--ls-ink);
  }
  .ls-head-sub {
    display: flex;
    align-items: center;
    justify-content: center;
    flex-wrap: wrap;
    gap: 8px;
    font-size: 13px;
    color: var(--ls-sub);
  }
  .ls-tag {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 3px 10px;
    border-radius: 999px;
    background: rgba(255, 255, 255, 0.85);
    border: 1px solid var(--ls-border);
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 12px;
    color: var(--ls-ink);
  }
  .ls-tag-ok {
    background: var(--ls-green-soft);
    border-color: rgba(5, 150, 105, 0.25);
    color: var(--ls-green);
    font-family: inherit;
    font-weight: 600;
  }
  .ls-board {
    background: var(--ls-card);
    border: 1px solid var(--ls-border);
    border-radius: 24px;
    box-shadow: 0 18px 46px rgba(19, 34, 56, 0.07);
    padding: 28px 26px;
    display: flex;
    flex-direction: column;
    gap: 24px;
  }
  .ls-center-stage {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 16px;
  }
  .ls-ring-box {
    position: relative;
    width: 224px;
    height: 224px;
    display: grid;
    place-items: center;
  }
  .ls-ring-svg {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    transform: rotate(135deg);
  }
  .ls-ring-core {
    position: relative;
    z-index: 1;
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
    gap: 4px;
  }
  .ls-ring-val {
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 44px;
    font-weight: 800;
    letter-spacing: -0.04em;
    line-height: 1;
    color: var(--ls-ink);
    font-variant-numeric: tabular-nums;
  }
  .ls-ring-unit {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--ls-muted);
  }
  .ls-ring-badge {
    margin-top: 4px;
    padding: 3px 10px;
    border-radius: 999px;
    font-size: 11.5px;
    font-weight: 600;
    background: var(--ls-soft);
    color: var(--ls-sub);
    border: 1px solid var(--ls-border);
  }
  .ls-ring-badge.fast { background: var(--ls-green-soft); color: var(--ls-green); border-color: rgba(5, 150, 105, 0.25); }
  .ls-ring-badge.normal { background: var(--ls-amber-soft); color: var(--ls-amber); border-color: rgba(217, 119, 6, 0.25); }
  .ls-ring-badge.warn { background: var(--ls-rose-soft); color: var(--ls-rose); border-color: rgba(225, 29, 72, 0.25); }
  .ls-stages {
    display: flex;
    align-items: center;
    justify-content: center;
    flex-wrap: wrap;
    gap: 8px;
  }
  .ls-step {
    font-size: 12px;
    padding: 4px 11px;
    border-radius: 999px;
    background: var(--ls-soft);
    color: var(--ls-muted);
    border: 1px solid var(--ls-border);
    transition: all 0.2s ease;
  }
  .ls-step.now {
    background: var(--ls-blue-soft);
    color: var(--ls-blue);
    border-color: rgba(2, 132, 199, 0.28);
    font-weight: 600;
  }
  .ls-step.done {
    background: var(--ls-green-soft);
    color: var(--ls-green);
    border-color: rgba(5, 150, 105, 0.24);
  }
  .ls-actions {
    display: flex;
    justify-content: center;
    flex-wrap: wrap;
    gap: 10px;
  }
  .ls-go-btn {
    border: none;
    border-radius: 999px;
    padding: 13px 36px;
    font-size: 15px;
    font-weight: 700;
    color: #ffffff;
    background: linear-gradient(135deg, #e11d48, #f43f5e);
    box-shadow: 0 10px 24px rgba(225, 29, 72, 0.26);
    cursor: pointer;
    transition: transform 0.14s ease, box-shadow 0.14s ease, opacity 0.14s ease;
  }
  .ls-go-btn:hover:not(:disabled) {
    transform: translateY(-1px);
    box-shadow: 0 12px 28px rgba(225, 29, 72, 0.34);
  }
  .ls-go-btn:disabled { opacity: 0.6; cursor: not-allowed; }
  .ls-sub-btn {
    border: 1px solid var(--ls-border);
    border-radius: 999px;
    padding: 12px 22px;
    font-size: 13.5px;
    font-weight: 600;
    color: var(--ls-sub);
    background: var(--ls-soft);
    cursor: pointer;
    transition: background 0.14s ease, color 0.14s ease;
  }
  .ls-sub-btn:hover { background: #eef2f7; color: var(--ls-ink); }
  .ls-status-tip {
    font-size: 13px;
    color: var(--ls-sub);
    text-align: center;
    min-height: 20px;
  }
  .ls-ribbon {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 12px;
  }
  @media (max-width: 640px) {
    .ls-ribbon { grid-template-columns: repeat(2, 1fr); }
  }
  .ls-stat {
    background: var(--ls-soft);
    border: 1px solid var(--ls-border);
    border-radius: 16px;
    padding: 14px 16px;
    text-align: center;
  }
  .ls-stat-k { font-size: 12px; color: var(--ls-muted); }
  .ls-stat-v {
    margin-top: 6px;
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 24px;
    font-weight: 700;
    color: var(--ls-ink);
    font-variant-numeric: tabular-nums;
  }
  .ls-stat-v small { font-size: 12px; color: var(--ls-muted); font-weight: 500; margin-left: 2px; }
  .ls-series {
    background: var(--ls-soft);
    border: 1px solid var(--ls-border);
    border-radius: 16px;
    padding: 16px 18px;
  }
  .ls-series-top {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 12px;
    font-size: 12.5px;
    color: var(--ls-sub);
    gap: 8px;
    flex-wrap: wrap;
  }
  .ls-caps {
    display: grid;
    grid-template-columns: repeat(10, 1fr);
    gap: 8px;
    height: 78px;
    align-items: end;
  }
  .ls-cap-slot {
    height: 100%;
    display: flex;
    flex-direction: column;
    justify-content: flex-end;
    align-items: center;
    gap: 4px;
  }
  .ls-cap-bar {
    width: 100%;
    max-width: 28px;
    height: 14%;
    border-radius: 999px;
    background: #dbe4f0;
    transition: height 0.24s ease, background 0.24s ease;
  }
  .ls-cap-idx {
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 10px;
    color: var(--ls-muted);
  }
  .ls-fairbox {
    display: none;
    border-radius: 16px;
    border: 1px dashed #fda4af;
    background: #fff5f7;
    padding: 16px 18px;
    flex-direction: column;
    gap: 10px;
  }
  .ls-fairbox.show { display: flex; }
  .ls-fairbox p { font-size: 13px; color: var(--ls-sub); }
  .ls-fair-row { display: flex; gap: 8px; flex-wrap: wrap; }
  .ls-fair-in {
    flex: 1;
    min-width: 190px;
    padding: 9px 13px;
    border-radius: 10px;
    border: 1px solid #fecdd3;
    background: #ffffff;
    color: var(--ls-ink);
    font-size: 13px;
    outline: none;
  }
  .ls-fair-in:focus { border-color: var(--ls-rose); }
  .ls-fair-btn {
    border: none;
    border-radius: 10px;
    padding: 9px 18px;
    background: var(--ls-ink);
    color: #ffffff;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
  }
  .ls-fair-msg {
    display: none;
    font-size: 12.5px;
    color: var(--ls-rose);
    font-weight: 500;
  }
  .ls-foot {
    text-align: center;
    font-size: 12.5px;
    color: var(--ls-muted);
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
</style>
</head>
<body>
  <div class="ls-page">
    <header class="ls-head">
      <div class="ls-brand-pill">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="#e11d48" aria-hidden="true">
          <path d="M12 21.35l-1.45-1.32C5.4 15.36 2 12.28 2 8.5 2 5.42 4.42 3 7.5 3c1.74 0 3.41.81 4.5 2.09C13.09 3.81 14.76 3 16.5 3 19.58 3 22 5.42 22 8.5c0 3.78-3.4 6.86-8.55 11.54L12 21.35z" />
        </svg>
        <span>lovespeedtest.com</span>
      </div>
      <h1>爱测速-免费公益的网速测试</h1>
      <div class="ls-head-sub">
        <span class="ls-tag ls-tag-ok">公益节点在线</span>
        <span class="ls-tag" id="lsHostTag">lovespeedtest.com</span>
        <span class="ls-tag" id="lsProtoTag">HTTPS</span>
      </div>
    </header>

    <main class="ls-board">
      <section class="ls-center-stage">
        <div class="ls-ring-box">
          <svg class="ls-ring-svg" viewBox="0 0 220 220" aria-label="延迟环形表盘">
            <defs>
              <linearGradient id="lsRingGrad" x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stop-color="#0284c7" />
                <stop offset="100%" stop-color="#e11d48" />
              </linearGradient>
            </defs>
            <circle cx="110" cy="110" r="92" fill="none" stroke="#e8eff8" stroke-width="14" stroke-linecap="round" stroke-dasharray="433.54 578.05" />
            <circle id="lsRingArc" cx="110" cy="110" r="92" fill="none" stroke="url(#lsRingGrad)" stroke-width="14" stroke-linecap="round" stroke-dasharray="0 578.05" style="transition: stroke-dasharray 0.28s ease;" />
          </svg>
          <div class="ls-ring-core">
            <span class="ls-ring-val" id="lsMainMs">--</span>
            <span class="ls-ring-unit">平均延迟 (ms)</span>
            <span class="ls-ring-badge" id="lsQualityBadge">等待测速</span>
          </div>
        </div>

        <div class="ls-stages">
          <span class="ls-step" id="lsStep1">1. 链路握手</span>
          <span class="ls-step" id="lsStep2">2. 多轮往返采样</span>
          <span class="ls-step" id="lsStep3">3. 稳定性评估</span>
        </div>

        <div class="ls-actions">
          <button type="button" class="ls-go-btn" id="lsStartBtn">开始公益测速</button>
          <button type="button" class="ls-sub-btn" id="lsBwBtn">带宽压测模式</button>
        </div>

        <p class="ls-status-tip" id="lsTipText">点击「开始公益测速」，即刻检测当前网络的延迟与稳定性</p>
      </section>

      <section class="ls-fairbox" id="lsFairBox">
        <p><strong>公益带宽保护提示：</strong>爱测速（lovespeedtest.com）由公益节点提供免费网络测试服务。为避免带宽资源被脚本恶意占满，全速大带宽压测需输入公益维护口令；日常网络体检请直接使用上方标准延迟与抖动测速。</p>
        <form class="ls-fair-row" id="lsFairForm">
          <input class="ls-fair-in" id="lsFairInput" type="password" placeholder="请输入公益维护口令 (Maintainer Passkey)" autocomplete="off" />
          <button type="submit" class="ls-fair-btn">验证口令</button>
        </form>
        <div class="ls-fair-msg" id="lsFairMsg"></div>
      </section>

      <section class="ls-ribbon">
        <div class="ls-stat">
          <div class="ls-stat-k">最低延迟</div>
          <div class="ls-stat-v"><span id="lsMinMs">--</span><small>ms</small></div>
        </div>
        <div class="ls-stat">
          <div class="ls-stat-k">最高延迟</div>
          <div class="ls-stat-v"><span id="lsMaxMs">--</span><small>ms</small></div>
        </div>
        <div class="ls-stat">
          <div class="ls-stat-k">网络抖动</div>
          <div class="ls-stat-v"><span id="lsJitMs">--</span><small>ms</small></div>
        </div>
        <div class="ls-stat">
          <div class="ls-stat-k">连通率</div>
          <div class="ls-stat-v"><span id="lsReachPct">--</span><small>%</small></div>
        </div>
      </section>

      <section class="ls-series">
        <div class="ls-series-top">
          <span><strong>实时探测记录</strong>（10 轮采样）</span>
          <span id="lsTimeMark">上次测试：尚未执行</span>
        </div>
        <div class="ls-caps" id="lsCaps"></div>
      </section>
    </main>

    <footer class="ls-foot">
      <span>爱测速-免费公益的网速测试 · lovespeedtest.com</span>
      <span>面向大众免费开放的轻量级线路延迟与抖动检测服务</span>
    </footer>
  </div>

<script>
(function () {
  var TOTAL_STEPS = 10;
  var FULL_ARC = 433.54;
  var CIRCUM = 578.05;
  var hostName = window.location.hostname || 'lovespeedtest.com';
  var schemeName = window.location.protocol.replace(':', '').toUpperCase();

  var elHost = document.getElementById('lsHostTag');
  var elProto = document.getElementById('lsProtoTag');
  var elRing = document.getElementById('lsRingArc');
  var elMain = document.getElementById('lsMainMs');
  var elQuality = document.getElementById('lsQualityBadge');
  var elStep1 = document.getElementById('lsStep1');
  var elStep2 = document.getElementById('lsStep2');
  var elStep3 = document.getElementById('lsStep3');
  var elStart = document.getElementById('lsStartBtn');
  var elBwBtn = document.getElementById('lsBwBtn');
  var elTip = document.getElementById('lsTipText');
  var elFairBox = document.getElementById('lsFairBox');
  var elFairForm = document.getElementById('lsFairForm');
  var elFairInput = document.getElementById('lsFairInput');
  var elFairMsg = document.getElementById('lsFairMsg');
  var elMin = document.getElementById('lsMinMs');
  var elMax = document.getElementById('lsMaxMs');
  var elJit = document.getElementById('lsJitMs');
  var elReach = document.getElementById('lsReachPct');
  var elTime = document.getElementById('lsTimeMark');
  var elCaps = document.getElementById('lsCaps');

  elHost.textContent = hostName;
  elProto.textContent = schemeName === 'HTTPS' ? 'HTTPS / TLS' : schemeName;

  var capBars = [];
  for (var i = 0; i < TOTAL_STEPS; i++) {
    var slot = document.createElement('div');
    slot.className = 'ls-cap-slot';
    var bar = document.createElement('div');
    bar.className = 'ls-cap-bar';
    var idx = document.createElement('span');
    idx.className = 'ls-cap-idx';
    idx.textContent = String(i + 1);
    slot.appendChild(bar);
    slot.appendChild(idx);
    elCaps.appendChild(slot);
    capBars.push(bar);
  }

  elBwBtn.addEventListener('click', function () {
    elFairBox.classList.toggle('show');
    if (elFairBox.classList.contains('show')) elFairInput.focus();
  });

  elFairForm.addEventListener('submit', function (e) {
    e.preventDefault();
    var val = (elFairInput.value || '').trim();
    elFairMsg.style.display = 'block';
    if (!val) {
      elFairMsg.textContent = '请先填写维护口令后再提交校验。';
      return;
    }
    elFairMsg.textContent = '维护口令无效：爱测速公益节点暂未向未授权访客开放大带宽压测，感谢您的理解与支持。';
    elFairInput.value = '';
  });

  function delay(ms) {
    return new Promise(function (resolve) { setTimeout(resolve, ms); });
  }

  function setStage(phase) {
    var list = [elStep1, elStep2, elStep3];
    for (var i = 0; i < list.length; i++) {
      list[i].className = 'ls-step';
      if (i + 1 < phase) list[i].classList.add('done');
      else if (i + 1 === phase) list[i].classList.add('now');
    }
  }

  function updateRing(ms) {
    var ratio = Math.min(1, Math.max(0.12, 1 - (ms / 320)));
    var len = (FULL_ARC * ratio).toFixed(2);
    elRing.setAttribute('stroke-dasharray', len + ' ' + CIRCUM);
  }

  function paintCaps(data) {
    var ceil = 100;
    for (var i = 0; i < data.length; i++) {
      if (data[i] !== null && data[i] > ceil) ceil = data[i];
    }
    for (var j = 0; j < TOTAL_STEPS; j++) {
      var item = data[j];
      if (item === undefined) {
        capBars[j].style.height = '14%';
        capBars[j].style.background = '#dbe4f0';
        capBars[j].title = '等待采样';
      } else if (item === null) {
        capBars[j].style.height = '100%';
        capBars[j].style.background = '#f43f5e';
        capBars[j].title = '第 ' + (j + 1) + ' 轮：请求超时';
      } else {
        var h = Math.min(100, Math.max(18, Math.round((item / ceil) * 100)));
        capBars[j].style.height = h + '%';
        capBars[j].style.background = item < 85 ? '#0284c7' : (item < 170 ? '#f59e0b' : '#e11d48');
        capBars[j].title = '第 ' + (j + 1) + ' 轮：' + item.toFixed(1) + ' ms';
      }
    }
  }

  function showQuality(avg, jitter, reachPct) {
    elQuality.className = 'ls-ring-badge';
    if (reachPct < 80 || avg >= 200) {
      elQuality.classList.add('warn');
      elQuality.textContent = '链路拥堵';
    } else if (reachPct < 100 || avg >= 100 || jitter >= 30) {
      elQuality.classList.add('normal');
      elQuality.textContent = '网络流畅';
    } else {
      elQuality.classList.add('fast');
      elQuality.textContent = '极速畅通';
    }
  }

  async function pingSample(id) {
    var t0 = performance.now();
    var r = await fetch('/api/ping?ls=' + Date.now() + '_' + id, { cache: 'no-store' });
    var dt = performance.now() - t0;
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return dt;
  }

  async function executeSpeedCheck() {
    elStart.disabled = true;
    elStart.textContent = '测速进行中...';
    elQuality.className = 'ls-ring-badge';
    elQuality.textContent = '正在测速';
    setStage(1);
    elTip.textContent = '正在与测速节点建立安全连接...';

    var timeline = [];
    paintCaps(timeline);

    try {
      try { await pingSample('w'); } catch (_) {}
      setStage(2);

      var hits = [];
      for (var k = 0; k < TOTAL_STEPS; k++) {
        elTip.textContent = '正在采样第 ' + (k + 1) + ' / ' + TOTAL_STEPS + ' 轮往返延迟...';
        try {
          var v = await pingSample(String(k + 1));
          hits.push(v);
          timeline.push(v);
        } catch (_) {
          timeline.push(null);
        }
        paintCaps(timeline);

        if (hits.length > 0) {
          var sum = 0, mn = hits[0], mx = hits[0];
          for (var a = 0; a < hits.length; a++) {
            sum += hits[a];
            if (hits[a] < mn) mn = hits[a];
            if (hits[a] > mx) mx = hits[a];
          }
          var mean = sum / hits.length;
          var jd = 0;
          for (var b = 1; b < hits.length; b++) jd += Math.abs(hits[b] - hits[b - 1]);
          var jit = hits.length > 1 ? jd / (hits.length - 1) : 0;

          elMain.textContent = mean.toFixed(1);
          elMin.textContent = mn.toFixed(1);
          elMax.textContent = mx.toFixed(1);
          elJit.textContent = jit.toFixed(1);
          updateRing(mean);
        }
        elReach.textContent = Math.round((hits.length / (k + 1)) * 100).toString();
        if (k < TOTAL_STEPS - 1) await delay(55);
      }

      setStage(3);
      var finalReach = Math.round((hits.length / TOTAL_STEPS) * 100);
      if (hits.length > 0) {
        var fAvg = hits.reduce(function (x, y) { return x + y; }, 0) / hits.length;
        var fJd = 0;
        for (var c = 1; c < hits.length; c++) fJd += Math.abs(hits[c] - hits[c - 1]);
        var fJit = hits.length > 1 ? fJd / (hits.length - 1) : 0;
        showQuality(fAvg, fJit, finalReach);
        elTip.textContent = '测速完成 · 平均延迟 ' + fAvg.toFixed(1) + ' ms，网络抖动 ' + fJit.toFixed(1) + ' ms';
        elStep3.className = 'ls-step done';
      } else {
        elQuality.className = 'ls-ring-badge warn';
        elQuality.textContent = '节点无响应';
        elTip.textContent = '采样未收到响应，请检查本地网络连接后重试';
      }
      elTime.textContent = '上次测试：' + new Date().toLocaleTimeString('zh-CN', { hour12: false });
    } catch (err) {
      elTip.textContent = '测速异常：' + (err && err.message ? err.message : '网络请求中断');
    } finally {
      elStart.disabled = false;
      elStart.textContent = '重新测速';
    }
  }

  elStart.addEventListener('click', executeSpeedCheck);
})();
</script>
</body>
</html>
HTML_EOF
chmod 644 "${WEB_ROOT}/index.html"
info "已更新零刷流风险伪装监测页：${WEB_ROOT}/index.html"

# 3. 清理 /etc/nginx/sites-available/* 中旧版的 `location = /chunk.bin { ... }` 块
TIMESTAMP=$(date '+%Y%m%d-%H%M%S')
declare -A BACKUP_CONFS=()
MODIFIED_COUNT=0

shopt -s nullglob
for conf in /etc/nginx/sites-available/*; do
    # 跳过历史备份文件本身
    [[ "$conf" == *.backup-* ]] && continue
    [[ ! -f "$conf" ]] && continue

    if grep -q 'location = /chunk\.bin' "$conf" 2>/dev/null; then
        bak="${conf}.backup-${TIMESTAMP}"
        cp -a "$conf" "$bak"
        BACKUP_CONFS[$conf]="$bak"

        tmp_f=$(mktemp "/tmp/nginx-upg.XXXXXX")
        awk '
            /^[[:space:]]*location = \/chunk\.bin[[:space:]]*\{/ { skip=1; next }
            skip && /^[[:space:]]*\}/ { skip=0; next }
            !skip { print }
        ' "$conf" > "$tmp_f"

        chmod --reference="$conf" "$tmp_f" 2>/dev/null || chmod 644 "$tmp_f"
        mv -f "$tmp_f" "$conf"
        MODIFIED_COUNT=$((MODIFIED_COUNT + 1))
        info "已清理站点配置中的 /chunk.bin 接口：$(basename "$conf")"
    fi
done
shopt -u nullglob

rollback_confs() {
    warn "Nginx 配置检测未通过，正在自动回滚配置修改..."
    for conf in "${!BACKUP_CONFS[@]}"; do
        cp -a "${BACKUP_CONFS[$conf]}" "$conf"
    done
}

# 4. 校验并平滑热重载 Nginx（不断开现有连接）
if (( MODIFIED_COUNT > 0 )); then
    info "检测 Nginx 配置..."
    if ! nginx -t; then
        rollback_confs
        error "Nginx 配置检测失败，已恢复原站点配置"
    fi

    if systemctl is-active --quiet nginx; then
        systemctl reload nginx
        info "Nginx 已平滑热重载 (reload)"
    else
        systemctl start nginx
        info "Nginx 已启动"
    fi
else
    info "Nginx 站点配置无需变动"
fi

echo
echo "============================================================"
echo -e "${GREEN}伪装测速页防刷升级完成！（方案 A）${NC}"
echo " - 大文件载荷： 已彻底移除 (/var/www/edge-speedtest/chunk.bin)"
echo " - 公开探测项： 仅保留 <1KB 的无损 RTT 延迟 / 抖动 / 可达率探测"
echo " - 压测防护：   吞吐压测已设为需运维授权拦截，0 刷流风险"
echo " - 转发影响：   0 影响（relay-node 四层转发与本地 Nginx 完全解耦）"
echo "============================================================"
echo
