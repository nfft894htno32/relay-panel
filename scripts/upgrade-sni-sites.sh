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
<title>FiberPulse · 宽带延迟与线路测速</title>
<style>
  :root {
    --fp-canvas: #f3f6f8;
    --fp-surface: #ffffff;
    --fp-subtle: #f8fafc;
    --fp-line: #e2e8f0;
    --fp-line-strong: #cbd5e1;
    --fp-ink: #0f172a;
    --fp-ink-2: #475569;
    --fp-ink-3: #64748b;
    --fp-brand: #0f766e;
    --fp-brand-bright: #14b8a6;
    --fp-brand-soft: #ecfdf5;
    --fp-amber: #d97706;
    --fp-amber-soft: #fffbeb;
    --fp-coral: #c2410c;
    --fp-coral-soft: #fff7ed;
    --fp-radius: 16px;
    --fp-shadow: 0 12px 32px rgba(15, 23, 42, 0.06), 0 1px 2px rgba(15, 23, 42, 0.04);
  }
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    min-height: 100vh;
    font-family: "Inter", "PingFang SC", "HarmonyOS Sans SC", "Microsoft YaHei", system-ui, -apple-system, sans-serif;
    color: var(--fp-ink);
    background:
      radial-gradient(900px 420px at 12% -5%, rgba(20, 184, 166, 0.11), transparent 60%),
      radial-gradient(760px 380px at 92% 0%, rgba(14, 165, 233, 0.08), transparent 58%),
      var(--fp-canvas);
    display: flex;
    flex-direction: column;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }
  .fp-shell {
    width: 100%;
    max-width: 980px;
    margin: 0 auto;
    padding: 28px 20px 36px;
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 22px;
  }
  .fp-topbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    flex-wrap: wrap;
    padding: 14px 20px;
    background: var(--fp-surface);
    border: 1px solid var(--fp-line);
    border-radius: var(--fp-radius);
    box-shadow: var(--fp-shadow);
  }
  .fp-brand {
    display: flex;
    align-items: center;
    gap: 11px;
  }
  .fp-logo {
    width: 34px;
    height: 34px;
    border-radius: 10px;
    background: linear-gradient(135deg, var(--fp-brand), var(--fp-brand-bright));
    display: grid;
    place-items: center;
    flex-shrink: 0;
  }
  .fp-brand-text strong {
    display: block;
    font-size: 16px;
    font-weight: 700;
    letter-spacing: -0.01em;
  }
  .fp-brand-text span {
    display: block;
    font-size: 12px;
    color: var(--fp-ink-3);
  }
  .fp-chips {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .fp-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 5px 11px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 500;
    color: var(--fp-ink-2);
    background: var(--fp-subtle);
    border: 1px solid var(--fp-line);
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
  }
  .fp-chip.online {
    color: var(--fp-brand);
    background: var(--fp-brand-soft);
    border-color: rgba(15, 118, 110, 0.22);
  }
  .fp-pulse-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--fp-brand-bright);
    box-shadow: 0 0 0 3px rgba(20, 184, 166, 0.2);
  }
  .fp-grid {
    display: grid;
    grid-template-columns: 1.08fr 0.92fr;
    gap: 20px;
    align-items: stretch;
  }
  @media (max-width: 820px) {
    .fp-grid { grid-template-columns: 1fr; }
  }
  .fp-card {
    background: var(--fp-surface);
    border: 1px solid var(--fp-line);
    border-radius: var(--fp-radius);
    box-shadow: var(--fp-shadow);
    padding: 24px;
  }
  .fp-stage {
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 18px;
  }
  .fp-tabs {
    display: inline-grid;
    grid-template-columns: 1fr 1fr;
    gap: 4px;
    padding: 4px;
    background: var(--fp-subtle);
    border: 1px solid var(--fp-line);
    border-radius: 12px;
    width: 100%;
  }
  .fp-tab {
    border: none;
    background: transparent;
    color: var(--fp-ink-2);
    font-size: 13px;
    font-weight: 600;
    padding: 9px 12px;
    border-radius: 9px;
    cursor: pointer;
    transition: background 0.16s ease, color 0.16s ease, box-shadow 0.16s ease;
  }
  .fp-tab.active {
    background: var(--fp-surface);
    color: var(--fp-brand);
    box-shadow: 0 1px 4px rgba(15, 23, 42, 0.08);
  }
  .fp-pane { display: none; flex-direction: column; align-items: center; gap: 16px; }
  .fp-pane.active { display: flex; }
  .fp-dial-wrap {
    width: 100%;
    max-width: 300px;
    margin: 6px auto 0;
    position: relative;
  }
  .fp-dial-svg { width: 100%; height: auto; display: block; overflow: visible; }
  .fp-dial-readout {
    position: absolute;
    left: 0;
    right: 0;
    bottom: 16px;
    text-align: center;
  }
  .fp-dial-num {
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 42px;
    font-weight: 700;
    letter-spacing: -0.03em;
    color: var(--fp-ink);
    line-height: 1.05;
    font-variant-numeric: tabular-nums;
  }
  .fp-dial-unit {
    font-size: 13px;
    font-weight: 600;
    color: var(--fp-ink-3);
    margin-left: 3px;
  }
  .fp-dial-caption {
    margin-top: 4px;
    font-size: 12px;
    color: var(--fp-ink-3);
  }
  .fp-scale-row {
    width: 100%;
    max-width: 264px;
    display: flex;
    justify-content: space-between;
    font-size: 11px;
    color: var(--fp-ink-3);
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    margin-top: -10px;
  }
  .fp-state-line {
    font-size: 13px;
    color: var(--fp-ink-2);
    text-align: center;
    min-height: 20px;
  }
  .fp-primary-btn {
    width: 100%;
    max-width: 280px;
    border: none;
    border-radius: 12px;
    padding: 13px 22px;
    font-size: 14px;
    font-weight: 600;
    color: #ffffff;
    background: linear-gradient(135deg, #0f766e, #0d9488);
    box-shadow: 0 8px 20px rgba(15, 118, 110, 0.24);
    cursor: pointer;
    transition: transform 0.14s ease, box-shadow 0.14s ease, opacity 0.14s ease;
  }
  .fp-primary-btn:hover:not(:disabled) {
    transform: translateY(-1px);
    box-shadow: 0 10px 24px rgba(15, 118, 110, 0.3);
  }
  .fp-primary-btn:disabled { opacity: 0.6; cursor: not-allowed; }
  .fp-gate-box {
    width: 100%;
    padding: 18px;
    border-radius: 12px;
    background: var(--fp-subtle);
    border: 1px dashed var(--fp-line-strong);
    display: flex;
    flex-direction: column;
    gap: 12px;
    margin: 12px 0;
  }
  .fp-gate-box h2 {
    font-size: 15px;
    font-weight: 600;
    color: var(--fp-ink);
  }
  .fp-gate-box p {
    font-size: 13px;
    color: var(--fp-ink-2);
  }
  .fp-gate-form {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
  }
  .fp-input {
    flex: 1;
    min-width: 170px;
    padding: 10px 12px;
    border-radius: 10px;
    border: 1px solid var(--fp-line-strong);
    background: var(--fp-surface);
    color: var(--fp-ink);
    font-size: 13px;
    outline: none;
  }
  .fp-input:focus {
    border-color: var(--fp-brand);
    box-shadow: 0 0 0 3px rgba(15, 118, 110, 0.12);
  }
  .fp-gate-submit {
    border: none;
    border-radius: 10px;
    padding: 10px 16px;
    font-size: 13px;
    font-weight: 600;
    color: #ffffff;
    background: var(--fp-ink);
    cursor: pointer;
  }
  .fp-gate-submit:hover { opacity: 0.9; }
  .fp-gate-msg {
    display: none;
    font-size: 12.5px;
    color: var(--fp-coral);
    background: var(--fp-coral-soft);
    border: 1px solid rgba(194, 65, 12, 0.22);
    border-radius: 9px;
    padding: 9px 12px;
  }
  .fp-side {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }
  .fp-kpis {
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 12px;
  }
  .fp-kpi {
    background: var(--fp-subtle);
    border: 1px solid var(--fp-line);
    border-radius: 12px;
    padding: 14px 16px;
  }
  .fp-kpi-label {
    font-size: 12px;
    color: var(--fp-ink-3);
    font-weight: 500;
  }
  .fp-kpi-val {
    margin-top: 6px;
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    font-size: 23px;
    font-weight: 700;
    color: var(--fp-ink);
    font-variant-numeric: tabular-nums;
  }
  .fp-kpi-val small {
    font-size: 12px;
    font-weight: 500;
    color: var(--fp-ink-3);
    margin-left: 3px;
  }
  .fp-chart-card {
    background: var(--fp-subtle);
    border: 1px solid var(--fp-line);
    border-radius: 12px;
    padding: 14px 16px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .fp-chart-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
  }
  .fp-chart-head span {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--fp-ink-2);
  }
  .fp-grade {
    font-size: 11.5px;
    font-weight: 600;
    padding: 3px 9px;
    border-radius: 999px;
    background: var(--fp-surface);
    border: 1px solid var(--fp-line);
    color: var(--fp-ink-3);
  }
  .fp-grade.good { color: var(--fp-brand); background: var(--fp-brand-soft); border-color: rgba(15, 118, 110, 0.25); }
  .fp-grade.mid { color: var(--fp-amber); background: var(--fp-amber-soft); border-color: rgba(217, 119, 6, 0.25); }
  .fp-grade.slow { color: var(--fp-coral); background: var(--fp-coral-soft); border-color: rgba(194, 65, 12, 0.25); }
  .fp-bars {
    height: 76px;
    display: grid;
    grid-template-columns: repeat(10, 1fr);
    gap: 6px;
    align-items: end;
    padding-top: 8px;
  }
  .fp-bar-col {
    height: 100%;
    display: flex;
    align-items: flex-end;
    background: rgba(226, 232, 240, 0.45);
    border-radius: 6px;
    overflow: hidden;
  }
  .fp-bar-fill {
    width: 100%;
    height: 10%;
    background: #cbd5e1;
    border-radius: 6px 6px 2px 2px;
    transition: height 0.24s ease, background 0.24s ease;
  }
  .fp-meta {
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 10px 14px;
    padding-top: 12px;
    border-top: 1px solid var(--fp-line);
    font-size: 12px;
  }
  .fp-meta dt { color: var(--fp-ink-3); }
  .fp-meta dd {
    color: var(--fp-ink);
    font-weight: 600;
    margin-top: 2px;
    font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
    word-break: break-all;
  }
  .fp-foot {
    text-align: center;
    font-size: 12px;
    color: var(--fp-ink-3);
    padding: 4px 8px;
  }
</style>
</head>
<body>
  <div class="fp-shell">
    <header class="fp-topbar">
      <div class="fp-brand">
        <div class="fp-logo" aria-hidden="true">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#ffffff" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
            <polyline points="2 13 6 13 9 5 14 19 17 13 22 13" />
          </svg>
        </div>
        <div class="fp-brand-text">
          <strong>FiberPulse 线路测速</strong>
          <span>宽带往返延迟与链路抖动诊断</span>
        </div>
      </div>
      <div class="fp-chips">
        <span class="fp-chip online"><span class="fp-pulse-dot"></span>探针就绪</span>
        <span class="fp-chip" id="fpHostChip">检测中...</span>
        <span class="fp-chip" id="fpProtoChip">HTTPS</span>
      </div>
    </header>

    <main class="fp-grid">
      <section class="fp-card fp-stage">
        <div class="fp-tabs" role="tablist">
          <button type="button" class="fp-tab active" data-fp-tab="latency" aria-selected="true">延迟与稳定性</button>
          <button type="button" class="fp-tab" data-fp-tab="bandwidth" aria-selected="false">全速带宽压测</button>
        </div>

        <div class="fp-pane active" id="fpPaneLatency">
          <div class="fp-dial-wrap">
            <svg class="fp-dial-svg" viewBox="0 0 260 155" aria-label="平均延迟仪表盘">
              <defs>
                <linearGradient id="fpArcGrad" x1="0%" y1="0%" x2="100%" y2="0%">
                  <stop offset="0%" stop-color="#14b8a6" />
                  <stop offset="100%" stop-color="#0f766e" />
                </linearGradient>
              </defs>
              <path d="M 28 134 A 102 102 0 0 1 232 134" fill="none" stroke="#e2e8f0" stroke-width="14" stroke-linecap="round" />
              <path id="fpArc" d="M 28 134 A 102 102 0 0 1 232 134" fill="none" stroke="url(#fpArcGrad)" stroke-width="14" stroke-linecap="round" stroke-dasharray="320.44" stroke-dashoffset="320.44" style="transition: stroke-dashoffset 0.28s ease, stroke 0.25s ease;" />
            </svg>
            <div class="fp-dial-readout">
              <div><span class="fp-dial-num" id="fpMainVal">--</span><span class="fp-dial-unit">ms</span></div>
              <div class="fp-dial-caption">平均往返延迟</div>
            </div>
          </div>
          <div class="fp-scale-row">
            <span>0 ms</span>
            <span>125 ms</span>
            <span>250+ ms</span>
          </div>
          <p class="fp-state-line" id="fpStateLine">点击下方按钮启动 10 轮轻量级无损链路测速</p>
          <button type="button" class="fp-primary-btn" id="fpRunBtn">开始线路测速</button>
        </div>

        <div class="fp-pane" id="fpPaneBandwidth">
          <div class="fp-gate-box">
            <h2>大带宽吞吐压测入口</h2>
            <p>为避免公共接入点带宽被恶意占满，下行/上行并发压测仅面向已授权的运维诊断凭证开放。普通用户请使用「延迟与稳定性」完成实时线路体检。</p>
            <form class="fp-gate-form" id="fpAuthForm">
              <input class="fp-input" id="fpKeyInput" type="password" placeholder="请输入内部测速授权码 (Access Key)" autocomplete="off" />
              <button type="submit" class="fp-gate-submit">校验凭证</button>
            </form>
            <div class="fp-gate-msg" id="fpGateMsg"></div>
          </div>
        </div>
      </section>

      <section class="fp-card fp-side">
        <div class="fp-kpis">
          <div class="fp-kpi">
            <div class="fp-kpi-label">最低延迟</div>
            <div class="fp-kpi-val"><span id="fpMin">--</span><small>ms</small></div>
          </div>
          <div class="fp-kpi">
            <div class="fp-kpi-label">峰值延迟</div>
            <div class="fp-kpi-val"><span id="fpMax">--</span><small>ms</small></div>
          </div>
          <div class="fp-kpi">
            <div class="fp-kpi-label">抖动幅度</div>
            <div class="fp-kpi-val"><span id="fpJitter">--</span><small>ms</small></div>
          </div>
          <div class="fp-kpi">
            <div class="fp-kpi-label">丢包率</div>
            <div class="fp-kpi-val"><span id="fpLoss">--</span><small>%</small></div>
          </div>
        </div>

        <div class="fp-chart-card">
          <div class="fp-chart-head">
            <span>逐轮采样波形</span>
            <span class="fp-grade" id="fpGrade">等待测试</span>
          </div>
          <div class="fp-bars" id="fpBars"></div>
        </div>

        <dl class="fp-meta">
          <div>
            <dt>测速接入点</dt>
            <dd id="fpMetaHost">--</dd>
          </div>
          <div>
            <dt>安全传输层</dt>
            <dd id="fpMetaProto">--</dd>
          </div>
          <div>
            <dt>采样进度</dt>
            <dd id="fpMetaRound">0 / 10 轮</dd>
          </div>
          <div>
            <dt>最近完成时间</dt>
            <dd id="fpMetaTime">尚未测试</dd>
          </div>
        </dl>
      </section>
    </main>

    <footer class="fp-foot">
      FiberPulse Network Diagnostics · 轻量级 HTTP/TLS 响应测速接口（零大文件下载消耗）
    </footer>
  </div>

<script>
(function () {
  var ROUNDS = 10;
  var ARC_LEN = 320.44;
  var host = window.location.hostname || 'localhost';
  var proto = window.location.protocol.replace(':', '').toUpperCase();

  var elHostChip = document.getElementById('fpHostChip');
  var elProtoChip = document.getElementById('fpProtoChip');
  var elMetaHost = document.getElementById('fpMetaHost');
  var elMetaProto = document.getElementById('fpMetaProto');
  var elMetaRound = document.getElementById('fpMetaRound');
  var elMetaTime = document.getElementById('fpMetaTime');
  var elArc = document.getElementById('fpArc');
  var elMainVal = document.getElementById('fpMainVal');
  var elState = document.getElementById('fpStateLine');
  var elRunBtn = document.getElementById('fpRunBtn');
  var elMin = document.getElementById('fpMin');
  var elMax = document.getElementById('fpMax');
  var elJitter = document.getElementById('fpJitter');
  var elLoss = document.getElementById('fpLoss');
  var elGrade = document.getElementById('fpGrade');
  var elBars = document.getElementById('fpBars');
  var elAuthForm = document.getElementById('fpAuthForm');
  var elKeyInput = document.getElementById('fpKeyInput');
  var elGateMsg = document.getElementById('fpGateMsg');

  elHostChip.textContent = host;
  elProtoChip.textContent = proto + ' / TLS';
  elMetaHost.textContent = host;
  elMetaProto.textContent = proto === 'HTTPS' ? 'HTTPS (TLS 加密)' : proto;

  var barFills = [];
  for (var i = 0; i < ROUNDS; i++) {
    var col = document.createElement('div');
    col.className = 'fp-bar-col';
    var fill = document.createElement('div');
    fill.className = 'fp-bar-fill';
    col.appendChild(fill);
    elBars.appendChild(col);
    barFills.push(fill);
  }

  var tabs = document.querySelectorAll('[data-fp-tab]');
  tabs.forEach(function (btn) {
    btn.addEventListener('click', function () {
      var target = btn.getAttribute('data-fp-tab');
      tabs.forEach(function (t) {
        var on = t === btn;
        t.classList.toggle('active', on);
        t.setAttribute('aria-selected', on ? 'true' : 'false');
      });
      document.getElementById('fpPaneLatency').classList.toggle('active', target === 'latency');
      document.getElementById('fpPaneBandwidth').classList.toggle('active', target === 'bandwidth');
    });
  });

  elAuthForm.addEventListener('submit', function (ev) {
    ev.preventDefault();
    var code = (elKeyInput.value || '').trim();
    elGateMsg.style.display = 'block';
    if (!code) {
      elGateMsg.textContent = '请先输入测速授权码后再执行校验。';
      return;
    }
    elGateMsg.textContent = '授权码校验失败：当前公共测速点未开放免密高负载压测，请使用标准延迟探测模式。';
    elKeyInput.value = '';
  });

  function wait(ms) {
    return new Promise(function (resolve) { setTimeout(resolve, ms); });
  }

  function updateGauge(ms) {
    var ratio = Math.min(1, Math.max(0.08, ms / 250));
    elArc.style.strokeDashoffset = (ARC_LEN * (1 - ratio)).toFixed(2);
    if (ms < 90) {
      elArc.style.stroke = 'url(#fpArcGrad)';
    } else if (ms < 180) {
      elArc.style.stroke = '#d97706';
    } else {
      elArc.style.stroke = '#c2410c';
    }
  }

  function renderBars(list) {
    var peak = 120;
    for (var j = 0; j < list.length; j++) {
      if (list[j] !== null && list[j] > peak) peak = list[j];
    }
    for (var k = 0; k < ROUNDS; k++) {
      var v = list[k];
      if (v === undefined) {
        barFills[k].style.height = '10%';
        barFills[k].style.background = '#cbd5e1';
        barFills[k].title = '待采样';
      } else if (v === null) {
        barFills[k].style.height = '100%';
        barFills[k].style.background = '#ef4444';
        barFills[k].title = '第 ' + (k + 1) + ' 轮：超时/失败';
      } else {
        var pct = Math.min(100, Math.max(14, Math.round((v / peak) * 100)));
        barFills[k].style.height = pct + '%';
        barFills[k].style.background = v < 90 ? '#14b8a6' : (v < 180 ? '#f59e0b' : '#ea580c');
        barFills[k].title = '第 ' + (k + 1) + ' 轮：' + v.toFixed(1) + ' ms';
      }
    }
  }

  function setGrade(avg, jitter, lossPct) {
    elGrade.className = 'fp-grade';
    if (lossPct > 20 || avg >= 220) {
      elGrade.classList.add('slow');
      elGrade.textContent = '线路波动';
    } else if (lossPct > 0 || avg >= 110 || jitter >= 35) {
      elGrade.classList.add('mid');
      elGrade.textContent = '链路良好';
    } else {
      elGrade.classList.add('good');
      elGrade.textContent = '响应极佳';
    }
  }

  async function probeOnce(tag) {
    var t0 = performance.now();
    var res = await fetch('/api/ping?fp=' + Date.now() + '_' + tag, { cache: 'no-store' });
    var elapsed = performance.now() - t0;
    if (!res.ok) throw new Error('HTTP ' + res.status);
    return elapsed;
  }

  async function startMeasure() {
    elRunBtn.disabled = true;
    elRunBtn.textContent = '测速进行中...';
    elState.textContent = '正在预热 TLS 连接并建立采样通道...';
    elGrade.className = 'fp-grade';
    elGrade.textContent = '采集中';
    elMetaRound.textContent = '0 / ' + ROUNDS + ' 轮';

    var records = [];
    renderBars(records);

    try {
      try { await probeOnce('warm'); } catch (_) {}

      var valid = [];
      var failed = 0;

      for (var step = 0; step < ROUNDS; step++) {
        elState.textContent = '正在执行第 ' + (step + 1) + ' / ' + ROUNDS + ' 轮线路往返采样...';
        try {
          var rtt = await probeOnce(String(step + 1));
          valid.push(rtt);
          records.push(rtt);
          elMainVal.textContent = rtt.toFixed(1);
          updateGauge(rtt);
        } catch (_) {
          failed++;
          records.push(null);
        }
        renderBars(records);
        elMetaRound.textContent = (step + 1) + ' / ' + ROUNDS + ' 轮';

        if (valid.length > 0) {
          var sum = 0, lo = valid[0], hi = valid[0];
          for (var m = 0; m < valid.length; m++) {
            sum += valid[m];
            if (valid[m] < lo) lo = valid[m];
            if (valid[m] > hi) hi = valid[m];
          }
          var avg = sum / valid.length;
          var diffSum = 0;
          for (var n = 1; n < valid.length; n++) diffSum += Math.abs(valid[n] - valid[n - 1]);
          var jit = valid.length > 1 ? diffSum / (valid.length - 1) : 0;

          elMainVal.textContent = avg.toFixed(1);
          elMin.textContent = lo.toFixed(1);
          elMax.textContent = hi.toFixed(1);
          elJitter.textContent = jit.toFixed(1);
          updateGauge(avg);
        }
        elLoss.textContent = Math.round((failed / (step + 1)) * 100).toString();
        if (step < ROUNDS - 1) await wait(55);
      }

      var finalLoss = Math.round((failed / ROUNDS) * 100);
      if (valid.length > 0) {
        var totalAvg = valid.reduce(function (a, b) { return a + b; }, 0) / valid.length;
        var jSum = 0;
        for (var q = 1; q < valid.length; q++) jSum += Math.abs(valid[q] - valid[q - 1]);
        var finalJit = valid.length > 1 ? jSum / (valid.length - 1) : 0;
        setGrade(totalAvg, finalJit, finalLoss);
        elState.textContent = '测速已完成 · 链路平均响应 ' + totalAvg.toFixed(1) + ' ms，抖动 ' + finalJit.toFixed(1) + ' ms';
      } else {
        elGrade.className = 'fp-grade slow';
        elGrade.textContent = '探针不可达';
        elState.textContent = '未能收到探针响应，请检查本地网络连接后重试';
      }
      elMetaTime.textContent = new Date().toLocaleTimeString('zh-CN', { hour12: false });
    } catch (err) {
      elState.textContent = '测速异常：' + (err && err.message ? err.message : '请求失败');
    } finally {
      elRunBtn.disabled = false;
      elRunBtn.textContent = '重新测速';
    }
  }

  elRunBtn.addEventListener('click', startMeasure);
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
